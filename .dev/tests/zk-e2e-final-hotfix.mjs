// 最终独立复测 B 的 4 项 Web 残留热修：真实 headless Edge + 临时 Worker（不改根 backend/worker.js）。
//   1) M-4 残留：create-first 后 detach PUT 已提交但响应丢失；必须回源判断，不能误删唯一的目标标签新副本。
//      同时覆盖：回源也失败（保留新副本、明确部分完成、不计成功）、回源确认未应用（才允许补偿删除）。
//   2) L-2 残留：同 ID TOTP 旧种子在途计算，保存新种子/删除后不得写回新缓存，新种子请求必须能重发。
//   3) M-8 残留：TXT File.text() 延迟到锁定→重登→重新打开导入后兑现，不得回填明文 textarea / 提示。
//   4) Web M-5 残留：19 标签本端新增 + 其他端并发补到 20，409 合并必须保留本端新标签并如实提示容量取舍；
//      请求标签本身放不下时明确失败，绝不 200 后静默丢标签仍报成功。
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdirSync, openSync, rmSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CdpBrowser, findBrowser, sleep } from './cdp.mjs';

const TESTS = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS, '..', '..');
const ARTIFACTS = path.join(TESTS, 'artifacts');
const USER_KEY = 'Final-Hotfix-User-Key-2026!';

function evalArgs(browser, fn, ...args) {
  const expr = '(' + fn.toString() + ')(' + args.map((a) => JSON.stringify(a)).join(',') + ')';
  return browser.evaluate(expr);
}

function base32Decode(clean) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase()) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error('bad base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}

function totpAt(secret, algorithm, digits, period, ms) {
  const counter = Math.floor(ms / 1000 / period);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = createHmac(algorithm === 'SHA256' ? 'sha256' : algorithm === 'SHA512' ? 'sha512' : 'sha1', base32Decode(secret)).update(buf).digest();
  const off = h[h.length - 1] & 0x0f;
  const bin = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
  return String(bin % (10 ** digits)).padStart(digits, '0');
}

function totpMatches(secret, algorithm, digits, period, raw, nowMs) {
  return [-1, 0, 1].some((d) => totpAt(secret, algorithm, digits, period, nowMs + d * period * 1000) === raw);
}

async function pageReady(browser, baseUrl) {
  await browser.navigate(baseUrl + '/');
  await browser.waitFor(() => document.readyState === 'complete' && typeof state !== 'undefined' && document.getElementById('loginView') && !document.getElementById('loginView').classList.contains('hidden'));
  await sleep(250);
}

async function loginAdmin(browser) {
  const r = await browser.evaluate(async () => {
    const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
    document.getElementById('adminPassword').value = 'Adm1n!Passw0rd';
    document.getElementById('loginForm').requestSubmit();
    const t0 = Date.now();
    while (Date.now() - t0 < 12000) {
      await sleep(80);
      if (!document.getElementById('vaultView').classList.contains('hidden')) break;
      if (!document.getElementById('zkUnlockView').classList.contains('hidden')) break;
      if (!document.getElementById('loginError').classList.contains('hidden')) break;
    }
    return {
      vault: !document.getElementById('vaultView').classList.contains('hidden'),
      zkUnlock: !document.getElementById('zkUnlockView').classList.contains('hidden'),
      err: document.getElementById('loginError').textContent,
    };
  });
  assert.equal(r.err, '', '管理员密码登录不应报错');
  return r;
}

async function unlockActive(browser, userKey) {
  const r = await evalArgs(browser, async (key) => {
    const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
    const input = document.getElementById('zkUnlockInput');
    input.value = key;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('zkUnlockForm').requestSubmit();
    const t0 = Date.now();
    while (Date.now() - t0 < 15000) {
      await sleep(100);
      if (state.zk.unlocked && !document.getElementById('vaultView').classList.contains('hidden')) break;
      const e = document.getElementById('zkUnlockError');
      if (!e.classList.contains('hidden') && e.textContent) break;
    }
    await sleep(250);
    return { unlocked: state.zk.unlocked, err: document.getElementById('zkUnlockError').textContent, accounts: state.accounts.length, vaultHidden: document.getElementById('vaultView').classList.contains('hidden') };
  }, userKey);
  assert.equal(r.err, '');
  assert.equal(r.unlocked, true);
  assert.equal(r.vaultHidden, false);
  return r;
}

async function seedAndMigrate(browser, accounts, expectedCount) {
  const login = await loginAdmin(browser);
  assert.equal(login.vault, true, '初始 legacy 登录应进 v2 保险箱');
  const seeded = await evalArgs(browser, async (list) => {
    const headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrfToken };
    const out = [];
    for (const body of list) {
      const r = await fetch('/api/accounts', { method: 'POST', headers, body: JSON.stringify(body) });
      out.push({ status: r.status, body: await r.json() });
    }
    await loadAccounts();
    return { statuses: out.map((x) => x.status), errors: out.map((x) => x.body && x.body.error).filter(Boolean), accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, version: a.version })) };
  }, accounts);
  assert.deepEqual(seeded.errors, [], 'legacy 种子不应报错');
  assert.ok(seeded.statuses.every((s) => s === 201), 'legacy 种子写入应全 201');
  assert.equal(seeded.accounts.length, expectedCount);
  const migrated = await evalArgs(browser, async (key) => {
    const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
    document.getElementById('zkMigrateBtn').click();
    const t0 = Date.now();
    while (Date.now() - t0 < 5000 && document.getElementById('zkMigrateModal').classList.contains('hidden')) await sleep(60);
    document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
    document.getElementById('zkMigrateUserKey').value = key;
    document.getElementById('zkMigrateUserKey2').value = key;
    document.getElementById('zkMigrateAck').checked = true;
    document.getElementById('zkMigrateForm').requestSubmit();
    const t1 = Date.now();
    while (Date.now() - t1 < 40000) {
      await sleep(100);
      if (state.zk.state === 'active' && state.zk.unlocked) break;
      const e = document.getElementById('zkMigrateError');
      if (!e.classList.contains('hidden') && e.textContent) break;
    }
    await sleep(350);
    return {
      err: document.getElementById('zkMigrateError').textContent, enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked,
      accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, version: a.version, tags: a.tags.slice(), totp: a.totp_secret })),
      tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion,
    };
  }, USER_KEY);
  assert.equal(migrated.err, '');
  assert.equal(migrated.enabled, true);
  assert.equal(migrated.zkState, 'active');
  assert.equal(migrated.unlocked, true);
  assert.equal(migrated.accounts.length, expectedCount);
  return { seeded, migrated };
}

async function serverCatalog(browser) {
  const r = await browser.evaluate(async () => {
    const data = await apiFetch('/api/zk/records');
    const tags = data.tagsCiphertext ? AVZK.normalizeTags(await AVZK.decryptTags(state.zk.vaultKey, data.tagsCiphertext)) : [];
    return { tags, tagsVersion: data.tagsVersion, recordCount: data.records.length, full: data.full === true };
  });
  assert.equal(r.full, true, 'GET /api/zk/records 应返回完整快照');
  return r;
}

async function otherDeviceAddTag(browser, tagName) {
  return evalArgs(browser, async (name) => {
    const cur = await apiFetch('/api/zk/records');
    const curTags = cur.tagsCiphertext ? AVZK.normalizeTags(await AVZK.decryptTags(state.zk.vaultKey, cur.tagsCiphertext)) : [];
    const next = [...curTags, name];
    const cipher = await AVZK.encryptTags(state.zk.vaultKey, next);
    const res = await apiFetch('/api/zk/tags', { method: 'PUT', body: JSON.stringify({ ciphertext: cipher, version: Number.isInteger(cur.tagsVersion) ? cur.tagsVersion : 0 }) });
    return { beforeVersion: cur.tagsVersion, afterVersion: res.tagsVersion, localVersion: state.zk.tagsVersion, localTagsBefore: state.tags.slice(), serverTagsAfter: next };
  }, tagName);
}

async function withServer(deps, dbName, fn) {
  const dbFile = path.join(ROOT, '.dev', dbName);
  let server = null;
  try {
    const port = await deps.freePort();
    server = await deps.startServer(dbFile, port);
    return await fn(server);
  } finally {
    if (server) {
      deps.killTree(server.child);
      await sleep(220);
      for (const suffix of ['', '-wal', '-shm', '-journal']) rmSync(dbFile + suffix, { force: true });
      rmSync(path.join(ARTIFACTS, 'server-' + server.port + '.log'), { force: true });
    }
  }
}

/* ============================ 1) M-4 残留 ============================ */
async function scenarioDetachRecovery(deps) {
  const { browser, ok } = deps;
  await withServer(deps, '.zk-e2e-hotfix-detach.sqlite', async (server) => {
    await browser.clearCookies();
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    const setup = await seedAndMigrate(browser, [
      { account: 'LostResponse', email: 'lost@example.com', password: 'OldLostPass', tags: ['Alpha', 'Beta'] },
      { account: 'NoReach', email: 'noreach@example.com', password: 'OldNoReachPass', tags: ['Alpha', 'Beta'] },
      { account: 'NoCommit', email: 'nocommit@example.com', password: 'OldNoCommitPass', tags: ['Alpha', 'Beta'] },
      { account: 'RejectExplicit', email: 'reject@example.com', password: 'OldRejectPass', tags: ['Alpha', 'Beta'] },
    ], 4);
    assert.equal(setup.migrated.zkState, 'active');
    const initial = await browser.evaluate(() => ({
      tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion,
      accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, password: a.password, tags: a.tags.slice(), version: a.version })),
    }));
    const idLost = initial.accounts.find((a) => a.account === 'LostResponse').id;
    const idNoReach = initial.accounts.find((a) => a.account === 'NoReach').id;
    const idNoCommit = initial.accounts.find((a) => a.account === 'NoCommit').id;
    const idReject = initial.accounts.find((a) => a.account === 'RejectExplicit').id;
    const vLost = initial.accounts.find((a) => a.id === idLost).version;
    const vNoReach = initial.accounts.find((a) => a.id === idNoReach).version;
    const vNoCommit = initial.accounts.find((a) => a.id === idNoCommit).version;
    const vReject = initial.accounts.find((a) => a.id === idReject).version;
    assert.ok(vLost >= 1 && vNoReach >= 1 && vNoCommit >= 1 && vReject >= 1);

    // ---- 1a. 真提交后响应丢失：PUT 真实到达服务器并已成功，随后 fetch 抛连接异常 ----
    const lost = await evalArgs(browser, async (targetId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      const probe = { putSeen: 0, putStatus: 0, deleteSeen: 0, result: null };
      window.__hotfixDetach = probe;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'PUT' && u === '/api/zk/records/' + encodeURIComponent(targetId)) {
          probe.putSeen++;
          const res = await real(url, init);
          probe.putStatus = res.status;
          // 真实服务器已提交 version+1/剥离标签；此时模拟提交后的响应丢失（连接重置/超时）。
          throw new TypeError('Failed to fetch: simulated response lost after server commit');
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      const origImport = zkRunImport;
      zkRunImport = async function (...args) {
        const r = await origImport.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      try {
        const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === 'Alpha');
        if (!nav) throw new Error('未找到 Alpha 标签导航');
        nav.click();
        await sleep(140);
        openTextIoModal();
        document.getElementById('batchImportText').value = 'LostResponse----LostNewPass----';
        await runImport();
      } finally {
        window.fetch = real;
        zkRunImport = origImport;
      }
      await sleep(180);
      const err = document.getElementById('textIoError');
      return {
        probe: { ...probe },
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        errShown: !err.classList.contains('hidden'), errText: err.textContent,
        modalHidden: document.getElementById('textIoModal').classList.contains('hidden'),
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
      };
    }, idLost);
    assert.equal(lost.probe.putSeen, 1);
    assert.equal(lost.probe.putStatus, 200, '模拟丢失的剥离 PUT 必须已由真实服务器成功提交');
    assert.equal(lost.probe.deleteSeen, 0, '已提交但响应丢失时绝不能发出补偿 DELETE');
    assert.equal(lost.decryptFailedCount, 0);
    assert.ok(lost.probe.result, '应捕获 zkRunImport 返回值');
    const rLost = lost.probe.result;
    assert.equal(rLost.imported, 0);
    assert.equal(rLost.updated, 1, '回源确认剥离生效后应计为 1 条成功');
    assert.equal(rLost.recoveredDetaches, 1, '应计入回源确认恢复的剥离');
    assert.equal(rLost.pendingDetaches, 0);
    assert.equal(rLost.failedCount, 0, '已确认成功不得报失败：' + JSON.stringify(rLost.errors));
    assert.equal(rLost.detachFailures, 0);
    assert.equal(rLost.compensated, 0);
    assert.deepEqual(rLost.errors, []);
    assert.equal(lost.errShown, false, '成功结果不应显示错误框：' + lost.errText);
    assert.equal(lost.modalHidden, true);
    assert.ok(lost.toasts.some((t) => t.text.includes('导入完成') && t.text.includes('已回源确认生效') && t.text.includes('覆盖 1 条')), '成功提示须说明已回源确认：' + JSON.stringify(lost.toasts));
    assert.ok(!lost.toasts.some((t) => /失败|仅部分完成|未完整成功/.test(t.text)), '成功提示不得夹带失败/部分完成：' + JSON.stringify(lost.toasts));
    assert.equal(lost.accounts.length, 5, '原 4 条 + 保留的目标标签新副本 1 条');
    const oldLost = lost.accounts.find((a) => a.id === idLost);
    const newLosts = lost.accounts.filter((a) => a.email === 'lost@example.com' && a.id !== idLost);
    assert.ok(oldLost && newLosts.length === 1, '旧记录须保留且目标标签新记录不可被误删');
    assert.deepEqual(oldLost.tags, ['Beta'], '旧记录的目标标签应已被服务器剥离');
    assert.equal(oldLost.password, 'OldLostPass', '旧记录原密码不变');
    assert.equal(oldLost.version, vLost + 1, '旧记录 version 已前进');
    assert.deepEqual(newLosts[0].tags, ['Alpha'], '新副本保留目标标签');
    assert.equal(newLosts[0].password, 'LostNewPass');
    assert.equal(newLosts[0].version, 1);
    let cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 5, '服务器最终应同时保留旧记录和带目标标签的新副本');
    assert.equal(cat.tagsVersion, 1);
    ok('M-4 残留 [响应丢失但已提交]：真实 PUT 提交后抛连接异常 → 回源确认旧记录 v' + vLost + '→v' + (vLost + 1) + '+仅剩[Beta]，保留新副本[Alpha]，updated=1/recoveredDetaches=1/failed=0，补偿DELETE=0，成功提示准确');

    // ---- 1b. 提交后响应丢失，且用于回源/收尾刷新的 GET 全部失败：状态不明，必须保留新副本，不得删除，不计成功 ----
    const noReach = await evalArgs(browser, async (targetId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      const probe = { putSeen: 0, putStatus: 0, getBlocked: 0, deleteSeen: 0, result: null };
      window.__hotfixDetach = probe;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'PUT' && u === '/api/zk/records/' + encodeURIComponent(targetId)) {
          probe.putSeen++;
          const res = await real(url, init);
          probe.putStatus = res.status;
          throw new TypeError('Failed to fetch: simulated response lost after server commit');
        }
        if (m === 'GET' && u === '/api/zk/records') {
          probe.getBlocked++;
          throw new TypeError('Failed to fetch: simulated readback outage');
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      const origImport = zkRunImport;
      zkRunImport = async function (...args) {
        const r = await origImport.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      try {
        const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === 'Alpha');
        if (nav) nav.click();
        await sleep(120);
        openTextIoModal();
        document.getElementById('batchImportText').value = 'NoReach----NoReachNewPass----';
        await runImport();
      } finally {
        window.fetch = real;
        zkRunImport = origImport;
      }
      await sleep(180);
      const err = document.getElementById('textIoError');
      return {
        probe: { ...probe },
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        errShown: !err.classList.contains('hidden'), errText: err.textContent,
        modalHidden: document.getElementById('textIoModal').classList.contains('hidden'),
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
      };
    }, idNoReach);
    assert.equal(noReach.probe.putSeen, 1);
    assert.equal(noReach.probe.putStatus, 200, '第二次剥离 PUT 也已在服务器真实提交');
    assert.ok(noReach.probe.getBlocked >= 2, '回源读取应有失败记录：' + noReach.probe.getBlocked);
    assert.equal(noReach.probe.deleteSeen, 0, '回源也失败时绝不能删除可能是唯一副本的新记录');
    const rNoReach = noReach.probe.result;
    assert.ok(rNoReach);
    assert.equal(rNoReach.imported, 0);
    assert.equal(rNoReach.updated, 0, '状态不明不得计入成功（updated 不虚报）');
    assert.equal(rNoReach.recoveredDetaches, 0);
    assert.equal(rNoReach.pendingDetaches, 1);
    assert.equal(rNoReach.detachFailures, 1);
    assert.equal(rNoReach.failedCount, 1, '待回源确认须作为未完整成功上报');
    assert.equal(rNoReach.compensated, 0);
    assert.ok(rNoReach.errors.length === 1);
    const pendingErr = rNoReach.errors[0];
    assert.match(pendingErr, /仅部分完成|部分完成/);
    assert.match(pendingErr, /需回源确认/);
    assert.match(pendingErr, /新副本已保留/);
    assert.match(pendingErr, /未计入成功/);
    assert.ok(!pendingErr.includes('原记录及其原标签保持完整'), '回源失败时不得声称旧记录/原标签完整：' + pendingErr);
    assert.ok(!pendingErr.includes('已补偿删除'), '不得声称已补偿删除：' + pendingErr);
    assert.equal(noReach.errShown, true, '待确认必须显示错误/冲突框');
    assert.match(noReach.errText, /仅部分完成\/待回源确认/);
    assert.match(noReach.errText, /未完整成功/);
    assert.ok(!noReach.errText.includes('原记录及其原标签保持完整'), 'UI 同样不得误报原记录完整');
    assert.equal(noReach.modalHidden, false, '有未完整成功时导入弹窗应保留');
    assert.ok(!noReach.toasts.some((t) => t.text.includes('导入完成')), '不得弹出导入完成成功提示：' + JSON.stringify(noReach.toasts));
    assert.equal(noReach.accounts.length, 6, '本地在回源失败时也应保留已确认创建的新副本（前 5 条 + 1）');
    const oldNoReachLocal = noReach.accounts.find((a) => a.id === idNoReach);
    assert.deepEqual(oldNoReachLocal.tags, ['Alpha', 'Beta'], '本地未获回源确认时不能伪称旧记录已剥离');
    assert.equal(oldNoReachLocal.version, vNoReach);
    assert.ok(noReach.accounts.some((a) => a.email === 'noreach@example.com' && a.id !== idNoReach && a.password === 'NoReachNewPass' && a.tags.includes('Alpha')), '新副本必须保留在本地');
    assert.equal(noReach.decryptFailedCount, 0);

    // 恢复网络后回源：服务器实际已是「旧记录已剥离 + 新副本保留」，没有任何 DELETE；本地由回源校正。
    const reconciled = await browser.evaluate(async () => {
      window.fetch = window.__realFetch || window.fetch.bind(window);
      await loadZkAccounts();
      return {
        accounts: state.accounts.map((a) => ({ id: a.id, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion,
      };
    });
    assert.equal(reconciled.accounts.length, 6);
    const oldNoReach = reconciled.accounts.find((a) => a.id === idNoReach);
    const newNoReach = reconciled.accounts.filter((a) => a.email === 'noreach@example.com' && a.id !== idNoReach);
    assert.ok(oldNoReach && newNoReach.length === 1, '回源后旧记录与新副本均真实存在，未丢数据');
    assert.deepEqual(oldNoReach.tags, ['Beta'], '服务器实际已剥离旧记录目标标签');
    assert.equal(oldNoReach.password, 'OldNoReachPass');
    assert.equal(oldNoReach.version, vNoReach + 1);
    assert.deepEqual(newNoReach[0].tags, ['Alpha']);
    assert.equal(newNoReach[0].password, 'NoReachNewPass');
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 6, '服务器最终为 6 条（无任何补偿删除）');
    ok('M-4 残留 [回源也失败]：PUT 已提交但响应丢失且 GET 全部断网 → 不删新副本；本地暂留旧状态+新副本，updated=0/pendingDetaches=1/failed=1，错误与 UI 明示“仅部分完成、需回源确认、新副本已保留、未计入成功”；恢复后回源实为旧剥离+新保留共 6 条');

    // ---- 1c. 真实延迟提交约 900ms：客户端先因超时/断连失败并即时回源（只见旧状态），延迟 PUT 随后才在服务器落库 ----
    // 新语义：不确定的 PUT 即使回源暂见旧 version 仍带目标标签，也绝不能 DELETE 新副本——延迟请求仍可能在服务端提交。
    const delayed = await evalArgs(browser, async (targetId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { putSeen: 0, deleteSeen: 0, getCount: 0, putStartedAt: 0, putStatus: 0, putCompletedAt: 0, putError: '', result: null };
      window.__hotfixDetach = probe;
      let delayedPut = null;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'PUT' && u === '/api/zk/records/' + encodeURIComponent(targetId)) {
          probe.putSeen++;
          probe.putStartedAt = Date.now();
          // 真实 PUT 延迟约 900ms 才发出；此时客户端已因超时/断连进入 catch 并做即时回源。
          delayedPut = new Promise((resolve) => {
            setTimeout(() => {
              real(url, init).then(async (res) => {
                probe.putStatus = res.status;
                probe.putCompletedAt = Date.now();
                try { await res.text(); } catch { /* ignore */ }
                resolve(res);
              }).catch((e) => { probe.putError = String((e && e.message) || e); resolve(null); });
            }, 900);
          });
          throw new TypeError('Failed to fetch: simulated client timeout while delayed PUT is still in flight');
        }
        if (m === 'GET' && u === '/api/zk/records') probe.getCount++;
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      const origImport = zkRunImport;
      zkRunImport = async function (...args) {
        const r = await origImport.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      let immediate;
      try {
        const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === 'Alpha');
        if (nav) nav.click();
        await sleep(120);
        openTextIoModal();
        document.getElementById('batchImportText').value = 'NoCommit----NoCommitNewPass----';
        await runImport();
      } finally {
        window.fetch = real;
        zkRunImport = origImport;
      }
      const err = document.getElementById('textIoError');
      immediate = {
        probe: { ...probe },
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        errShown: !err.classList.contains('hidden'), errText: err.textContent,
        modalHidden: document.getElementById('textIoModal').classList.contains('hidden'),
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
      };
      // 等延迟的真实 PUT 在服务器完成（客户端不等待、不重试、不删除）。
      const t0 = Date.now();
      while (Date.now() - t0 < 6000 && !(probe.putStatus || probe.putError)) await sleep(40);
      if (delayedPut) await delayedPut;
      await sleep(180);
      const afterDelay = {
        probe: { ...probe },
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
      };
      // 模拟稍后刷新：全量回源重建本地状态，看到服务器真实状态。
      await loadZkAccounts();
      await sleep(150);
      const refreshed = {
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        decryptFailedCount: state.decryptFailedCount,
      };
      return { immediate, afterDelay, refreshed };
    }, idNoCommit);
    assert.equal(delayed.immediate.probe.putSeen, 1);
    assert.equal(delayed.immediate.probe.putStatus, 0, '即时回源/收尾时延迟 PUT 尚未到达服务器');
    assert.equal(delayed.immediate.probe.deleteSeen, 0, '剥离结果不确定且回源暂见旧状态时绝不能发补偿 DELETE');
    const rDelayed = delayed.immediate.probe.result;
    assert.ok(rDelayed);
    assert.equal(rDelayed.imported, 0);
    assert.equal(rDelayed.updated, 0, '尚未确认剥离生效不得计入成功');
    assert.equal(rDelayed.recoveredDetaches, 0);
    assert.equal(rDelayed.pendingDetaches, 1, '不确定且回源暂见旧状态 → 必须计 pendingDetaches');
    assert.equal(rDelayed.detachFailures, 1);
    assert.equal(rDelayed.failedCount, 1);
    assert.equal(rDelayed.compensated, 0);
    assert.equal(rDelayed.pendingCreates, 0);
    assert.equal(rDelayed.recoveredCreates, 0);
    assert.equal(rDelayed.errors.length, 1);
    const delayErr = rDelayed.errors[0];
    assert.match(delayErr, /结果待确认/, delayErr);
    assert.match(delayErr, /仍可能/, delayErr);
    assert.match(delayErr, /已保留新副本/, delayErr);
    assert.match(delayErr, /未计入成功/, delayErr);
    assert.match(delayErr, /请刷新核对/, delayErr);
    assert.match(delayErr, /回源暂见原记录版本未前进且仍保留目标标签/, delayErr);
    assert.ok(!delayErr.includes('原记录及其原标签保持完整'), '回源暂见旧状态时不得称原记录完整：' + delayErr);
    assert.ok(!delayErr.includes('已补偿删除'), '不得声称已补偿删除：' + delayErr);
    assert.ok(!delayErr.includes('回源确认原记录版本未前进'), '不得把即时回源当成未应用证明：' + delayErr);
    assert.equal(delayed.immediate.errShown, true);
    assert.match(delayed.immediate.errText, /仅部分完成\/待回源确认/);
    assert.match(delayed.immediate.errText, /未完整成功/);
    assert.match(delayed.immediate.errText, /结果待确认/);
    assert.ok(!delayed.immediate.errText.includes('原记录及其原标签保持完整'), 'UI 同样不得误报原记录完整');
    assert.equal(delayed.immediate.modalHidden, false, '待确认时导入弹窗应保留');
    assert.ok(!delayed.immediate.toasts.some((t) => t.text.includes('导入完成')), '不得弹出导入完成成功提示：' + JSON.stringify(delayed.immediate.toasts));
    assert.equal(delayed.immediate.accounts.length, 7, '前 6 条 + 已确认创建且必须保留的新副本');
    const oldDelayLocal = delayed.immediate.accounts.find((a) => a.id === idNoCommit);
    assert.ok(oldDelayLocal);
    assert.deepEqual(oldDelayLocal.tags, ['Alpha', 'Beta'], '未获回源确认时本地不能伪称旧记录已剥离');
    assert.equal(oldDelayLocal.version, vNoCommit);
    assert.equal(oldDelayLocal.password, 'OldNoCommitPass');
    assert.ok(delayed.immediate.accounts.some((a) => a.email === 'nocommit@example.com' && a.id !== idNoCommit && a.password === 'NoCommitNewPass' && a.tags.includes('Alpha')), '新副本必须保留在本地');
    assert.equal(delayed.immediate.decryptFailedCount, 0);
    // 延迟的真实 PUT 最终提交成功
    assert.equal(delayed.afterDelay.probe.putError, '', '延迟 PUT 不应出错');
    assert.equal(delayed.afterDelay.probe.putStatus, 200, '约 900ms 后才到达服务器的真实 PUT 最终应成功提交');
    assert.ok(delayed.afterDelay.probe.putCompletedAt - delayed.afterDelay.probe.putStartedAt >= 800, '真实 PUT 应确实被延迟约 900ms');
    assert.equal(delayed.afterDelay.probe.deleteSeen, 0, '延迟期间/之后均不得有补偿 DELETE');
    const oldAfterDelayLocal = delayed.afterDelay.accounts.find((a) => a.id === idNoCommit);
    assert.deepEqual(oldAfterDelayLocal.tags, ['Alpha', 'Beta'], '刷新前本地仍保留待确认时的旧状态');
    // 稍后刷新：真实状态为「旧记录已剥离 + 新副本保留」，新密码可解密，零数据丢失。
    const refreshedDelay = delayed.refreshed;
    assert.equal(refreshedDelay.decryptFailedCount, 0);
    assert.equal(refreshedDelay.accounts.length, 7, '旧剥离 + 新副本保留 + 前 6 条中的其余 5 条 = 7，未丢任何数据');
    const oldDelayed = refreshedDelay.accounts.find((a) => a.id === idNoCommit);
    const newDelayed = refreshedDelay.accounts.filter((a) => a.email === 'nocommit@example.com' && a.id !== idNoCommit);
    assert.ok(oldDelayed && newDelayed.length === 1, '刷新后旧记录与新副本都应存在');
    assert.deepEqual(oldDelayed.tags, ['Beta'], '延迟 PUT 最终提交：旧记录 version 前进且目标标签已剥离');
    assert.equal(oldDelayed.password, 'OldNoCommitPass');
    assert.equal(oldDelayed.version, vNoCommit + 1);
    assert.deepEqual(newDelayed[0].tags, ['Alpha'], '新副本保留目标标签');
    assert.equal(newDelayed[0].password, 'NoCommitNewPass', '新密码副本仍存在且可解密');
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 7, '服务器最终 7 条：旧记录保留 + 新副本从未被删除');
    ok('M-4 残留 [真实延迟提交 900ms]：PUT 延迟才到、客户端失败并即时回源只见旧状态 → pending 不 DELETE、不称原标签完整；随后服务器落库旧记录 v' + vNoCommit + '→v' + (vNoCommit + 1) + '+仅剩[Beta]，刷新后新旧副本共存（7 条），新密码仍可解密');

    // ---- 1d. 明确 409 拒绝（服务器已处理且拒绝，不会延迟应用）→ 才允许补偿 DELETE 新副本 ----
    const rejected = await evalArgs(browser, async (targetId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      const probe = { putSeen: 0, putStatus: 0, deleteSeen: 0, deleteStatus: 0, result: null };
      window.__hotfixDetach = probe;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'PUT' && u === '/api/zk/records/' + encodeURIComponent(targetId)) {
          probe.putSeen++;
          // 合成明确的 409 version_conflict：不转发真实 PUT（服务器已处理并拒绝，绝不会延迟应用）。
          return new Response(JSON.stringify({ error: '模拟旧记录版本冲突', code: 'version_conflict', currentVersion: 99 }), { status: 409, headers: { 'Content-Type': 'application/json' } });
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) {
          probe.deleteSeen++;
          const res = await real(url, init);
          probe.deleteStatus = res.status;
          return res;
        }
        return real(url, init);
      };
      const origImport = zkRunImport;
      zkRunImport = async function (...args) {
        const r = await origImport.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      try {
        const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === 'Alpha');
        if (nav) nav.click();
        await sleep(120);
        openTextIoModal();
        document.getElementById('batchImportText').value = 'RejectExplicit----RejectNewPass----';
        await runImport();
      } finally {
        window.fetch = real;
        zkRunImport = origImport;
      }
      await sleep(180);
      const err = document.getElementById('textIoError');
      return {
        probe: { ...probe },
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        errShown: !err.classList.contains('hidden'), errText: err.textContent,
        modalHidden: document.getElementById('textIoModal').classList.contains('hidden'),
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
      };
    }, idReject);
    assert.equal(rejected.probe.putSeen, 1);
    assert.equal(rejected.probe.putStatus, 0, '合成 409 不应到达真实服务器');
    assert.equal(rejected.probe.deleteSeen, 1, '明确 409 拒绝后才允许恰好一次补偿 DELETE');
    assert.equal(rejected.probe.deleteStatus, 200);
    const rRejected = rejected.probe.result;
    assert.ok(rRejected);
    assert.equal(rRejected.imported, 0);
    assert.equal(rRejected.updated, 0);
    assert.equal(rRejected.recoveredDetaches, 0);
    assert.equal(rRejected.pendingDetaches, 0, '明确拒绝不得计入待确认');
    assert.equal(rRejected.pendingCreates, 0);
    assert.equal(rRejected.recoveredCreates, 0);
    assert.equal(rRejected.detachFailures, 1);
    assert.equal(rRejected.failedCount, 1);
    assert.equal(rRejected.compensated, 1);
    const rejectErr = rRejected.errors[0];
    assert.match(rejectErr, /原记录版本冲突（409）/);
    assert.match(rejectErr, /已补偿删除/);
    assert.match(rejectErr, /原记录及其原标签保持完整/);
    assert.match(rejectErr, /未计入成功/);
    assert.equal(rejected.errShown, true);
    assert.match(rejected.errText, /原记录版本冲突（409）/);
    assert.equal(rejected.modalHidden, false);
    assert.ok(!rejected.toasts.some((t) => t.text.includes('导入完成')), '未完成时不得弹成功提示');
    assert.equal(rejected.accounts.length, 7, '新副本已补偿删除，回源后仍为 7 条');
    const oldReject = rejected.accounts.find((a) => a.id === idReject);
    assert.ok(oldReject);
    assert.deepEqual(oldReject.tags, ['Alpha', 'Beta'], '旧记录双标签保持完整');
    assert.equal(oldReject.password, 'OldRejectPass');
    assert.equal(oldReject.version, vReject);
    assert.ok(!rejected.accounts.some((a) => a.password === 'RejectNewPass'), '补偿后服务器/本地无幽灵新记录');
    assert.equal(rejected.decryptFailedCount, 0);
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 7);
    ok('M-4 残留 [明确 409 拒绝才补偿]：服务器明确 409 version_conflict → 才发 1 次 DELETE 新副本并回源；failed=1/detachFailures=1/compensated=1/pendingDetaches=0/updated=0，错误说明旧记录保持完整');
  });
}

/* ============================ 2) L-2 残留 ============================ */
async function scenarioTotpInflight(deps) {
  const { browser, ok } = deps;
  // 取固定种子，和独立 Node HMAC 实现比对；两个种子在同一时间窗的 6 位码几乎不可能相同。
  const OLD_SEED = 'JBSWY3DPEHPK3PXP';
  const NEW_SEED = 'GEZDGNBVGY3TQOJQ';
  await withServer(deps, '.zk-e2e-hotfix-totp.sqlite', async (server) => {
    await browser.clearCookies();
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    await seedAndMigrate(browser, [
      { account: 'totp-target', email: 'totp@example.com', password: 'TotpPass-1', totp_secret: OLD_SEED, totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'] },
    ], 1);
    const r = await evalArgs(browser, async (oldSeed, newSeed) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const acc = state.accounts.find((a) => a.account === 'totp-target');
      if (!acc) throw new Error('未找到 totp-target');
      const id = acc.id;
      const oldVersion = acc.version || 1;
      const waitUntil = async (fn, timeoutMs = 7000) => {
        const t0 = Date.now();
        while (Date.now() - t0 < timeoutMs) { if (fn()) return true; await sleep(25); }
        return false;
      };
      // 等初始旧种子验证码生成完毕、inflight 释放，再开始延迟探针。
      const navAll = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '__ALL__');
      if (navAll) navAll.click();
      await sleep(120);
      const initialReady = await waitUntil(() => {
        const e = state.totpMap[id];
        return Boolean(e && Array.isArray(e.codes) && e.codes.length > 0 && !totpInflight.has(id));
      }, 7000);
      const initialRaw = initialReady ? state.totpMap[id].codes[0] : '';
      const orig = window.computeClientTotp;
      const probe = { mode: 'old', oldComputed: '', oldHeld: false, oldReturned: false, releaseOld: null, newComputed: '', anyHeld: false, anyReturned: false, releaseAny: null };
      window.__totpHotfix = probe;
      window.computeClientTotp = async function (parsed) {
        const code = await orig(parsed);
        if (probe.mode === 'old' && parsed.secret === oldSeed) {
          probe.mode = 'after-old';
          probe.oldComputed = code;
          probe.oldHeld = true;
          await new Promise((resolve) => { probe.releaseOld = () => { probe.oldHeld = false; resolve(); }; });
          probe.oldReturned = true;
        } else if (probe.mode === 'any') {
          probe.mode = 'after-any';
          probe.anyHeld = true;
          await new Promise((resolve) => { probe.releaseAny = () => { probe.anyHeld = false; resolve(); }; });
          probe.anyReturned = true;
        } else if (parsed.secret === newSeed) {
          probe.newComputed = code;
        }
        return code;
      };
      try {
        // 启动一次旧种子在途计算，并把它扣在「已算出旧码、尚未返回 flush」处。
        resetTotpRequests();
        delete state.totpMap[id];
        requestTotp([id]);
        const oldStarted = await waitUntil(() => probe.oldHeld, 4000);
        // 旧计算仍在途时，通过真实保存路径把同 ID 换成新种子。
        const saved = await zkSaveAccountFromForm(id, {
          account: 'totp-target', email: 'totp@example.com', password: '',
          totp_secret: newSeed, totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'],
        });
        const afterSave = await waitUntil(() => {
          const e = state.totpMap[id];
          return Boolean(e && Array.isArray(e.codes) && e.codes.length > 0 && e.codes[0] === probe.newComputed && probe.newComputed);
        }, 4000);
        // 给新请求足够时间完成，但暂不放行旧结果。
        await sleep(420);
        const accMid = state.accounts.find((a) => a.id === id);
        const entryMid = state.totpMap[id] ? { ...state.totpMap[id], codes: state.totpMap[id].codes.slice() } : null;
        const boxMid = document.querySelector('[data-totp-id="' + id + '"] .otp-code');
        const mid = {
          raw: boxMid ? (boxMid.dataset.rawCode || '') : '',
          text: boxMid ? boxMid.textContent : '',
          entry: entryMid,
          savedSecret: accMid ? accMid.totp_secret : '',
          version: accMid ? accMid.version : 0,
          oldHeld: probe.oldHeld,
          oldReturned: probe.oldReturned,
          newComputed: probe.newComputed,
          seq: state.totpSeq,
          inflight: [...totpInflight],
          nowMs: Date.now() + state.serverOffsetMs,
        };
        // 放行旧计算：其旧码若被错误写回，将覆盖/污染新种子缓存。
        if (probe.releaseOld) probe.releaseOld();
        const oldReturned = await waitUntil(() => probe.oldReturned, 3000);
        await sleep(360);
        const accAfter = state.accounts.find((a) => a.id === id);
        const entryAfter = state.totpMap[id] ? { ...state.totpMap[id], codes: state.totpMap[id].codes.slice() } : null;
        const boxAfter = document.querySelector('[data-totp-id="' + id + '"] .otp-code');
        const after = {
          raw: boxAfter ? (boxAfter.dataset.rawCode || '') : '',
          entry: entryAfter,
          savedSecret: accAfter ? accAfter.totp_secret : '',
          oldComputed: probe.oldComputed,
          oldReturned,
          oldReleased: !probe.oldHeld,
          newComputed: probe.newComputed,
          nowMs: Date.now() + state.serverOffsetMs,
        };

        // ---- 删除路径：再扣住一次新种子在途计算，真实删除账号后放行，不得把已删除 ID 的旧码写回缓存 ----
        probe.mode = 'any';
        resetTotpRequests();
        delete state.totpMap[id];
        requestTotp([id]);
        const anyStarted = await waitUntil(() => probe.anyHeld, 4000);
        const seqBeforeDelete = state.totpSeq;
        const delAcc = state.accounts.find((a) => a.id === id);
        openDeleteModal(delAcc);
        document.getElementById('confirmDeleteBtn').click();
        const deleted = await waitUntil(() => !state.accounts.some((a) => a.id === id), 6000);
        await sleep(120);
        const beforeReleaseDelete = {
          deleted,
          seqBeforeDelete,
          seqAfterDelete: state.totpSeq,
          entryAbsentBeforeRelease: !Object.prototype.hasOwnProperty.call(state.totpMap, id),
          anyHeld: probe.anyHeld,
          boxAbsent: !document.querySelector('[data-totp-id="' + id + '"]'),
        };
        if (probe.releaseAny) probe.releaseAny();
        const anyReturned = await waitUntil(() => probe.anyReturned, 3000);
        await sleep(420);
        const deletion = {
          ...beforeReleaseDelete,
          anyReturned,
          anyReleased: !probe.anyHeld,
          mapStillAbsent: !Object.prototype.hasOwnProperty.call(state.totpMap, id),
          boxStillAbsent: !document.querySelector('[data-totp-id="' + id + '"]'),
          mapKeys: Object.keys(state.totpMap),
          accountsLeft: state.accounts.length,
          seqFinal: state.totpSeq,
        };
        return { initialReady, initialRaw, oldStarted, saved, afterSave, mid, after, anyStarted, deletion };
      } finally {
        if (probe.releaseOld) probe.releaseOld();
        if (probe.releaseAny) probe.releaseAny();
        window.computeClientTotp = orig;
      }
    }, OLD_SEED, NEW_SEED);
    assert.equal(r.initialReady, true, '初始旧种子验证码应先生成');
    assert.equal(r.oldStarted, true, '延迟探针应扣住一次旧种子在途计算');
    assert.equal(r.saved && r.saved.created, false, '应走同 ID 编辑保存路径');
    assert.equal(r.mid.savedSecret, NEW_SEED, '保存后本地账号已是新种子');
    assert.equal(r.after.savedSecret, NEW_SEED);
    assert.ok(r.afterSave, '保存后必须允许同 ID 新种子重新请求，不能被旧 inflight 永久挡住');
    assert.notEqual(r.mid.oldReturned, true, '读取 mid 时旧计算必须仍在途（尚未返回）');
    assert.equal(r.mid.oldHeld, true);
    assert.ok(/^\d{6}$/.test(r.mid.raw), '新种子验证码应已显示：' + r.mid.raw);
    assert.equal(r.mid.entry && r.mid.entry.codes && r.mid.entry.codes[0], r.mid.newComputed, '缓存应已是新种子计算结果');
    assert.notEqual(r.mid.newComputed, '', '新种子请求必须实际完成计算');
    assert.equal(r.mid.raw, r.mid.newComputed, 'DOM 应显示新种子验证码');
    assert.ok(totpMatches(NEW_SEED, 'SHA1', 6, 30, r.mid.raw, r.mid.nowMs), 'mid 验证码须与独立 Node 的新种子 HMAC 一致');
    assert.ok(!totpMatches(OLD_SEED, 'SHA1', 6, 30, r.mid.raw, r.mid.nowMs), 'mid 验证码不得是旧种子码');
    assert.equal(r.after.oldReturned, true, '旧种子在途计算必须在放行后真实返回，才能验证不会污染');
    assert.equal(r.after.oldReleased, true);
    assert.ok(r.after.entry, '旧结果迟到后新种子缓存仍须存在');
    assert.equal(r.after.entry.codes[0], r.after.newComputed, '旧结果返回后缓存仍须是新种子码');
    assert.notEqual(r.after.entry.codes[0], r.mid.oldComputed, '旧种子在途码绝不能写回新种子缓存');
    assert.equal(r.after.raw, r.after.newComputed, '旧结果返回后 DOM 仍须显示新种子码');
    assert.ok(totpMatches(NEW_SEED, 'SHA1', 6, 30, r.after.raw, r.after.nowMs), '迟到旧结果后验证码仍须匹配新种子');
    assert.ok(!totpMatches(OLD_SEED, 'SHA1', 6, 30, r.after.raw, r.after.nowMs), '迟到旧结果不得把 DOM 变回旧种子码');
    ok('L-2 残留 [保存同 ID 新种子]：真实延迟旧种子在途码 ' + r.after.oldComputed + ' 后保存新种子；新请求未被 inflight 挡住，缓存/DOM 立即为新种子码 ' + r.after.raw + '（与独立 HMAC 一致）；放行旧结果仍保持新码，旧码未写回');

    assert.equal(r.anyStarted, true, '删除路径的延迟探针应扣住新种子在途计算');
    assert.equal(r.deletion.deleted, true, '真实删除应成功并移除账号');
    assert.equal(r.deletion.entryAbsentBeforeRelease, true);
    assert.equal(r.deletion.boxAbsent, true);
    assert.equal(r.deletion.anyReturned, true, '被扣住的计算须在删除后真实返回');
    assert.equal(r.deletion.anyReleased, true);
    assert.equal(r.deletion.mapStillAbsent, true, '已删除 ID 的在途 TOTP 结果返回后不得写回 totpMap');
    assert.equal(r.deletion.boxStillAbsent, true, '已删除账号不得重新出现验证码 DOM');
    assert.equal(r.deletion.accountsLeft, 0);
    assert.ok(r.deletion.seqFinal > r.deletion.seqBeforeDelete, '删除应使 TOTP 请求代际前进');
    assert.deepEqual(r.deletion.mapKeys, []);
    ok('L-2 残留 [删除]：扣住新种子在途计算 → 真实 DELETE 成功后放行旧结果；totpMap 无该 ID、DOM 无验证码，删除使代际前进');
  });
}

/* ============================ 3) M-8 残留 ============================ */
async function scenarioTxtLateRead(deps) {
  const { browser, ok } = deps;
  const SECRET_TEXT = 'Alice----OldPassword123----JBSWY3DPEHPK3PXP\nBob----AnotherOldPass456';
  await withServer(deps, '.zk-e2e-hotfix-txt.sqlite', async (server) => {
    await browser.clearCookies();
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    await seedAndMigrate(browser, [
      { account: 'txt-owner', email: 'txt-owner@example.com', password: 'TxtOwnerPass-1', tags: ['工作'] },
    ], 1);

    // 打开真实导入弹窗，选择真实 File，扣住 File.prototype.text 的兑现。
    const started = await evalArgs(browser, async (text) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '工作');
      if (!nav) throw new Error('未找到工作标签导航');
      nav.click();
      await sleep(140);
      openTextIoModal();
      await sleep(80);
      document.getElementById('toastContainer').replaceChildren();
      const orig = File.prototype.text;
      const probe = { text: 'Alice----OldPassword123----JBSWY3DPEHPK3PXP', entered: false, released: false, resolved: false, release: null, orig };
      window.__txtHotfix = probe;
      File.prototype.text = function () {
        const file = this;
        return new Promise((resolve, reject) => {
          probe.entered = true;
          probe.fileName = file.name;
          probe.release = () => {
            probe.released = true;
            orig.call(file).then((value) => { probe.resolved = true; resolve(value); }, reject);
          };
        });
      };
      const file = new File([text], '迟到明文.txt', { type: 'text/plain', lastModified: Date.now() });
      const dt = new DataTransfer();
      dt.items.add(file);
      const input = document.getElementById('batchImportFile');
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      const t0 = Date.now();
      while (Date.now() - t0 < 3000 && !probe.entered) await sleep(20);
      const err = document.getElementById('textIoError');
      return {
        entered: probe.entered, fileName: probe.fileName, fileSize: file.size,
        sameFile: Boolean(input.files && input.files[0] === file),
        beforeSeq: state.textImportReadSeq, beforeEpoch: state.sessionEpoch, beforeZkEpoch: state.zk.epoch,
        auth: state.authenticated, unlocked: state.zk.unlocked, scope: state.scope,
        textareaBefore: document.getElementById('batchImportText').value,
        modalOpen: !document.getElementById('textIoModal').classList.contains('hidden'),
        errorShown: !err.classList.contains('hidden'),
      };
    }, SECRET_TEXT);
    assert.equal(started.entered, true, '选择 TXT 后应真实进入延迟的 File.text()');
    assert.equal(started.sameFile, true, 'change 时 input.files[0] 应仍是所选同一 File');
    assert.equal(started.auth, true);
    assert.equal(started.unlocked, true);
    assert.equal(started.scope, '工作');
    assert.equal(started.textareaBefore, '', '读取兑现前 textarea 尚未被写入');
    assert.equal(started.modalOpen, true);
    assert.equal(started.errorShown, false);

    // 读取仍被扣住时锁定：wipe 必须同步清空 textarea/input/提示，并推进读取代际。
    const locked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe TXT late read lock');
      await sleep(260);
      const err = document.getElementById('textIoError');
      const input = document.getElementById('batchImportFile');
      const box = document.getElementById('batchImportText');
      return {
        auth: state.authenticated, unlocked: state.zk.unlocked,
        textarea: box.value, inputFiles: input.files ? input.files.length : -1,
        modalHidden: document.getElementById('textIoModal').classList.contains('hidden'),
        errorHidden: err.classList.contains('hidden'), errorText: err.textContent,
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => n.textContent),
        seq: state.textImportReadSeq, epoch: state.sessionEpoch, zkEpoch: state.zk.epoch,
        oldStillHeld: Boolean(window.__txtHotfix && !window.__txtHotfix.released && window.__txtHotfix.entered),
      };
    });
    assert.equal(locked.auth, false);
    assert.equal(locked.unlocked, false);
    assert.equal(locked.textarea, '', '锁定后隐藏 textarea 必须立即为空');
    assert.equal(locked.inputFiles, 0, '锁定后文件输入必须清空 .files');
    assert.equal(locked.modalHidden, true);
    assert.equal(locked.errorHidden, true);
    assert.equal(locked.errorText, '', '锁定后错误框内容也应清空');
    assert.ok(!locked.toasts.some((t) => t.includes('迟到明文') || t.includes('已读入') || t.includes('读取 TXT 文件失败')), '锁定后不得残留/补发任何文件读取提示：' + JSON.stringify(locked.toasts));
    assert.ok(locked.seq > started.beforeSeq, 'wipe 必须同步递增 TXT 读取代际');
    assert.ok(locked.epoch > started.beforeEpoch, 'wipe 必须推进 sessionEpoch');
    assert.ok(locked.zkEpoch > started.beforeZkEpoch, 'wipe 必须推进 zk.epoch');
    assert.equal(locked.oldStillHeld, true, '此时旧 File.text() 仍未兑现，用于验证锁定/重登后迟到');

    // 重新登录 + 用户密钥解锁 + 重新打开导入弹窗：此刻 authenticated 又为 true、弹窗又可见，旧读取依然不得回填。
    const l2 = await loginAdmin(browser);
    assert.equal(l2.zkUnlock, true);
    await unlockActive(browser, USER_KEY);
    const reopened = await evalArgs(browser, async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '工作');
      if (nav) nav.click();
      await sleep(140);
      openTextIoModal();
      await sleep(100);
      document.getElementById('toastContainer').replaceChildren();
      const err = document.getElementById('textIoError');
      err.textContent = ''; // 避免旧文本干扰；setTextIoTab 已把错误框隐藏
      const input = document.getElementById('batchImportFile');
      return {
        auth: state.authenticated, unlocked: state.zk.unlocked, scope: state.scope,
        modalOpen: !document.getElementById('textIoModal').classList.contains('hidden'),
        textarea: document.getElementById('batchImportText').value,
        inputFiles: input.files ? input.files.length : -1,
        seq: state.textImportReadSeq, epoch: state.sessionEpoch,
        oldStillHeld: Boolean(window.__txtHotfix && !window.__txtHotfix.released && window.__txtHotfix.entered),
      };
    });
    assert.equal(reopened.auth, true);
    assert.equal(reopened.unlocked, true);
    assert.equal(reopened.scope, '工作');
    assert.equal(reopened.modalOpen, true);
    assert.equal(reopened.textarea, '');
    assert.equal(reopened.inputFiles, 0);
    assert.ok(reopened.seq > locked.seq, '重新打开导入必须再次推进读取代际');
    assert.ok(reopened.epoch > started.beforeEpoch, '重新登录/解锁后的 sessionEpoch 必须与旧读取捕获的代际不同（锁定/wipe 已推进）');
    assert.equal(reopened.oldStillHeld, true, '旧 File.text() 必须在重登并重开弹窗之后才兑现，才能证明迟到防护');

    // 现在兑现旧 File.text()：旧回调即使看到 authenticated=true + 弹窗可见，也不得写任何 DOM/状态/提示。
    const late = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const probe = window.__txtHotfix;
      probe.release();
      const t0 = Date.now();
      while (Date.now() - t0 < 2000 && !probe.resolved) await sleep(20);
      await sleep(320);
      const err = document.getElementById('textIoError');
      const input = document.getElementById('batchImportFile');
      const box = document.getElementById('batchImportText');
      const out = {
        released: probe.released, resolved: probe.resolved, entered: probe.entered,
        auth: state.authenticated, unlocked: state.zk.unlocked,
        textarea: box.value, inputFiles: input.files ? input.files.length : -1,
        modalOpen: !document.getElementById('textIoModal').classList.contains('hidden'),
        errorShown: !err.classList.contains('hidden'), errorText: err.textContent,
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        rows: document.querySelectorAll('#accountsContainer .row').length,
        accounts: state.accounts.length,
        scope: state.scope, seq: state.textImportReadSeq, epoch: state.sessionEpoch,
      };
      File.prototype.text = probe.orig;
      delete window.__txtHotfix;
      return out;
    });
    assert.equal(late.released, true);
    assert.equal(late.resolved, true, '旧 File.text() 必须真实兑现过，测试才有意义');
    assert.equal(late.auth, true);
    assert.equal(late.unlocked, true);
    assert.equal(late.modalOpen, true);
    assert.equal(late.textarea, '', '重登后旧 File.text() 迟到兑现绝不能把明文回填隐藏 textarea：' + JSON.stringify(late.textarea));
    assert.ok(!late.textarea.includes('Alice') && !late.textarea.includes('OldPassword123'), 'textarea 不得含任何迟到明文片段');
    assert.equal(late.inputFiles, 0, '旧读取不得把 File 选择写回 input');
    assert.equal(late.errorShown, false, '旧读取不得写错误提示：' + late.errorText);
    assert.equal(late.errorText, '');
    assert.deepEqual(late.toasts, [], '旧读取不得弹“已读入”/失败等任何提示：' + JSON.stringify(late.toasts));
    assert.equal(late.accounts, 1, '旧读取不得触发/改变账号状态');
    assert.equal(late.rows, 1);
    ok('M-8 残留 [TXT 迟到解析]：真实 File 延迟 ' + started.fileSize + ' 字节文本；锁定立即清空 textarea/.files/错误与代际，重登解锁并重开导入后 authenticated=true 时兑现旧 File.text() → textarea 仍空、无任何 toast/DOM/状态回填');
  });
}

/* ============================ 4) M-5 容量残留 ============================ */
async function scenarioTagsCapacity(deps) {
  const { browser, ok } = deps;
  const localTags = Array.from({ length: 19 }, (_, i) => '本地标签' + String(i + 1).padStart(2, '0'));
  const NEW_LOCAL = 'LocalA';
  const OTHER = '其他端溢出';
  await withServer(deps, '.zk-e2e-hotfix-tags.sqlite', async (server) => {
    await browser.clearCookies();
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    const setup = await seedAndMigrate(browser, [
      { account: 'cap-owner', email: 'cap@example.com', password: 'CapOwnerPass-1', tags: localTags },
    ], 1);
    assert.equal(setup.migrated.tags.length, 19);
    assert.deepEqual(setup.migrated.tags.slice().sort(), localTags.slice().sort(), '迁移后目录应保留 19 个本地标签');
    assert.equal(setup.migrated.tagsVersion, 1);
    const other = await otherDeviceAddTag(browser, OTHER);
    assert.equal(other.beforeVersion, 1);
    assert.equal(other.afterVersion, 2, '其他端并发写入应使服务器 tagsVersion 到 2');
    assert.equal(other.localVersion, 1, '本页仍持旧 tagsVersion=1（CAS 将 409）');
    assert.equal(other.localTagsBefore.length, 19);
    assert.ok(!other.localTagsBefore.includes(OTHER), '本页尚不知道其他端标签');

    const putMark = browser.requests.length;
    // ---- 4a. 本端新增第 20 个；409 最新目录已满 20，合并必须优先保留 LocalA 并如实告知其他端标签被容量取舍 ----
    const created = await evalArgs(browser, async (name) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('toastContainer').replaceChildren();
      const err = document.getElementById('tagManageError');
      err.textContent = '';
      err.classList.add('hidden');
      openTagManageModal();
      await sleep(100);
      const input = document.getElementById('newTagNameInput');
      input.value = name;
      document.getElementById('createTagBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 10000) {
        const toastEls = [...document.querySelectorAll('#toastContainer .toast')];
        if (toastEls.length > 0 && !err.classList.contains('hidden') && err.textContent) break;
        await sleep(40);
      }
      await sleep(160);
      const toasts = [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className }));
      return {
        toasts, tagErrorShown: !err.classList.contains('hidden'), tagErrorText: err.textContent,
        localTags: state.tags.slice(), localVersion: state.zk.tagsVersion,
        inputValue: input.value, modalOpen: !document.getElementById('tagManageModal').classList.contains('hidden'),
        sidebarScopes: [...document.querySelectorAll('#sideNav .nav-item')].map((n) => n.dataset.scope),
        manageRows: [...document.querySelectorAll('#tagManageList .tag-row-name')].map((n) => n.textContent),
        accounts: state.accounts.length, decryptFailedCount: state.decryptFailedCount,
      };
    }, NEW_LOCAL);
    assert.equal(created.localTags.length, 20, '最终本地目录应为 20 个（不超限）');
    assert.ok(created.localTags.includes(NEW_LOCAL), '409 合并优先级错误：本端新增 LocalA 必须保留，不能被 normalize 丢在第 21 位');
    assert.ok(!created.localTags.includes(OTHER), '容量 20 时须取舍掉服务器原有标签之一（本次按优先级取舍 OTHER）');
    assert.equal(created.localTags.length, 20);
    assert.equal(created.localVersion, 3, '旧 v1 遇 409 → 用最新 v2 重试成功 → tagsVersion=3');
    assert.equal(created.inputValue, '', '已成功新增（带容量提示）后输入框清空');
    assert.equal(created.decryptFailedCount, 0);
    assert.ok(created.sidebarScopes.includes(NEW_LOCAL), '侧栏应出现本端新增标签 LocalA');
    assert.ok(!created.sidebarScopes.includes(OTHER), '被容量取舍的 OTHER 不应仍在目录侧栏');
    assert.ok(created.manageRows.includes(NEW_LOCAL), '标签管理列表应包含 LocalA');
    assert.equal(created.tagErrorShown, true, '容量取舍必须显式提示（不能静默成功）');
    assert.match(created.tagErrorText, /已添加标签「LocalA」/);
    assert.match(created.tagErrorText, /上限（20 个）/);
    assert.match(created.tagErrorText, new RegExp(OTHER));
    assert.ok(created.toasts.length >= 1, '应有明确可见的 toast 提示');
    assert.ok(created.toasts.some((t) => t.text.includes('已添加标签「LocalA」') && t.text.includes('上限（20 个）') && t.text.includes(OTHER) && t.text.includes('未能纳入')), 'toast 必须说明 LocalA 已添加但 OTHER 因容量未纳入：' + JSON.stringify(created.toasts));
    assert.ok(created.toasts.every((t) => !t.text.includes('已添加标签') || (t.text.includes('上限') && t.text.includes(OTHER))), '不得出现无容量说明的“已添加标签 LocalA”成功 toast：' + JSON.stringify(created.toasts));
    assert.ok(created.toasts.some((t) => /(^|\s)error(\s|$)/.test(t.cls)), '容量冲突提示应为 error/alert 级别，而非普通成功 toast');
    let cat = await serverCatalog(browser);
    assert.equal(cat.tagsVersion, 3);
    assert.equal(cat.tags.length, 20, '服务器目录也必须保持 20 上限，不能通过超限绕过');
    assert.ok(cat.tags.includes(NEW_LOCAL), '服务器最终目录必须真正含 LocalA（旧实现此处缺失却报成功）');
    assert.ok(!cat.tags.includes(OTHER), '服务器最终目录如实取舍 OTHER');
    assert.deepEqual(cat.tags.slice().sort(), created.localTags.slice().sort(), '服务器目录与本地目录一致');
    assert.equal(cat.recordCount, 1);
    const tagPuts = browser.requests.slice(putMark).filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/tags').length;
    assert.equal(tagPuts, 2, '应恰好 v1→409、v2→200 两次标签 PUT');
    ok('M-5 残留 [CAS 409 遇 20 上限]：19 本端标签 + 其他端并发写到 20；本端新增 LocalA 用旧 v1 遇 409 → 解密最新目录后按容量优先保留 LocalA，v2→200 得 tagsVersion=3；本地/服务器目录均 20 且含 LocalA，OTHER 被取舍；error toast+页面错误条明确提示上限/未能纳入 OTHER，无静默成功');

    // ---- 4b. 目录已 20，再新增请求标签放不下：明确失败，0 次网络写入，不得报“已添加” ----
    const rejectMark = browser.requests.length;
    const rejected = await evalArgs(browser, async (name) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('toastContainer').replaceChildren();
      const err = document.getElementById('tagManageError');
      err.textContent = '';
      err.classList.add('hidden');
      if (document.getElementById('tagManageModal').classList.contains('hidden')) openTagManageModal();
      await sleep(80);
      const input = document.getElementById('newTagNameInput');
      input.value = name;
      const before = { tags: state.tags.slice(), version: state.zk.tagsVersion, seq: state.totpSeq };
      document.getElementById('createTagBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 5000) {
        const toastEls = [...document.querySelectorAll('#toastContainer .toast')];
        if (toastEls.length > 0 && !err.classList.contains('hidden') && err.textContent) break;
        await sleep(40);
      }
      await sleep(140);
      return {
        before,
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        tagErrorShown: !err.classList.contains('hidden'), tagErrorText: err.textContent,
        localTags: state.tags.slice(), localVersion: state.zk.tagsVersion,
        inputValue: input.value,
      };
    }, '无法容纳的本端标签');
    assert.equal(rejected.tagErrorShown, true, '20 已满再新增必须显示明确失败/容量冲突');
    assert.match(rejected.tagErrorText, /上限（20 个）/);
    assert.match(rejected.tagErrorText, /无法新增「无法容纳的本端标签」/);
    assert.match(rejected.tagErrorText, /未写入目录/);
    assert.ok(rejected.toasts.some((t) => t.text.includes('上限（20 个）') && /无法新增/.test(t.text) && /(^|\s)error(\s|$)/.test(t.cls)), '应有 error toast 明示容量失败：' + JSON.stringify(rejected.toasts));
    assert.ok(rejected.toasts.every((t) => !t.text.includes('已添加标签')), '请求标签无法保留时绝不能出现“已添加标签”成功提示：' + JSON.stringify(rejected.toasts));
    assert.equal(rejected.localTags.length, 20);
    assert.deepEqual(rejected.localTags, rejected.before.tags, '失败不得改本地目录');
    assert.equal(rejected.localVersion, 3, '失败不得推进 tagsVersion');
    assert.ok(!rejected.localTags.includes('无法容纳的本端标签'));
    const tagPutsRejected = browser.requests.slice(rejectMark).filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/tags').length;
    assert.equal(tagPutsRejected, 0, '本地归一化后请求标签已被截断时必须在发网络请求前失败，0 次 PUT');
    cat = await serverCatalog(browser);
    assert.deepEqual(cat.tags, rejected.localTags, '失败后服务器目录未变');
    assert.equal(cat.tagsVersion, 3);
    assert.ok(!cat.tags.includes('无法容纳的本端标签'));

    // ---- 4c. zkPersistTags 入口自检：即便调用方传原始 21 个不同标签（最后一个是本端新标签），归一化前后校验也必须拒绝，不能 200 后丢标签 ----
    const directMark = browser.requests.length;
    const direct = await browser.evaluate(async () => {
      const ctx = zkRequestContext();
      let caught = null;
      try {
        await zkPersistTags([...state.tags, '溢出请求末尾标签'], ctx, { mergeOnConflict: true });
      } catch (e) {
        caught = { name: e && e.name, code: e && e.code, message: e && e.message, requestedCount: e && e.requestedCount, limit: e && e.limit };
      }
      return {
        caught, localTags: state.tags.slice(), localVersion: state.zk.tagsVersion,
        allCount: typeof zkNormalizedTagNamesAll === 'function' ? zkNormalizedTagNamesAll([...state.tags, '溢出请求末尾标签']).length : -1,
      };
    });
    assert.ok(direct.caught, '原始请求含 21 个不同标签时应抛容量冲突');
    assert.equal(direct.caught.code, 'TAGS_CAPACITY_CONFLICT');
    assert.equal(direct.caught.requestedCount, 21);
    assert.equal(direct.caught.limit, 20);
    assert.match(direct.caught.message, /上限为 20 个/);
    assert.match(direct.caught.message, /21 个不同标签/);
    assert.match(direct.caught.message, /未写入服务器/);
    assert.equal(direct.allCount, 21, '内部清洗应保留超限尾部用于识破截断');
    assert.deepEqual(direct.localTags, rejected.localTags, '入口拒绝不得改本地目录');
    assert.equal(direct.localVersion, 3);
    assert.equal(browser.requests.slice(directMark).filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/tags').length, 0, '入口拒绝不得发 PUT');
    cat = await serverCatalog(browser);
    assert.equal(cat.tagsVersion, 3);
    assert.ok(!cat.tags.includes('溢出请求末尾标签'));
    assert.equal(cat.tags.length, 20);
    ok('M-5 残留 [请求标签本身放不下]：目录已 20 时 UI 再新增 → error toast+错误条明示“上限/无法新增/未写入目录”，0 次 PUT，目录/tagsVersion 不变；直接传 21 个原始标签给 zkPersistTags 同样在归一化前抛 TAGS_CAPACITY_CONFLICT（requestedCount=21,limit=20），不绕上限不虚报成功');
  });
}

/* ============================ 5) Finding B：创建响应丢失/迟到 ============================ */
async function scenarioCreateLostResponses(deps) {
  const { browser, ok } = deps;
  await withServer(deps, '.zk-e2e-hotfix-createlost.sqlite', async (server) => {
    await browser.clearCookies();
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    const setup = await seedAndMigrate(browser, [
      { account: 'MultiSeed', email: 'multiseed@example.com', password: 'MultiOldPass', tags: ['工作', '个人'] },
    ], 1);
    assert.equal(setup.migrated.zkState, 'active');
    const initial = await browser.evaluate(() => state.accounts.map((a) => ({ id: a.id, account: a.account, version: a.version })));
    const idMulti = initial.find((a) => a.account === 'MultiSeed').id;
    const vMulti = initial.find((a) => a.id === idMulti).version;
    assert.ok(vMulti >= 1);

    // ---- B1. 多标签 create-first：POST 真实 201 落库后响应丢失 → 回源按 id+密文确认落库，继续 detach，计真实成功 ----
    const mark1 = browser.requests.length;
    const b1 = await evalArgs(browser, async (targetId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { postSeen: 0, postStatus: 0, putSeen: 0, putStatus: 0, deleteSeen: 0, result: null };
      window.__createLost = probe;
      let dropOnce = true;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') {
          probe.postSeen++;
          const res = await real(url, init);
          if (dropOnce) {
            dropOnce = false;
            probe.postStatus = res.status;
            try { await res.clone().text(); } catch { /* ignore */ }
            // 真实 POST 已 201 落库；此时模拟响应在回程丢失（连接重置/超时）。
            throw new TypeError('Failed to fetch: simulated response lost after server committed create');
          }
          return res;
        }
        if (m === 'PUT' && u === '/api/zk/records/' + encodeURIComponent(targetId)) {
          probe.putSeen++;
          const res = await real(url, init);
          probe.putStatus = res.status;
          return res;
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      const origImport = zkRunImport;
      zkRunImport = async function (...args) {
        const r = await origImport.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      try {
        const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '工作');
        if (nav) nav.click();
        await sleep(150);
        openTextIoModal();
        document.getElementById('batchImportText').value = 'MultiSeed----MultiNewPass----';
        await runImport();
      } finally {
        window.fetch = real;
        zkRunImport = origImport;
      }
      await sleep(200);
      const err = document.getElementById('textIoError');
      return {
        probe: { ...probe },
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        errShown: !err.classList.contains('hidden'), errText: err.textContent,
        modalHidden: document.getElementById('textIoModal').classList.contains('hidden'),
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
        pendingAttempts: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1,
      };
    }, idMulti);
    assert.equal(b1.probe.postSeen, 1, '只应有 1 次 POST，不得重发/换 UUID');
    assert.equal(b1.probe.postStatus, 201, '被丢失响应的 POST 必须已在真实服务器 201 落库');
    assert.equal(b1.probe.putSeen, 1, '创建经回源确认后应继续发 1 次 detach PUT');
    assert.equal(b1.probe.putStatus, 200);
    assert.equal(b1.probe.deleteSeen, 0, '已确认落库的新副本绝不能被补偿删除');
    assert.equal(browser.requests.slice(mark1).filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/zk/records').length, 1, '真实网络层也只能有 1 次创建 POST');
    const r1 = b1.probe.result;
    assert.ok(r1);
    assert.equal(r1.imported, 0);
    assert.equal(r1.updated, 1, '回源确认创建落库后继续 detach，应按真实成功计 updated=1');
    assert.equal(r1.recoveredCreates, 1, '应计入回源确认落库的创建');
    assert.equal(r1.recoveredDetaches, 0);
    assert.equal(r1.pendingCreates, 0);
    assert.equal(r1.pendingDetaches, 0);
    assert.equal(r1.failedCount, 0, '已回源确认成功不得报失败：' + JSON.stringify(r1.errors));
    assert.deepEqual(r1.errors, []);
    assert.equal(r1.compensated, 0);
    assert.equal(r1.detachFailures, 0);
    assert.equal(b1.errShown, false, '成功结果不应显示错误框：' + b1.errText);
    assert.equal(b1.modalHidden, true);
    assert.ok(b1.toasts.some((t) => t.text.includes('导入完成') && t.text.includes('覆盖 1 条') && t.text.includes('已回源确认落库')), '成功提示须说明创建响应异常但已回源确认落库：' + JSON.stringify(b1.toasts));
    assert.ok(!b1.toasts.some((t) => /失败|未导入|待确认|未完整成功/.test(t.text)), '成功提示不得夹带失败/待确认：' + JSON.stringify(b1.toasts));
    assert.equal(b1.accounts.length, 2, '原 MultiSeed 旧记录 + 1 条新副本，无重复');
    const oldMulti = b1.accounts.find((a) => a.id === idMulti);
    const newMultis = b1.accounts.filter((a) => a.email === 'multiseed@example.com' && a.id !== idMulti);
    assert.ok(oldMulti && newMultis.length === 1, '旧记录保留且只生成一条新副本');
    assert.deepEqual(oldMulti.tags, ['个人'], '旧记录目标标签已剥离');
    assert.equal(oldMulti.password, 'MultiOldPass');
    assert.equal(oldMulti.version, vMulti + 1);
    assert.deepEqual(newMultis[0].tags, ['工作']);
    assert.equal(newMultis[0].password, 'MultiNewPass');
    assert.equal(newMultis[0].version, 1, '服务器真实版本 1 应被纳入本地状态');
    assert.equal(b1.decryptFailedCount, 0);
    assert.equal(b1.pendingAttempts, 0);
    let cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 2, '服务器只有旧记录 + 1 条新副本，无重复');
    ok('Finding B [多标签 create-first 丢响应]：真实 POST 201 后丢响应 → 回源按 id+密文确认落库 → 继续 detach；updated=1/recoveredCreates=1/failed=0，仅 1 次 POST/真实网络 1 次 POST、0 DELETE、无重复副本');

    // ---- B1b. 多标签导入的新记录（fresh 路径）POST 201 后丢响应 → 回源确认计 imported=1 ----
    const mark1b = browser.requests.length;
    const b1b = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { postSeen: 0, postStatus: 0, deleteSeen: 0, tagsPut: 0 };
      let dropOnce = true;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') {
          probe.postSeen++;
          const res = await real(url, init);
          if (dropOnce) {
            dropOnce = false;
            probe.postStatus = res.status;
            try { await res.clone().text(); } catch { /* ignore */ }
            throw new TypeError('Failed to fetch: simulated response lost after server committed create');
          }
          return res;
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        if (m === 'PUT' && u === '/api/zk/tags') probe.tagsPut++;
        return real(url, init);
      };
      let r = null; let thrown = '';
      try { r = await zkRunImport('FreshLost----FreshLostPass----', '工作'); } catch (e) { thrown = (e && e.message) || String(e); }
      finally { window.fetch = real; }
      await sleep(180);
      return {
        r, thrown, probe: { ...probe },
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
        pendingAttempts: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1,
      };
    });
    assert.equal(b1b.thrown, '');
    assert.equal(b1b.probe.postSeen, 1);
    assert.equal(b1b.probe.postStatus, 201);
    assert.equal(b1b.probe.deleteSeen, 0);
    assert.equal(browser.requests.slice(mark1b).filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/zk/records').length, 1);
    assert.ok(b1b.r);
    assert.equal(b1b.r.imported, 1, '回源确认创建落库应计 imported=1');
    assert.equal(b1b.r.updated, 0);
    assert.equal(b1b.r.recoveredCreates, 1);
    assert.equal(b1b.r.failedCount, 0, '不得报失败：' + JSON.stringify(b1b.r.errors));
    assert.deepEqual(b1b.r.errors, []);
    assert.equal(b1b.r.pendingCreates, 0);
    assert.equal(b1b.accounts.length, 3);
    const freshLost = b1b.accounts.filter((a) => a.account === 'FreshLost');
    assert.equal(freshLost.length, 1, 'FreshLost 只能有一条，不得因误报失败/重试产生重复 UUID');
    assert.equal(freshLost[0].password, 'FreshLostPass');
    assert.deepEqual(freshLost[0].tags, ['工作']);
    assert.equal(freshLost[0].version, 1);
    assert.equal(b1b.decryptFailedCount, 0);
    assert.equal(b1b.pendingAttempts, 0);
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 3);
    ok('Finding B [文本导入 fresh 新记录丢响应]：真实 POST 201 后丢响应 → 回源确认落库，imported=1/recoveredCreates=1/failed=0，无重复记录');

    // ---- B2. 普通新增账号（表单）POST 201 后丢响应 → 回源确认成功，弹窗关闭并提示真实成功 ----
    const mark2 = browser.requests.length;
    const b2 = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { postSeen: 0, postStatus: 0, deleteSeen: 0 };
      let dropOnce = true;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') {
          probe.postSeen++;
          const res = await real(url, init);
          if (dropOnce) {
            dropOnce = false;
            probe.postStatus = res.status;
            try { await res.clone().text(); } catch { /* ignore */ }
            throw new TypeError('Failed to fetch: simulated response lost after server committed create');
          }
          return res;
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      document.getElementById('toastContainer').replaceChildren();
      let ret = null;
      try {
        document.getElementById('addAccountBtn').click();
        await sleep(150);
        document.getElementById('fieldAccount').value = 'FreshFormLost';
        document.getElementById('fieldEmail').value = 'fresh-form-lost@example.com';
        document.getElementById('fieldPassword').value = 'FreshFormLostPass';
        document.getElementById('fieldTotpSecret').value = '';
        document.getElementById('fieldCustomTags').value = '';
        document.getElementById('accountForm').requestSubmit();
        const t0 = Date.now();
        while (Date.now() - t0 < 12000) {
          await sleep(80);
          if (document.getElementById('accountModal').classList.contains('hidden')) break;
          if (!document.getElementById('modalError').classList.contains('hidden')) break;
        }
        await sleep(300);
        const err = document.getElementById('modalError');
        ret = {
          probe: { ...probe },
          toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
          errText: err.textContent, errShown: !err.classList.contains('hidden'),
          modalHidden: document.getElementById('accountModal').classList.contains('hidden'),
        };
      } finally {
        window.fetch = real;
      }
      return {
        ...ret,
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
        pendingAttempts: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1,
      };
    });
    assert.equal(b2.probe.postSeen, 1, '表单新增只能发 1 次 POST');
    assert.equal(b2.probe.postStatus, 201, '被丢响应的新增 POST 已真实 201 落库');
    assert.equal(b2.probe.deleteSeen, 0);
    assert.equal(browser.requests.slice(mark2).filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/zk/records').length, 1);
    assert.equal(b2.errShown, false, '回源确认落库后不得显示新增失败：' + b2.errText);
    assert.equal(b2.modalHidden, true, '确认成功后应关闭新增弹窗');
    assert.ok(b2.toasts.some((t) => t.text.includes('已回源确认落库') && t.text.includes('账号已加密保存')), '应提示响应异常但已回源确认落库：' + JSON.stringify(b2.toasts));
    assert.ok(!b2.toasts.some((t) => /失败|待确认|未写入|未导入/.test(t.text)), '不得出现失败/待确认提示：' + JSON.stringify(b2.toasts));
    assert.equal(b2.accounts.length, 4);
    const formLost = b2.accounts.filter((a) => a.account === 'FreshFormLost');
    assert.equal(formLost.length, 1, 'FreshFormLost 只能有一条（不得换 UUID 重复）');
    assert.equal(formLost[0].password, 'FreshFormLostPass');
    assert.equal(formLost[0].email, 'fresh-form-lost@example.com');
    assert.equal(formLost[0].version, 1);
    assert.equal(b2.decryptFailedCount, 0);
    assert.equal(b2.pendingAttempts, 0);
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 4);
    ok('Finding B [普通新增账号表单丢响应]：真实 POST 201 后丢响应 → 回源确认落库，弹窗关闭/成功 toast 说明回源确认，状态与服务器一致（4 条），仅 1 次 POST 无重复');

    // ---- B3. 备份恢复创建记录 POST 201 后丢响应 → 回源确认计 imported，恢复结果提示真实成功 ----
    const mark3 = browser.requests.length;
    const b3 = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const now = Date.now();
      const envelope = await AVZK.createEncryptedBackup('Restore-Drop-Pass-123!', {
        records: [{
          account: 'RestoreLost', email: 'restore-lost@example.com', password: 'RestoreLostPass', totp_secret: '',
          totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['个人'],
          created_at: now, updated_at: now,
        }],
        tags: ['个人'],
      });
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { postSeen: 0, postStatus: 0, deleteSeen: 0, tagsPut: 0, result: null };
      let dropOnce = true;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') {
          probe.postSeen++;
          const res = await real(url, init);
          if (dropOnce) {
            dropOnce = false;
            probe.postStatus = res.status;
            try { await res.clone().text(); } catch { /* ignore */ }
            throw new TypeError('Failed to fetch: simulated response lost after server committed restore create');
          }
          return res;
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        if (m === 'PUT' && u === '/api/zk/tags') probe.tagsPut++;
        return real(url, init);
      };
      const origRestore = zkRestoreBackupRecords;
      zkRestoreBackupRecords = async function (...args) {
        const r = await origRestore.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      let ret = null;
      try {
        document.getElementById('backupModalBtn').click();
        await sleep(180);
        document.getElementById('backupAdminPassword').value = 'Restore-Drop-Pass-123!';
        const dt = new DataTransfer();
        dt.items.add(new File([JSON.stringify(envelope)], 'vault-v3-backup-drop.json', { type: 'application/json' }));
        document.getElementById('backupFileInput').files = dt.files;
        document.getElementById('backupConflictMode').value = 'merge-new';
        document.getElementById('backupRestoreForm').requestSubmit();
        const t0 = Date.now();
        while (Date.now() - t0 < 20000) {
          await sleep(100);
          if (document.getElementById('backupModal').classList.contains('hidden')) break;
          if (!document.getElementById('backupError').classList.contains('hidden')) break;
        }
        await sleep(350);
        const err = document.getElementById('backupError');
        ret = {
          probe: { ...probe },
          toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
          errShown: !err.classList.contains('hidden'), errText: err.textContent,
          modalHidden: document.getElementById('backupModal').classList.contains('hidden'),
        };
      } finally {
        window.fetch = real;
        zkRestoreBackupRecords = origRestore;
      }
      return {
        ...ret,
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        decryptFailedCount: state.decryptFailedCount,
        pendingAttempts: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1,
      };
    });
    assert.equal(b3.probe.postSeen, 1);
    assert.equal(b3.probe.postStatus, 201);
    assert.equal(b3.probe.deleteSeen, 0);
    assert.equal(browser.requests.slice(mark3).filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/zk/records').length, 1);
    const r3 = b3.probe.result;
    assert.ok(r3);
    assert.equal(r3.imported, 1, '备份恢复丢响应应回源确认并计 imported=1');
    assert.equal(r3.failed, 0);
    assert.equal(r3.conflicts, 0);
    assert.equal(r3.recoveredCreates, 1);
    assert.equal(r3.pendingCreates, 0);
    assert.deepEqual(r3.errors, []);
    assert.equal(b3.errShown, false, '备份恢复丢响应但已确认落库不得显示错误：' + b3.errText);
    assert.equal(b3.modalHidden, true);
    assert.ok(b3.toasts.some((t) => t.text.includes('恢复完成：新增 1，跳过 0，覆盖 0') && t.text.includes('已回源确认落库')), '恢复结果应按真实成功提示并说明回源确认：' + JSON.stringify(b3.toasts));
    assert.equal(b3.accounts.length, 5);
    const restoredLost = b3.accounts.filter((a) => a.account === 'RestoreLost');
    assert.equal(restoredLost.length, 1, 'RestoreLost 只能有一条，不得重复恢复');
    assert.equal(restoredLost[0].password, 'RestoreLostPass');
    assert.deepEqual(restoredLost[0].tags, ['个人']);
    assert.equal(restoredLost[0].version, 1);
    assert.equal(b3.decryptFailedCount, 0);
    assert.equal(b3.pendingAttempts, 0);
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 5);
    ok('Finding B [备份恢复丢响应]：真实 POST 201 后丢响应 → 回源确认落库，imported=1/recoveredCreates=1/failed=0；恢复完成提示真实成功并说明回源确认（共 5 条），仅 1 次 POST 无重复');
  });
}

/* ============================ 6) Finding B：POST 延迟且回源暂未见 → pending，稍后落库可见 ============================ */
async function scenarioCreatePendingLate(deps) {
  const { browser, ok } = deps;
  await withServer(deps, '.zk-e2e-hotfix-createpending.sqlite', async (server) => {
    await browser.clearCookies();
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    const setup = await seedAndMigrate(browser, [
      { account: 'DelaySplit', email: 'delaysplit@example.com', password: 'OldSplitPass', tags: ['工作', '个人'] },
    ], 1);
    assert.equal(setup.migrated.zkState, 'active');
    const initial = await browser.evaluate(() => state.accounts.map((a) => ({ id: a.id, account: a.account, version: a.version })));
    const idSplit = initial.find((a) => a.account === 'DelaySplit').id;
    const vSplit = initial.find((a) => a.id === idSplit).version;
    assert.ok(vSplit >= 1);

    // ---- B4. 文本导入 fresh 新记录：真实 POST 被延迟约 1300ms 才到达服务器，客户端立即失败并回源暂未见 ----
    const mark4 = browser.requests.length;
    const b4 = await evalArgs(browser, async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { postSeen: 0, delayedStatus: 0, delayedError: '', deleteSeen: 0, result: null };
      let delayed = null;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') {
          probe.postSeen++;
          // 真实 POST 延迟约 1300ms 才发出：客户端此时因超时/连接错误进入不确定分支并立即回源，回源暂未见该记录。
          delayed = new Promise((resolve) => {
            setTimeout(() => {
              real(url, init).then(async (res) => {
                probe.delayedStatus = res.status;
                try { await res.text(); } catch { /* ignore */ }
                resolve(res);
              }).catch((e) => { probe.delayedError = String((e && e.message) || e); resolve(null); });
            }, 1300);
          });
          throw new TypeError('Failed to fetch: simulated timeout while create POST is still in flight');
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      const origImport = zkRunImport;
      zkRunImport = async function (...args) {
        const r = await origImport.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      let immediate;
      try {
        const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '工作');
        if (nav) nav.click();
        await sleep(150);
        openTextIoModal();
        document.getElementById('batchImportText').value = 'DelayNew----DelayPass----';
        await runImport();
      } finally {
        window.fetch = real;
        zkRunImport = origImport;
      }
      await sleep(120);
      const err = document.getElementById('textIoError');
      immediate = {
        probe: { ...probe },
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        errShown: !err.classList.contains('hidden'), errText: err.textContent,
        modalHidden: document.getElementById('textIoModal').classList.contains('hidden'),
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        pendingIds: (state.zk.pendingCreates || []).map((p) => p.id),
        decryptFailedCount: state.decryptFailedCount,
      };
      // 等延迟的真实 POST 落库
      const t0 = Date.now();
      while (Date.now() - t0 < 7000 && !(probe.delayedStatus || probe.delayedError)) await sleep(40);
      if (delayed) await delayed;
      await sleep(180);
      const afterDelayed = {
        probe: { ...probe },
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
      };
      // 稍后刷新：回源应看见已落库的新记录，并核对到同 id+密文 → 清除 pending。
      await loadZkAccounts();
      await sleep(150);
      const refreshed = {
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        pendingCount: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1,
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        decryptFailedCount: state.decryptFailedCount,
      };
      return { immediate, afterDelayed, refreshed };
    });
    assert.equal(b4.immediate.probe.postSeen, 1, '待确认时只允许已发出的这 1 次 POST，不得自动重发');
    assert.equal(b4.immediate.probe.delayedStatus, 0, '即时回源/收尾时延迟 POST 应尚未到达服务器');
    assert.equal(b4.immediate.probe.deleteSeen, 0);
    const r4 = b4.immediate.probe.result;
    assert.ok(r4);
    assert.equal(r4.imported, 0, '回源未见且不确定时不得计入成功');
    assert.equal(r4.updated, 0);
    assert.equal(r4.pendingCreates, 1, '必须计入 pendingCreates');
    assert.equal(r4.recoveredCreates, 0);
    assert.equal(r4.failedCount, 1);
    assert.equal(r4.errors.length, 1);
    const pendingErr4 = r4.errors[0];
    assert.match(pendingErr4, /创建结果待确认/, pendingErr4);
    assert.match(pendingErr4, /仍可能/, pendingErr4);
    assert.match(pendingErr4, /新记录可能稍后落库/, pendingErr4);
    assert.match(pendingErr4, /不会自动重试/, pendingErr4);
    assert.ok(!/未导入|写入失败|未写入|未被改动|原记录未改动/.test(pendingErr4), '待确认不得谎称未导入/未写入/原记录未改动：' + pendingErr4);
    assert.equal(b4.immediate.errShown, true, '待确认必须在错误/提示条显示');
    assert.match(b4.immediate.errText, /创建结果待确认/, b4.immediate.errText);
    assert.match(b4.immediate.errText, /未完整成功\/待确认/, b4.immediate.errText);
    assert.ok(!/未导入|写入失败|未写入/.test(b4.immediate.errText), 'UI 不得谎称未导入/写入失败：' + b4.immediate.errText);
    assert.equal(b4.immediate.modalHidden, false, '待确认时导入弹窗应保留');
    assert.ok(!b4.immediate.toasts.some((t) => t.text.includes('导入完成')), '待确认不得弹导入完成成功提示：' + JSON.stringify(b4.immediate.toasts));
    assert.equal(b4.immediate.accounts.length, 1, '回源未见时不得把未确认的记录伪造成本地已存在');
    assert.equal(b4.immediate.pendingIds.length, 1, '必须保留本次尝试的 id+密文用于后续核对');
    assert.equal(b4.immediate.decryptFailedCount, 0);
    assert.equal(b4.afterDelayed.probe.delayedError, '', '延迟 POST 不应出错');
    assert.equal(b4.afterDelayed.probe.delayedStatus, 201, '延迟约 1300ms 的真实 POST 最终应 201 落库');
    assert.equal(b4.afterDelayed.probe.postSeen, 1, '等待期间客户端不得重发 POST');
    assert.equal(b4.afterDelayed.probe.deleteSeen, 0);
    assert.equal(b4.afterDelayed.accounts.length, 1, '未刷新前本地仍不伪造该记录');
    const refreshed4 = b4.refreshed;
    assert.equal(refreshed4.decryptFailedCount, 0);
    assert.equal(refreshed4.accounts.length, 2, '稍后刷新：服务器延迟落库的新记录应出现');
    const delayedNew = refreshed4.accounts.find((a) => a.account === 'DelayNew');
    assert.ok(delayedNew, '稍后刷新应能看到 DelayNew');
    assert.equal(delayedNew.id, b4.immediate.pendingIds[0], '延迟落库的记录使用发送前固定的同一 ID，不是第二个 UUID');
    assert.equal(delayedNew.password, 'DelayPass');
    assert.deepEqual(delayedNew.tags, ['工作']);
    assert.equal(delayedNew.version, 1);
    assert.equal(refreshed4.pendingCount, 0, '回源核对到同 id+密文后应清除 pending');
    assert.ok(refreshed4.toasts.some((t) => t.text.includes('已回源确认落库')), '刷新确认后应提示此前待确认的新增已回源确认：' + JSON.stringify(refreshed4.toasts));
    assert.equal(browser.requests.slice(mark4).filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/zk/records').length, 1, '真实网络层全程仅 1 次 POST（无自动重试）');
    let cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 2, '服务器最终只有 DelaySplit + 1 条 DelayNew，无重复');
    ok('Finding B [POST 延迟 1300ms、回源暂未见]：pendingCreates=1/failed=1，文案“创建结果待确认…仍可能…不会自动重试”，不谎称未导入/未写入；刷新前不伪造本地记录；延迟 POST 最终 201 后刷新可见 DelayNew（同一固定 ID + 原密码），pending 自动清除，无重复 POST');

    // ---- B5. 多标签 create-first：POST 延迟且回源暂未见 → 不开始 detach、不删旧标签、不换 UUID；稍后落库刷新可见 ----
    const mark5 = browser.requests.length;
    const b5 = await evalArgs(browser, async (targetId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { postSeen: 0, postStatus: 0, putSeen: 0, deleteSeen: 0, delayedError: '', result: null };
      let delayed = null;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') {
          probe.postSeen++;
          delayed = new Promise((resolve) => {
            setTimeout(() => {
              real(url, init).then(async (res) => {
                probe.postStatus = res.status;
                try { await res.text(); } catch { /* ignore */ }
                resolve(res);
              }).catch((e) => { probe.delayedError = String((e && e.message) || e); resolve(null); });
            }, 1300);
          });
          throw new TypeError('Failed to fetch: simulated timeout while create-first POST is still in flight');
        }
        if (m === 'PUT' && u === '/api/zk/records/' + encodeURIComponent(targetId)) probe.putSeen++;
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      let r = null; let thrown = '';
      try { r = await zkRunImport('DelaySplit----DelaySplitNew----', '工作'); } catch (e) { thrown = (e && e.message) || String(e); }
      finally { window.fetch = real; }
      await sleep(140);
      const immediate = {
        probe: { ...probe }, r, thrown,
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        pendingIds: (state.zk.pendingCreates || []).map((p) => p.id),
      };
      const t0 = Date.now();
      while (Date.now() - t0 < 7000 && !(probe.postStatus || probe.delayedError)) await sleep(40);
      if (delayed) await delayed;
      await sleep(180);
      const afterDelay = {
        probe: { ...probe },
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
      };
      await loadZkAccounts();
      await sleep(150);
      const refreshed = {
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        pendingCount: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1,
        decryptFailedCount: state.decryptFailedCount,
      };
      return { immediate, afterDelay, refreshed };
    }, idSplit);
    assert.equal(b5.immediate.thrown, '');
    assert.equal(b5.immediate.probe.postSeen, 1, 'create-first 只发了 1 次 POST');
    assert.equal(b5.immediate.probe.postStatus, 0, '即时回源时延迟 POST 尚未落库');
    assert.equal(b5.immediate.probe.putSeen, 0, '创建结果不确定时绝不能开始 detach（0 次 PUT）');
    assert.equal(b5.immediate.probe.deleteSeen, 0, '创建结果不确定时绝不能删除/补偿');
    const r5 = b5.immediate.r;
    assert.ok(r5);
    assert.equal(r5.imported, 0);
    assert.equal(r5.updated, 0, '未确认创建不得计 updated');
    assert.equal(r5.pendingCreates, 1);
    assert.equal(r5.pendingDetaches, 0);
    assert.equal(r5.detachFailures, 0, '未进入 detach 阶段，不应计 detachFailures');
    assert.equal(r5.compensated, 0);
    assert.equal(r5.recoveredCreates, 0);
    assert.equal(r5.failedCount, 1);
    const pendingErr5 = r5.errors[0];
    assert.match(pendingErr5, /创建结果待确认/, pendingErr5);
    assert.match(pendingErr5, /仍可能/, pendingErr5);
    assert.match(pendingErr5, /未开始剥离旧记录/, pendingErr5);
    assert.match(pendingErr5, /不会自动重试/, pendingErr5);
    assert.ok(!/未导入|写入失败|未写入|未被改动|原记录未改动/.test(pendingErr5), '待确认不得谎称未导入/未写入/原记录未改动：' + pendingErr5);
    assert.equal(b5.immediate.accounts.length, 2, '待确认时本地仍为 DelaySplit + DelayNew（不伪造新副本）');
    const oldSplitLocal = b5.immediate.accounts.find((a) => a.id === idSplit);
    assert.deepEqual(oldSplitLocal.tags, ['工作', '个人'], '本地旧记录标签未被改动');
    assert.equal(oldSplitLocal.password, 'OldSplitPass');
    assert.equal(oldSplitLocal.version, vSplit);
    assert.equal(b5.immediate.pendingIds.length, 1);
    assert.equal(b5.afterDelay.probe.delayedError, '');
    assert.equal(b5.afterDelay.probe.postStatus, 201, '延迟的多标签 create-first POST 最终应 201 落库');
    assert.equal(b5.afterDelay.probe.putSeen, 0, '延迟落库后客户端也未补发 detach（保持安全状态）');
    assert.equal(b5.afterDelay.probe.deleteSeen, 0);
    const oldSplitAfter = b5.afterDelay.accounts.find((a) => a.id === idSplit);
    assert.deepEqual(oldSplitAfter.tags, ['工作', '个人'], '刷新前本地旧记录仍保持双标签');
    const refreshed5 = b5.refreshed;
    assert.equal(refreshed5.decryptFailedCount, 0);
    assert.equal(refreshed5.accounts.length, 3, '刷新后：旧 DelaySplit 仍双标签 + DelayNew + 延迟落库的新副本');
    const oldSplit = refreshed5.accounts.find((a) => a.id === idSplit);
    const newSplits = refreshed5.accounts.filter((a) => a.email === 'delaysplit@example.com' && a.id !== idSplit);
    assert.ok(oldSplit && newSplits.length === 1);
    assert.deepEqual(oldSplit.tags, ['工作', '个人'], '旧记录仍保留原标签（未 detach）');
    assert.equal(oldSplit.password, 'OldSplitPass');
    assert.equal(oldSplit.version, vSplit, '旧记录 version 未前进');
    assert.equal(newSplits[0].id, b5.immediate.pendingIds[0], '延迟落库的新副本使用固定 ID');
    assert.equal(newSplits[0].password, 'DelaySplitNew');
    assert.deepEqual(newSplits[0].tags, ['工作']);
    assert.equal(newSplits[0].version, 1);
    assert.equal(refreshed5.pendingCount, 0);
    const reqs5 = browser.requests.slice(mark5);
    assert.equal(reqs5.filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/zk/records').length, 1, '真实网络层仅 1 次 POST');
    assert.equal(reqs5.filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/records/' + idSplit).length, 0, '真实网络层 0 次 detach PUT');
    assert.equal(reqs5.filter((r) => r.method === 'DELETE' && new URL(r.url).pathname.startsWith('/api/zk/records/')).length, 0);
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 3);
    ok('Finding B [多标签 create-first POST 延迟且回源未见]：pendingCreates=1/updated=0/detachFailures=0；未发 detach PUT、未删旧标签、未换 UUID；延迟 POST 201 落库后刷新可见新副本（固定 ID、[工作]、新密码），旧记录仍双标签原版本，共 3 条无重复');

    // ---- B6. 新增账号表单 POST 延迟且回源暂未见 → 弹窗明确“新增结果待确认”（不是保存失败），稍后刷新可见同一 ID ----
    const mark6 = browser.requests.length;
    const b6 = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { postSeen: 0, delayedStatus: 0, delayedError: '', deleteSeen: 0 };
      let delayed = null;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') {
          probe.postSeen++;
          delayed = new Promise((resolve) => {
            setTimeout(() => {
              real(url, init).then(async (res) => {
                probe.delayedStatus = res.status;
                try { await res.text(); } catch { /* ignore */ }
                resolve(res);
              }).catch((e) => { probe.delayedError = String((e && e.message) || e); resolve(null); });
            }, 1300);
          });
          throw new TypeError('Failed to fetch: simulated timeout while form create POST is still in flight');
        }
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        return real(url, init);
      };
      document.getElementById('toastContainer').replaceChildren();
      let immediate;
      try {
        document.getElementById('addAccountBtn').click();
        await sleep(150);
        document.getElementById('fieldAccount').value = 'DelayForm';
        document.getElementById('fieldEmail').value = 'delay-form@example.com';
        document.getElementById('fieldPassword').value = 'DelayFormPass';
        document.getElementById('fieldTotpSecret').value = '';
        document.getElementById('fieldCustomTags').value = '';
        document.getElementById('accountForm').requestSubmit();
        const t0 = Date.now();
        while (Date.now() - t0 < 8000) {
          await sleep(80);
          if (!document.getElementById('modalError').classList.contains('hidden') && document.getElementById('modalError').textContent) break;
          if (document.getElementById('accountModal').classList.contains('hidden')) break;
        }
        await sleep(120);
        const err = document.getElementById('modalError');
        immediate = {
          probe: { ...probe },
          errText: err.textContent, errShown: !err.classList.contains('hidden'),
          modalHidden: document.getElementById('accountModal').classList.contains('hidden'),
          accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
          pendingIds: (state.zk.pendingCreates || []).map((p) => p.id),
        };
      } finally {
        window.fetch = real;
      }
      const t0 = Date.now();
      while (Date.now() - t0 < 7000 && !(probe.delayedStatus || probe.delayedError)) await sleep(40);
      if (delayed) await delayed;
      await sleep(180);
      const afterDelayed = { probe: { ...probe }, accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })) };
      await loadZkAccounts();
      await sleep(150);
      const refreshed = {
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        pendingCount: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1,
        toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
        decryptFailedCount: state.decryptFailedCount,
      };
      try { closeAccountModal(); } catch { /* ignore */ }
      return { immediate, afterDelayed, refreshed };
    });
    assert.equal(b6.immediate.probe.postSeen, 1);
    assert.equal(b6.immediate.probe.delayedStatus, 0, '即时回源时延迟 POST 应尚未到达服务器');
    assert.equal(b6.immediate.probe.deleteSeen, 0);
    assert.equal(b6.immediate.errShown, true, '新增结果待确认时必须显示提示');
    assert.match(b6.immediate.errText, /新增结果待确认/, b6.immediate.errText);
    assert.match(b6.immediate.errText, /仍可能/, b6.immediate.errText);
    assert.match(b6.immediate.errText, /不会自动重试/, b6.immediate.errText);
    assert.ok(!/保存失败|未写入|写入失败|未导入|未被改动/.test(b6.immediate.errText), '待确认不得谎称保存失败/未写入：' + b6.immediate.errText);
    assert.equal(b6.immediate.modalHidden, false, '待确认时弹窗保留（未误报成功）');
    assert.equal(b6.immediate.accounts.length, 3, '回源未见时本地不伪造 DelayForm（仍为 DelaySplit + DelayNew + 新副本）');
    assert.equal(b6.immediate.pendingIds.length, 1, '应保留本次创建的固定 id+密文');
    assert.equal(b6.afterDelayed.probe.delayedError, '');
    assert.equal(b6.afterDelayed.probe.delayedStatus, 201, '延迟约 1300ms 的表单创建 POST 最终应 201 落库');
    assert.equal(b6.afterDelayed.probe.postSeen, 1);
    assert.equal(b6.afterDelayed.probe.deleteSeen, 0);
    assert.equal(b6.refreshed.decryptFailedCount, 0);
    assert.equal(b6.refreshed.accounts.length, 4);
    const delayForm = b6.refreshed.accounts.filter((a) => a.account === 'DelayForm');
    assert.equal(delayForm.length, 1, 'DelayForm 只能有一条，不得生成重复 UUID');
    assert.equal(delayForm[0].id, b6.immediate.pendingIds[0], '落库记录应使用发送前固定的同一 ID');
    assert.equal(delayForm[0].password, 'DelayFormPass');
    assert.equal(delayForm[0].version, 1);
    assert.equal(b6.refreshed.pendingCount, 0, '刷新核对到同 id+密文后清除 pending');
    assert.ok(b6.refreshed.toasts.some((t) => t.text.includes('已回源确认落库')), '刷新确认后应提示：' + JSON.stringify(b6.refreshed.toasts));
    assert.equal(browser.requests.slice(mark6).filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/zk/records').length, 1, '表单待确认全程真实网络仅 1 次 POST');
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 4);
    ok('Finding B [普通新增表单 POST 延迟且回源未见]：弹窗提示“新增结果待确认…仍可能…不会自动重试”，不谎称保存失败/未写入；稍后 POST 201 落库刷新可见同一固定 ID 的 DelayForm，pending 清除，共 4 条无重复');

    // ---- B7. 写失败确定性判定矩阵（真实浏览器内调用生产代码）：仅明确 4xx（非 408/425/429）为 rejected；其余全部 unknown ----
    const matrix = await evalArgs(browser, async (targetId, version) => {
      const real = window.fetch.bind(window);
      const acc = state.accounts.find((a) => a.id === targetId);
      const data = { ...acc, password: 'MatrixShouldNeverPersist' };
      const out = { statuses: {}, malformed: null, classifier: {} };
      const synthetic = async (kind) => {
        window.fetch = async function (url, init) {
          if (String(url) === '/api/zk/records/' + encodeURIComponent(targetId)) {
            if (kind === 'network') throw new TypeError('Failed to fetch: simulated network failure');
            if (kind === 'malformed') return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
            return new Response(JSON.stringify({ error: 'simulated failure' }), { status: Number(kind), headers: { 'Content-Type': 'application/json' } });
          }
          return real(url, init);
        };
        try {
          await zkUpdateAccountRecord(targetId, version, data, zkRequestContext());
          return { threw: false };
        } catch (e) {
          return { threw: true, status: e && e.status, code: e && e.code, updateOutcomeUnknown: e && e.updateOutcomeUnknown, message: e && e.message };
        }
      };
      try {
        for (const kind of ['network', '408', '425', '429', '500', '502', '504']) {
          out.statuses[kind] = await synthetic(kind);
        }
        for (const kind of ['400', '404', '409', '422']) out.statuses[kind] = await synthetic(kind);
        out.malformed = await synthetic('malformed');
      } finally {
        window.fetch = real;
      }
      for (const [label, err] of Object.entries({
        undefined: undefined, null: null, empty: {}, zero: { status: 0 }, s408: { status: 408 }, s425: { status: 425 }, s429: { status: 429 },
        s500: { status: 500 }, s503: { status: 503 }, s400: { status: 400 }, s403: { status: 403 }, s404: { status: 404 }, s409: { status: 409 }, s422: { status: 422 },
      })) {
        out.classifier[label] = { certainty: zkWriteFailureCertainty(err), rejected: zkResponseProvablyRejected(err) };
      }
      out.accountUnchangedLocal = (() => { const a = state.accounts.find((x) => x.id === targetId); return Boolean(a && a.password === 'OldSplitPass' && a.version === version); })();
      return out;
    }, idSplit, vSplit);
    for (const kind of ['network', '408', '425', '429', '500', '502', '504']) {
      assert.equal(matrix.statuses[kind].threw, true, 'PUT ' + kind + ' 应抛错');
      assert.equal(matrix.statuses[kind].updateOutcomeUnknown, true, 'PUT ' + kind + ' 必须标记为 updateOutcomeUnknown（不确定，不得补偿/删新副本）');
    }
    for (const kind of ['400', '404', '409', '422']) {
      assert.equal(matrix.statuses[kind].threw, true, 'PUT ' + kind + ' 应抛错');
      assert.equal(matrix.statuses[kind].updateOutcomeUnknown, false, '明确 ' + kind + ' 拒绝才可确定未应用');
    }
    assert.equal(matrix.malformed.threw, true);
    assert.equal(matrix.malformed.code, 'UPDATE_OUTCOME_UNKNOWN');
    assert.equal(matrix.malformed.updateOutcomeUnknown, true, '2xx 回包不可核验必须视为不确定');
    for (const label of ['undefined', 'null', 'empty', 'zero', 's408', 's425', 's429', 's500', 's503']) {
      assert.equal(matrix.classifier[label].certainty, 'uncertain', label + ' 必须归为 uncertain');
      assert.equal(matrix.classifier[label].rejected, false, label + ' 不得判为确定拒绝');
    }
    for (const label of ['s400', 's403', 's404', 's409', 's422']) {
      assert.equal(matrix.classifier[label].certainty, 'rejected', label + ' 应归为明确拒绝');
      assert.equal(matrix.classifier[label].rejected, true, label + ' 应可确定为拒绝');
    }
    assert.equal(matrix.accountUnchangedLocal, true);
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 4, '合成失败矩阵不得改动服务器记录');
    ok('判定矩阵 [写失败三态]：PUT status 0/网络异常/408/425/429/500/502/504 与 2xx 不可核验 → updateOutcomeUnknown=true（不确定）；仅 400/404/409/422（以及 403）→ 确定拒绝；zkWriteFailureCertainty 对 undefined/null/0/408/425/429/5xx 均 uncertain，对 400/403/404/409/422 才 rejected');
  });
}

/* ============================ 7) Low：备份恢复标签目录容量告警不能被预归一化绕过 ============================ */
async function scenarioBackupRestoreTagCapacity(deps) {
  const { browser, ok } = deps;
  await withServer(deps, '.zk-e2e-hotfix-restorecap.sqlite', async (server) => {
    await browser.clearCookies();
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    await seedAndMigrate(browser, [
      { account: 'SeedOwner', email: 'seed-owner@example.com', password: 'SeedOwnerPass', tags: ['Seed'] },
    ], 1);
    const before = await browser.evaluate(() => ({ accounts: state.accounts.length, tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion }));
    assert.deepEqual(before.tags, ['Seed']);
    assert.equal(before.tagsVersion, 1);

    const run = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const pad = (i) => String(i).padStart(2, '0');
      const backupTags = Array.from({ length: 20 }, (_, i) => '恢复容量' + pad(i));
      const now = Date.now();
      const records = [];
      for (let i = 0; i < 20; i++) {
        records.push({
          account: '容量记录' + pad(i), email: 'cap' + pad(i) + '@example.com', password: 'RestoreCapPass!' + i,
          totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: [backupTags[i]],
          created_at: now + i, updated_at: now + i,
        });
      }
      // 第 21 条记录再带一个备份目录之外的标签 → 完整并集 = 已有 Seed + 20 个备份标签 + 记录附加标签 = 22 个。
      records.push({
        account: '容量记录20', email: 'cap20@example.com', password: 'RestoreCapPass!20',
        totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['记录附加标签', '恢复容量19'],
        created_at: now + 20, updated_at: now + 20,
      });
      const envelope = await AVZK.createEncryptedBackup('RestoreCap-Pass-123!', { records, tags: backupTags });
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      const probe = { tagsPut: 0, tagsPutStatus: 0, postSeen: 0, deleteSeen: 0, result: null };
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (m === 'POST' && u === '/api/zk/records') probe.postSeen++;
        if (m === 'DELETE' && u.includes('/api/zk/records/')) probe.deleteSeen++;
        if (m === 'PUT' && u === '/api/zk/tags') { probe.tagsPut++; const res = await real(url, init); probe.tagsPutStatus = res.status; return res; }
        return real(url, init);
      };
      const origRestore = zkRestoreBackupRecords;
      zkRestoreBackupRecords = async function (...args) {
        const r = await origRestore.apply(this, args);
        probe.result = r;
        return r;
      };
      document.getElementById('toastContainer').replaceChildren();
      let ret = null;
      try {
        document.getElementById('backupModalBtn').click();
        await sleep(180);
        document.getElementById('backupAdminPassword').value = 'RestoreCap-Pass-123!';
        const dt = new DataTransfer();
        dt.items.add(new File([JSON.stringify(envelope)], 'vault-v3-backup-cap20.json', { type: 'application/json' }));
        document.getElementById('backupFileInput').files = dt.files;
        document.getElementById('backupConflictMode').value = 'merge-new';
        document.getElementById('backupRestoreForm').requestSubmit();
        const t0 = Date.now();
        while (Date.now() - t0 < 40000) {
          await sleep(120);
          if (document.getElementById('backupModal').classList.contains('hidden')) break;
          if (!document.getElementById('backupError').classList.contains('hidden')) break;
        }
        await sleep(450);
        const err = document.getElementById('backupError');
        ret = {
          probe: { ...probe },
          toasts: [...document.querySelectorAll('#toastContainer .toast')].map((n) => ({ text: n.textContent, cls: n.className })),
          errShown: !err.classList.contains('hidden'), errText: err.textContent,
          modalHidden: document.getElementById('backupModal').classList.contains('hidden'),
        };
      } finally {
        window.fetch = real;
        zkRestoreBackupRecords = origRestore;
      }
      return {
        ...ret,
        backupTags,
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })),
        tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion,
        decryptFailedCount: state.decryptFailedCount,
      };
    });
    const r = run.probe.result;
    assert.ok(r, '应捕获 zkRestoreBackupRecords 返回值');
    assert.equal(run.probe.postSeen, 21);
    assert.equal(run.probe.deleteSeen, 0);
    assert.equal(run.probe.tagsPut, 1, '目录容量取舍后仍应写入一个 20 个标签的目录（并显式告警）');
    assert.equal(run.probe.tagsPutStatus, 200);
    assert.equal(r.imported, 21, '21 条记录应全部恢复');
    assert.equal(r.failed, 0);
    assert.equal(r.conflicts, 0);
    assert.equal(r.skipped, 0);
    assert.equal(r.overwritten, 0);
    assert.deepEqual(r.errors, [], '记录本身无失败：' + JSON.stringify(r.errors));
    assert.equal(r.pendingCreates, 0);
    assert.equal(r.recoveredCreates, 0);
    assert.equal(r.tagsError, '', '目录已写入 20 个（有损），不应报成同步失败空口无凭');
    assert.equal(r.requestedTagCount, 22, '送入容量审计的应是归一化前完整并集 22 个');
    assert.deepEqual(r.droppedTags.slice().sort(), ['恢复容量19', '记录附加标签'].sort(), 'droppedTags 必须明确列出未能纳入目录的 2 个标签：' + JSON.stringify(r.droppedTags));
    assert.ok(r.capacityWarning && r.capacityWarning.includes('上限（20 个）') && r.capacityWarning.includes('未能纳入') && r.capacityWarning.includes('恢复容量19') && r.capacityWarning.includes('记录附加标签'), 'capacityWarning 必须明确：' + r.capacityWarning);
    assert.equal(r.tagsWarning, r.capacityWarning);
    // UI：不能只报“恢复完成”；错误条 + error toast 明示记录已恢复但目录未完整同步、缺哪些标签、需清理后重试/收敛。
    assert.equal(run.errShown, true, '目录容量取舍必须显示在备份恢复错误/提示条');
    assert.match(run.errText, /恢复已写入记录，但标签目录未完整同步/);
    assert.match(run.errText, /新增 21，跳过 0，覆盖 0/);
    assert.match(run.errText, /恢复容量19/);
    assert.match(run.errText, /记录附加标签/);
    assert.match(run.errText, /上限（20 个）/);
    assert.match(run.errText, /未能纳入/);
    assert.match(run.errText, /记录已恢复，但标签目录未完整同步/);
    assert.match(run.errText, /请清理不再使用的标签后重试恢复或收敛/);
    assert.equal(run.modalHidden, false, '有容量告警时不得静默关闭弹窗当作完成');
    assert.ok(run.toasts.some((t) => t.text.includes('标签目录未完整同步') && /(^|\s)error(\s|$)/.test(t.cls)), '应有 error 级别 toast 明示目录未完整同步：' + JSON.stringify(run.toasts));
    assert.ok(!run.toasts.some((t) => t.text.includes('恢复完成')), '不得只报“恢复完成”：' + JSON.stringify(run.toasts));
    // 记录与记录内标签都真实恢复（含附加标签的记录）；没有把账号标签也截掉。
    assert.equal(run.accounts.length, 22, '原有 1 条 + 恢复 21 条');
    const cap20 = run.accounts.find((a) => a.account === '容量记录20');
    assert.ok(cap20);
    assert.equal(cap20.password, 'RestoreCapPass!20');
    assert.deepEqual(cap20.tags, ['记录附加标签', '恢复容量19'], '记录自身的标签应完整恢复');
    for (let i = 0; i < 20; i++) {
      assert.ok(run.accounts.some((a) => a.account === '容量记录' + String(i).padStart(2, '0') && a.password === 'RestoreCapPass!' + i && a.tags.includes(run.backupTags[i])), '第 ' + i + ' 条恢复记录及标签应存在');
    }
    assert.equal(run.decryptFailedCount, 0);
    // 服务器目录硬上限 20：已有 Seed 优先保留，随后按备份顺序保留 恢复容量00..18；恢复容量19 与 记录附加标签 未纳入（已明确告警）。
    const cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 22);
    assert.equal(cat.tags.length, 20, '服务器目录仍须遵守 20 上限，不能绕过');
    assert.equal(cat.tags[0], 'Seed', '已有目录 Seed 优先保留');
    for (let i = 0; i < 19; i++) assert.ok(cat.tags.includes('恢复容量' + String(i).padStart(2, '0')), '恢复容量' + String(i).padStart(2, '0') + ' 应在目录中');
    assert.ok(!cat.tags.includes('恢复容量19'), '恢复容量19 因容量未纳入目录（已被明确告警）');
    assert.ok(!cat.tags.includes('记录附加标签'), '记录附加标签 因容量未纳入目录（已被明确告警）');
    ok('Low [备份恢复标签目录容量]：已有 Seed + 20 标签备份 + 记录附加第 21 标签 → 完整并集 22 送入容量审计；21 条记录与记录内标签全部恢复，目录保留 Seed+恢复容量00..18，droppedTags=恢复容量19/记录附加标签 明确显示在错误条+error toast（无“恢复完成”），提示记录已恢复但目录未完整同步、需清理后重试/收敛');
  });
}

export async function runFinalHotfixScenarios(deps) {
  console.log('\n[E2E-6] 最终独立复测 B + Finding A/B + Low：真实浏览器回归');
  await scenarioDetachRecovery(deps);
  await scenarioTotpInflight(deps);
  await scenarioTxtLateRead(deps);
  await scenarioTagsCapacity(deps);
  await scenarioCreateLostResponses(deps);
  await scenarioCreatePendingLate(deps);
  await scenarioBackupRestoreTagCapacity(deps);
  const { browser } = deps;
  assert.equal(browser.exceptions.length, 0, '最终热修场景不应产生未捕获页面 JS 异常：' + browser.exceptions.join(' | '));
}

/* ============================ 独立迭代入口（不写根 worker） ============================ */
async function runStandalone() {
  const summary = [];
  const ok = (name, extra = '') => { summary.push(name); console.log('  ✔ ' + name + (extra ? ' — ' + extra : '')); };
  const freePort = () => new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => { const port = srv.address().port; srv.close(() => resolve(port)); });
  });
  const killTree = (child) => {
    if (!child || !child.pid) return;
    if (process.platform === 'win32') { try { spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }); } catch { /* ignore */ } } else { try { child.kill('SIGKILL'); } catch { /* ignore */ } }
  };
  const startServer = async (dbFile, port) => {
    rmSync(dbFile, { force: true });
    const logFd = openSync(path.join(ARTIFACTS, 'server-' + port + '.log'), 'w');
    const child = spawn(process.execPath, ['.dev/run.mjs'], {
      cwd: ROOT,
      env: { ...process.env, WORKER_PATH: path.join(ROOT, '.dev', '.zk-e2e-worker.mjs'), DB_FILE: dbFile, PORT: String(port), ADMIN_PASSWORD: 'Adm1n!Passw0rd', ENCRYPTION_KEY: 'local-dev-encryption-key-0123456789abcdef-XYZ' },
      stdio: ['ignore', logFd, logFd], windowsHide: true,
    });
    let lastErr = '';
    const started = Date.now();
    while (Date.now() - started < 20000) {
      try { const res = await fetch('http://127.0.0.1:' + port + '/api/session'); if (res.ok) return { child, baseUrl: 'http://127.0.0.1:' + port, port }; lastErr = 'HTTP ' + res.status; } catch (err) { lastErr = err.message; }
      await sleep(150);
    }
    killTree(child);
    throw new Error('本地 Worker 未能启动：' + lastErr);
  };
  mkdirSync(ARTIFACTS, { recursive: true });
  const browserExe = findBrowser();
  if (!browserExe) throw new Error('未找到 Edge/Chrome，可设置 ZK_E2E_BROWSER');
  const build = spawnSync(process.execPath, [path.join(TESTS, 'zk-temp-build.mjs')], { cwd: ROOT, stdio: 'inherit' });
  if (build.status !== 0) throw new Error('临时 worker 构建失败');
  const browser = new CdpBrowser({ executable: browserExe, port: await freePort() });
  await browser.launch();
  try {
    await runFinalHotfixScenarios({ browser, startServer, killTree, freePort, ok });
    console.log('\n[HOTFIX PASS] ' + summary.length + ' 组最终热修断言全部通过；未捕获页面 JS 异常 ' + browser.exceptions.length + ' 个。');
  } finally {
    await browser.close();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runStandalone().catch((err) => {
    console.error('\n[HOTFIX FAIL] ' + (err && err.stack ? err.stack : String(err)));
    process.exitCode = 1;
  });
}
