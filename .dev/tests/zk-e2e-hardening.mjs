// 独立审计 B（Web Low+ / High）回归场景：延迟响应锁后回填、配对码迟到、v3 迟到写回、M-3/M-4/M-5/L-3/L-2。
// 由 zk-e2e.mjs 在场景 1~4 之后调用；使用真实 headless Edge + 本地 run.mjs。
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const TESTS = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS, '..', '..');
const AVZK = createRequire(import.meta.url)(path.join(ROOT, '.dev', 'src', 'zk.js'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ADMIN = 'Adm1n!Passw0rd';
const USER_KEY_A = 'Hardening-A-User-Key-2026!';
const USER_KEY_B = 'Hardening-B-User-Key-2026!';
const MASK = '••••••••••';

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

function evalArgs(browser, fn, ...args) {
  const expr = '(' + fn.toString() + ')(' + args.map((a) => JSON.stringify(a)).join(',') + ')';
  return browser.evaluate(expr);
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

/** 登录后默认落在「账号总览」，列表行只在具体 scope 渲染：切到「全部账号」并等到 .row 出现。 */
async function showAllAccounts(browser, expectedRows) {
  const r = await browser.evaluate(async (expected) => {
    const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
    const t0 = Date.now();
    let nav = null;
    while (Date.now() - t0 < 8000 && !(nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '__ALL__'))) await sleep(50);
    if (!nav) return { clicked: false, scope: state.scope, rows: 0 };
    nav.click();
    const t1 = Date.now();
    while (Date.now() - t1 < 8000 && document.querySelectorAll('#accountsContainer .row').length !== expected) await sleep(50);
    return { clicked: true, scope: state.scope, rows: document.querySelectorAll('#accountsContainer .row').length };
  }, expectedRows);
  assert.equal(r.clicked, true, '应能找到「全部账号」导航项');
  assert.equal(r.scope, '__ALL__');
  assert.equal(r.rows, expectedRows, '切到「全部账号」后应渲染出 ' + expectedRows + ' 条账号行');
  return r;
}

/** 在全新 DB 上种 legacy 账号并通过真实迁移弹窗切到 active；返回迁移后的状态。 */
async function seedAndMigrate(browser, baseUrl, accounts, userKey, expectedCount) {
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
    return { statuses: out.map((x) => x.status), accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, version: a.version })) };
  }, accounts);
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
  }, userKey);
  assert.equal(migrated.err, '');
  assert.equal(migrated.enabled, true);
  assert.equal(migrated.zkState, 'active');
  assert.equal(migrated.unlocked, true);
  assert.equal(migrated.accounts.length, expectedCount);
  return { seeded, migrated };
}

/* ======================= 场景 H：legacy 迟到 reveal / reveal-all + 配对码迟到 + W1/W4/M-8 清空 ======================= */
async function scenarioLegacyLate(deps) {
  const { browser, startServer, killTree, freePort, ok, browserLog } = deps;
  const port = await freePort();
  const server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-hardening-legacy.sqlite'), port);
  try {
    const base = server.baseUrl;
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, base);
    const l1 = await loginAdmin(browser);
    assert.equal(l1.vault, true);
    const seeded = await browser.evaluate(async () => {
      const headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrfToken };
      const r = await fetch('/api/accounts', {
        method: 'POST', headers,
        body: JSON.stringify({ account: 'legacy-late', email: 'legacy-late@example.com', password: 'LegacySecret-Late-1', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'] }),
      });
      const body = await r.json();
      await loadAccounts();
      return { status: r.status, id: body.account && body.account.id, count: state.accounts.length };
    });
    assert.equal(seeded.status, 201);
    assert.equal(seeded.count, 1);
    const id = seeded.id;
    await showAllAccounts(browser, 1);

    // ---- Probe A：单条 reveal 响应延迟到「锁定 → 重新登录 → 才释放」 ----
    const aStart = await evalArgs(browser, async (accountId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.__realFetch || window.fetch.bind(window);
      window.__realFetch = real;
      const gate = { hit: false, held: false, release: null, pattern: '/api/accounts/' + accountId + '/reveal' };
      window.__gate = gate;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (u.includes(gate.pattern) && m === 'POST') {
          const res = await real(url, init);
          gate.hit = true; gate.held = true;
          await new Promise((resolve) => { gate.release = resolve; });
          gate.held = false;
          return res;
        }
        return real(url, init);
      };
      const row = () => [...document.querySelectorAll('#accountsContainer .row')].find((r) => r.querySelector('.row-name') && r.querySelector('.row-name').textContent === 'legacy-late');
      row().querySelector('[data-action="toggle"][data-field="password"]').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 5000 && !gate.hit) await sleep(20);
      return { hit: gate.hit, held: gate.held, cache: state.secretCache.size, revealed: state.revealed.size, epoch: state.sessionEpoch };
    }, id);
    assert.equal(aStart.hit, true, '单条 reveal 请求应已被真实发送并由 gate 扣住响应');
    assert.equal(aStart.held, true);
    assert.equal(aStart.cache, 0, '响应未释放前不应有明文缓存');
    assert.equal(aStart.revealed, 0);

    const aLocked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe lock single reveal');
      await sleep(250);
      return { authenticated: state.authenticated, accounts: state.accounts.length, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, epoch: state.sessionEpoch, gateHeld: window.__gate && window.__gate.held };
    });
    assert.equal(aLocked.authenticated, false);
    assert.equal(aLocked.cache, 0);
    assert.equal(aLocked.revealed, 0);
    assert.equal(aLocked.gateHeld, true);
    assert.ok(aLocked.epoch > aStart.epoch, '锁定必须递增独立 sessionEpoch');

    // 重新登录（旧响应仍被 gate 扣住），确认新会话初始没有显示状态
    const l2 = await loginAdmin(browser);
    assert.equal(l2.vault, true);
    await browser.waitFor(() => state.authenticated && state.accounts.length === 1 && !document.getElementById('vaultView').classList.contains('hidden'));
    await showAllAccounts(browser, 1);
    const aAfterRelogin = await browser.evaluate(() => ({ cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, epoch: state.sessionEpoch, gateHeld: window.__gate && window.__gate.held }));
    assert.equal(aAfterRelogin.cache, 0);
    assert.equal(aAfterRelogin.revealed, 0);
    assert.equal(aAfterRelogin.all, false);
    assert.equal(aAfterRelogin.gateHeld, true, '旧 reveal 应在重新登录之后才被释放');

    const aReleased = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const g = window.__gate;
      window.fetch = window.__realFetch;
      if (g && g.release) g.release();
      await sleep(600);
      const row = [...document.querySelectorAll('#accountsContainer .row')].find((r) => r.querySelector('.row-name') && r.querySelector('.row-name').textContent === 'legacy-late');
      const val = row ? row.querySelector('.cell-val.mono') : null;
      return {
        cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed,
        valText: val ? val.textContent : null, valMasked: val ? val.classList.contains('masked') : null,
        bodyHasSecret: document.body.innerText.includes('LegacySecret-Late-1'),
        accounts: state.accounts.length, epoch: state.sessionEpoch,
      };
    });
    assert.equal(aReleased.cache, 0, '迟到 reveal 2xx 不得回填 secretCache');
    assert.equal(aReleased.revealed, 0, '迟到 reveal 2xx 不得把字段标为已显示');
    assert.equal(aReleased.all, false);
    assert.equal(aReleased.valText, MASK, '重新登录后密码必须仍为掩码，不得自动显示');
    assert.equal(aReleased.valMasked, true);
    assert.equal(aReleased.bodyHasSecret, false, '页面文本不得出现旧 reveal 的明文');
    assert.equal(aReleased.accounts, 1);
    assert.equal(aReleased.epoch, aLocked.epoch, '新会话 epoch 不应被旧响应改变');
    ok('H-1/W2 迟到单条 reveal：锁定→重新登录后才释放旧 2xx，secretCache/revealed/显示均未被回填');

    // ---- Probe B：reveal-all 响应延迟到锁定 → 重新登录 → 释放 ----
    const bStart = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.__realFetch || window.fetch.bind(window);
      window.__realFetch = real;
      const gate = { hit: false, held: false, release: null, pattern: '/api/accounts/reveal-all' };
      window.__gate = gate;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (u.includes(gate.pattern) && m === 'POST') {
          const res = await real(url, init);
          gate.hit = true; gate.held = true;
          await new Promise((resolve) => { gate.release = resolve; });
          gate.held = false;
          return res;
        }
        return real(url, init);
      };
      document.getElementById('toggleAllSecretsBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 5000 && !gate.hit) await sleep(20);
      return { hit: gate.hit, held: gate.held, epoch: state.sessionEpoch, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed };
    });
    assert.equal(bStart.hit, true);
    assert.equal(bStart.held, true);
    assert.equal(bStart.all, false);
    const bLocked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe lock reveal-all');
      await sleep(250);
      return { authenticated: state.authenticated, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, epoch: state.sessionEpoch, gateHeld: window.__gate && window.__gate.held };
    });
    assert.equal(bLocked.gateHeld, true);
    assert.equal(bLocked.epoch, bStart.epoch + 1);
    const l3 = await loginAdmin(browser);
    assert.equal(l3.vault, true);
    await browser.waitFor(() => state.authenticated && state.accounts.length === 1 && !document.getElementById('vaultView').classList.contains('hidden'));
    await showAllAccounts(browser, 1);
    const bBeforeRelease = await browser.evaluate(() => ({ cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, gateHeld: window.__gate && window.__gate.held }));
    assert.equal(bBeforeRelease.all, false);
    assert.equal(bBeforeRelease.gateHeld, true);
    const bReleased = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const g = window.__gate;
      window.fetch = window.__realFetch;
      if (g && g.release) g.release();
      await sleep(650);
      const row = [...document.querySelectorAll('#accountsContainer .row')].find((r) => r.querySelector('.row-name') && r.querySelector('.row-name').textContent === 'legacy-late');
      const val = row ? row.querySelector('.cell-val.mono') : null;
      const btn = document.getElementById('toggleAllSecretsBtn');
      return {
        cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed,
        valText: val ? val.textContent : null, valMasked: val ? val.classList.contains('masked') : null,
        bodyHasSecret: document.body.innerText.includes('LegacySecret-Late-1'),
        btnText: btn.textContent, btnDisabled: btn.disabled,
      };
    });
    assert.equal(bReleased.cache, 0, '迟到 reveal-all 2xx 不得回填 secretCache');
    assert.equal(bReleased.revealed, 0);
    assert.equal(bReleased.all, false, '迟到 reveal-all 2xx 不得把 allRevealed 置真');
    assert.equal(bReleased.valText, MASK);
    assert.equal(bReleased.valMasked, true);
    assert.equal(bReleased.bodyHasSecret, false);
    assert.equal(bReleased.btnText, '全部显示明文');
    assert.equal(bReleased.btnDisabled, false);
    ok('H-1/W2 迟到 reveal-all：锁定→重新登录后才释放，allRevealed/secretCache/revealed 与按钮状态均未被污染');

    // ---- Probe C：配对码 create 响应迟到（锁后不得渲染/计时）+ W1/W4/M-8 wipe 字段清理 ----
    const cStart = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.__realFetch || window.fetch.bind(window);
      window.__realFetch = real;
      const gate = { hit: false, held: false, release: null, pattern: '/api/mobile/pair/create' };
      window.__gate = gate;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (u.includes(gate.pattern) && m === 'POST') {
          const res = await real(url, init);
          gate.hit = true; gate.held = true;
          await new Promise((resolve) => { gate.release = resolve; });
          gate.held = false;
          return res;
        }
        return real(url, init);
      };
      // 给 wipe 设置敏感 DOM 哨兵（含 W1/M-8 要求清空的所有字段与文件）
      const setFile = (inputId, name) => {
        const dt = new DataTransfer();
        dt.items.add(new File(['sensitive-leak-content'], name, { type: 'text/plain' }));
        document.getElementById(inputId).files = dt.files;
      };
      document.getElementById('fieldAccount').value = 'LeakAccount';
      document.getElementById('fieldEmail').value = 'leak@example.com';
      document.getElementById('fieldPassword').value = 'LeakPassword!';
      document.getElementById('fieldTotpSecret').value = 'JBSWY3DPEHPK3PXP';
      document.getElementById('fieldCustomTags').value = 'LeakTag';
      document.getElementById('deleteConfirmText').textContent = 'Leak delete target';
      document.getElementById('seedPreviewCode').textContent = '654321';
      document.getElementById('batchImportText').value = 'LeakImportText';
      document.getElementById('zkMigrateUserKey').value = 'LeakUserKey';
      setFile('batchImportFile', 'leak.txt');
      setFile('backupFileInput', 'leak.json');
      document.getElementById('settingsModalBtn').click();
      await sleep(250);
      document.getElementById('pairPhoneBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 5000 && !gate.hit) await sleep(20);
      return {
        hit: gate.hit, held: gate.held, pairSeq: state.pairPhoneSeq, epoch: state.sessionEpoch,
        files: [document.getElementById('batchImportFile').files.length, document.getElementById('backupFileInput').files.length],
        loadingVisible: !document.getElementById('pairPhoneLoading').classList.contains('hidden'),
      };
    });
    assert.equal(cStart.hit, true, 'pair/create 请求应已返回并被 gate 扣住');
    assert.equal(cStart.held, true);
    assert.deepEqual(cStart.files, [1, 1]);
    const cLocked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe lock pair phone');
      await sleep(300);
      const v = (id) => document.getElementById(id).value;
      return {
        authenticated: state.authenticated, accounts: state.accounts.length, tags: state.tags.length, vaultKey: state.zk.vaultKey, unlocked: state.zk.unlocked,
        epoch: state.sessionEpoch, pairSeq: state.pairPhoneSeq, pairTimer: Boolean(state.pairPhoneTimer), pairExpires: state.pairPhoneExpiresAt,
        qrSrc: document.getElementById('pairPhoneQr').getAttribute('src'), contentHidden: document.getElementById('pairPhoneContent').classList.contains('hidden'),
        loadingHidden: document.getElementById('pairPhoneLoading').classList.contains('hidden'), modalHidden: document.getElementById('pairPhoneModal').classList.contains('hidden'),
        pairErr: document.getElementById('pairPhoneError').textContent, gateHeld: window.__gate && window.__gate.held,
        fields: [v('fieldAccount'), v('fieldEmail'), v('fieldPassword'), v('fieldTotpSecret'), v('fieldCustomTags'), document.getElementById('deleteConfirmText').textContent, document.getElementById('seedPreviewCode').textContent, v('batchImportText'), v('zkMigrateUserKey'), v('backupAdminPassword'), v('textExportPwd')],
        files: [document.getElementById('batchImportFile').files.length, document.getElementById('backupFileInput').files.length],
        rows: document.querySelectorAll('#accountsContainer .row').length, navChildren: document.getElementById('sideNav').children.length,
      };
    });
    assert.equal(cLocked.authenticated, false);
    assert.equal(cLocked.accounts, 0);
    assert.equal(cLocked.tags, 0);
    assert.equal(cLocked.vaultKey, null);
    assert.equal(cLocked.unlocked, false);
    assert.equal(cLocked.epoch, cStart.epoch + 1);
    assert.ok(cLocked.pairSeq > cStart.pairSeq, '锁定/wipe 必须递增 pairPhoneSeq 使在途响应失效');
    assert.equal(cLocked.pairTimer, false);
    assert.equal(cLocked.pairExpires, 0);
    assert.equal(cLocked.qrSrc, null, 'wipe 必须移除 #pairPhoneQr.src');
    assert.equal(cLocked.contentHidden, true);
    assert.equal(cLocked.loadingHidden, true);
    assert.equal(cLocked.modalHidden, true);
    assert.equal(cLocked.pairErr, '');
    assert.equal(cLocked.gateHeld, true);
    assert.deepEqual(cLocked.fields, ['', '', '', '', '', '', '', '', '', '', ''], 'wipe 必须清空账号/种子/删除目标/预览码/导入文本/迁移输入等明文表单');
    assert.deepEqual(cLocked.files, [0, 0], 'wipe 必须清空 batchImportFile 与 backupFileInput 的 files');
    assert.equal(cLocked.rows, 0);
    assert.equal(cLocked.navChildren, 0);

    // 释放迟到的配对码响应：不得渲染 QR、不得启动计时、不得写错误/明文
    const cReleased = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const g = window.__gate;
      window.fetch = window.__realFetch;
      if (g && g.release) g.release();
      await sleep(700);
      return {
        authenticated: state.authenticated, qrSrc: document.getElementById('pairPhoneQr').getAttribute('src'),
        contentHidden: document.getElementById('pairPhoneContent').classList.contains('hidden'),
        loadingHidden: document.getElementById('pairPhoneLoading').classList.contains('hidden'),
        modalHidden: document.getElementById('pairPhoneModal').classList.contains('hidden'),
        pairTimer: Boolean(state.pairPhoneTimer), pairExpires: state.pairPhoneExpiresAt, pairSeq: state.pairPhoneSeq,
        pairErr: document.getElementById('pairPhoneError').textContent,
      };
    });
    assert.equal(cReleased.authenticated, false);
    assert.equal(cReleased.qrSrc, null, '锁后迟到配对码响应不得把二维码写进 img.src');
    assert.equal(cReleased.contentHidden, true, '锁后迟到配对码响应不得显示配对码区域');
    assert.equal(cReleased.loadingHidden, true);
    assert.equal(cReleased.modalHidden, true);
    assert.equal(cReleased.pairTimer, false, '锁后迟到配对码响应不得启动倒计时定时器');
    assert.equal(cReleased.pairExpires, 0);
    assert.equal(cReleased.pairSeq, cLocked.pairSeq);
    assert.equal(cReleased.pairErr, '');
    ok('W4/M-8 配对码迟到响应：锁后不渲染 QR/不启动计时；wipe 清空配对码、全部明文表单、文件输入与关键 DOM');

    // 再次登录，验证配对码倒计时使用 serverOffsetMs 校准时间（W4）
    const l4 = await loginAdmin(browser);
    assert.equal(l4.vault, true);
    await browser.waitFor(() => state.authenticated && state.accounts.length === 1);
    const countdown = await browser.evaluate(() => {
      const orig = state.serverOffsetMs;
      state.serverOffsetMs = 60000;
      state.pairPhoneExpiresAt = Date.now() + state.serverOffsetMs + 5000;
      updatePairPhoneCountdown();
      const label = document.getElementById('pairPhoneCountdown').textContent;
      state.pairPhoneExpiresAt = 0;
      state.serverOffsetMs = orig;
      return label;
    });
    assert.match(countdown, /二维码 5 秒后失效/, '倒计时应使用 Date.now()+serverOffsetMs 与服务器 expires_at 比较');
    ok('W4 配对码倒计时：使用本机时间 + serverOffsetMs 校准（偏移 60s 时剩余 5s 显示正确）');
  } finally {
    killTree(server.child);
  }
}

/* ======================= 场景 V：v3 迟到本地写回（M-7）+ L-2 ======================= */
async function scenarioV3Late(deps) {
  const { browser, startServer, killTree, freePort, ok } = deps;
  const port = await freePort();
  const server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-hardening-late.sqlite'), port);
  try {
    const base = server.baseUrl;
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, base);
    const setup = await seedAndMigrate(browser, base, [
      { account: 'lateA', email: 'latea@example.com', password: 'LatePassA', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'] },
      { account: 'lateB', email: 'lateb@example.com', password: 'LatePassB', tags: ['工作'] },
    ], USER_KEY_A, 2);
    assert.equal(setup.migrated.tagsVersion, 1, 'finalize 后首次 GET 应返回 tagsVersion=1');
    const before = await browser.evaluate(() => ({
      sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch, tagsVersion: state.zk.tagsVersion,
      accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, version: a.version, tags: a.tags.slice() })),
      tags: state.tags.slice(),
    }));
    assert.ok(before.accounts.every((a) => a.tags.includes('工作')));

    // ---- M-7 Probe 1：标签重命名中，账号 PUT 的 2xx 响应迟到 → 锁定 → 释放 ----
    const renameStart = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.__realFetch || window.fetch.bind(window);
      window.__realFetch = real;
      const gate = { hit: false, held: false, release: null };
      window.__gate = gate;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (u.includes('/api/zk/records/') && m === 'PUT') {
          const res = await real(url, init);
          gate.hit = true; gate.held = true;
          await new Promise((resolve) => { gate.release = resolve; });
          gate.held = false;
          return res;
        }
        return real(url, init);
      };
      window.__op = zkRenameTag('工作', '改名后').then((r) => ({ ok: true, r })).catch((e) => ({ ok: false, code: e && e.code, message: e && e.message }));
      const t0 = Date.now();
      while (Date.now() - t0 < 8000 && !gate.hit) await sleep(20);
      return { hit: gate.hit, held: gate.held, epoch: state.sessionEpoch, zkEpoch: state.zk.epoch };
    });
    assert.equal(renameStart.hit, true, '标签重命名的首个账号 PUT 应已成功并被 gate 扣住响应');
    assert.equal(renameStart.held, true);
    const renameLocked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe lock late rename');
      await sleep(280);
      return {
        authenticated: state.authenticated, accounts: state.accounts.length, tags: state.tags.length, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed,
        rows: document.querySelectorAll('#accountsContainer .row').length, navChildren: document.getElementById('sideNav').children.length,
        vaultKey: state.zk.vaultKey, unlocked: state.zk.unlocked, sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch,
        gateHeld: window.__gate && window.__gate.held,
      };
    });
    assert.equal(renameLocked.authenticated, false);
    assert.equal(renameLocked.accounts, 0);
    assert.equal(renameLocked.tags, 0);
    assert.equal(renameLocked.cache, 0);
    assert.equal(renameLocked.revealed, 0);
    assert.equal(renameLocked.all, false);
    assert.equal(renameLocked.rows, 0);
    assert.equal(renameLocked.navChildren, 0);
    assert.equal(renameLocked.vaultKey, null);
    assert.equal(renameLocked.unlocked, false);
    assert.ok(renameLocked.sessionEpoch > renameStart.epoch);
    assert.ok(renameLocked.zkEpoch > renameStart.zkEpoch);
    assert.equal(renameLocked.gateHeld, true);
    const reqAtLock = browser.requests.length;
    const renameAfter = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const g = window.__gate;
      window.fetch = window.__realFetch;
      if (g && g.release) g.release();
      const opResult = await window.__op;
      await sleep(500);
      return {
        opResult, accounts: state.accounts.length, tags: state.tags.length, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed,
        rows: document.querySelectorAll('#accountsContainer .row').length, authenticated: state.authenticated,
      };
    });
    assert.equal(renameAfter.opResult.ok, false);
    assert.equal(renameAfter.opResult.code, 'STALE_CONTEXT', '锁后迟到 2xx 必须以 STALE_CONTEXT 中止，不写本地');
    assert.equal(renameAfter.accounts, 0, '锁后不得由 zkReplaceLocalAccount 回填账号');
    assert.equal(renameAfter.tags, 0);
    assert.equal(renameAfter.cache, 0);
    assert.equal(renameAfter.revealed, 0);
    assert.equal(renameAfter.all, false);
    assert.equal(renameAfter.rows, 0);
    assert.equal(renameAfter.authenticated, false);
    const tagsPutsAfterLock = browser.requests.slice(reqAtLock).filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/tags').length;
    assert.equal(tagsPutsAfterLock, 0, '账号更新迟到后不得继续发 /api/zk/tags PUT');
    ok('M-7 标签重命名迟到 2xx：锁定后中止，zkReplaceLocalAccount 未写回任何明文/标签状态，也未继续写标签目录');

    // 回源重建：重新登录 + 用户密钥解锁；本地状态只能来自服务器 GET
    const l2 = await loginAdmin(browser);
    assert.equal(l2.zkUnlock, true);
    await unlockActive(browser, USER_KEY_A);
    const afterReload1 = await browser.evaluate(() => ({
      accounts: state.accounts.map((a) => ({ account: a.account, tags: a.tags.slice(), version: a.version })),
      tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion, unlocked: state.zk.unlocked,
    }));
    const flatTags = afterReload1.accounts.flatMap((a) => a.tags);
    assert.equal(afterReload1.accounts.length, 2);
    assert.ok(flatTags.includes('改名后') && flatTags.includes('工作'), '回源后应看到服务器上已应用的部分重命名（一账号改名后，一账号仍工作）');
    assert.equal(afterReload1.tagsVersion, 1, '标签目录 PUT 未发，回源 tagsVersion 仍应为 1');
    assert.ok(afterReload1.tags.includes('改名后') && afterReload1.tags.includes('工作'));
    ok('M-7 回源重建：重新登录/解锁后仅以 GET /api/zk/records 的服务器密文重建，迟到本地写回零残留');

    // ---- M-7 Probe 2：zkPersistTags 的 PUT 2xx 迟到 → 锁定 → 释放 ----
    const tagStart = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.__realFetch || window.fetch.bind(window);
      window.__realFetch = real;
      const gate = { hit: false, held: false, release: null };
      window.__gate = gate;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (u === '/api/zk/tags' && m === 'PUT') {
          const res = await real(url, init);
          gate.hit = true; gate.held = true;
          await new Promise((resolve) => { gate.release = resolve; });
          gate.held = false;
          return res;
        }
        return real(url, init);
      };
      window.__op = zkCreateTag('挂牌迟到').then((r) => ({ ok: true, tags: r.tags })).catch((e) => ({ ok: false, code: e && e.code, message: e && e.message }));
      const t0 = Date.now();
      while (Date.now() - t0 < 8000 && !gate.hit) await sleep(20);
      return { hit: gate.hit, held: gate.held, tagsVersionBefore: 1 };
    });
    assert.equal(tagStart.hit, true, '新建标签 PUT /api/zk/tags 应已成功并被 gate 扣住响应');
    assert.equal(tagStart.held, true);
    const tagLocked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe lock late tags');
      await sleep(280);
      return { authenticated: state.authenticated, accounts: state.accounts.length, tags: state.tags.length, tagsVersion: state.zk.tagsVersion, cache: state.secretCache.size, revealed: state.revealed.size, gateHeld: window.__gate && window.__gate.held };
    });
    assert.equal(tagLocked.authenticated, false);
    assert.equal(tagLocked.accounts, 0);
    assert.equal(tagLocked.tags, 0);
    assert.equal(tagLocked.cache, 0);
    assert.equal(tagLocked.revealed, 0);
    assert.equal(tagLocked.gateHeld, true);
    const tagAfter = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const g = window.__gate;
      window.fetch = window.__realFetch;
      if (g && g.release) g.release();
      const opResult = await window.__op;
      await sleep(500);
      return { opResult, accounts: state.accounts.length, tags: state.tags.length, tagsVersion: state.zk.tagsVersion, cache: state.secretCache.size, revealed: state.revealed.size, authenticated: state.authenticated };
    });
    assert.equal(tagAfter.opResult.ok, false);
    assert.equal(tagAfter.opResult.code, 'STALE_CONTEXT');
    assert.equal(tagAfter.accounts, 0);
    assert.equal(tagAfter.tags, 0, '迟到 tags PUT 2xx 不得把标签写回 state.tags');
    assert.equal(tagAfter.tagsVersion, 0);
    assert.equal(tagAfter.cache, 0);
    assert.equal(tagAfter.revealed, 0);
    assert.equal(tagAfter.authenticated, false);
    const l3 = await loginAdmin(browser);
    assert.equal(l3.zkUnlock, true);
    await unlockActive(browser, USER_KEY_A);
    const afterReload2 = await browser.evaluate(() => ({ tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion, accounts: state.accounts.length }));
    assert.equal(afterReload2.tagsVersion, 2);
    assert.deepEqual(afterReload2.tags.slice().sort(), ['工作', '改名后', '挂牌迟到'].sort(), '服务器已应用新标签；回源后才能看到');
    assert.equal(afterReload2.accounts, 2);
    ok('M-7 zkPersistTags 迟到 2xx：锁定后不写 state.tags/tagsVersion；重新解锁后仅由 GET 回源看到服务器已生效的目录（tagsVersion=2）');

    // ---- M-7 Probe 3：zkRunImport → zkCreateAccountRecord 的 POST 2xx 迟到 → 锁定 → 释放 ----
    const importStart = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.__realFetch || window.fetch.bind(window);
      window.__realFetch = real;
      const gate = { hit: false, held: false, release: null };
      window.__gate = gate;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (u === '/api/zk/records' && m === 'POST') {
          const res = await real(url, init);
          gate.hit = true; gate.held = true;
          await new Promise((resolve) => { gate.release = resolve; });
          gate.held = false;
          return res;
        }
        return real(url, init);
      };
      window.__op = zkRunImport('迟到新人----LateNewPass', '__UNTAGGED__').then((r) => ({ ok: true, r })).catch((e) => ({ ok: false, code: e && e.code, message: e && e.message }));
      const t0 = Date.now();
      while (Date.now() - t0 < 8000 && !gate.hit) await sleep(20);
      return { hit: gate.hit, held: gate.held, accounts: state.accounts.length };
    });
    assert.equal(importStart.hit, true, '导入新记录的 POST /api/zk/records 应已成功并被 gate 扣住响应');
    assert.equal(importStart.held, true);
    const importLocked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe lock late import create');
      await sleep(280);
      return { authenticated: state.authenticated, accounts: state.accounts.length, tags: state.tags.length, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, gateHeld: window.__gate && window.__gate.held };
    });
    assert.equal(importLocked.authenticated, false);
    assert.equal(importLocked.accounts, 0);
    assert.equal(importLocked.tags, 0);
    assert.equal(importLocked.gateHeld, true);
    const importAfter = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const g = window.__gate;
      window.fetch = window.__realFetch;
      if (g && g.release) g.release();
      const opResult = await window.__op;
      await sleep(500);
      return { opResult, accounts: state.accounts.length, tags: state.tags.length, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, authenticated: state.authenticated };
    });
    assert.equal(importAfter.opResult.ok, false);
    assert.equal(importAfter.opResult.code, 'STALE_CONTEXT');
    assert.equal(importAfter.accounts, 0, '迟到创建 POST 2xx 不得由 zkAddLocalAccount 写回');
    assert.equal(importAfter.tags, 0);
    assert.equal(importAfter.cache, 0);
    assert.equal(importAfter.revealed, 0);
    assert.equal(importAfter.all, false);
    assert.equal(importAfter.authenticated, false);

    const l4 = await loginAdmin(browser);
    assert.equal(l4.zkUnlock, true);
    await unlockActive(browser, USER_KEY_A);
    await browser.waitFor(() => state.zk.unlocked && state.accounts.length === 3);
    const afterReload3 = await browser.evaluate(() => {
      const n = state.accounts.find((a) => a.account === '迟到新人');
      return { accounts: state.accounts.length, tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion, newcomer: n ? { password: n.password, tags: n.tags.slice(), version: n.version } : null };
    });
    assert.equal(afterReload3.accounts, 3);
    assert.ok(afterReload3.newcomer, '服务器已应用创建，重新解锁后回源应能看到新记录');
    assert.equal(afterReload3.newcomer.password, 'LateNewPass');
    assert.deepEqual(afterReload3.tags.slice().sort(), ['工作', '改名后', '挂牌迟到'].sort());
    assert.equal(afterReload3.tagsVersion, 2);
    ok('M-7 zkRunImport/zkAddLocalAccount 迟到 2xx：锁定后不写 state.accounts；重新解锁后仅由 GET 回源看到已创建记录');

    // ---- M-7 Probe 4：备份恢复 zkRestoreBackupRecords → zkCreateAccountRecord 的 POST 2xx 迟到 → 锁定 → 释放 ----
    const restoreStart = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const envelope = await AVZK.createEncryptedBackup('Restore-Late-Pass-123!', {
        records: [{
          account: '恢复迟到', email: 'restore-late@example.com', password: 'RestoreLatePass', totp_secret: '',
          totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'],
          created_at: Date.now(), updated_at: Date.now(),
        }],
        tags: ['工作'],
      });
      const payload = await AVZK.decryptEncryptedBackup('Restore-Late-Pass-123!', envelope);
      const normalized = AVZK.normalizeBackupPayload(payload, Date.now());
      const real = window.__realFetch || window.fetch.bind(window);
      window.__realFetch = real;
      const gate = { hit: false, held: false, release: null };
      window.__gate = gate;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (u === '/api/zk/records' && m === 'POST') {
          const res = await real(url, init);
          gate.hit = true; gate.held = true;
          await new Promise((resolve) => { gate.release = resolve; });
          gate.held = false;
          return res;
        }
        return real(url, init);
      };
      window.__op = zkRestoreBackupRecords(normalized, 'merge-new').then((r) => ({ ok: true, r })).catch((e) => ({ ok: false, code: e && e.code, message: e && e.message }));
      const t0 = Date.now();
      while (Date.now() - t0 < 12000 && !gate.hit) await sleep(20);
      return { hit: gate.hit, held: gate.held, accounts: state.accounts.length, tagsVersion: state.zk.tagsVersion };
    });
    assert.equal(restoreStart.hit, true, '恢复备份新记录的 POST /api/zk/records 应已成功并被 gate 扣住响应');
    assert.equal(restoreStart.held, true);
    assert.equal(restoreStart.accounts, 3);
    const restoreLocked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      await lockVault('probe lock late restore create');
      await sleep(280);
      return { authenticated: state.authenticated, accounts: state.accounts.length, tags: state.tags.length, tagsVersion: state.zk.tagsVersion, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, gateHeld: window.__gate && window.__gate.held };
    });
    assert.equal(restoreLocked.authenticated, false);
    assert.equal(restoreLocked.accounts, 0);
    assert.equal(restoreLocked.tags, 0);
    assert.equal(restoreLocked.tagsVersion, 0);
    assert.equal(restoreLocked.cache, 0);
    assert.equal(restoreLocked.revealed, 0);
    assert.equal(restoreLocked.all, false);
    assert.equal(restoreLocked.gateHeld, true);
    const restoreAfter = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const g = window.__gate;
      window.fetch = window.__realFetch;
      if (g && g.release) g.release();
      const opResult = await window.__op;
      await sleep(500);
      return { opResult, accounts: state.accounts.length, tags: state.tags.length, tagsVersion: state.zk.tagsVersion, cache: state.secretCache.size, revealed: state.revealed.size, all: state.allRevealed, authenticated: state.authenticated };
    });
    assert.equal(restoreAfter.opResult.ok, false);
    assert.equal(restoreAfter.opResult.code, 'STALE_CONTEXT', '备份恢复迟到 2xx 必须被上下文守卫中止');
    assert.equal(restoreAfter.accounts, 0, '迟到恢复 2xx 不得由 zkAddLocalAccount 写回 state.accounts');
    assert.equal(restoreAfter.tags, 0);
    assert.equal(restoreAfter.tagsVersion, 0);
    assert.equal(restoreAfter.cache, 0);
    assert.equal(restoreAfter.revealed, 0);
    assert.equal(restoreAfter.all, false);
    assert.equal(restoreAfter.authenticated, false);
    const l5 = await loginAdmin(browser);
    assert.equal(l5.zkUnlock, true);
    await unlockActive(browser, USER_KEY_A);
    await browser.waitFor(() => state.zk.unlocked && state.accounts.length === 4);
    const afterReload4 = await browser.evaluate(() => {
      const n = state.accounts.find((a) => a.account === '恢复迟到');
      return { accounts: state.accounts.length, tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion, restored: n ? { password: n.password, tags: n.tags.slice(), email: n.email, version: n.version } : null };
    });
    assert.equal(afterReload4.accounts, 4);
    assert.ok(afterReload4.restored, '服务器已应用恢复创建，重新解锁回源后才看到恢复记录');
    assert.equal(afterReload4.restored.password, 'RestoreLatePass');
    assert.equal(afterReload4.restored.email, 'restore-late@example.com');
    assert.deepEqual(afterReload4.restored.tags, ['工作']);
    assert.equal(afterReload4.restored.version, 1);
    assert.equal(afterReload4.tagsVersion, 2, '迟到回包未继续写标签目录，回源 tagsVersion 仍为 2');
    ok('M-7 备份恢复 zkRestoreBackupRecords 迟到 2xx：锁定后不写 state.accounts/tags/tagsVersion；重新解锁后仅由 GET 回源看到恢复记录');

    // ---- L-2：zkApplySnapshot 必须清空 totpMap；旧种子/新种子切换后不得残留旧码 ----
    const totpStep1 = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '__ALL__');
      nav.click();
      const t0 = Date.now();
      let raw = '';
      while (Date.now() - t0 < 6000) {
        await sleep(100);
        const el = document.querySelector('[data-totp-id] .otp-code');
        if (el && /^\d{6}$/.test(el.dataset.rawCode || '')) { raw = el.dataset.rawCode; break; }
      }
      return { raw, keys: Object.keys(state.totpMap) };
    });
    assert.match(totpStep1.raw, /^\d{6}$/);
    assert.ok(totpStep1.keys.length >= 1);
    const totpStep2 = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const acc = state.accounts.find((a) => a.account === 'lateA');
      const next = { ...acc, totp_secret: 'GEZDGNBVGY3TQOJQ', updated_at: Date.now() };
      const ct = await AVZK.encryptRecord(state.zk.vaultKey, acc.id, AVZK.serializeStoredAccount(next));
      await apiFetch('/api/zk/records/' + encodeURIComponent(acc.id), { method: 'PUT', body: JSON.stringify({ ciphertext: ct, version: acc.version || 1 }) });
      await loadZkAccounts();
      const keysImmediately = Object.keys(state.totpMap);
      await sleep(1200);
      const el = document.querySelector('[data-totp-id] .otp-code');
      return { keysImmediately, raw: el ? el.dataset.rawCode : '', nowMs: Date.now() + state.serverOffsetMs, totpMapKeysAfter: Object.keys(state.totpMap), accTotp: state.accounts.find((a) => a.id === acc.id).totp_secret };
    });
    assert.deepEqual(totpStep2.keysImmediately, [], 'zkApplySnapshot 必须同步清空 totpMap（旧码/旧种子立即作废）');
    assert.equal(totpStep2.accTotp, 'GEZDGNBVGY3TQOJQ');
    assert.match(totpStep2.raw, /^\d{6}$/);
    assert.ok(totpMatches('GEZDGNBVGY3TQOJQ', 'SHA1', 6, 30, totpStep2.raw, totpStep2.nowMs), '刷新后的验证码必须来自新种子');
    assert.ok(totpStep2.totpMapKeysAfter.length >= 1);
    ok('L-2 zkApplySnapshot：刷新瞬间 totpMap 清空，新种子重新生成验证码且与独立 TOTP 实现一致');

    // ---- L-2：updateSeedPreview 请求序号/epoch：旧输入的迟到预览码不得覆盖新输入/关闭后的清空 ----
    const preview = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('addAccountBtn').click();
      await sleep(100);
      const orig = window.computeClientTotp;
      let calls = 0;
      window.computeClientTotp = async function (parsed) {
        calls += 1;
        const code = await orig(parsed);
        if (calls === 1) await sleep(450);
        return code;
      };
      const input = document.getElementById('fieldTotpSecret');
      input.value = 'JBSWY3DPEHPK3PXP'; // 第一次（慢）→ 旧种子
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await sleep(40);
      input.value = 'GEZDGNBVGY3TQOJQ'; // 第二次（快）→ 新种子
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await sleep(180);
      const codeB = document.getElementById('seedPreviewCode').textContent;
      const labelB = document.getElementById('seedPreviewLabel').textContent;
      await sleep(500);
      const codeAfterOld = document.getElementById('seedPreviewCode').textContent;
      const labelAfterOld = document.getElementById('seedPreviewLabel').textContent;
      // 第二次：关闭弹窗后迟到结果不得把预览码写回隐藏 DOM
      calls = 0;
      window.computeClientTotp = async function (parsed) {
        const code = await orig(parsed);
        await sleep(350);
        return code;
      };
      input.value = 'JBSWY3DPEHPK3PXP';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await sleep(40);
      document.getElementById('cancelModalBtn').click();
      await sleep(500);
      const codeAfterClose = document.getElementById('seedPreviewCode').textContent;
      window.computeClientTotp = orig;
      return { calls: calls, codeB, labelB, codeAfterOld, labelAfterOld, codeAfterClose, modalHidden: document.getElementById('accountModal').classList.contains('hidden') };
    });
    assert.ok(preview.codeAfterOld !== '', '第二次输入的预览码应已生成');
    assert.equal(preview.codeAfterOld, preview.codeB, '旧输入的迟到预览码不得覆盖新输入（请求序号生效）');
    assert.equal(preview.labelAfterOld, preview.labelB);
    assert.equal(preview.codeAfterClose, '', '弹窗关闭后迟到计算不得把预览码写回 DOM');
    assert.equal(preview.modalHidden, true);
    ok('L-2 updateSeedPreview：旧请求迟到不覆盖新输入；关闭弹窗后迟到结果不写回 #seedPreviewCode');
  } finally {
    killTree(server.child);
  }
}

export async function runHardeningScenarios(deps) {
  await scenarioLegacyLate(deps);
  await scenarioV3Late(deps);
  // relay / final-hotfix 是一次性加固回归脚本，发布基线不带；开发根存在时仍完整执行，
  // 不存在时只跳过这两组可选场景，持久的 hardening 核心场景保持自洽可运行。
  const optional = [
    ['zk-e2e-hardening-relay.mjs', 'runRelayScenarios'],
    ['zk-e2e-final-hotfix.mjs', 'runFinalHotfixScenarios'],
  ];
  for (const [fileName, exportName] of optional) {
    const file = path.join(TESTS, fileName);
    if (!existsSync(file)) {
      console.log('  [skip] 可选一次性回归脚本不在当前发布包中：' + fileName + '（' + exportName + '）');
      continue;
    }
    const mod = await import(pathToFileURL(file).href);
    if (typeof mod[exportName] !== 'function') throw new Error(fileName + ' 缺少导出 ' + exportName);
    await mod[exportName](deps);
  }
}
