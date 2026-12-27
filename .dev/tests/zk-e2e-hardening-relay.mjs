// Web 接力补齐的真实浏览器 E2E（headless Edge + 临时 Worker）：
//   - L-1：首次迁移必须校验服务器回显 bundle（篡改 keyCheck / 缺 keyCheck / 缺回显都中止，且不产生 v3 写入；正常重试可续传）
//   - M-3：同批 `Alice` / `alice@example.com` / `ALICE` 命中同一现有记录只更新一次，后行覆盖、原标签与 TOTP 语义正确
//   - M-4：多标签导入 create-first；POST 失败原记录保留标签；剥离 PUT 失败补偿删除新记录并强制回源，计数准确
//   - M-5：tagsVersion CAS；新建标签 409 自动合并重试；rename/delete 遇 409 回源、不覆盖其他端目录
//   - L-3：有 broken 记录时文本导出（下载/复制）中止；有 broken 或 tagsBroken 时 v3 加密备份拒绝生成下载
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const TESTS = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS, '..', '..');
const AVZK = createRequire(import.meta.url)(path.join(ROOT, '.dev', 'src', 'zk.js'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const USER_KEY = 'Hardening-A-User-Key-2026!';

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
  }, USER_KEY);
  assert.equal(migrated.err, '');
  assert.equal(migrated.enabled, true);
  assert.equal(migrated.zkState, 'active');
  assert.equal(migrated.unlocked, true);
  assert.equal(migrated.accounts.length, expectedCount);
  return { seeded, migrated };
}

/** 读取服务器当前标签目录密文（独立于本地 state），用于证明 CAS 冲突后没有覆盖其他端修改。 */
async function serverCatalog(browser) {
  const r = await browser.evaluate(async () => {
    const data = await apiFetch('/api/zk/records');
    const tags = data.tagsCiphertext ? AVZK.normalizeTags(await AVZK.decryptTags(state.zk.vaultKey, data.tagsCiphertext)) : [];
    return { tags, tagsVersion: data.tagsVersion, recordCount: data.records.length, full: data.full === true };
  });
  assert.equal(r.full, true, 'GET /api/zk/records 应返回完整快照');
  return r;
}

/** 模拟「另一台设备」直接改服务器标签目录并递增版本，但不通知本页（本页 state.tags/tagsVersion 保持旧值）。 */
async function otherDeviceAddTag(browser, tagName) {
  const r = await evalArgs(browser, async (name) => {
    const cur = await apiFetch('/api/zk/records');
    const curTags = cur.tagsCiphertext ? AVZK.normalizeTags(await AVZK.decryptTags(state.zk.vaultKey, cur.tagsCiphertext)) : [];
    const next = [...curTags, name];
    const cipher = await AVZK.encryptTags(state.zk.vaultKey, next);
    const res = await apiFetch('/api/zk/tags', { method: 'PUT', body: JSON.stringify({ ciphertext: cipher, version: Number.isInteger(cur.tagsVersion) ? cur.tagsVersion : 0 }) });
    return { beforeVersion: cur.tagsVersion, afterVersion: res.tagsVersion, localVersion: state.zk.tagsVersion, localTagsBefore: state.tags.slice(), serverTagsAfter: next };
  }, tagName);
  assert.equal(r.afterVersion, r.beforeVersion + 1, '模拟其他端写入应使服务器 tagsVersion +1');
  assert.equal(r.localVersion, r.beforeVersion, '本页 tagsVersion 应仍为旧值（模拟未收到通知）');
  return r;
}

/* ============================ L-1 ============================ */
async function scenarioMigrationEcho(deps) {
  const { browser, startServer, killTree, freePort, ok } = deps;
  const cases = [
    { mode: 'keyCheck', db: '.zk-e2e-hardening-l1-keycheck.sqlite', expect: /密钥包与本地生成的不一致/, retry: true },
    { mode: 'missingKeyCheck', db: '.zk-e2e-hardening-l1-missing.sqlite', expect: /密钥包无效/, retry: false },
    { mode: 'noEcho', db: '.zk-e2e-hardening-l1-noecho.sqlite', expect: /未回显密钥包/, retry: false },
  ];
  for (const c of cases) {
    const port = await freePort();
    const server = await startServer(path.join(ROOT, '.dev', c.db), port);
    try {
      await browser.setViewport(1280, 900, false);
      await pageReady(browser, server.baseUrl);
      const login = await loginAdmin(browser);
      assert.equal(login.vault, true);
      const seeded = await browser.evaluate(async () => {
        const r = await fetch('/api/accounts', {
          method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrfToken },
          body: JSON.stringify({ account: 'echo-guard', email: 'echo@example.com', password: 'EchoPass-1', tags: ['工作'] }),
        });
        const body = await r.json();
        await loadAccounts();
        return { status: r.status, count: state.accounts.length, id: body.account && body.account.id };
      });
      assert.equal(seeded.status, 201);
      assert.equal(seeded.count, 1);
      const mark = browser.requests.length;
      const started = await evalArgs(browser, async (mode, key) => {
        const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
        const real = window.fetch.bind(window);
        window.__realFetch = real;
        let tampered = false;
        window.fetch = async function (url, init) {
          const m = ((init && init.method) || 'GET').toUpperCase();
          const res = await real(url, init);
          if (!tampered && m === 'POST' && String(url).includes('/api/zk/migration/start')) {
            const data = await res.clone().json();
            if (data && data.resumed !== true && data.keyBundle) {
              tampered = true;
              window.__tamperMode = mode;
              if (mode === 'keyCheck') data.keyBundle = { ...data.keyBundle, keyCheck: AVZK.bytesToBase64Url(AVZK.randomBytes(32)) };
              else if (mode === 'missingKeyCheck') { const b = { ...data.keyBundle }; delete b.keyCheck; data.keyBundle = b; }
              else if (mode === 'noEcho') delete data.keyBundle;
              return new Response(JSON.stringify(data), { status: res.status, headers: { 'Content-Type': 'application/json' } });
            }
          }
          return res;
        };
        document.getElementById('zkMigrateBtn').click();
        const t0 = Date.now();
        while (Date.now() - t0 < 5000 && document.getElementById('zkMigrateModal').classList.contains('hidden')) await sleep(60);
        document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
        document.getElementById('zkMigrateUserKey').value = key;
        document.getElementById('zkMigrateUserKey2').value = key;
        document.getElementById('zkMigrateAck').checked = true;
        document.getElementById('zkMigrateForm').requestSubmit();
        let error = '';
        const t1 = Date.now();
        while (Date.now() - t1 < 20000) {
          await sleep(100);
          const e = document.getElementById('zkMigrateError');
          if (!e.classList.contains('hidden') && e.textContent) { error = e.textContent; break; }
          if (state.zk.state === 'active' || state.zk.unlocked) break;
        }
        await sleep(200);
        return {
          error, tampered, mode: window.__tamperMode || '', state: state.zk.state, enabled: state.zk.enabled, unlocked: state.zk.unlocked,
          vaultKeyPresent: Boolean(state.zk.vaultKey), migrating: Boolean(state.zk.migrating), bundlePresent: Boolean(state.zk.bundle),
          accounts: state.accounts.length, authenticated: state.authenticated,
        };
      }, c.mode, USER_KEY);
      assert.equal(started.tampered, true, 'L-1 探针应已拦截并篡改首次 migration/start 的 2xx 回显');
      assert.match(started.error, c.expect, 'L-1 [' + c.mode + '] 应展示明确错误：' + started.error);
      assert.match(started.error, /已停止迁移/);
      assert.notEqual(started.state, 'active', 'L-1 [' + c.mode + '] 不得进入 active');
      assert.notEqual(started.state, 'migrating', 'L-1 [' + c.mode + '] 本地不得进入 migrating 状态');
      assert.equal(started.enabled, false);
      assert.equal(started.unlocked, false, 'L-1 [' + c.mode + '] 不得解封/进入 v3 保险箱');
      assert.equal(started.vaultKeyPresent, false, 'L-1 [' + c.mode + '] 本地不得保留 VaultKey');
      assert.equal(started.migrating, false);
      assert.equal(started.authenticated, true, 'L-1 [' + c.mode + '] 失败后仍停留在已登录的 legacy 保险箱，不应被踢出');
      assert.equal(started.accounts, 1, 'L-1 [' + c.mode + '] 仍只是原 legacy 列表（1 条），未加载任何 v3 记录');
      // 拒绝后不得继续调用迁移 source/records/finalize 等后续写入接口（只允许那次被篡改的 start）。
      const after = browser.requests.slice(mark).map((r) => new URL(r.url).pathname + ' ' + r.method);
      const startCalls = after.filter((x) => x.includes('/api/zk/migration/start')).length;
      assert.ok(startCalls >= 1, '应真实发出 migration/start');
      const forbidden = after.filter((x) => /\/api\/zk\/(records|migration\/(source|finalize|chunk|commit))/.test(x));
      assert.deepEqual(forbidden, [], 'L-1 [' + c.mode + '] 中止后不得继续任何 v3 读写：' + forbidden.join(', '));
      ok('L-1 [' + c.mode + '] 首次迁移拒绝异常回显 bundle：未解封 VaultKey、未写 v3，错误提示正确');

      if (c.retry) {
        const retried = await evalArgs(browser, async (key) => {
          const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
          window.fetch = window.__realFetch;
          document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
          document.getElementById('zkMigrateUserKey').value = key;
          document.getElementById('zkMigrateUserKey2').value = key;
          document.getElementById('zkMigrateAck').checked = true;
          document.getElementById('zkMigrateForm').requestSubmit();
          const t0 = Date.now();
          while (Date.now() - t0 < 40000) {
            await sleep(100);
            if (state.zk.state === 'active' && state.zk.unlocked) break;
            const e = document.getElementById('zkMigrateError');
            if (!e.classList.contains('hidden') && e.textContent) break;
          }
          await sleep(400);
          return {
            err: document.getElementById('zkMigrateError').textContent, state: state.zk.state, enabled: state.zk.enabled, unlocked: state.zk.unlocked,
            accounts: state.accounts.map((a) => ({ account: a.account, password: a.password, tags: a.tags.slice() })),
          };
        }, USER_KEY);
        assert.equal(retried.err, '');
        assert.equal(retried.state, 'active');
        assert.equal(retried.enabled, true);
        assert.equal(retried.unlocked, true);
        assert.equal(retried.accounts.length, 1);
        assert.equal(retried.accounts[0].account, 'echo-guard');
        assert.equal(retried.accounts[0].password, 'EchoPass-1', '恢复真实回显后应按服务器原 bundle 正常续传迁移');
        ok('L-1 [keyCheck] 恢复真实回显后重试：服务器原 bundle 正常解包续传并完成迁移（1 条可解密）');
      }
    } finally {
      killTree(server.child);
    }
  }
}

/* ============================ M-3 / M-4 / M-5 ============================ */
async function scenarioImportAndCas(deps) {
  const { browser, startServer, killTree, freePort, ok } = deps;
  const port = await freePort();
  const server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-hardening-import.sqlite'), port);
  try {
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    const setup = await seedAndMigrate(browser, [
      { account: 'Alice', email: 'alice@example.com', password: 'OldPass', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA256', totp_digits: 8, totp_period: 60, tags: ['工作'] },
      { account: 'Multi', email: 'multi@example.com', password: 'MultiOld', tags: ['工作', '个人'] },
      { account: 'Solo', email: 'solo@example.com', password: 'SoloOld', tags: ['工作', '个人'] },
    ], 3);
    assert.equal(setup.migrated.tagsVersion, 1, 'finalize 后首次 GET 应返回 tagsVersion=1');
    assert.deepEqual(setup.migrated.tags.slice().sort(), ['个人', '工作'].sort());
    const initial = await browser.evaluate(() => ({
      tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion,
      accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, tags: a.tags.slice(), version: a.version })),
    }));
    const idAlice = initial.accounts.find((a) => a.account === 'Alice').id;
    const idMulti = initial.accounts.find((a) => a.account === 'Multi').id;
    const idSolo = initial.accounts.find((a) => a.account === 'Solo').id;
    const vAlice = initial.accounts.find((a) => a.account === 'Alice').version;
    const vMulti = initial.accounts.find((a) => a.account === 'Multi').version;
    const vSolo = initial.accounts.find((a) => a.account === 'Solo').version;
    assert.ok(vAlice >= 1 && vMulti >= 1 && vSolo >= 1);

    // ---------- M-3 + M-4 成功路径 ----------
    const imp = await evalArgs(browser, async (text, scope) => {
      const r = await zkRunImport(text, scope);
      return {
        r,
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, totp: a.totp_secret, alg: a.totp_algorithm, digits: a.totp_digits, period: a.totp_period, tags: a.tags.slice(), version: a.version })),
        tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion, decryptFailedCount: state.decryptFailedCount,
      };
    }, [
      'Alice----Pass1----',
      'alice@example.com----Pass2----GEZDGNBVGY3TQOJQ',
      'ALICE----Pass3',
      'Multi----MultiNew',
      'FreshOne----FreshPass----JBSWY3DPEHPK3PXP',
    ].join('\n'), '工作');
    assert.equal(imp.r.imported, 1, '仅 FreshOne 计入新增');
    assert.equal(imp.r.updated, 2, 'Alice 与 Multi 各只更新一次（别名重复不再二次命中）');
    assert.equal(imp.r.aliasDeduped, 1, 'alice@example.com 行经别名与 ALICE 行同源合批');
    assert.equal(imp.r.dedupedInBatch, 2, 'parse 同行大小写去重 1 + 别名同源 1');
    assert.equal(imp.r.failedCount, 0, '无失败：' + JSON.stringify(imp.r.errors));
    assert.equal(imp.r.detachFailures, 0);
    assert.equal(imp.r.compensated, 0);
    assert.equal(imp.r.tagsError, '');
    assert.equal(imp.accounts.length, 5, '3 原始 + Multi 拆分新记录 1 + FreshOne 1');
    assert.equal(imp.decryptFailedCount, 0);
    const alices = imp.accounts.filter((a) => a.email === 'alice@example.com');
    assert.equal(alices.length, 1, 'M-3：Alice 只能有一条记录，不得因别名重复而新增/重复更新');
    assert.equal(alices[0].id, idAlice);
    assert.equal(alices[0].account, 'ALICE', '后行 ALICE 覆盖账号名');
    assert.equal(alices[0].password, 'Pass3', '后行密码覆盖前行与旧值');
    assert.equal(alices[0].totp, 'GEZDGNBVGY3TQOJQ', '显式 TOTP 覆盖旧种子');
    assert.equal(alices[0].alg, 'SHA1');
    assert.equal(alices[0].digits, 6);
    assert.equal(alices[0].period, 30);
    assert.deepEqual(alices[0].tags, ['工作']);
    assert.equal(alices[0].version, vAlice + 1, 'Alice 只被 PUT 一次 → version 仅 +1');
    const multis = imp.accounts.filter((a) => a.email === 'multi@example.com');
    assert.equal(multis.length, 2, 'M-4：多标签账号拆分为旧记录(原标签剥离) + 新记录(仅目标标签)');
    const oldMulti = multis.find((a) => a.id === idMulti);
    const newMulti = multis.find((a) => a.id !== idMulti);
    assert.ok(oldMulti && newMulti, '应保留原记录 ID 并新增一条新 ID');
    assert.equal(oldMulti.account, 'Multi');
    assert.equal(oldMulti.password, 'MultiOld', '旧记录保留原密码（不丢数据）');
    assert.deepEqual(oldMulti.tags, ['个人'], '旧记录剥离目标标签后保留其余标签');
    assert.equal(oldMulti.version, vMulti + 1, '旧记录只被剥离 PUT 一次 → version 仅 +1');
    assert.equal(newMulti.account, 'Multi');
    assert.equal(newMulti.email, 'multi@example.com');
    assert.equal(newMulti.password, 'MultiNew', '新记录带导入后的新密码');
    assert.deepEqual(newMulti.tags, ['工作'], '新记录只归属目标标签');
    assert.equal(newMulti.version, 1);
    const freshOne = imp.accounts.find((a) => a.account === 'FreshOne');
    assert.ok(freshOne);
    assert.equal(freshOne.password, 'FreshPass');
    assert.equal(freshOne.totp, 'JBSWY3DPEHPK3PXP');
    assert.deepEqual(freshOne.tags, ['工作']);
    assert.equal(freshOne.version, 1);
    const soloAfterSuccess = imp.accounts.find((a) => a.id === idSolo);
    assert.deepEqual(soloAfterSuccess.tags, ['工作', '个人'], '未导入的第三账号不受影响');
    assert.equal(soloAfterSuccess.version, vSolo);
    ok('M-3：Alice/alice@example.com/ALICE 同源合批，只更新一次；后行覆盖密码/TOTP，原邮箱与标签保留');

    // 锁定 → 重新登录/解锁，由服务器密文回源验证真实落盘状态
    await browser.evaluate(async () => { await lockVault('relay M-3/M-4 verify reload'); });
    const l2 = await loginAdmin(browser);
    assert.equal(l2.zkUnlock, true);
    await unlockActive(browser, USER_KEY);
    const reloaded1 = await browser.evaluate(() => ({
      accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, totp: a.totp_secret, tags: a.tags.slice(), version: a.version })),
      tagsVersion: state.zk.tagsVersion, decryptFailedCount: state.decryptFailedCount,
    }));
    assert.equal(reloaded1.decryptFailedCount, 0);
    assert.equal(reloaded1.accounts.length, 5);
    assert.equal(reloaded1.tagsVersion, 1, '导入目标标签已存在，未发起 tags PUT');
    const a1 = reloaded1.accounts.find((a) => a.id === idAlice);
    assert.equal(a1.password, 'Pass3');
    assert.equal(a1.account, 'ALICE');
    assert.equal(a1.totp, 'GEZDGNBVGY3TQOJQ');
    assert.equal(reloaded1.accounts.filter((a) => a.email === 'alice@example.com').length, 1);
    const oldM = reloaded1.accounts.find((a) => a.id === idMulti);
    assert.deepEqual(oldM.tags, ['个人']);
    assert.equal(oldM.password, 'MultiOld');
    const newM = reloaded1.accounts.find((a) => a.email === 'multi@example.com' && a.id !== idMulti);
    assert.equal(newM.password, 'MultiNew');
    assert.deepEqual(newM.tags, ['工作']);
    ok('M-4 成功路径：多标签拆分 create-first 后旧记录保留原密码/其余标签、新记录仅目标标签；锁定重解锁从服务器回源一致（5 条）');

    // ---------- M-4（新语义）：POST 返回 5xx（结果不确定）→ 强制回源仍暂未见 → pending；不得开始 detach、不得删任何一方、不得谎称未写入 ----------
    const m4a = await evalArgs(browser, async (soloId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      let failOnce = true;
      window.fetch = async function (url, init) {
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (failOnce && m === 'POST' && String(url) === '/api/zk/records') {
          failOnce = false;
          return new Response(JSON.stringify({ error: '模拟创建新记录失败' }), { status: 500, headers: { 'Content-Type': 'application/json' } });
        }
        return real(url, init);
      };
      let r = null; let thrown = '';
      try { r = await zkRunImport('Solo----SoloNewPostFail', '工作'); } catch (e) { thrown = (e && e.message) || String(e); }
      window.fetch = window.__realFetch;
      await sleep(100);
      const solos = state.accounts.filter((a) => a.email === 'solo@example.com').map((a) => ({ id: a.id, password: a.password, tags: a.tags.slice(), version: a.version }));
      return { r, thrown, solos, total: state.accounts.length, failedFlagUsed: !failOnce, tagsVersion: state.zk.tagsVersion, pendingAttempts: Array.isArray(state.zk.pendingCreates) ? state.zk.pendingCreates.length : -1 };
    }, idSolo);
    assert.equal(m4a.thrown, '');
    assert.equal(m4a.failedFlagUsed, true, 'POST /api/zk/records 应被探针拦截并返回 500');
    assert.equal(m4a.r.imported, 0);
    assert.equal(m4a.r.updated, 0, 'POST 结果不确定时不得先把旧记录计为已更新');
    assert.equal(m4a.r.failedCount, 1);
    assert.equal(m4a.r.pendingCreates, 1, '500 且回源暂未见 → 必须计入 pendingCreates（结果待确认，不是确定失败）');
    assert.equal(m4a.r.recoveredCreates, 0);
    assert.equal(m4a.r.pendingDetaches, 0);
    assert.equal(m4a.r.detachFailures, 0, 'POST 失败在 detach 之前发生，不应进入补偿分支');
    assert.equal(m4a.r.compensated, 0);
    assert.equal(m4a.r.errors.length, 1);
    const m4aErr = m4a.r.errors[0];
    assert.ok(m4aErr.includes('Solo') && m4aErr.includes('创建结果待确认') && m4aErr.includes('仍可能') && m4aErr.includes('未开始剥离旧记录') && m4aErr.includes('不会自动重试'), '待确认文案必须说明结果待确认、仍可能落库、未开始剥离、不会自动重试：' + m4aErr);
    assert.ok(!m4aErr.includes('原记录与标签未被改动') && !m4aErr.includes('未导入') && !m4aErr.includes('写入失败'), '不确定结果不得谎称未导入/未写入/原记录未改动：' + m4aErr);
    assert.equal(m4a.pendingAttempts, 1, '应保留本次待确认创建尝试（固定 id+密文）供刷新核对');
    assert.equal(m4a.solos.length, 1, 'POST 结果待确认且回源未见后 Solo 仍只有一条记录');
    assert.equal(m4a.solos[0].id, idSolo);
    assert.equal(m4a.solos[0].password, 'SoloOld');
    assert.deepEqual(m4a.solos[0].tags, ['工作', '个人'], 'POST 失败不得丢目标标签/其它标签');
    assert.equal(m4a.solos[0].version, vSolo, 'POST 失败不得更新旧记录');
    assert.equal(m4a.total, 5, '回源未见时不得把未确认的创建伪造成本地记录');
    let cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 5, '服务器也不应因失败的 POST 多出记录');
    ok('M-4 POST 5xx（不确定）：回源暂未见 → pendingCreates=1/failed=1/updated=0；未进入 detach、未删任何一方；文案“创建结果待确认…仍可能落库…未开始剥离…不会自动重试”，不谎称未写入/原记录未改动');

    // ---------- M-4：新记录创建成功但剥离旧标签 PUT 返回 409 → 补偿删除新记录并回源 ----------
    const relMark = browser.requests.length;
    const m4b = await evalArgs(browser, async (soloId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const real = window.fetch.bind(window);
      window.__realFetch = real;
      let failOnce = true;
      let putAttempts = 0;
      window.fetch = async function (url, init) {
        const u = String(url);
        const m = ((init && init.method) || 'GET').toUpperCase();
        if (failOnce && m === 'PUT' && u.includes('/api/zk/records/' + encodeURIComponent(soloId))) {
          failOnce = false;
          putAttempts += 1;
          return new Response(JSON.stringify({ error: '模拟旧记录版本冲突', code: 'record_version_conflict', currentVersion: 99 }), { status: 409, headers: { 'Content-Type': 'application/json' } });
        }
        return real(url, init);
      };
      let r = null; let thrown = '';
      try { r = await zkRunImport('Solo----SoloNewDetachFail', '工作'); } catch (e) { thrown = (e && e.message) || String(e); }
      window.fetch = window.__realFetch;
      await sleep(150);
      return {
        r, thrown, failOnceUsed: !failOnce, putAttempts, total: state.accounts.length,
        solos: state.accounts.filter((a) => a.email === 'solo@example.com').map((a) => ({ id: a.id, password: a.password, tags: a.tags.slice(), version: a.version })),
        leaked: state.accounts.filter((a) => a.password === 'SoloNewDetachFail').length,
        tagsVersion: state.zk.tagsVersion, decryptFailedCount: state.decryptFailedCount,
      };
    }, idSolo);
    assert.equal(m4b.thrown, '');
    assert.equal(m4b.failOnceUsed, true);
    assert.equal(m4b.putAttempts, 1, '应恰好尝试一次旧记录剥离 PUT（被探针模拟 409）');
    assert.equal(m4b.r.imported, 0);
    assert.equal(m4b.r.updated, 0, '剥离旧记录失败不得计入成功');
    assert.equal(m4b.r.failedCount, 1);
    assert.equal(m4b.r.detachFailures, 1);
    assert.equal(m4b.r.compensated, 1, '应已补偿删除刚创建的新记录');
    assert.ok(m4b.r.errors.some((x) => x.includes('Solo') && x.includes('已补偿删除') && x.includes('未计入成功')), '应如实说明补偿删除与未计入成功：' + JSON.stringify(m4b.r.errors));
    assert.equal(m4b.total, 5, '补偿删除 + 回源后总数回到 5，无幽灵新记录留在本地');
    assert.equal(m4b.leaked, 0);
    assert.equal(m4b.solos.length, 1);
    assert.equal(m4b.solos[0].id, idSolo);
    assert.equal(m4b.solos[0].password, 'SoloOld');
    assert.deepEqual(m4b.solos[0].tags, ['工作', '个人'], '剥离失败后原记录应仍保留目标标签与其它标签');
    assert.equal(m4b.solos[0].version, vSolo);
    assert.equal(m4b.decryptFailedCount, 0);
    cat = await serverCatalog(browser);
    assert.equal(cat.recordCount, 5, '服务器上被补偿删除的新记录不应残留');
    assert.equal(cat.tagsVersion, 1);
    const delReqs = browser.requests.slice(relMark).filter((r) => r.method === 'DELETE' && new URL(r.url).pathname.startsWith('/api/zk/records/'));
    const putReqs = browser.requests.slice(relMark).filter((r) => r.method === 'PUT' && new URL(r.url).pathname.startsWith('/api/zk/records/'));
    assert.equal(delReqs.length, 1, '应恰好发出一次补偿 DELETE 新记录');
    assert.equal(putReqs.length, 0, '剥离 PUT 已被探针拦截为合成 409，不应到达服务器（真实请求 0 次）');
    ok('M-4 剥离失败：409 后补偿 DELETE 新记录成功、回源无残留；原记录密码/双标签/版本保持，failed=1 detachFailures=1 compensated=1 updated=0');
    // 再锁定重解锁，确认服务器真实状态与本地一致（无残留新记录）
    await browser.evaluate(async () => { await lockVault('relay M-4 reload'); });
    const l3 = await loginAdmin(browser);
    assert.equal(l3.zkUnlock, true);
    await unlockActive(browser, USER_KEY);
    const reloaded2 = await browser.evaluate(() => ({ accounts: state.accounts.map((a) => ({ id: a.id, email: a.email, password: a.password, tags: a.tags.slice(), version: a.version })), tagsVersion: state.zk.tagsVersion }));
    assert.equal(reloaded2.accounts.length, 5);
    assert.equal(reloaded2.accounts.filter((a) => a.email === 'solo@example.com').length, 1);
    const soloReloaded = reloaded2.accounts.find((a) => a.id === idSolo);
    assert.equal(soloReloaded.password, 'SoloOld');
    assert.deepEqual(soloReloaded.tags, ['工作', '个人']);
    assert.equal(reloaded2.tagsVersion, 1);
    ok('M-4 补偿后服务器回源：重新解锁仍为 5 条，Solo 原密码/双标签/原版本完整保留，无重复新记录');
    // 恢复状态：solo 仍在「工作」双标签，可供后续 M-5 rename 使用。

    // ---------- M-5A：新建标签遇 409 → 解密响应里的最新目录 → 并集重试成功 ----------
    const beforeCas = await browser.evaluate(() => ({ tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion }));
    assert.equal(beforeCas.tagsVersion, 1);
    const otherA = await otherDeviceAddTag(browser, '其他端标签');
    assert.equal(otherA.afterVersion, 2);
    const markA = browser.requests.length;
    const createRes = await browser.evaluate(async () => {
      const r = await zkCreateTag('本端新标签');
      return { r, tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion };
    });
    assert.equal(createRes.r.ok, true);
    assert.equal(createRes.r.tagsVersion, 3, '应带 currentVersion=2 重试成功并变为 3');
    assert.equal(createRes.tagsVersion, 3);
    assert.deepEqual(createRes.tags.slice().sort(), ['工作', '个人', '其他端标签', '本端新标签'].sort(), '合并后保留其他端标签并加入本端新标签');
    assert.deepEqual(createRes.r.tags.slice().sort(), createRes.tags.slice().sort());
    const appTagPuts = browser.requests.slice(markA).filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/tags').length;
    assert.equal(appTagPuts, 2, 'zkCreateTag 应经历 1 次 409 + 1 次带新版本的合并重试');
    let catA = await serverCatalog(browser);
    assert.equal(catA.tagsVersion, 3);
    assert.deepEqual(catA.tags.slice().sort(), ['工作', '个人', '其他端标签', '本端新标签'].sort(), '服务器目录应同时含两端标签，无静默覆盖');
    ok('M-5 新建标签 CAS：其他端先写到 v2 → 本端用旧 v1 遇 409 → 解密回包目录并集重试 v2 → 成功 v3，两端标签均在服务器目录');

    // ---------- M-5B：rename 遇 409 → 不覆盖其他端目录，回源刷新并提示冲突 ----------
    const otherB = await otherDeviceAddTag(browser, '其他端标签2');
    assert.equal(otherB.afterVersion, 4);
    assert.equal(otherB.localVersion, 3);
    const markB = browser.requests.length;
    const renameRes = await browser.evaluate(async () => {
      const r = await zkRenameTag('工作', '改名工作');
      return {
        r, tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion,
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, tags: a.tags.slice(), version: a.version })),
      };
    });
    assert.equal(renameRes.r.updated, 4, '工作 标签下原有 Alice/Multi新/Solo/FreshOne 共 4 条已逐个改名');
    assert.equal(renameRes.r.conflicts, 0);
    assert.equal(renameRes.r.failed, 0);
    assert.equal(renameRes.r.tagsConflict, true, '标签目录 PUT 应因其他端更新而 409，且不得静默覆盖');
    assert.equal(renameRes.r.persistError, null);
    assert.equal(renameRes.r.tagsVersion, 4, '冲突后回源到其他端写入的 v4');
    assert.equal(renameRes.tagsVersion, 4);
    let catB = await serverCatalog(browser);
    assert.equal(catB.tagsVersion, 4, '服务器 tagsVersion 仍为其他端的 4，未被本端覆盖成 5');
    assert.ok(catB.tags.includes('其他端标签2'), '服务器目录必须保留其他端刚加的标签');
    assert.ok(catB.tags.includes('工作'), '服务器目录仍是旧名「工作」（rename 未写入目录）');
    assert.ok(!catB.tags.includes('改名工作'), '本端 rename 不得覆盖服务器目录');
    assert.ok(renameRes.tags.includes('其他端标签2'), '回源后本地应看到其他端新标签');
    assert.ok(renameRes.tags.includes('改名工作'), '回源后账号上实际已改名的标签应可见（由账号密文推导）');
    for (const a of renameRes.accounts) {
      if (a.id === idSolo || a.tags.includes('改名工作')) assert.ok(a.tags.includes('改名工作'));
      assert.ok(!a.tags.includes('工作') || a.id === idMulti, '原工作账号已不含旧名（新 Multi 记录改名、旧 Multi 属个人）');
    }
    const tagPutsB = browser.requests.slice(markB).filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/tags').length;
    assert.equal(tagPutsB, 1, 'rename 冲突时只允许一次带旧版本的 PUT，不得盲目重试覆盖');
    ok('M-5 rename 遇 409：4 条账号已改名，但 tags PUT 仅 1 次且冲突后回源；服务器目录保留「其他端标签2」与旧名「工作」，未被覆盖');

    // ---------- M-5C：delete 遇 409 → 不覆盖其他端目录，回源刷新并提示冲突 ----------
    const otherC = await otherDeviceAddTag(browser, '其他端标签3');
    assert.equal(otherC.afterVersion, 5);
    assert.equal(otherC.localVersion, 4);
    const markC = browser.requests.length;
    const deleteRes = await browser.evaluate(async () => {
      const r = await zkDeleteTag('个人');
      return { r, tags: state.tags.slice(), tagsVersion: state.zk.tagsVersion, accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, tags: a.tags.slice(), version: a.version })) };
    });
    assert.equal(deleteRes.r.updated, 2, '个人 标签下 Multi旧 + Solo 共 2 条已移除该标签');
    assert.equal(deleteRes.r.conflicts, 0);
    assert.equal(deleteRes.r.failed, 0);
    assert.equal(deleteRes.r.tagsConflict, true);
    assert.equal(deleteRes.r.persistError, null);
    assert.equal(deleteRes.r.tagsVersion, 5);
    assert.equal(deleteRes.tagsVersion, 5);
    let catC = await serverCatalog(browser);
    assert.equal(catC.tagsVersion, 5, '服务器 tagsVersion 仍为其他端的 5');
    assert.ok(catC.tags.includes('个人'), 'delete 未写入目录：服务器目录仍保留旧标签「个人」');
    assert.ok(catC.tags.includes('其他端标签3'), '服务器目录保留其他端刚加的标签');
    assert.ok(deleteRes.tags.includes('个人'), '回源后旧目录标签仍可见（提示冲突待重试）');
    assert.ok(deleteRes.tags.includes('其他端标签3'));
    for (const a of deleteRes.accounts) assert.ok(!a.tags.includes('个人'), '账号密文中的「个人」应已全部移除');
    const tagPutsC = browser.requests.slice(markC).filter((r) => r.method === 'PUT' && new URL(r.url).pathname === '/api/zk/tags').length;
    assert.equal(tagPutsC, 1, 'delete 冲突时只允许一次带旧版本的 PUT，不得盲目重试覆盖');
    ok('M-5 delete 遇 409：2 条账号已移除标签，但 tags PUT 仅 1 次且冲突后回源；服务器目录保留「个人」与「其他端标签3」，未被覆盖');
  } finally {
    killTree(server.child);
  }
}

/* ============================ L-3 ============================ */
async function scenarioExportGuards(deps) {
  const { browser, startServer, killTree, freePort, ok } = deps;
  const port = await freePort();
  const server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-hardening-export.sqlite'), port);
  try {
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, server.baseUrl);
    await seedAndMigrate(browser, [
      { account: 'exp-work', email: 'exp-work@example.com', password: 'ExpWorkPass-1', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'] },
      { account: 'exp-personal', email: 'exp-personal@example.com', password: 'ExpPersonalPass-1', tags: ['个人'] },
    ], 2);

    // 注入一条用其他 VaultKey 加密的记录 → 当前密钥解不开 → broken
    const broken = await browser.evaluate(async () => {
      const wrongKey = await AVZK.importVaultKey(AVZK.randomBytes(32));
      const id = AVZK.randomUuid();
      const ct = await AVZK.encryptRecord(wrongKey, id, JSON.stringify({ account: 'cannot-decrypt', email: 'broken@example.com', password: 'BrokenSecret-1', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'], created_at: Date.now(), updated_at: Date.now() }));
      const res = await apiFetch('/api/zk/records', { method: 'POST', body: JSON.stringify({ id, ciphertext: ct }) });
      await loadZkAccounts();
      return { brokenId: id, status: res && res.record ? 200 : 0, brokenCount: state.decryptFailedCount, total: state.accounts.length, tagsBroken: state.zk.tagsBroken, brokenRow: state.accounts.filter((a) => a.broken).length };
    });
    assert.equal(broken.brokenCount, 1, '应识别 1 条无法解密的记录');
    assert.equal(broken.brokenRow, 1);
    assert.equal(broken.total, 3);
    assert.equal(broken.tagsBroken, false);

    // 下载/剪贴板探针 + 打开「工作」分组的文本导入导出弹窗并切到导出页
    const prep = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      window.__dl = { anchor: 0, obj: 0, copy: 0 };
      const origClick = HTMLAnchorElement.prototype.click;
      window.__origAnchorClick = origClick;
      HTMLAnchorElement.prototype.click = function () { window.__dl.anchor += 1; };
      const origCreate = URL.createObjectURL;
      window.__origCreateObjectURL = origCreate;
      URL.createObjectURL = function (blob) { window.__dl.obj += 1; return origCreate.call(URL, blob); };
      const origCopy = window.copyText;
      window.__origCopyText = origCopy;
      window.copyText = async function (...args) { window.__dl.copy += 1; return origCopy.apply(this, args); };
      const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '工作');
      if (!nav) return { nav: false };
      nav.click();
      await sleep(150);
      document.getElementById('groupTextIoBtn').click();
      await sleep(200);
      setTextIoTab('export');
      await sleep(100);
      return { nav: true, scope: state.scope, modalOpen: !document.getElementById('textIoModal').classList.contains('hidden'), dl: { ...window.__dl } };
    });
    assert.equal(prep.nav, true);
    assert.equal(prep.scope, '工作');
    assert.equal(prep.modalOpen, true);
    assert.deepEqual(prep.dl, { anchor: 0, obj: 0, copy: 0 });

    // ---- 文本导出（下载）应中止 ----
    const textDown = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('doTextExportBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 5000) {
        await sleep(60);
        const e = document.getElementById('textIoError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(200);
      const e = document.getElementById('textIoError');
      return { errShown: !e.classList.contains('hidden'), err: e.textContent, dl: { ...window.__dl }, modalOpen: !document.getElementById('textIoModal').classList.contains('hidden') };
    });
    assert.equal(textDown.errShown, true, '有 broken 记录时文本下载导出必须显式中止并显示错误');
    assert.match(textDown.err, /无法用当前 VaultKey 解密/);
    assert.match(textDown.err, /已中止导出/);
    assert.match(textDown.err, /损坏记录/);
    assert.deepEqual(textDown.dl, { anchor: 0, obj: 0, copy: 0 }, '中止时不得创建 Blob URL/触发下载/写剪贴板');
    assert.equal(textDown.modalOpen, true);
    ok('L-3 文本导出（下载）：存在 1 条 broken 记录时中止并提示，未创建 Blob URL/未触发下载');

    // ---- 文本导出（复制）应中止 ----
    const textCopy = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('doTextCopyExportBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 5000) {
        await sleep(60);
        const e = document.getElementById('textIoError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(200);
      const e = document.getElementById('textIoError');
      return { errShown: !e.classList.contains('hidden'), err: e.textContent, dl: { ...window.__dl } };
    });
    assert.equal(textCopy.errShown, true, '有 broken 记录时复制导出同样必须中止');
    assert.match(textCopy.err, /已中止导出/);
    assert.deepEqual(textCopy.dl, { anchor: 0, obj: 0, copy: 0 }, '复制导出中止时不得调用 copyText');
    await browser.evaluate(() => hideModal('textIoModal'));
    ok('L-3 文本导出（复制）：存在 broken 记录时中止并提示，未调用 copyText/未写剪贴板');

    // ---- v3 加密备份：存在 broken → 拒绝 ----
    const backupBroken = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('backupModalBtn').click();
      await sleep(200);
      document.getElementById('backupAdminPassword').value = 'Backup-Pass-123!';
      document.getElementById('backupExportForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 8000) {
        await sleep(80);
        const e = document.getElementById('backupError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(200);
      const e = document.getElementById('backupError');
      return { errShown: !e.classList.contains('hidden'), err: e.textContent, dl: { ...window.__dl }, btnText: document.getElementById('doExportBackupBtn').textContent, btnDisabled: document.getElementById('doExportBackupBtn').disabled };
    });
    assert.equal(backupBroken.errShown, true, '存在 broken 记录时 v3 备份必须拒绝并显示错误');
    assert.match(backupBroken.err, /无法解密的记录/);
    assert.match(backupBroken.err, /已中止备份/);
    assert.deepEqual(backupBroken.dl, { anchor: 0, obj: 0, copy: 0 }, '备份被拒绝时不得生成/下载任何文件');
    assert.equal(backupBroken.btnDisabled, false, '按钮应恢复可用');
    await browser.evaluate(() => hideModal('backupModal'));
    ok('L-3 v3 加密备份（broken）：拒绝生成下载并提示 1 条无法解密记录，未触发任何下载');

    // ---- 删除 broken 记录；再用错误密钥覆写 zk_tags 密文 → tagsBroken ----
    const tagsBroken = await evalArgs(browser, async (brokenId) => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const rec = state.accounts.find((a) => a.id === brokenId);
      await apiFetch('/api/zk/records/' + encodeURIComponent(brokenId) + '?version=' + encodeURIComponent(String((rec && rec.version) || 1)), { method: 'DELETE' });
      await loadZkAccounts();
      const afterDelete = { count: state.accounts.length, failed: state.decryptFailedCount, tagsBroken: state.zk.tagsBroken, tagsVersion: state.zk.tagsVersion };
      const wrongKey = await AVZK.importVaultKey(AVZK.randomBytes(32));
      const badCipher = await AVZK.encryptTags(wrongKey, ['工作', '个人', '被篡改']);
      const res = await apiFetch('/api/zk/tags', { method: 'PUT', body: JSON.stringify({ ciphertext: badCipher, version: state.zk.tagsVersion }) });
      await sleep(50);
      await loadZkAccounts();
      await sleep(150);
      return { afterDelete, putVersion: res.tagsVersion, count: state.accounts.length, failed: state.decryptFailedCount, tagsBroken: state.zk.tagsBroken, tagsVersion: state.zk.tagsVersion, tags: state.tags.slice() };
    }, broken.brokenId);
    assert.deepEqual(tagsBroken.afterDelete, { count: 2, failed: 0, tagsBroken: false, tagsVersion: 1 });
    assert.equal(tagsBroken.putVersion, 2);
    assert.equal(tagsBroken.count, 2);
    assert.equal(tagsBroken.failed, 0);
    assert.equal(tagsBroken.tagsBroken, true, '错误密钥的 tags 密文必须被标为 tagsBroken');
    assert.equal(tagsBroken.tagsVersion, 2);

    // ---- v3 加密备份：仅 tagsBroken（无 broken 记录）→ 拒绝 ----
    const backupTags = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const before = { ...window.__dl };
      document.getElementById('backupModalBtn').click();
      await sleep(200);
      document.getElementById('backupAdminPassword').value = 'Backup-Pass-123!';
      document.getElementById('backupExportForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 8000) {
        await sleep(80);
        const e = document.getElementById('backupError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(200);
      const e = document.getElementById('backupError');
      return { errShown: !e.classList.contains('hidden'), err: e.textContent, before, dl: { ...window.__dl }, btnDisabled: document.getElementById('doExportBackupBtn').disabled };
    });
    assert.equal(backupTags.errShown, true, 'tagsBroken 时 v3 备份必须拒绝并显示错误');
    assert.match(backupTags.err, /标签目录密文无法用当前 VaultKey 解密/);
    assert.match(backupTags.err, /已中止备份/);
    assert.deepEqual(backupTags.dl, backupTags.before, 'tagsBroken 拒绝备份时不得生成/下载任何文件');
    assert.equal(backupTags.before.anchor, 0);
    assert.equal(backupTags.dl.obj, 0);
    assert.equal(backupTags.btnDisabled, false);
    await browser.evaluate(() => hideModal('backupModal'));
    ok('L-3 v3 加密备份（tagsBroken）：无 broken 账号但标签密文解不开时拒绝生成下载并明确提示，未触发任何下载');
  } finally {
    killTree(server.child);
  }
}

export async function runRelayScenarios(deps) {
  await scenarioMigrationEcho(deps);
  await scenarioImportAndCas(deps);
  await scenarioExportGuards(deps);
}
