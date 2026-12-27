// Web v3 端到端动态测试（真实 Edge headless + 本地 run.mjs Worker/D1 模拟）。
// 覆盖：两行品牌排版（桌面/移动）、legacy 登录、Web 迁移、v3 解锁/错误提示、列表/搜索/标签/TOTP/查看复制、
//      增删改与 409 乐观锁冲突、文本导入导出、v3 备份导出/错误口令/跳过/merge-new、锁屏/切后台/pagehide 清空、
//      v3 扫码登录（Node 端模拟 Android ECDH 封装 + keyCheck）、断点续传（已转换行不重复加密）、迁移版本冲突重试。
// 用法：node .dev/tests/zk-e2e.mjs [--main-only]
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { existsSync, mkdirSync, readFileSync, rmSync, openSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CdpBrowser, findBrowser, sleep } from './cdp.mjs';
import { simulateAndroidApproval, simulateLegacyAndroidApproval } from './zk-android-sim.mjs';
import { runHardeningScenarios } from './zk-e2e-hardening.mjs';

const TESTS = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS, '..', '..');
const ARTIFACTS = path.join(TESTS, 'artifacts');
const AVZK = createRequire(import.meta.url)(path.join(ROOT, '.dev', 'src', 'zk.js'));

const ADMIN_PASSWORD = 'Adm1n!Passw0rd';
const ENCRYPTION_KEY = 'local-dev-encryption-key-0123456789abcdef-XYZ';
const USER_KEY = '用户密钥-Test-Strong-2026!';
const BACKUP_PASS = 'Backup-Pass-123!';
const WORKER = path.join(ROOT, '.dev', '.zk-e2e-worker.mjs');
let activeWorker = WORKER;

const summary = [];
function ok(name, extra = '') {
  summary.push(name);
  console.log('  ✔ ' + name + (extra ? ' — ' + extra : ''));
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

function killTree(child) {
  if (!child || !child.pid) return;
  if (process.platform === 'win32') {
    try { spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }); } catch { /* ignore */ }
  } else {
    try { child.kill('SIGKILL'); } catch { /* ignore */ }
  }
}

async function startServer(dbFile, port) {
  rmSync(dbFile, { force: true });
  const logFd = openSync(path.join(ARTIFACTS, 'server-' + port + '.log'), 'w');
  const child = spawn(process.execPath, ['.dev/run.mjs'], {
    cwd: ROOT,
    env: {
      ...process.env,
      WORKER_PATH: activeWorker,
      DB_FILE: dbFile,
      PORT: String(port),
      ADMIN_PASSWORD,
      ENCRYPTION_KEY,
    },
    stdio: ['ignore', logFd, logFd],
    windowsHide: true,
  });
  let lastErr = '';
  const started = Date.now();
  while (Date.now() - started < 20000) {
    try {
      const res = await fetch('http://127.0.0.1:' + port + '/api/session');
      if (res.ok) return { child, baseUrl: 'http://127.0.0.1:' + port, port };
      lastErr = 'HTTP ' + res.status;
    } catch (err) {
      lastErr = err.message;
    }
    await sleep(150);
  }
  killTree(child);
  throw new Error('本地 Worker 未能启动：' + lastErr + '；日志见 ' + path.join(ARTIFACTS, 'server-' + port + '.log'));
}

function pathOf(requestUrl) {
  try {
    const u = new URL(requestUrl);
    return u.pathname + u.search;
  } catch {
    return requestUrl;
  }
}

function isLegacyBusiness(req) {
  const p = pathOf(req.url);
  return /^\/api\/(accounts|totp|backup|tags)(\/|\?|$)/.test(p);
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

async function main() {
  mkdirSync(ARTIFACTS, { recursive: true });
  const browserExe = findBrowser();
  if (!browserExe) throw new Error('未找到 Edge/Chrome，可设置 ZK_E2E_BROWSER');
  const useRootWorker = process.argv.includes('--root-worker') || process.env.ZK_E2E_ROOT_WORKER === '1';
  if (useRootWorker) {
    // 直接测试已集成好前端模板的根 worker（lead 运行 build --write 后的产物）
    activeWorker = path.join(ROOT, 'backend', 'worker.js');
    console.log('[E2E] 使用根 worker：' + activeWorker);
  } else {
    const tempBuildScript = path.join(TESTS, 'zk-temp-build.mjs');
    if (existsSync(tempBuildScript)) {
      // 按当前源码生成临时 worker 副本（不写 backend/worker.js）
      const build = spawnSync(process.execPath, [tempBuildScript], { cwd: ROOT, stdio: 'inherit' });
      if (build.status !== 0) throw new Error('临时 worker 构建失败');
      activeWorker = WORKER;
    } else {
      // 发布基线不含一次性临时构建脚本：退回到根 worker（应已由 build --write 与当前源码同步）。
      activeWorker = path.join(ROOT, 'backend', 'worker.js');
      console.log('[E2E] 未找到可选的 zk-temp-build.mjs（发布基线默认不含），改用根 worker：' + activeWorker);
    }
  }

  const cdpPort = await freePort();
  const browser = new CdpBrowser({ executable: browserExe, port: cdpPort });
  await browser.launch();
  let server = null;
  try {
    /* ======================= 场景 1：完整 Web v3 流程 ======================= */
    console.log('\n[E2E-1] 品牌排版 / legacy 登录 / 迁移 / v3 全功能 / 清空 / v3 扫码');
    const port1 = await freePort();
    server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-main.sqlite'), port1);
    const base = server.baseUrl;

    await browser.setViewport(1280, 900, false);
    await pageReady(browser, base);

    // ---- 品牌：登录页两行、严格左对齐、不折三行 ----
    const brandLogin = await browser.evaluate(() => {
      const cn = document.querySelector('#loginView .brand-cn');
      const en = document.querySelector('#loginView .brand-en');
      const r1 = cn.getBoundingClientRect();
      const r2 = en.getBoundingClientRect();
      const cs = getComputedStyle(cn.parentElement);
      return {
        cn: cn.textContent, en: en.textContent, left1: r1.left, left2: r2.left, top1: r1.top, top2: r2.top, bottom1: r1.bottom,
        cnH: r1.height, enH: r2.height, width1: r1.width, width2: r2.width, direction: cs.flexDirection, ws: cs.whiteSpace,
        bodyText: document.body.innerText, title: document.title,
      };
    });
    assert.equal(brandLogin.cn, '账号保险箱');
    assert.equal(brandLogin.en, 'AccountVault');
    assert.ok(Math.abs(brandLogin.left1 - brandLogin.left2) <= 1, '登录页主/副标题左边缘应对齐');
    assert.ok(brandLogin.top2 >= brandLogin.bottom1 - 1 && brandLogin.top2 > brandLogin.top1, '副标题应在主标题下方第二行');
    assert.ok(brandLogin.cnH < 32 && brandLogin.enH < 26, '两行均不得折成多行');
    assert.equal(brandLogin.direction, 'column');
    assert.ok(!brandLogin.bodyText.includes('（AccountVault）') && !brandLogin.bodyText.includes('(AccountVault)'), '页面不得出现带括号品牌');
    assert.ok(!brandLogin.title.includes('（AccountVault）'), 'title 不得含全角括号品牌');
    await browser.screenshot(path.join(ARTIFACTS, 'zk-login-desktop.png'));
    ok('登录页品牌：两行严格左对齐、无全角括号', 'desktop 1280×900');

    await browser.setViewport(390, 844, true);
    await sleep(300);
    const brandMobile = await browser.evaluate(() => {
      const cn = document.querySelector('#loginView .brand-cn');
      const en = document.querySelector('#loginView .brand-en');
      const r1 = cn.getBoundingClientRect();
      const r2 = en.getBoundingClientRect();
      return {
        left1: r1.left, left2: r2.left, top1: r1.top, top2: r2.top, bottom1: r1.bottom, cnH: r1.height, enH: r2.height,
        right1: r1.right, right2: r2.right, vw: window.innerWidth, scrollW: document.documentElement.scrollWidth,
      };
    });
    assert.ok(Math.abs(brandMobile.left1 - brandMobile.left2) <= 1, '移动窄屏两行左边缘应对齐');
    assert.ok(brandMobile.top2 >= brandMobile.bottom1 - 1, '移动窄屏副标题在第二行');
    assert.ok(brandMobile.cnH < 32 && brandMobile.enH < 26, '移动窄屏不得折成三行');
    assert.ok(brandMobile.right1 <= brandMobile.vw && brandMobile.right2 <= brandMobile.vw, '移动窄屏品牌不得溢出视口');
    await browser.screenshot(path.join(ARTIFACTS, 'zk-login-mobile.png'));
    ok('移动窄屏登录页品牌两行不折行、不溢出', '390×844');
    await browser.setViewport(1280, 900, false);
    await sleep(250);

    // ---- legacy 登录 + 迁移入口 ----
    const firstLogin = await loginAdmin(browser);
    assert.equal(firstLogin.vault, true, 'legacy 登录后应直接进入 v2 保险箱');
    const entry = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const btn = document.getElementById('zkMigrateBtn');
      const vis = !btn.classList.contains('hidden');
      const label = btn.textContent;
      document.getElementById('settingsModalBtn').click();
      await sleep(350);
      const block = document.getElementById('zkSettingsBlock');
      const out = {
        vis, label, blockHidden: block.classList.contains('hidden'),
        desc: document.getElementById('zkSettingsDesc').textContent,
        sbtn: document.getElementById('zkSettingsMigrateBtn').textContent,
      };
      document.getElementById('closeSettingsBtn').click();
      await sleep(120);
      return out;
    });
    assert.equal(entry.vis, true, 'legacy 时迁移入口应显示');
    assert.match(entry.label, /零知识/);
    assert.equal(entry.blockHidden, false, '安全设置里应显示迁移入口');
    assert.match(entry.desc, /服务器只保存密文/);
    assert.match(entry.sbtn, /零知识加密/);
    ok('legacy 登录沿用 v2，并在侧栏与安全设置显示迁移入口');

    // ---- 种下 v2 旧数据（legacy 业务接口，仅迁移前允许） ----
    const seeded = await browser.evaluate(async () => {
      const headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrfToken };
      const mk = (body) => fetch('/api/accounts', { method: 'POST', headers, body: JSON.stringify(body) }).then(async (r) => ({ status: r.status, body: await r.json() }));
      const a = await mk({ account: 'alice', email: 'alice@example.com', password: 'OldPass1', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'] });
      const b = await mk({ account: 'bob', email: 'bob@example.com', password: 'OldPass2', tags: ['个人'] });
      await loadAccounts();
      return { statuses: [a.status, b.status], accounts: state.accounts.map((x) => ({ account: x.account, password: x.password, totp: x.totp_secret, tags: x.tags })), tags: state.tags };
    });
    assert.deepEqual(seeded.statuses, [201, 201]);
    assert.equal(seeded.accounts.length, 2);
    assert.deepEqual(seeded.tags.sort(), ['个人', '工作']);

    // ---- 迁移 UI 校验与执行 ----
    const migrationMark = browser.requests.length;
    const migrateOpen = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkMigrateBtn').click();
      await sleep(550);
      const warn = document.querySelector('#zkMigrateModal .zk-warn').textContent.replace(/\s+/g, ' ').trim();
      return {
        open: !document.getElementById('zkMigrateModal').classList.contains('hidden'),
        title: document.getElementById('zkMigrateTitle').textContent,
        warn, ackChecked: document.getElementById('zkMigrateAck').checked,
        user2Hidden: document.getElementById('zkMigrateUserKey2Block').classList.contains('hidden'),
        submit: document.getElementById('zkMigrateSubmitBtn').textContent,
      };
    });
    assert.equal(migrateOpen.open, true);
    assert.equal(migrateOpen.title, '启用零知识加密');
    assert.ok(migrateOpen.warn.includes('用户密钥永不上传，丢失无法找回，请先备份'), '必须显示强制警告原文');
    assert.equal(migrateOpen.ackChecked, false);
    assert.equal(migrateOpen.user2Hidden, false, '新迁移需要两次输入用户密钥');
    await browser.screenshot(path.join(ARTIFACTS, 'zk-migrate-desktop.png'));

    const migrateNeg = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const err = () => document.getElementById('zkMigrateError').textContent;
      const form = document.getElementById('zkMigrateForm');
      form.requestSubmit();
      await sleep(80);
      const emptyErr = err();
      document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
      document.getElementById('zkMigrateUserKey').value = 'User-Key-A';
      document.getElementById('zkMigrateUserKey2').value = 'User-Key-B';
      document.getElementById('zkMigrateAck').checked = true;
      form.requestSubmit();
      await sleep(100);
      return { emptyErr, mismatchErr: err(), state: state.zk.state };
    });
    assert.match(migrateNeg.emptyErr, /请输入管理员密码/);
    assert.match(migrateNeg.mismatchErr, /两次输入的用户密钥不一致/);
    assert.equal(migrateNeg.state, 'legacy');
    ok('迁移弹窗强制警告、两次确认与前端校验生效');

    const migrated = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
      document.getElementById('zkMigrateUserKey').value = '用户密钥-Test-Strong-2026!';
      document.getElementById('zkMigrateUserKey2').value = '用户密钥-Test-Strong-2026!';
      document.getElementById('zkMigrateAck').checked = true;
      document.getElementById('zkMigrateForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 40000) {
        await sleep(100);
        if (state.zk.state === 'active' && state.zk.unlocked && state.accounts.length === 2) break;
        const e = document.getElementById('zkMigrateError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(350);
      return {
        ms: Date.now() - t0,
        err: document.getElementById('zkMigrateError').textContent,
        enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked,
        accounts: state.accounts.map((a) => ({ account: a.account, email: a.email, password: a.password, totp: a.totp_secret, tags: a.tags, version: a.version })),
        tags: state.tags,
        modalHidden: document.getElementById('zkMigrateModal').classList.contains('hidden'),
        migrateBtnHidden: document.getElementById('zkMigrateBtn').classList.contains('hidden'),
        bannerHidden: document.getElementById('zkMigratingBanner').classList.contains('hidden'),
        bundleKeys: state.zk.bundle ? Object.keys(state.zk.bundle) : null,
        keyCheck: state.zk.bundle ? state.zk.bundle.keyCheck : null,
        snapshot: sessionStorage.getItem('vault_snapshot_v1'),
      };
    });
    const afterMigrationMark = browser.requests.length;
    assert.equal(migrated.err, '');
    assert.equal(migrated.enabled, true);
    assert.equal(migrated.zkState, 'active');
    assert.equal(migrated.unlocked, true);
    assert.equal(migrated.accounts.length, 2);
    const migAlice = migrated.accounts.find((a) => a.account === 'alice');
    const migBob = migrated.accounts.find((a) => a.account === 'bob');
    assert.equal(migAlice.password, 'OldPass1');
    assert.equal(migAlice.totp, 'JBSWY3DPEHPK3PXP');
    assert.equal(migAlice.email, 'alice@example.com');
    assert.deepEqual(migAlice.tags, ['工作']);
    assert.equal(migBob.password, 'OldPass2');
    assert.deepEqual(migBob.tags, ['个人']);
    assert.deepEqual(migrated.tags.slice().sort(), ['个人', '工作']);
    assert.equal(migrated.modalHidden, true);
    assert.equal(migrated.migrateBtnHidden, true, 'active 后侧栏迁移按钮必须隐藏');
    assert.equal(migrated.bannerHidden, true);
    assert.deepEqual(migrated.bundleKeys, ['version', 'kdf', 'keyWrap', 'verifier', 'keyCheck']);
    assert.equal(typeof migrated.keyCheck, 'string');
    assert.equal(AVZK.base64UrlToBytes(migrated.keyCheck).length, 32);
    assert.equal(migrated.snapshot, null, 'v3 模式不得保留 legacy sessionStorage 快照');

    const postMigration = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const status = await apiFetch('/api/zk/status');
      const snap = await apiFetch('/api/zk/records');
      // active 后再打开安全设置，迁移入口必须仍然不渲染
      document.getElementById('settingsModalBtn').click();
      await sleep(300);
      const settingsHidden = document.getElementById('zkSettingsBlock').classList.contains('hidden');
      document.getElementById('closeSettingsBtn').click();
      return {
        statusEnabled: status.zk_enabled, statusState: status.zk_state,
        bundleHasKeyCheck: Boolean(status.keyBundle && status.keyBundle.keyCheck),
        recordCount: snap.records.length,
        allV3: snap.records.every((r) => typeof r.ciphertext === 'string' && r.ciphertext.startsWith('v3.')),
        rawHasPlaintext: JSON.stringify(snap).includes('OldPass1') || JSON.stringify(snap).includes('JBSWY3DPEHPK3PXP'),
        tagsCipher: typeof snap.tagsCiphertext === 'string' && snap.tagsCiphertext.startsWith('v3.'),
        settingsHidden,
        storageText: JSON.stringify(localStorage) + JSON.stringify(sessionStorage),
      };
    });
    assert.equal(postMigration.statusEnabled, true);
    assert.equal(postMigration.statusState, 'active');
    assert.equal(postMigration.bundleHasKeyCheck, true);
    assert.equal(postMigration.recordCount, 2);
    assert.equal(postMigration.allV3, true);
    assert.equal(postMigration.rawHasPlaintext, false);
    assert.equal(postMigration.tagsCipher, true);
    assert.equal(postMigration.settingsHidden, true, 'active 后安全设置迁移入口必须隐藏');
    assert.ok(!postMigration.storageText.includes('OldPass1') && !postMigration.storageText.includes('JBSWY3DPEHPK3PXP'), 'localStorage/sessionStorage 不得出现账号明文');
    ok('Web 迁移成功：2 条 v2 → v3（含 keyCheck），迁移入口在 active 后永久隐藏，无明文落存储', migrated.ms + 'ms');
    const migrationReqPaths = browser.requests.slice(migrationMark, afterMigrationMark).map((r) => r.method + ' ' + pathOf(r.url));
    assert.ok(migrationReqPaths.some((p) => p.includes('/api/zk/migration/chunk')), '迁移应调用 chunk');
    assert.ok(migrationReqPaths.some((p) => p.includes('/api/zk/migration/finalize')), '迁移应调用 finalize');
    assert.equal(browser.requests.slice(migrationMark, afterMigrationMark).filter(isLegacyBusiness).length, 0, '迁移阶段不得调用旧业务接口');

    // ===== v3 active 之后的全部业务：记录请求起点，最终断言没有任何旧业务接口 =====
    const activeMark = browser.requests.length;

    // ---- TOTP 本地计算 ----
    const totp = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '__ALL__');
      nav.click();
      const t0 = Date.now();
      let raw = '';
      let nowMs = 0;
      while (Date.now() - t0 < 6000) {
        await sleep(100);
        const el = document.querySelector('[data-totp-id] .otp-code');
        if (el && /^\d{6}$/.test(el.dataset.rawCode || '')) { raw = el.dataset.rawCode; nowMs = Date.now() + state.serverOffsetMs; break; }
      }
      return { raw, nowMs, boxes: document.querySelectorAll('[data-totp-id]').length, totpMapKeys: Object.keys(state.totpMap) };
    });
    assert.equal(totp.boxes, 1);
    assert.match(totp.raw, /^\d{6}$/);
    const candidates = [-1, 0, 1].map((d) => totpAt('JBSWY3DPEHPK3PXP', 'SHA1', 6, 30, totp.nowMs + d * 30000));
    assert.ok(candidates.includes(totp.raw), '本地 TOTP 应与独立 Node 实现一致');
    ok('本地 TOTP：/api/totp 不再调用，验证码与独立实现一致', totp.raw);

    // ---- 查看/复制（stub clipboard） ----
    const reveal = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      window.__copied = [];
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async (t) => { window.__copied.push(t); }, readText: async () => window.__copied[window.__copied.length - 1] || '' },
      });
      const findRow = () => [...document.querySelectorAll('#accountsContainer .row')].find((r) => r.querySelector('.row-name') && r.querySelector('.row-name').textContent === 'alice');
      findRow().querySelector('[data-action="toggle"][data-field="password"]').click();
      let t0 = Date.now();
      while (Date.now() - t0 < 3000) {
        await sleep(80);
        const row = findRow();
        const val = row && row.querySelector('.cell-val.mono');
        if (val && val.textContent === 'OldPass1' && !val.classList.contains('masked')) break;
      }
      const row = findRow();
      const shown = Boolean(row && row.textContent.includes('OldPass1') && !row.querySelector('.cell-val.mono').classList.contains('masked'));
      findRow().querySelector('[data-action="copy"][data-field="password"]').click();
      t0 = Date.now();
      while (Date.now() - t0 < 3000 && !window.__copied.includes('OldPass1')) await sleep(80);
      const copied = window.__copied.slice();
      findRow().querySelector('[data-action="toggle"][data-field="password"]').click();
      await sleep(150);
      const hiddenAgain = !findRow().textContent.includes('OldPass1');
      return { shown, copied, hiddenAgain };
    });
    assert.equal(reveal.shown, true, 'v3 查看密码应在本地解密内存中直接显示');
    assert.ok(reveal.copied.includes('OldPass1'), '复制密码应写入剪贴板');
    assert.equal(reveal.hiddenAgain, true);
    ok('v3 查看/复制密码：直接来自内存明文，不调用 reveal 接口');

    // ---- 新增账号（含 otpauth URI 与新标签） ----
    const created = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('addAccountBtn').click();
      await sleep(100);
      document.getElementById('fieldAccount').value = 'carol';
      document.getElementById('fieldEmail').value = 'carol@example.com';
      document.getElementById('fieldPassword').value = 'CarolPass#3';
      document.getElementById('fieldTotpSecret').value = 'otpauth://totp/Demo:carol?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60';
      document.getElementById('fieldCustomTags').value = '新标签，测试';
      document.getElementById('accountForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 8000) {
        await sleep(80);
        if (document.getElementById('accountModal').classList.contains('hidden')) break;
        if (!document.getElementById('modalError').classList.contains('hidden')) break;
      }
      await sleep(200);
      const c = state.accounts.find((a) => a.account === 'carol');
      return {
        count: state.accounts.length, tags: state.tags, modalHidden: document.getElementById('accountModal').classList.contains('hidden'),
        err: document.getElementById('modalError').textContent,
        carol: c ? { email: c.email, password: c.password, totp: c.totp_secret, algorithm: c.totp_algorithm, digits: c.totp_digits, period: c.totp_period, tags: c.tags, version: c.version } : null,
      };
    });
    assert.equal(created.err, '');
    assert.equal(created.modalHidden, true);
    assert.equal(created.count, 3);
    assert.deepEqual(created.carol, { email: 'carol@example.com', password: 'CarolPass#3', totp: 'GEZDGNBVGY3TQOJQ', algorithm: 'SHA256', digits: 8, period: 60, tags: ['新标签', '测试'], version: 1 });
    assert.deepEqual(created.tags.slice().sort(), ['个人', '工作', '新标签', '测试'].sort());
    ok('v3 新增账号：otpauth 解析、8 位/SHA256/60s、新标签订阅加密写回');

    // ---- 编辑账号（留空保留原密码/种子） ----
    const edited = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const before = state.accounts.find((a) => a.account === 'alice');
      const findRow = () => [...document.querySelectorAll('#accountsContainer .row')].find((r) => r.querySelector('.row-name') && r.querySelector('.row-name').textContent === 'alice');
      findRow().querySelector('[data-action="edit"]').click();
      await sleep(120);
      document.getElementById('fieldAccount').value = 'alice-renamed';
      document.getElementById('fieldPassword').value = '';
      document.getElementById('accountForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 8000) {
        await sleep(80);
        if (document.getElementById('accountModal').classList.contains('hidden')) break;
        if (!document.getElementById('modalError').classList.contains('hidden')) break;
      }
      await sleep(250);
      const after = state.accounts.find((a) => a.id === before.id);
      return { before: { version: before.version }, after: { account: after.account, email: after.email, password: after.password, totp: after.totp_secret, tags: after.tags, version: after.version }, tags: state.tags, modalHidden: document.getElementById('accountModal').classList.contains('hidden'), err: document.getElementById('modalError').textContent };
    });
    assert.equal(edited.err, '');
    assert.equal(edited.modalHidden, true);
    assert.equal(edited.after.account, 'alice-renamed');
    assert.equal(edited.after.password, 'OldPass1', '编辑留空密码应保留原密码');
    assert.equal(edited.after.totp, 'JBSWY3DPEHPK3PXP', '编辑留空种子应保留原种子');
    assert.equal(edited.after.email, 'alice@example.com');
    assert.deepEqual(edited.after.tags, ['工作']);
    assert.equal(edited.after.version, edited.before.version + 1);
    ok('v3 编辑账号：留空保留原密码/种子，version 乐观锁 +1');

    // ---- 409 保存冲突：外部更新后用旧 version 保存必须如实提示并刷新，再次保存才覆盖 ----
    const conflict = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const bob = state.accounts.find((a) => a.account === 'bob');
      const remoteData = { ...bob, email: 'bob-remote@example.com', updated_at: Date.now() + 5000 };
      const ct = await AVZK.encryptRecord(state.zk.vaultKey, bob.id, AVZK.serializeStoredAccount(remoteData));
      await apiFetch('/api/zk/records/' + bob.id, { method: 'PUT', body: JSON.stringify({ ciphertext: ct, version: bob.version }) });
      const findRow = () => [...document.querySelectorAll('#accountsContainer .row')].find((r) => r.querySelector('.row-name') && r.querySelector('.row-name').textContent === 'bob');
      findRow().querySelector('[data-action="edit"]').click();
      await sleep(100);
      document.getElementById('fieldAccount').value = 'bob-local';
      document.getElementById('accountForm').requestSubmit();
      let t0 = Date.now();
      while (Date.now() - t0 < 8000) {
        await sleep(80);
        if (!document.getElementById('modalError').classList.contains('hidden')) break;
        if (document.getElementById('accountModal').classList.contains('hidden')) break;
      }
      await sleep(450);
      const afterConflict = {
        err: document.getElementById('modalError').textContent,
        versionInput: document.getElementById('editAccountVersion').value,
        modalOpen: !document.getElementById('accountModal').classList.contains('hidden'),
        bob: (() => { const b = state.accounts.find((a) => a.id === bob.id); return { account: b.account, email: b.email, version: b.version }; })(),
      };
      document.getElementById('accountForm').requestSubmit();
      t0 = Date.now();
      while (Date.now() - t0 < 8000) {
        await sleep(80);
        if (document.getElementById('accountModal').classList.contains('hidden')) break;
        if (!document.getElementById('modalError').classList.contains('hidden')) break;
      }
      await sleep(300);
      const finalBob = state.accounts.find((a) => a.id === bob.id);
      return { afterConflict, final: { account: finalBob.account, email: finalBob.email, version: finalBob.version }, modalHidden: document.getElementById('accountModal').classList.contains('hidden') };
    });
    assert.ok(conflict.afterConflict.err.includes('保存冲突（409）'), '409 必须如实提示保存冲突');
    assert.equal(conflict.afterConflict.modalOpen, true, '冲突后弹窗保留用户输入');
    assert.equal(conflict.afterConflict.versionInput, '3', '隐藏 version 应刷新为服务器最新版本');
    assert.equal(conflict.afterConflict.bob.email, 'bob-remote@example.com', '冲突后应刷新为远端最新数据');
    assert.equal(conflict.afterConflict.bob.version, 3);
    assert.equal(conflict.modalHidden, true);
    assert.equal(conflict.final.account, 'bob-local');
    assert.equal(conflict.final.version, 4);
    ok('v3 乐观锁 409：旧 version 被拒并如实提示、刷新最新版本；再次保存才覆盖');

    // ---- 文本导入（局部替换：保留邮箱/种子） ----
    const imported = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const nav = [...document.querySelectorAll('#sideNav .nav-item')].find((b) => b.dataset.scope === '工作');
      nav.click();
      await sleep(180);
      document.getElementById('groupTextIoBtn').click();
      await sleep(120);
      const modalOpen = !document.getElementById('textIoModal').classList.contains('hidden');
      document.getElementById('batchImportText').value = 'alice-renamed----NewAlicePass----\ndave----DavePass----JBSWY3DPEHPK3PXP';
      document.getElementById('doBatchImportBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) {
        await sleep(120);
        if (document.getElementById('textIoModal').classList.contains('hidden')) break;
        const e = document.getElementById('textIoError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(250);
      const a = state.accounts.find((x) => x.account === 'alice-renamed');
      const d = state.accounts.find((x) => x.account === 'dave');
      return {
        modalOpen, modalHidden: document.getElementById('textIoModal').classList.contains('hidden'), err: document.getElementById('textIoError').textContent,
        count: state.accounts.length, scope: state.scope,
        alice: { email: a.email, password: a.password, totp: a.totp_secret, tags: a.tags },
        dave: d ? { email: d.email, password: d.password, totp: d.totp_secret, tags: d.tags, version: d.version } : null,
      };
    });
    assert.equal(imported.modalOpen, true);
    assert.equal(imported.modalHidden, true, '无错误行时导入完成应关闭弹窗');
    assert.equal(imported.err, '');
    assert.equal(imported.count, 4);
    assert.equal(imported.scope, '工作');
    assert.equal(imported.alice.password, 'NewAlicePass');
    assert.equal(imported.alice.email, 'alice@example.com', '导入未写邮箱应保留原邮箱');
    assert.equal(imported.alice.totp, 'JBSWY3DPEHPK3PXP', '导入未写种子应保留原种子');
    assert.deepEqual(imported.alice.tags, ['工作']);
    assert.deepEqual(imported.dave, { email: '', password: 'DavePass', totp: 'JBSWY3DPEHPK3PXP', tags: ['工作'], version: 1 });
    ok('v3 文本导入：本地解析合并（保留邮箱/旧种子），逐条加密回写新记录');

    // ---- 文本导出（本地生成，明文下载；不要求管理员密码） ----
    const exported = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      window.__blobs = [];
      window.__downloads = [];
      URL.createObjectURL = (blob) => { window.__blobs.push(blob); return 'blob:zk-e2e'; };
      HTMLAnchorElement.prototype.click = function () { window.__downloads.push({ name: this.download, href: this.href }); };
      document.getElementById('groupTextIoBtn').click();
      await sleep(120);
      document.getElementById('textIoTabExport').click();
      await sleep(150);
      const pwdBlockHidden = document.getElementById('textExportPwdBlock').classList.contains('hidden');
      const noteVisible = !document.getElementById('textExportV3Note').classList.contains('hidden');
      document.getElementById('doTextExportBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 5000 && window.__blobs.length === 0) await sleep(80);
      const blob = window.__blobs[0];
      const text = blob ? await blob.text() : '';
      document.getElementById('cancelTextIoBtn').click();
      await sleep(100);
      return { pwdBlockHidden, noteVisible, text, download: window.__downloads[0] ? window.__downloads[0].name : null, err: document.getElementById('textIoError').textContent };
    });
    assert.equal(exported.pwdBlockHidden, true, 'v3 文本导出不应要求管理员密码');
    assert.equal(exported.noteVisible, true);
    assert.equal(exported.err, '');
    assert.equal(exported.download, 'accounts-工作-' + new Date().toISOString().slice(0, 10) + '.txt');
    assert.deepEqual(exported.text.split('\n').slice().sort(), ['dave----DavePass----JBSWY3DPEHPK3PXP', 'alice-renamed----NewAlicePass----JBSWY3DPEHPK3PXP'].sort());
    ok('v3 文本导出：本地生成 2 条 `账号----密码----2fa` 文本并下载，旧 export 接口未调用');

    // ---- 标签重命名 / 删除（真实管理弹窗 UI） ----
    const tagsUi = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const rowFor = (name) => [...document.querySelectorAll('#tagManageList .tag-row')].find((r) => { const n = r.querySelector('.tag-row-name'); return n && n.textContent === name; });
      document.getElementById('tagManageBtn').click();
      await sleep(200);
      // rename 工作 → 职业
      rowFor('工作').querySelectorAll('button')[0].click();
      await sleep(80);
      const input = document.getElementById('tagRenameInput');
      input.value = '职业';
      const editRow = [...document.querySelectorAll('#tagManageList .tag-row')].find((r) => r.querySelector('#tagRenameInput'));
      editRow.querySelector('.btn.sm.primary').click();
      let t0 = Date.now();
      while (Date.now() - t0 < 12000) {
        await sleep(120);
        if (state.tags.includes('职业') && !state.tags.includes('工作')) break;
        if (!document.getElementById('tagManageError').classList.contains('hidden')) break;
      }
      await sleep(250);
      const afterRename = {
        tags: state.tags.slice(), scope: state.scope,
        alice: state.accounts.find((a) => a.account === 'alice-renamed').tags.slice(),
        dave: state.accounts.find((a) => a.account === 'dave').tags.slice(),
        err: document.getElementById('tagManageError').textContent,
      };
      // delete 测试 (carol)
      rowFor('测试').querySelectorAll('button')[1].click();
      await sleep(80);
      const confirmRow = [...document.querySelectorAll('#tagManageList .tag-row')].find((r) => r.querySelector('.btn.sm.danger'));
      confirmRow.querySelector('.btn.sm.danger').click();
      t0 = Date.now();
      while (Date.now() - t0 < 12000) {
        await sleep(120);
        if (!state.tags.includes('测试')) break;
        if (!document.getElementById('tagManageError').classList.contains('hidden')) break;
      }
      await sleep(250);
      const carol = state.accounts.find((a) => a.account === 'carol');
      const afterDelete = { tags: state.tags.slice(), carol: carol.tags.slice(), err: document.getElementById('tagManageError').textContent };
      document.getElementById('doneTagManageBtn').click();
      await sleep(100);
      return { afterRename, afterDelete };
    });
    assert.equal(tagsUi.afterRename.err, '');
    assert.deepEqual(tagsUi.afterRename.alice, ['职业']);
    assert.deepEqual(tagsUi.afterRename.dave, ['职业']);
    assert.equal(tagsUi.afterRename.scope, '职业');
    assert.ok(tagsUi.afterRename.tags.includes('职业') && !tagsUi.afterRename.tags.includes('工作'));
    assert.equal(tagsUi.afterDelete.err, '');
    assert.deepEqual(tagsUi.afterDelete.carol, ['新标签']);
    assert.ok(!tagsUi.afterDelete.tags.includes('测试'));
    assert.ok(tagsUi.afterDelete.tags.includes('新标签'));
    ok('v3 标签重命名/删除：逐条乐观锁更新账号密文 + 标签列表密文，侧栏同步');

    // ---- 删除账号 ----
    const deleted = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const row = [...document.querySelectorAll('#accountsContainer .row')].find((r) => r.querySelector('.row-name') && r.querySelector('.row-name').textContent === 'dave');
      row.querySelector('[data-action="delete"]').click();
      await sleep(120);
      const modalOpen = !document.getElementById('deleteModal').classList.contains('hidden');
      document.getElementById('confirmDeleteBtn').click();
      const t0 = Date.now();
      while (Date.now() - t0 < 8000) { await sleep(100); if (document.getElementById('deleteModal').classList.contains('hidden') && state.accounts.length === 3) break; }
      await sleep(250);
      return { modalOpen, count: state.accounts.length, hasDave: state.accounts.some((a) => a.account === 'dave'), modalHidden: document.getElementById('deleteModal').classList.contains('hidden') };
    });
    assert.equal(deleted.modalOpen, true);
    assert.equal(deleted.modalHidden, true);
    assert.equal(deleted.count, 3);
    assert.equal(deleted.hasDave, false);
    ok('v3 删除账号：带 version DELETE 成功并从内存/DOM 移除');

    // ---- v3 加密备份导出（独立备份口令） ----
    const backupUi = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      window.__blobs = [];
      window.__downloads = [];
      document.getElementById('backupModalBtn').click();
      await sleep(120);
      const placeholder = document.getElementById('backupAdminPassword').placeholder;
      const hint = document.getElementById('backupExportHint').textContent;
      const v3HintVisible = !document.getElementById('backupExportV3Hint').classList.contains('hidden');
      document.getElementById('backupAdminPassword').value = 'Backup-Pass-123!';
      document.getElementById('backupExportForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 15000 && window.__blobs.length === 0) {
        await sleep(100);
        if (!document.getElementById('backupError').classList.contains('hidden')) break;
      }
      const blob = window.__blobs[0];
      const text = blob ? await blob.text() : '';
      return {
        placeholder, hint, v3HintVisible, text,
        download: window.__downloads[0] ? window.__downloads[0].name : null,
        err: document.getElementById('backupError').textContent,
        pwdCleared: document.getElementById('backupAdminPassword').value === '',
      };
    });
    assert.ok(backupUi.placeholder.startsWith('输入备份口令'), 'v3 下备份输入框语义应为独立备份口令');
    assert.ok(backupUi.hint.includes('v3 备份') && backupUi.hint.includes('PBKDF2 600000'));
    assert.equal(backupUi.v3HintVisible, true);
    assert.equal(backupUi.err, '');
    assert.equal(backupUi.pwdCleared, true);
    assert.equal(backupUi.download, 'vault-v3-backup-' + new Date().toISOString().slice(0, 10) + '.json');
    const backupText = backupUi.text;
    const backupEnvelope = JSON.parse(backupText);
    assert.deepEqual(Object.keys(backupEnvelope), ['format', 'version', 'kdf', 'cipher', 'createdAt']);
    assert.equal(backupEnvelope.format, 'accountvault-v3-backup');
    assert.equal(backupEnvelope.version, 1);
    assert.ok(!backupText.includes('NewAlicePass') && !backupText.includes('alice-renamed') && !backupText.includes('CarolPass#3') && !backupText.includes('职业'), '备份信封不得出现明文账号/密码/标签');
    const openedBackup = await AVZK.decryptEncryptedBackup(BACKUP_PASS, backupEnvelope);
    assert.equal(openedBackup.format, 'accountvault-v3-backup-payload');
    assert.equal(openedBackup.version, 1);
    assert.equal(typeof openedBackup.exportedAt, 'number');
    assert.equal(openedBackup.records.length, 3);
    assert.deepEqual(openedBackup.tags.slice().sort(), ['个人', '新标签', '职业'].sort());
    await assert.rejects(() => AVZK.decryptEncryptedBackup('Wrong-Backup-Pass', backupEnvelope), (e) => e.code === 'BAD_BACKUP_PASSPHRASE');
    const openedNormalized = AVZK.normalizeBackupPayload(openedBackup, Date.now());
    assert.equal(openedNormalized.records.length, 3);
    assert.ok(openedNormalized.records.some((r) => r.data.password === 'NewAlicePass' && r.data.totp_secret === 'JBSWY3DPEHPK3PXP'));
    assert.ok(openedNormalized.records.some((r) => r.data.account === 'bob-local'));
    assert.ok(!backupText.includes('Backup-Pass-123!'), '备份口令不得进入文件');
    ok('v3 备份导出：独立口令 PBKDF2→HKDF→AES-GCM，信封无明文/无口令；Node 端纯函数可解密');

    // ---- 恢复：错误口令 / skip / merge-new ----
    await browser.evaluate('window.__backupText = ' + JSON.stringify(backupText) + ';');
    const wrongRestore = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('backupAdminPassword').value = 'Wrong-Backup-Pass';
      const dt = new DataTransfer();
      dt.items.add(new File([window.__backupText], 'vault-v3-backup.json', { type: 'application/json' }));
      document.getElementById('backupFileInput').files = dt.files;
      document.getElementById('backupConflictMode').value = 'skip';
      document.getElementById('backupRestoreForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) {
        await sleep(100);
        if (!document.getElementById('backupError').classList.contains('hidden')) break;
        if (document.getElementById('backupModal').classList.contains('hidden')) break;
      }
      await sleep(150);
      return { err: document.getElementById('backupError').textContent, count: state.accounts.length };
    });
    assert.match(wrongRestore.err, /备份口令不正确/);
    assert.equal(wrongRestore.count, 3, '错误备份口令不得改动数据');
    ok('v3 备份恢复：错误备份口令明确报错且不改动数据');

    const skipRestore = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('backupAdminPassword').value = 'Backup-Pass-123!';
      const dt = new DataTransfer();
      dt.items.add(new File([window.__backupText], 'vault-v3-backup.json', { type: 'application/json' }));
      document.getElementById('backupFileInput').files = dt.files;
      document.getElementById('backupConflictMode').value = 'skip';
      document.getElementById('backupRestoreForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) {
        await sleep(100);
        if (document.getElementById('backupModal').classList.contains('hidden')) break;
        if (!document.getElementById('backupError').classList.contains('hidden')) break;
      }
      await sleep(250);
      return { count: state.accounts.length, modalHidden: document.getElementById('backupModal').classList.contains('hidden'), err: document.getElementById('backupError').textContent, toasts: [...document.querySelectorAll('.toast')].map((x) => x.textContent),
        dbg: { pwd: document.getElementById('backupAdminPassword').value, pwdLen: document.getElementById('backupAdminPassword').value.length, fileSize: document.getElementById('backupFileInput').files[0] ? document.getElementById('backupFileInput').files[0].size : -1, txtLen: window.__backupText ? window.__backupText.length : -1, txtHead: window.__backupText ? window.__backupText.slice(0, 40) : '' } };
    });
    if (skipRestore.err) console.log('   [debug skipRestore]', JSON.stringify(skipRestore.dbg));
    assert.equal(skipRestore.err, '');
    assert.equal(skipRestore.modalHidden, true);
    assert.equal(skipRestore.count, 3);
    assert.ok(skipRestore.toasts.some((t) => t.includes('新增 0，跳过 3，覆盖 0')), 'skip 应按源 id/账号邮箱 key 匹配全部跳过并如实汇总');
    ok('v3 备份恢复 skip：匹配现有 3 条全部跳过，数量不变');

    const mergeRestore = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const oldIds = state.accounts.map((a) => a.id);
      const oldVersions = Object.fromEntries(state.accounts.map((a) => [a.id, a.version]));
      document.getElementById('backupModalBtn').click();
      await sleep(120);
      document.getElementById('backupAdminPassword').value = 'Backup-Pass-123!';
      const dt = new DataTransfer();
      dt.items.add(new File([window.__backupText], 'vault-v3-backup.json', { type: 'application/json' }));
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
      const newAccounts = state.accounts.filter((a) => !oldIds.includes(a.id));
      return {
        count: state.accounts.length, oldIds, newIds: newAccounts.map((a) => a.id), newVersions: newAccounts.map((a) => a.version),
        oldUnchanged: oldIds.every((id) => { const a = state.accounts.find((x) => x.id === id); return a && a.version === oldVersions[id]; }),
        tags: state.tags.slice(), modalHidden: document.getElementById('backupModal').classList.contains('hidden'), err: document.getElementById('backupError').textContent,
        toasts: [...document.querySelectorAll('.toast')].map((x) => x.textContent),
        newAccounts: newAccounts.map((a) => ({ account: a.account, email: a.email, password: a.password, totp: a.totp_secret, tags: a.tags })),
      };
    });
    assert.equal(mergeRestore.err, '');
    assert.equal(mergeRestore.modalHidden, true);
    assert.equal(mergeRestore.count, 6, 'merge-new 应把 3 条备份全部另存为新记录');
    assert.equal(mergeRestore.newIds.length, 3);
    assert.ok(mergeRestore.newIds.every((id) => !mergeRestore.oldIds.includes(id)), '新记录必须使用新的 v3 ID');
    assert.ok(mergeRestore.newVersions.every((v) => v === 1));
    assert.equal(mergeRestore.oldUnchanged, true, 'merge-new 不得改动现有记录/版本');
    assert.ok(mergeRestore.toasts.some((t) => t.includes('新增 3，跳过 0，覆盖 0')));
    const copiedAlice = mergeRestore.newAccounts.find((a) => a.account === 'alice-renamed');
    assert.ok(copiedAlice && copiedAlice.password === 'NewAlicePass' && copiedAlice.totp === 'JBSWY3DPEHPK3PXP' && copiedAlice.email === 'alice@example.com');
    ok('v3 备份恢复 merge-new：3 条全部新 ID 新建（v3 密文），现有记录与版本不变');

    // ---- 恢复 overwrite：按源 id 匹配原记录并用当前 version PUT（乐观锁）；merge-new 出的新记录不受影响 ----
    // 上一段 page evaluate 内的 oldIds 未带出到 window；这里直接按当前状态快照记录（此时 6 条 = 原 3 + merge-new 3，新 3 条 version=1）。
    const beforeOverwrite = await browser.evaluate(() => state.accounts.map((a) => ({ id: a.id, version: a.version, account: a.account, password: a.password })));
    const overwriteRun = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('backupModalBtn').click();
      await sleep(120);
      document.getElementById('backupAdminPassword').value = 'Backup-Pass-123!';
      const dt = new DataTransfer();
      dt.items.add(new File([window.__backupText], 'vault-v3-backup.json', { type: 'application/json' }));
      document.getElementById('backupFileInput').files = dt.files;
      document.getElementById('backupConflictMode').value = 'overwrite';
      document.getElementById('backupRestoreForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 20000) {
        await sleep(100);
        if (document.getElementById('backupModal').classList.contains('hidden')) break;
        if (!document.getElementById('backupError').classList.contains('hidden')) break;
      }
      await sleep(350);
      return { count: state.accounts.length, accounts: state.accounts.map((a) => ({ id: a.id, version: a.version, account: a.account, password: a.password, tags: a.tags })), tags: state.tags.slice(), modalHidden: document.getElementById('backupModal').classList.contains('hidden'), errVisible: !document.getElementById('backupError').classList.contains('hidden'), err: document.getElementById('backupError').textContent, toasts: [...document.querySelectorAll('.toast')].map((x) => x.textContent) };
    });
    assert.equal(overwriteRun.errVisible, false);
    assert.equal(overwriteRun.modalHidden, true);
    assert.equal(overwriteRun.count, 6, 'overwrite 只覆盖匹配到的 3 条现有记录，不得新增/删除');
    assert.ok(overwriteRun.toasts.some((t) => t.includes('新增 0，跳过 0，覆盖 3')));
    const afterMap = new Map(overwriteRun.accounts.map((a) => [a.id, a]));
    const backupsOldIds = beforeOverwrite.filter((a) => a.version > 1).map((a) => a.id).sort();
    assert.equal(backupsOldIds.length, 3, '备份源自的 3 条原记录应从版本号识别出来');
    for (const b of beforeOverwrite) {
      const a = afterMap.get(b.id);
      assert.ok(a, 'overwrite 后原有 ID 都应保留');
      if (a.version > 1) {
        assert.equal(a.version, b.version + 1, '被覆盖的原记录 version 应 +1（走乐观锁 PUT）');
        assert.equal(a.account, b.account);
        assert.equal(a.password, b.password);
      } else {
        assert.equal(a.version, 1, 'merge-new 产生的新记录不应被 overwrite 触及（源 id 不匹配它们）');
      }
    }
    assert.deepEqual(overwriteRun.tags.slice().sort(), ['个人', '新标签', '职业'].sort());
    ok('v3 备份恢复 overwrite：按源 id 匹配 3 条原记录、当前 version 乐观锁 PUT 覆盖（版本 +1），merge-new 新记录不受影响');

    // ---- 锁定 / 用户密钥解锁（错误提示）、移动排版 ----
    const locked = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      window.__epochBefore = state.zk.epoch;
      await lockVault('已锁定，E2E');
      await sleep(250);
      return {
        vaultKey: state.zk.vaultKey, unlocked: state.zk.unlocked, accounts: state.accounts.length, tags: state.tags.length,
        rows: document.querySelectorAll('#accountsContainer .row').length, navChildren: document.getElementById('sideNav').children.length,
        vaultHidden: document.getElementById('vaultView').classList.contains('hidden'), loginVisible: !document.getElementById('loginView').classList.contains('hidden'),
        snapshot: sessionStorage.getItem('vault_snapshot_v1'), epoch: state.zk.epoch, epochBefore: window.__epochBefore,
      };
    });
    assert.equal(locked.vaultKey, null);
    assert.equal(locked.unlocked, false);
    assert.equal(locked.accounts, 0);
    assert.equal(locked.tags, 0);
    assert.equal(locked.rows, 0);
    assert.equal(locked.navChildren, 0);
    assert.equal(locked.vaultHidden, true);
    assert.equal(locked.loginVisible, true);
    assert.equal(locked.snapshot, null);
    assert.ok(locked.epoch > locked.epochBefore);
    ok('锁定：VaultKey、明文缓存、侧栏/列表 DOM 全部清空，epoch 递增');

    const secondLogin = await loginAdmin(browser);
    assert.equal(secondLogin.zkUnlock, true, 'v3 active 登录后必须先进入用户密钥解锁页');
    assert.equal(secondLogin.vault, false);
    const unlockGate = await browser.evaluate(() => ({ vaultKey: state.zk.vaultKey, unlocked: state.zk.unlocked, accounts: state.accounts.length, rows: document.querySelectorAll('#accountsContainer .row').length, focus: document.activeElement.id }));
    assert.equal(unlockGate.vaultKey, null);
    assert.equal(unlockGate.unlocked, false);
    assert.equal(unlockGate.accounts, 0);
    assert.equal(unlockGate.rows, 0);
    assert.equal(unlockGate.focus, 'zkUnlockInput');
    await browser.screenshot(path.join(ARTIFACTS, 'zk-unlock-desktop.png'));
    // 移动端解锁页品牌排版
    await browser.setViewport(390, 844, true);
    await sleep(250);
    const unlockMobileBrand = await browser.evaluate(() => {
      const cn = document.querySelector('#zkUnlockView .brand-cn');
      const en = document.querySelector('#zkUnlockView .brand-en');
      const r1 = cn.getBoundingClientRect();
      const r2 = en.getBoundingClientRect();
      return { leftDiff: Math.abs(r1.left - r2.left), top1: r1.top, top2: r2.top, bottom1: r1.bottom, cnH: r1.height, enH: r2.height, right1: r1.right, right2: r2.right, vw: window.innerWidth, scrollW: document.documentElement.scrollWidth };
    });
    assert.ok(unlockMobileBrand.leftDiff <= 1 && unlockMobileBrand.top2 >= unlockMobileBrand.bottom1 - 1);
    assert.ok(unlockMobileBrand.cnH < 30 && unlockMobileBrand.enH < 24);
    assert.ok(unlockMobileBrand.right1 <= unlockMobileBrand.vw && unlockMobileBrand.right2 <= unlockMobileBrand.vw);
    await browser.screenshot(path.join(ARTIFACTS, 'zk-unlock-mobile.png'));
    await browser.setViewport(1280, 900, false);
    await sleep(250);
    ok('v3 登录后停留在用户密钥解锁页（安全设置/顶部无迁移入口），移动端两行品牌对齐');

    const wrongUnlock = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkUnlockInput').value = 'wrong-user-key';
      document.getElementById('zkUnlockForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 8000) {
        await sleep(100);
        if (!document.getElementById('zkUnlockError').classList.contains('hidden')) break;
        if (state.zk.unlocked) break;
      }
      await sleep(100);
      return { err: document.getElementById('zkUnlockError').textContent, unlocked: state.zk.unlocked, vaultKey: Boolean(state.zk.vaultKey), vaultHidden: document.getElementById('vaultView').classList.contains('hidden'), accounts: state.accounts.length };
    });
    assert.match(wrongUnlock.err, /用户密钥不正确/);
    assert.equal(wrongUnlock.unlocked, false);
    assert.equal(wrongUnlock.vaultKey, false);
    assert.equal(wrongUnlock.vaultHidden, true);
    assert.equal(wrongUnlock.accounts, 0);

    const rightUnlock = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const input = document.getElementById('zkUnlockInput');
      input.value = '用户密钥-Test-Strong-2026!';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('zkUnlockForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) {
        await sleep(100);
        if (state.zk.unlocked && state.accounts.length === 6 && !document.getElementById('vaultView').classList.contains('hidden')) break;
        if (!document.getElementById('zkUnlockError').classList.contains('hidden')) break;
      }
      await sleep(250);
      return { unlocked: state.zk.unlocked, vaultKeyType: state.zk.vaultKey && state.zk.vaultKey.type, extractable: state.zk.vaultKey && state.zk.vaultKey.extractable, accounts: state.accounts.length, vaultHidden: document.getElementById('vaultView').classList.contains('hidden'), inputValue: input.value, err: document.getElementById('zkUnlockError').textContent };
    });
    assert.equal(rightUnlock.unlocked, true);
    assert.equal(rightUnlock.vaultKeyType, 'secret');
    assert.equal(rightUnlock.extractable, false);
    assert.equal(rightUnlock.accounts, 6);
    assert.equal(rightUnlock.vaultHidden, false);
    assert.equal(rightUnlock.inputValue, '');
    assert.equal(rightUnlock.err, '');
    ok('用户密钥解锁：错误时明确提示且不进入；正确时派生 CryptoKey 并解密 6 条', 'VaultKey non-extractable');

    // ---- 切后台立即清空（即使 hiddenLock=off） ----
    const hiddenWipe = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      state.prefs.hiddenLock = 'off';
      state.prefs.idleMinutes = 0;
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
      document.dispatchEvent(new Event('visibilitychange'));
      const t0 = Date.now();
      while (Date.now() - t0 < 3000) {
        await sleep(60);
        if (!state.authenticated && !document.getElementById('loginView').classList.contains('hidden')) break;
      }
      await sleep(250);
      const out = { authenticated: state.authenticated, vaultKey: state.zk.vaultKey, unlocked: state.zk.unlocked, accounts: state.accounts.length, tags: state.tags.length, rows: document.querySelectorAll('#accountsContainer .row').length, navChildren: document.getElementById('sideNav').children.length, vaultHidden: document.getElementById('vaultView').classList.contains('hidden'), loginVisible: !document.getElementById('loginView').classList.contains('hidden') };
      try { delete document.visibilityState; delete document.hidden; } catch { /* ignore */ }
      return out;
    });
    assert.equal(hiddenWipe.authenticated, false);
    assert.equal(hiddenWipe.vaultKey, null);
    assert.equal(hiddenWipe.unlocked, false);
    assert.equal(hiddenWipe.accounts, 0);
    assert.equal(hiddenWipe.tags, 0);
    assert.equal(hiddenWipe.rows, 0);
    assert.equal(hiddenWipe.navChildren, 0);
    assert.equal(hiddenWipe.vaultHidden, true);
    assert.equal(hiddenWipe.loginVisible, true);
    ok('visibilitychange=hidden：即使 hiddenLock=off 也立即丢弃 VaultKey/明文/DOM 并锁定');

    const thirdLogin = await loginAdmin(browser);
    assert.equal(thirdLogin.zkUnlock, true);
    const thirdUnlock = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkUnlockInput').value = '用户密钥-Test-Strong-2026!';
      document.getElementById('zkUnlockForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) { await sleep(100); if (state.zk.unlocked && state.accounts.length === 6) break; if (!document.getElementById('zkUnlockError').classList.contains('hidden')) break; }
      await sleep(200);
      return { unlocked: state.zk.unlocked, accounts: state.accounts.length, err: document.getElementById('zkUnlockError').textContent };
    });
    assert.equal(thirdUnlock.unlocked, true);
    assert.equal(thirdUnlock.accounts, 6);
    assert.equal(thirdUnlock.err, '');

    // ---- pagehide 同步清空 ----
    const pagehideWipe = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      window.dispatchEvent(new PageTransitionEvent('pagehide'));
      await sleep(300);
      return { authenticated: state.authenticated, vaultKey: state.zk.vaultKey, unlocked: state.zk.unlocked, accounts: state.accounts.length, tags: state.tags.length, rows: document.querySelectorAll('#accountsContainer .row').length, navChildren: document.getElementById('sideNav').children.length, vaultHidden: document.getElementById('vaultView').classList.contains('hidden'), loginVisible: !document.getElementById('loginView').classList.contains('hidden'), qrKey: Boolean(state.qrLogin.zkPrivateKey) };
    });
    assert.equal(pagehideWipe.authenticated, false);
    assert.equal(pagehideWipe.vaultKey, null);
    assert.equal(pagehideWipe.unlocked, false);
    assert.equal(pagehideWipe.accounts, 0);
    assert.equal(pagehideWipe.tags, 0);
    assert.equal(pagehideWipe.rows, 0);
    assert.equal(pagehideWipe.navChildren, 0);
    assert.equal(pagehideWipe.loginVisible, true);
    ok('pagehide：同步清空 VaultKey、明文缓存与关键 DOM');

    // ---- v3 扫码登录（Web 临时 ECDH + Android 模拟封装 VaultKey + keyCheck） ----
    const qrSetup = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      switchLoginTab('qr');
      const t0 = Date.now();
      while (Date.now() - t0 < 12000) {
        await sleep(120);
        if (state.qrLogin.active && state.qrLogin.zkPublicKey) break;
        if (!document.getElementById('loginQrError').classList.contains('hidden')) break;
      }
      return { active: state.qrLogin.active, qrToken: state.qrLogin.qrToken, publicKey: state.qrLogin.zkPublicKey, hasPrivate: Boolean(state.qrLogin.zkPrivateKey), loginZkEnabled: state.zk.loginZkEnabled, err: document.getElementById('loginQrError').textContent, status: document.getElementById('loginQrStatus').textContent };
    });
    assert.equal(qrSetup.err, '');
    assert.equal(qrSetup.active, true);
    assert.equal(qrSetup.hasPrivate, true, 'v3 生成二维码时应在内存生成临时 ECDH 私钥');
    assert.equal(qrSetup.loginZkEnabled, true);
    assert.equal(AVZK.base64UrlToBytes(qrSetup.publicKey).length, 65);
    assert.equal(AVZK.base64UrlToBytes(qrSetup.publicKey)[0], 0x04);
    const android = await simulateAndroidApproval({ baseUrl: base, qrToken: qrSetup.qrToken, webPublicKey: qrSetup.publicKey, userKey: USER_KEY, adminPassword: ADMIN_PASSWORD });
    assert.equal(android.inspect.zk_required, true);
    const qrDone = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) {
        await sleep(120);
        if (state.zk.unlocked && state.accounts.length === 6 && !document.getElementById('vaultView').classList.contains('hidden')) break;
        if (!document.getElementById('loginQrError').classList.contains('hidden')) break;
        if (!document.getElementById('zkUnlockView').classList.contains('hidden')) break;
      }
      await sleep(350);
      return {
        authenticated: state.authenticated, enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked, vaultKey: Boolean(state.zk.vaultKey),
        accounts: state.accounts.map((a) => ({ account: a.account, email: a.email, password: a.password })), vaultHidden: document.getElementById('vaultView').classList.contains('hidden'),
        zkUnlockHidden: document.getElementById('zkUnlockView').classList.contains('hidden'),
        qrActive: state.qrLogin.active, qrPrivate: Boolean(state.qrLogin.zkPrivateKey), qrToken: state.qrLogin.qrToken,
        loginError: document.getElementById('loginError').textContent, qrError: document.getElementById('loginQrError').textContent,
      };
    });
    assert.equal(qrDone.authenticated, true);
    assert.equal(qrDone.enabled, true);
    assert.equal(qrDone.zkState, 'active');
    assert.equal(qrDone.unlocked, true);
    assert.equal(qrDone.vaultKey, true);
    assert.equal(qrDone.vaultHidden, false);
    assert.equal(qrDone.zkUnlockHidden, true);
    assert.equal(qrDone.qrActive, false);
    assert.equal(qrDone.qrPrivate, false, '扫码消费后必须丢弃临时私钥');
    assert.equal(qrDone.qrToken, '');
    assert.equal(qrDone.loginError, '');
    assert.equal(qrDone.qrError, '');
    assert.equal(qrDone.accounts.length, 6);
    assert.ok(qrDone.accounts.some((a) => a.account === 'alice-renamed' && a.password === 'NewAlicePass'));
    assert.ok(qrDone.accounts.some((a) => a.account === 'bob-local'));
    ok('v3 QR 登录：Web 生成临时 ECDH 公钥，Android 封装 VaultKey，解封后经 keyCheck + 解密校验进入 v3 保险箱');

    // ---- 整体网络断言：active 之后没有任何旧业务接口 ----
    const activeRequests = browser.requests.slice(activeMark).map((r) => r.method + ' ' + pathOf(r.url));
    const forbidden = browser.requests.slice(activeMark).filter(isLegacyBusiness).map((r) => r.method + ' ' + pathOf(r.url));
    assert.equal(forbidden.length, 0, 'v3 active 后不得调用旧业务接口，实际：' + forbidden.slice(0, 10).join(' | '));
    assert.ok(activeRequests.some((p) => p.startsWith('PUT /api/zk/records/')), '应使用 v3 PUT');
    assert.ok(activeRequests.some((p) => p.startsWith('POST /api/zk/records')), '应使用 v3 POST');
    assert.ok(activeRequests.some((p) => p.startsWith('DELETE /api/zk/records/')), '应使用 v3 DELETE');
    assert.ok(activeRequests.some((p) => p.startsWith('PUT /api/zk/tags')), '应使用 v3 PUT /api/zk/tags');
    assert.ok(!activeRequests.some((p) => / (GET|POST) \/api\/(totp|backup|accounts|tags)/.test(p) || / (POST|PUT|DELETE) \/api\/(accounts|backup|tags)/.test(p)));
    assert.equal(browser.exceptions.length, 0, '页面不应有未捕获 JS 异常：' + browser.exceptions.join(' | '));
    ok('网络断言：active 后仅调用 /api/zk/records*、/api/zk/tags（及 status/session/sessions），旧业务接口 0 次');
    console.log('  场景 1 完成，页面 JS 异常数：' + browser.exceptions.length + '，总请求数：' + browser.requests.length);

    // ---- 场景 2：断点续传（已转换行不重复加密） ----
    killTree(server.child);
    server = null;
    await browser.clearCookies();
    console.log('\n[E2E-2] 迁移中断 → 刷新 → 重新输入用户密钥续传（已转换 v3 行不重复处理）');
    const port2 = await freePort();
    server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-resume.sqlite'), port2);
    const base2 = server.baseUrl;
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, base2);
    const login2 = await loginAdmin(browser);
    assert.equal(login2.vault, true);
    const seed2 = await browser.evaluate(async () => {
      const headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrfToken };
      const mk = (body) => fetch('/api/accounts', { method: 'POST', headers, body: JSON.stringify(body) }).then(async (r) => ({ status: r.status, body: await r.json() }));
      const a = await mk({ account: 'userA', email: 'a@example.com', password: 'A-pass-1', totp_secret: 'JBSWY3DPEHPK3PXP', tags: ['工作'] });
      const b = await mk({ account: 'userB', email: 'b@example.com', password: 'B-pass-2', tags: ['个人'] });
      const c = await mk({ account: 'userC', email: 'c@example.com', password: 'C-pass-3', tags: ['工作', '个人'] });
      await loadAccounts();
      return { statuses: [a.status, b.status, c.status], ids: state.accounts.map((x) => ({ id: x.id, account: x.account })) };
    });
    assert.deepEqual(seed2.statuses, [201, 201, 201]);
    const partial = await browser.evaluate(async () => {
      const userKey = 'Resume-User-Key-2026!';
      const created = await AVZK.createKeyBundle(userKey);
      let vk;
      try { vk = await AVZK.importVaultKey(created.vaultKeyRaw); } finally { AVZK.wipe(created.vaultKeyRaw); }
      const start = await apiFetch('/api/zk/migration/start', { method: 'POST', body: JSON.stringify({ password: 'Adm1n!Passw0rd', key_bundle: created.bundle }), skipAuthRedirect: true });
      const src = await apiFetch('/api/zk/migration/source');
      const first = src.records[0];
      const base = AVZK.normalizeStoredAccount(first.data);
      const now = Date.now();
      const plain = { ...base, created_at: base.created_at || now, updated_at: base.updated_at || now };
      const ciphertext = await AVZK.encryptRecord(vk, first.id, AVZK.serializeStoredAccount(plain));
      const chunk = await apiFetch('/api/zk/migration/chunk', { method: 'POST', body: JSON.stringify({ records: [{ id: first.id, version: first.version, ciphertext }] }) });
      const src2 = await apiFetch('/api/zk/migration/source');
      return { resumed: start.resumed, convertedId: first.id, convertedVersion: chunk.results[0] && chunk.results[0].version, convertedCount: src2.convertedCount, remaining: src2.records.map((r) => ({ id: r.id, account: r.data.account, version: r.version })), manifestCount: src2.manifest.count };
    });
    assert.equal(partial.resumed, false);
    assert.equal(partial.convertedVersion, 2);
    assert.equal(partial.convertedCount, 1);
    assert.equal(partial.remaining.length, 2);
    assert.equal(partial.manifestCount, 3);
    // 刷新页面：服务器仍在 migrating，带 keyBundle；迁移入口应提示续传
    // 清掉 sessionStorage 快照，模拟「关闭后重新打开 / 新标签页」路径：此时旧 /api/accounts 会被后端 426 拦截，
    // 页面不得卡死，仍必须显示迁移横幅与入口并能用用户密钥续传。
    await browser.evaluate(() => { sessionStorage.removeItem('vault_snapshot_v1'); });
    await browser.reload();
    await browser.waitFor(() => document.readyState === 'complete' && typeof state !== 'undefined' && state.zk.state === 'migrating' && !document.getElementById('vaultView').classList.contains('hidden'));
    await sleep(400);
    const afterReload = await browser.evaluate(() => ({
      authenticated: state.authenticated, enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked, vaultKey: Boolean(state.zk.vaultKey), hasBundle: Boolean(state.zk.bundle),
      migrateBtnHidden: document.getElementById('zkMigrateBtn').classList.contains('hidden'), migrateBtnText: document.getElementById('zkMigrateBtn').textContent,
      bannerHidden: document.getElementById('zkMigratingBanner').classList.contains('hidden'), bannerText: document.getElementById('zkMigratingBannerText').textContent,
      accounts: state.accounts.map((a) => a.account),
    }));
    assert.equal(afterReload.authenticated, true);
    assert.equal(afterReload.enabled, false);
    assert.equal(afterReload.zkState, 'migrating');
    assert.equal(afterReload.unlocked, false);
    assert.equal(afterReload.vaultKey, false);
    assert.equal(afterReload.hasBundle, true);
    assert.equal(afterReload.migrateBtnHidden, false);
    assert.match(afterReload.migrateBtnText, /继续/);
    assert.equal(afterReload.bannerHidden, false);
    assert.match(afterReload.bannerText, /迁移尚未完成/);
    ok('刷新后识别 migrating：legacy 保险箱可读，顶部横幅与入口提示继续迁移');

    const resumeUi = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkBannerContinueBtn').click();
      await sleep(550);
      return {
        open: !document.getElementById('zkMigrateModal').classList.contains('hidden'),
        title: document.getElementById('zkMigrateTitle').textContent,
        resumeNotice: document.getElementById('zkMigrateResumeNotice').textContent,
        resumeHidden: document.getElementById('zkMigrateResumeNotice').classList.contains('hidden'),
        user2Hidden: document.getElementById('zkMigrateUserKey2Block').classList.contains('hidden'),
        label: document.getElementById('zkMigrateUserKeyLabel').textContent,
        submit: document.getElementById('zkMigrateSubmitBtn').textContent,
      };
    });
    assert.equal(resumeUi.open, true);
    assert.match(resumeUi.title, /继续/);
    assert.equal(resumeUi.resumeHidden, false);
    assert.match(resumeUi.resumeNotice, /不会再次当作 v2/);
    assert.equal(resumeUi.user2Hidden, true, '续传只输入一次已有用户密钥');
    assert.match(resumeUi.label, /解封已有密钥包/);
    assert.match(resumeUi.submit, /继续迁移/);
    ok('续传弹窗：提示已有迁移、只要求输入一次用户密钥，不再生成新 VaultKey');

    const wrongResume = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
      document.getElementById('zkMigrateUserKey').value = 'Wrong-User-Key';
      document.getElementById('zkMigrateAck').checked = true;
      document.getElementById('zkMigrateForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) {
        await sleep(120);
        const e = document.getElementById('zkMigrateError');
        if (!e.classList.contains('hidden') && e.textContent) break;
        if (state.zk.state === 'active') break;
      }
      await sleep(200);
      const snap = await apiFetch('/api/zk/records');
      return {
        err: document.getElementById('zkMigrateError').textContent, enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked, vaultKey: Boolean(state.zk.vaultKey),
        records: snap.records.map((r) => ({ id: r.id, version: r.version })), adminVal: document.getElementById('zkMigrateAdminPassword').value, userVal: document.getElementById('zkMigrateUserKey').value,
      };
    });
    assert.match(wrongResume.err, /用户密钥不正确/);
    assert.equal(wrongResume.enabled, false);
    assert.equal(wrongResume.zkState, 'migrating');
    assert.equal(wrongResume.unlocked, false);
    assert.equal(wrongResume.vaultKey, false);
    assert.deepEqual(wrongResume.records, [{ id: partial.convertedId, version: 2 }], '错误用户密钥不得继续、不得改动已转换行');
    assert.equal(wrongResume.adminVal, '');
    assert.equal(wrongResume.userVal, '');
    ok('续传错误用户密钥：verifier/解包失败即停止、不保留 VaultKey，已转换 v3 行保持原样');

    const resumed = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
      document.getElementById('zkMigrateUserKey').value = 'Resume-User-Key-2026!';
      document.getElementById('zkMigrateAck').checked = true;
      document.getElementById('zkMigrateForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 40000) {
        await sleep(120);
        if (state.zk.state === 'active' && state.zk.unlocked && state.accounts.length === 3) break;
        const e = document.getElementById('zkMigrateError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(350);
      const snap = await apiFetch('/api/zk/records');
      return {
        ms: Date.now() - t0, err: document.getElementById('zkMigrateError').textContent, enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked,
        accounts: state.accounts.map((a) => ({ id: a.id, account: a.account, email: a.email, password: a.password, totp: a.totp_secret, tags: a.tags, version: a.version })),
        tags: state.tags, modalHidden: document.getElementById('zkMigrateModal').classList.contains('hidden'), migrateBtnHidden: document.getElementById('zkMigrateBtn').classList.contains('hidden'), bannerHidden: document.getElementById('zkMigratingBanner').classList.contains('hidden'),
        serverRecords: snap.records.map((r) => ({ id: r.id, version: r.version })), snapshot: sessionStorage.getItem('vault_snapshot_v1'),
      };
    });
    assert.equal(resumed.err, '');
    assert.equal(resumed.enabled, true);
    assert.equal(resumed.zkState, 'active');
    assert.equal(resumed.unlocked, true);
    assert.equal(resumed.modalHidden, true);
    assert.equal(resumed.migrateBtnHidden, true);
    assert.equal(resumed.bannerHidden, true);
    assert.equal(resumed.snapshot, null);
    assert.equal(resumed.accounts.length, 3);
    const byId = new Map(resumed.accounts.map((a) => [a.id, a]));
    assert.equal(byId.get(partial.convertedId).account, 'userA');
    assert.equal(byId.get(partial.convertedId).password, 'A-pass-1');
    assert.equal(byId.get(partial.convertedId).totp, 'JBSWY3DPEHPK3PXP');
    assert.equal(byId.get(partial.convertedId).version, 2, '已转换行版本必须保持 2（未被再次当作 v2 加密）');
    assert.equal(resumed.accounts.find((a) => a.account === 'userB').version, 2, '续传新增转换的 v2 → v3 版本为 2');
    assert.equal(resumed.accounts.find((a) => a.account === 'userC').version, 2);
    assert.equal(resumed.accounts.find((a) => a.account === 'userC').password, 'C-pass-3');
    assert.deepEqual(resumed.accounts.find((a) => a.account === 'userC').tags.slice().sort(), ['个人', '工作'].sort());
    assert.deepEqual(resumed.tags.slice().sort(), ['个人', '工作'].sort());
    assert.deepEqual(resumed.serverRecords.map((r) => r.id).sort(), seed2.ids.map((x) => x.id).sort(), '续传必须保留原始 ID 清单');
    assert.equal(resumed.serverRecords.find((r) => r.id === partial.convertedId).version, 2);
    assert.equal(resumed.serverRecords.filter((r) => r.version === 2).length, 3);
    ok('断点续传成功：仅加密剩余 2 条 v2，全量核对 3 条 ID/摘要/字段后 finalize；已转换行版本仍为 2', resumed.ms + 'ms');

    // ---- 场景 3：迁移中的版本冲突 → 重新 source → 重试（有上限，不无限循环） ----
    killTree(server.child);
    server = null;
    await browser.clearCookies();
    console.log('\n[E2E-3] 迁移版本冲突：并发迁移端先转 v3 → 本页旧 version chunk 冲突 → 重新 source 重试 → 成功');
    const port3 = await freePort();
    server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-conflict.sqlite'), port3);
    const base3 = server.baseUrl;
    await browser.setViewport(1280, 900, false);
    await pageReady(browser, base3);
    const login3 = await loginAdmin(browser);
    assert.equal(login3.vault, true);
    const seed3 = await browser.evaluate(async () => {
      const headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrfToken };
      const statuses = [];
      for (let i = 0; i < 61; i++) {
        const r = await fetch('/api/accounts', { method: 'POST', headers, body: JSON.stringify({ account: 'bulk-' + i, email: 'bulk' + i + '@example.com', password: 'BulkPass-' + i, tags: ['批量'] }) });
        statuses.push(r.status);
        await r.text();
      }
      await loadAccounts();
      return { all201: statuses.every((s) => s === 201), count: state.accounts.length };
    });
    assert.equal(seed3.all201, true);
    assert.equal(seed3.count, 61);
    const conflictMark = browser.requests.length;
    // 先打开迁移弹窗（此时服务器仍 legacy），再直接调 API 开始迁移并挂上「并发迁移端」watcher：
    // 后端 migrating 时已拦截旧 v2 写接口，因此冲突来自另一个持有同一 VaultKey 的迁移客户端先提交了目标行。
    const conflictSetup = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkMigrateBtn').click();
      await sleep(550);
      const created = await AVZK.createKeyBundle('Conflict-User-Key-2026!');
      let vk;
      try { vk = await AVZK.importVaultKey(created.vaultKeyRaw); } finally { AVZK.wipe(created.vaultKeyRaw); }
      const start = await apiFetch('/api/zk/migration/start', { method: 'POST', body: JSON.stringify({ password: 'Adm1n!Passw0rd', key_bundle: created.bundle }), skipAuthRedirect: true });
      const src = await apiFetch('/api/zk/migration/source');
      // 目标选在最后一批（索引 60）：并发迁移客户端在第一批完成后把它转成 v3；本页随后对它的旧 version 提交会冲突。
      // 场景 3 模拟两个迁移客户端共享同一 VaultKey 并发迁移；后端 migrating 时已禁止旧 v2 业务写接口，冲突只能来自另一迁移端。
      const target = src.records[60];
      const targetBase = AVZK.normalizeStoredAccount(target.data);
      const tnow = Date.now();
      const competingPlain = { ...targetBase, password: 'Competing-Client-Pass', created_at: targetBase.created_at || tnow, updated_at: targetBase.updated_at || targetBase.created_at || tnow };
      const competingCiphertext = await AVZK.encryptRecord(vk, target.id, AVZK.serializeStoredAccount(competingPlain));
      const watcher = { done: false, busy: false, status: 0, ok: false, version: 0, response: '', convertedSeen: 0, targetId: target.id, targetAccount: target.data.account, targetVersion: target.version, error: '' };
      window.__conflictWatcher = watcher;
      watcher.timer = setInterval(async () => {
        if (watcher.done || watcher.busy || !state.csrfToken) return;
        watcher.busy = true;
        try {
          const snap = await apiFetch('/api/zk/records');
          watcher.convertedSeen = snap.records.length;
          if (snap.records.length >= 20) {
            const result = await apiFetch('/api/zk/migration/chunk', {
              method: 'POST',
              body: JSON.stringify({ records: [{ id: target.id, version: target.version, ciphertext: competingCiphertext }] }),
            });
            watcher.status = 200;
            watcher.ok = Boolean(result && result.results && result.results[0] && result.results[0].ok);
            watcher.version = result && result.results && result.results[0] ? result.results[0].version : 0;
            watcher.response = JSON.stringify(result).slice(0, 300);
            watcher.done = true;
            clearInterval(watcher.timer);
          }
        } catch (e) {
          watcher.error = String((e && e.message) || e);
        } finally {
          watcher.busy = false;
        }
      }, 5);
      // 模拟页面刷新后重新获取状态：弹窗切到续传形态（服务器已有 bundle），用同一用户密钥解包。
      applyZkStatus(await apiFetch('/api/zk/status'));
      configureZkMigrateForm();
      return { startResumed: start.resumed, total: src.records.length, targetId: target.id, targetAccount: target.data.account, targetVersion: target.version, modalTitle: document.getElementById('zkMigrateTitle').textContent, user2Hidden: document.getElementById('zkMigrateUserKey2Block').classList.contains('hidden') };
    });
    assert.equal(conflictSetup.startResumed, false);
    assert.equal(conflictSetup.total, 61);
    assert.equal(conflictSetup.targetVersion, 1);
    assert.match(conflictSetup.modalTitle, /继续/);
    assert.equal(conflictSetup.user2Hidden, true);
    const conflictRun = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      document.getElementById('zkMigrateAdminPassword').value = 'Adm1n!Passw0rd';
      document.getElementById('zkMigrateUserKey').value = 'Conflict-User-Key-2026!';
      document.getElementById('zkMigrateAck').checked = true;
      document.getElementById('zkMigrateForm').requestSubmit();
      const t0 = Date.now();
      while (Date.now() - t0 < 60000) {
        await sleep(120);
        if (state.zk.state === 'active' && state.zk.unlocked && state.accounts.length === 61) break;
        const e = document.getElementById('zkMigrateError');
        if (!e.classList.contains('hidden') && e.textContent) break;
      }
      await sleep(400);
      const w = window.__conflictWatcher || {};
      if (w.timer) clearInterval(w.timer);
      const target = state.accounts.find((a) => a.id === w.targetId);
      const snap = await apiFetch('/api/zk/records');
      return {
        ms: Date.now() - t0, err: document.getElementById('zkMigrateError').textContent, enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked,
        count: state.accounts.length, modalHidden: document.getElementById('zkMigrateModal').classList.contains('hidden'),
        watcher: { done: Boolean(w.done), status: w.status, ok: Boolean(w.ok), version: w.version || 0, response: w.response || '', convertedSeen: w.convertedSeen, error: w.error || '' },
        target: target ? { id: target.id, account: target.account, email: target.email, password: target.password, version: target.version, tags: target.tags } : null,
        targetCipherV3: (() => { const r = snap.records.find((x) => x.id === w.targetId); return Boolean(r && r.ciphertext.startsWith('v3.') && r.version === target.version); })(),
        recordCount: snap.records.length,
        versions: snap.records.map((r) => r.version),
        snapshot: sessionStorage.getItem('vault_snapshot_v1'),
      };
    });
    assert.equal(conflictRun.err, '');
    assert.equal(conflictRun.enabled, true);
    assert.equal(conflictRun.zkState, 'active');
    assert.equal(conflictRun.unlocked, true);
    assert.equal(conflictRun.count, 61);
    assert.equal(conflictRun.modalHidden, true);
    assert.equal(conflictRun.watcher.done, true, '并发 watcher 应在迁移期间完成一次 v2 更新');
    assert.equal(conflictRun.watcher.status, 200, '并发迁移端 chunk 应成功（watcher: ' + JSON.stringify(conflictRun.watcher) + '）');
    assert.equal(conflictRun.watcher.ok, true, '并发迁移端 chunk 单条结果应成功（watcher: ' + JSON.stringify(conflictRun.watcher) + '）');
    assert.equal(conflictRun.watcher.version, 2);
    assert.ok(conflictRun.watcher.convertedSeen >= 20 && conflictRun.watcher.convertedSeen < 61, '并发迁移应发生在部分 v3 已转换之后');
    assert.ok(conflictRun.target, '目标记录应存在');
    assert.equal(conflictRun.target.account, conflictSetup.targetAccount);
    assert.equal(conflictRun.target.password, 'Competing-Client-Pass', '目标行最终明文应来自并发迁移端已提交的密文；本页冲突后重新 source 识别它已是 v3，不再覆盖');
    assert.equal(conflictRun.target.version, 2, '目标行由并发迁移端从 v1 转为 v3（版本 2），本页冲突的写入未生效');
    assert.equal(conflictRun.recordCount, 61);
    assert.equal(conflictRun.targetCipherV3, true);
    assert.equal(conflictRun.snapshot, null);
    const conflictReqPaths = browser.requests.slice(conflictMark).map((r) => r.method + ' ' + pathOf(r.url));
    const sourceGets = conflictReqPaths.filter((p) => p === 'GET /api/zk/migration/source').length;
    assert.ok(sourceGets >= 2, '发生冲突后应重新 source（初始 + 冲突重取；若剩余行已被并发端全部转换，重取即为空列表），实际 ' + sourceGets + ' 次：' + conflictReqPaths.filter((p) => p.includes('migration')).join(' | '));
    assert.ok(conflictReqPaths.filter((p) => p === 'POST /api/zk/migration/chunk').length >= 4, '本页应多次提交 chunk（含冲突批与重取后的剩余行）');
    assert.ok(conflictReqPaths.some((p) => p === 'POST /api/zk/migration/finalize'));
    assert.equal(browser.exceptions.length, 0, '页面不应有未捕获 JS 异常：' + browser.exceptions.join(' | '));
    ok('迁移版本冲突：并发迁移端先转 v3 使本页旧 version chunk 冲突 → 重新 source（共 ' + sourceGets + ' 次）→ 跳过已转行、仅重试剩余 v2 → 全量核对后 finalize', conflictRun.ms + 'ms；目标行最终为并发端密文 v2');

    // ---- 场景 4：legacy（v2）扫码登录回归：不生成 ECDH、不带 zk_public_key、consume 后直接进 v2 保险箱 ----
    killTree(server.child);
    server = null;
    await browser.clearCookies();
    console.log('\n[E2E-4] legacy 模式扫码登录回归（保持旧 v2 QR 行为）');
    const port4 = await freePort();
    server = await startServer(path.join(ROOT, '.dev', '.zk-e2e-legacy.sqlite'), port4);
    const base4 = server.baseUrl;
    await pageReady(browser, base4);
    const legacyQr = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      switchLoginTab('qr');
      const t0 = Date.now();
      while (Date.now() - t0 < 12000) {
        await sleep(120);
        if (state.qrLogin.active && state.qrLogin.qrToken) break;
        if (!document.getElementById('loginQrError').classList.contains('hidden')) break;
      }
      return {
        active: state.qrLogin.active, qrToken: state.qrLogin.qrToken,
        zkPublicKey: state.qrLogin.zkPublicKey, hasPrivate: Boolean(state.qrLogin.zkPrivateKey),
        loginZkEnabled: state.zk.loginZkEnabled, err: document.getElementById('loginQrError').textContent,
        status: document.getElementById('loginQrStatus').textContent,
      };
    });
    assert.equal(legacyQr.err, '');
    assert.equal(legacyQr.active, true);
    assert.equal(legacyQr.loginZkEnabled, false);
    assert.equal(legacyQr.zkPublicKey, '', 'legacy 模式不得生成或提交 zk_public_key');
    assert.equal(legacyQr.hasPrivate, false, 'legacy 模式不得生成临时 ECDH 私钥');
    const legacyAndroid = await simulateLegacyAndroidApproval({ baseUrl: base4, qrToken: legacyQr.qrToken, adminPassword: ADMIN_PASSWORD });
    assert.equal(legacyAndroid.inspect.zk_required, false);
    assert.equal(legacyAndroid.inspect.zk_public_key, null);
    const legacyDone = await browser.evaluate(async () => {
      const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
      const t0 = Date.now();
      while (Date.now() - t0 < 15000) {
        await sleep(120);
        if (state.authenticated && !document.getElementById('vaultView').classList.contains('hidden')) break;
        if (!document.getElementById('zkUnlockView').classList.contains('hidden')) break;
        if (!document.getElementById('loginQrError').classList.contains('hidden')) break;
      }
      await sleep(300);
      return {
        authenticated: state.authenticated, enabled: state.zk.enabled, zkState: state.zk.state, unlocked: state.zk.unlocked, vaultKey: Boolean(state.zk.vaultKey), accounts: state.accounts.length,
        vaultHidden: document.getElementById('vaultView').classList.contains('hidden'), zkUnlockHidden: document.getElementById('zkUnlockView').classList.contains('hidden'),
        qrActive: state.qrLogin.active, qrPrivate: Boolean(state.qrLogin.zkPrivateKey), qrToken: state.qrLogin.qrToken,
        loginError: document.getElementById('loginError').textContent, qrError: document.getElementById('loginQrError').textContent,
        migrateBtnHidden: document.getElementById('zkMigrateBtn').classList.contains('hidden'),
      };
    });
    assert.equal(legacyDone.authenticated, true);
    assert.equal(legacyDone.enabled, false);
    assert.equal(legacyDone.zkState, 'legacy');
    assert.equal(legacyDone.unlocked, false);
    assert.equal(legacyDone.vaultKey, false);
    assert.equal(legacyDone.vaultHidden, false, 'legacy 扫码成功后应直接进入 v2 保险箱');
    assert.equal(legacyDone.zkUnlockHidden, true, 'legacy 不得进入 v3 用户密钥解锁页');
    assert.equal(legacyDone.qrActive, false);
    assert.equal(legacyDone.qrPrivate, false);
    assert.equal(legacyDone.qrToken, '');
    assert.equal(legacyDone.loginError, '');
    assert.equal(legacyDone.qrError, '');
    assert.equal(legacyDone.migrateBtnHidden, false, 'legacy 登录后仍应显示迁移入口');
    assert.equal(browser.exceptions.length, 0, '页面不应有未捕获 JS 异常：' + browser.exceptions.join(' | '));
    ok('legacy 扫码登录回归：无 ECDH/无 zk_public_key/无 sealed key，consume 后直接进入 v2 保险箱，迁移入口仍在');

    // ---- 场景 5+：独立审计 B 的 Low+/High 回归（延迟响应锁后回填、配对码迟到、M-7、M-3/M-4/M-5/L-2/L-3 等） ----
    killTree(server.child);
    server = null;
    await browser.clearCookies();
    console.log('\n[E2E-5+] 审计 B 加固场景（延迟响应 / 迟到写回 / 导入语义 / 标签 CAS / broken 与 tagsBroken）');
    await runHardeningScenarios({ browser, startServer, killTree, freePort, ok });
    assert.equal(browser.exceptions.length, 0, '页面不应有未捕获 JS 异常：' + browser.exceptions.join(' | '));

    console.log('\n[E2E PASS] ' + summary.length + ' 组断言全部通过；未捕获页面 JS 异常 ' + browser.exceptions.length + ' 个。');
  } finally {
    if (server) killTree(server.child);
    await browser.close();
  }
}

main().catch((err) => {
  console.error('\n[E2E FAIL] ' + (err && err.stack ? err.stack : String(err)));
  process.exitCode = 1;
});
