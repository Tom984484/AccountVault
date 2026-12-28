// Web 前端回归测试：v3 备份恢复多服务同邮箱不丢不覆盖、扫码登录/登录失败不遗留 8 小时 Cookie 会话、v3 备份口令与迁移表单防密码管理器误填。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const ROOT = path.resolve('.');
const zkSrc = readFileSync(path.join(ROOT, '.dev', 'src', 'zk.js'), 'utf8');
const appSrc = readFileSync(path.join(ROOT, '.dev', 'src', 'app.js'), 'utf8');
const pageHtml = readFileSync(path.join(ROOT, '.dev', 'src', 'page.html'), 'utf8');

function makeNode(id = '') {
  const attrs = new Map();
  const classes = new Set();
  return {
    id,
    name: '',
    value: '',
    type: '',
    disabled: false,
    checked: false,
    placeholder: '',
    textContent: '',
    dataset: {},
    style: {},
    files: [],
    classList: {
      add(...cs) { cs.forEach((c) => classes.add(c)); },
      remove(...cs) { cs.forEach((c) => classes.delete(c)); },
      toggle(c, force) {
        const on = force === undefined ? !classes.has(c) : Boolean(force);
        if (on) classes.add(c); else classes.delete(c);
        return on;
      },
      contains(c) { return classes.has(c); },
    },
    setAttribute(k, v) { attrs.set(k, String(v)); if (k === 'name') this.name = String(v); },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    removeAttribute(k) { attrs.delete(k); },
    addEventListener() {},
    removeEventListener() {},
    focus() {},
    click() {},
    remove() {},
    appendChild() {},
    replaceChildren() {},
    prepend() {},
    closest() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    scrollTop: 0,
  };
}

function createWebHarness(fetchImpl) {
  const nodes = new Map();
  const getEl = (id) => {
    if (!nodes.has(id)) nodes.set(id, makeNode(id));
    return nodes.get(id);
  };
  const storage = new Map();
  const sandbox = {
    console,
    Date,
    Math,
    JSON,
    Map,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Error,
    Promise,
    Uint8Array,
    TextEncoder,
    TextDecoder,
    URL,
    Blob: globalThis.Blob,
    Headers: globalThis.Headers,
    crypto: globalThis.crypto,
    btoa: globalThis.btoa,
    atob: globalThis.atob,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    fetch: fetchImpl,
    localStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    sessionStorage: {
      getItem: () => null,
      setItem: () => {},
      removeItem: () => {},
    },
    document: {
      visibilityState: 'visible',
      getElementById: getEl,
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: (tag) => makeNode(tag),
      createElementNS: (_ns, tag) => makeNode(tag),
      createDocumentFragment: () => makeNode('frag'),
      createTextNode: (text) => ({ textContent: String(text) }),
      documentElement: makeNode('html'),
      addEventListener() {},
      body: makeNode('body'),
    },
    navigator: { clipboard: { writeText: async () => {} } },
    addEventListener() {},
    removeEventListener() {},
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    innerWidth: 1280,
    innerHeight: 800,
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.location = { origin: 'https://vault.example.com', href: 'https://vault.example.com/', reload() {} };

  const ctx = vm.createContext(sandbox);
  vm.runInContext(zkSrc, ctx);
  // 截断底部 DOM 事件绑定与自动启动，仅加载核心状态与业务逻辑函数，并导出内部函数与 state 供测试调用。
  const cutMarker = '/* ---------- 启动 ---------- */';
  const cutIdx = appSrc.indexOf(cutMarker);
  assert.ok(cutIdx > 0, 'app.js 必须包含启动分段标记');
  const headSrc = appSrc.slice(0, cutIdx);
  // 去掉事件监听器绑定段以前若有多处 $().addEventListener，空桩已吞掉；仅避免自动调用 bootstrapSession()
  vm.runInContext(
    headSrc +
    '\nglobalThis.__TEST__ = { state, AVZK, zkRestoreBackupRecords, completeQrLogin, pollQrLoginOnce, completeLogin, applyZkV3UiHints, configureZkMigrateForm, lockVault };\n',
    ctx
  );
  return { ...ctx.__TEST__, getEl, nodes };
}

test('AUD-04: v3 备份恢复多服务共享同一邮箱时不得按邮箱互相跳过或覆写，且保留无冲突源 ID', async () => {
  const remoteRecords = new Map();
  let remoteTags = { ciphertext: '', version: 0 };

  const h = createWebHarness(async (url, opts = {}) => {
    const u = String(url);
    const method = (opts.method || 'GET').toUpperCase();
    const body = opts.body ? JSON.parse(opts.body) : null;
    if (u === '/api/zk/records' && method === 'POST') {
      if (remoteRecords.has(body.id)) {
        return { ok: false, status: 409, json: async () => ({ error: 'record_exists' }) };
      }
      const rec = { id: body.id, ciphertext: body.ciphertext, version: 1, createdAt: 100, updatedAt: 100 };
      remoteRecords.set(body.id, rec);
      return { ok: true, status: 201, json: async () => ({ record: rec }) };
    }
    if (u.startsWith('/api/zk/records/') && method === 'PUT') {
      const id = decodeURIComponent(u.slice('/api/zk/records/'.length));
      const cur = remoteRecords.get(id);
      if (!cur) return { ok: false, status: 404, json: async () => ({ error: 'not_found' }) };
      if (cur.version !== body.version) return { ok: false, status: 409, json: async () => ({ error: 'version_conflict' }) };
      const next = { ...cur, ciphertext: body.ciphertext, version: cur.version + 1, updatedAt: 200 };
      remoteRecords.set(id, next);
      return { ok: true, status: 200, json: async () => ({ record: next }) };
    }
    if (u === '/api/zk/tags' && method === 'PUT') {
      remoteTags = { ciphertext: body.ciphertext, version: remoteTags.version + 1 };
      return { ok: true, status: 200, json: async () => ({ version: remoteTags.version }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  });

  const rawKey = new Uint8Array(32).fill(7);
  h.state.authenticated = true;
  h.state.csrfToken = 'csrf-token-1';
  h.state.zk.enabled = true;
  h.state.zk.state = 'active';
  h.state.zk.unlocked = true;
  h.state.zk.epoch = 1;
  h.state.zk.vaultKey = await h.AVZK.importVaultKey(rawKey);
  h.state.accounts = [];
  h.state.tags = [];

  // 场景 A：空库用 skip 恢复 3 条共用同一邮箱的不同服务账号（GitHub/Google/AWS）
  const normalized = {
    tags: ['工作', '开发'],
    tagsAll: ['工作', '开发'],
    recordDroppedTags: [],
    records: [
      { sourceId: '11111111-1111-4111-8111-111111111111', data: { account: 'GitHub', email: 'me@example.com', password: 'gh-password', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['开发'], created_at: 10, updated_at: 10 } },
      { sourceId: '22222222-2222-4222-8222-222222222222', data: { account: 'Google', email: 'me@example.com', password: 'gg-password', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'], created_at: 20, updated_at: 20 } },
      { sourceId: '33333333-3333-4333-8333-333333333333', data: { account: 'AWS', email: 'me@example.com', password: 'aws-password', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'], created_at: 30, updated_at: 30 } },
    ],
  };

  const resSkip = await h.zkRestoreBackupRecords(normalized, 'skip');
  assert.equal(resSkip.imported, 3, 'skip 模式空库恢复 3 条同邮箱不同服务账号应全部导入');
  assert.equal(resSkip.skipped, 0, '同批记录不得按邮箱互相跳过');
  assert.equal(h.state.accounts.length, 3);
  assert.deepEqual(
    h.state.accounts.map((a) => a.account).sort(),
    ['AWS', 'GitHub', 'Google']
  );

  // 场景 B：再次用 skip 恢复同一备份，应按 sourceId 全部幂等跳过（0 新增，3 跳过）
  const resRepeatSkip = await h.zkRestoreBackupRecords(normalized, 'skip');
  assert.equal(resRepeatSkip.imported, 0, '重复 skip 恢复应按保留的 sourceId 幂等跳过');
  assert.equal(resRepeatSkip.skipped, 3);
  assert.equal(h.state.accounts.length, 3);

  // 场景 C：用 overwrite 恢复包含 1 条已有 ID 更新 + 1 条同邮箱新服务的备份
  const normalizedOverwrite = {
    tags: ['工作', '开发'],
    tagsAll: ['工作', '开发'],
    recordDroppedTags: [],
    records: [
      { sourceId: '11111111-1111-4111-8111-111111111111', data: { account: 'GitHub', email: 'me@example.com', password: 'gh-password-v2', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['开发'], created_at: 10, updated_at: 50 } },
      { sourceId: '44444444-4444-4444-8444-444444444444', data: { account: 'Cloudflare', email: 'me@example.com', password: 'cf-password', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'], created_at: 40, updated_at: 40 } },
    ],
  };
  const resOverwrite = await h.zkRestoreBackupRecords(normalizedOverwrite, 'overwrite');
  assert.equal(resOverwrite.overwritten, 1, '仅匹配同 ID 的 GitHub 应被覆盖');
  assert.equal(resOverwrite.imported, 1, '不同 ID 的 Cloudflare 即使同邮箱也必须新建，不得覆盖 Google/AWS');
  assert.equal(h.state.accounts.length, 4);
  assert.equal(h.state.accounts.find((a) => a.account === 'GitHub').password, 'gh-password-v2');
  assert.equal(h.state.accounts.find((a) => a.account === 'Google').password, 'gg-password');
  assert.equal(h.state.accounts.find((a) => a.account === 'AWS').password, 'aws-password');
  assert.equal(h.state.accounts.find((a) => a.account === 'Cloudflare').password, 'cf-password');
});

test('AUD-12: 扫码登录失败/拒绝及在途取消后必须触发 /api/logout 撤销已签发服务端会话', async () => {
  const logoutCalls = [];
  const h = createWebHarness(async (url, opts = {}) => {
    const u = String(url);
    if (u === '/api/logout') {
      logoutCalls.push({ method: opts.method, csrf: opts.headers && opts.headers['X-CSRF-Token'] });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    if (u === '/api/zk/status') {
      return { ok: false, status: 500, json: async () => ({ error: 'boom' }) };
    }
    if (u === '/api/qr-login/poll') {
      // 模拟在途轮询期间用户切换标签取消了扫码流程
      h.state.qrLogin.active = false;
      return { ok: true, status: 200, json: async () => ({ status: 'consumed', csrfToken: 'csrf-late-consumed' }) };
    }
    return { ok: true, status: 200, json: async () => ({}) };
  });

  // 1) completeQrLogin 在 /api/zk/status 失败时，必须调用 /api/logout 撤销刚签发会话
  h.state.qrLogin.active = true;
  h.state.qrLogin.seq = 1;
  h.state.qrLogin.qrToken = 'qr-token-1';
  await h.completeQrLogin(h.state.qrLogin, 1, { csrfToken: 'csrf-qr-fail-1', zk_required: true, serverNow: Date.now() });
  assert.equal(logoutCalls.length, 1, 'completeQrLogin 失败路径必须调用 /api/logout');
  assert.equal(logoutCalls[0].csrf, 'csrf-qr-fail-1');

  // 2) completeQrLogin 在 v3 密钥解封失败时，同样必须调用 /api/logout
  const logoutCalls2 = [];
  const h2 = createWebHarness(async (url, opts = {}) => {
    const u = String(url);
    if (u === '/api/logout') {
      logoutCalls2.push({ csrf: opts.headers && opts.headers['X-CSRF-Token'] });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    if (u === '/api/zk/status') {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          zk_enabled: true,
          zk_state: 'active',
          key_bundle: { version: 3, kdf: 'PBKDF2-SHA256', iterations: 600000, salt: 'a'.repeat(43), verifier: 'b'.repeat(43), keyCheck: 'c'.repeat(43), keyWrap: { iv: 'd'.repeat(16), ciphertext: 'e'.repeat(64) } },
        }),
      };
    }
    return { ok: true, status: 200, json: async () => ({}) };
  });
  h2.state.qrLogin.active = true;
  h2.state.qrLogin.seq = 2;
  h2.state.qrLogin.qrToken = 'qr-token-2';
  h2.state.qrLogin.zkPrivateKey = null; // 触发解封失败
  await h2.completeQrLogin(h2.state.qrLogin, 2, { csrfToken: 'csrf-qr-fail-2', zk_required: true, zk_sealed_key: null, serverNow: Date.now() });
  assert.equal(logoutCalls2.length, 1, 'completeQrLogin 解封失败路径必须调用 /api/logout');
  assert.equal(logoutCalls2[0].csrf, 'csrf-qr-fail-2');

  // 3) pollQrLoginOnce 在途取消后返回 consumed，必须尽力调用 /api/logout
  h.state.qrLogin.active = true;
  h.state.qrLogin.seq = 3;
  h.state.qrLogin.qrToken = 'qr-token-3';
  h.state.qrLogin.pollSecret = 'poll-secret-3';
  h.state.qrLogin.expiresAt = Date.now() + 60_000;
  h.state.qrLogin.polling = false;
  await h.pollQrLoginOnce();
  assert.equal(logoutCalls.length, 2, 'pollQrLoginOnce 迟到 consumed 必须撤销已签发的会话');
  assert.equal(logoutCalls[1].csrf, 'csrf-late-consumed');

  // 4) completeLogin 阶段 /api/zk/status 失败也必须调用 /api/logout
  await h.completeLogin({ csrfToken: 'csrf-login-fail', serverNow: Date.now() });
  assert.equal(logoutCalls.length, 3, 'completeLogin 失败路径必须调用 /api/logout');
  assert.equal(logoutCalls[2].csrf, 'csrf-login-fail');

  // 5) pollQrLoginOnce 在途取消后若 apiFetch 抛错，catch 分支检查 res 时不得抛出 ReferenceError
  const hErr = createWebHarness(async (url) => {
    if (String(url) === '/api/qr-login/poll') {
      hErr.state.qrLogin.active = false;
      throw new Error('network_reset');
    }
    return { ok: true, status: 200, json: async () => ({}) };
  });
  hErr.state.qrLogin.active = true;
  hErr.state.qrLogin.seq = 4;
  hErr.state.qrLogin.qrToken = 'qr-token-4';
  hErr.state.qrLogin.pollSecret = 'poll-secret-4';
  hErr.state.qrLogin.expiresAt = Date.now() + 60_000;
  hErr.state.qrLogin.polling = false;
  await assert.doesNotReject(
    () => hErr.pollQrLoginOnce(),
    'pollQrLoginOnce 在途取消且轮询抛错时不得触发 ReferenceError'
  );
  assert.equal(hErr.state.qrLogin.polling, false);
});

test('AUD-13: v3 模式下备份口令输入框解除管理员密码自动填充绑定，迁移表单不再混用 admin username 与用户密钥', () => {
  const h = createWebHarness(async () => ({ ok: true, status: 200, json: async () => ({}) }));
  const pwd = h.getEl('backupAdminPassword');
  pwd.setAttribute('autocomplete', 'current-password');
  pwd.name = 'admin-password';
  const exportUser = h.getEl('backupExportUsername');
  exportUser.value = 'admin';
  const restoreUser = h.getEl('backupRestoreUsername');
  restoreUser.value = 'admin';

  // v3 active 模式
  h.state.zk.enabled = true;
  h.state.zk.state = 'active';
  h.applyZkV3UiHints();
  assert.notEqual(pwd.getAttribute('autocomplete'), 'current-password', 'v3 模式下备份口令不得保留 autocomplete=current-password');
  assert.notEqual(pwd.name, 'admin-password', 'v3 模式下备份口令不得保留 name=admin-password');
  assert.equal(exportUser.disabled, true, 'v3 模式下应禁用导出表单的隐藏 admin username');
  assert.equal(restoreUser.disabled, true, 'v3 模式下应禁用恢复表单的隐藏 admin username');

  // legacy 模式应恢复管理员密码语义
  h.state.zk.enabled = false;
  h.state.zk.state = 'legacy';
  h.applyZkV3UiHints();
  assert.equal(pwd.getAttribute('autocomplete'), 'current-password');
  assert.equal(pwd.name, 'admin-password');
  assert.equal(exportUser.disabled, false);
  assert.equal(restoreUser.disabled, false);

  // 检查 page.html：zkMigrateForm 内不再嵌入隐藏 username=admin，避免浏览器把用户密钥误存为管理员密码
  const migrateFormMatch = pageHtml.match(/<form id="zkMigrateForm"[\s\S]*?<\/form>/);
  assert.ok(migrateFormMatch, 'page.html 必须包含 #zkMigrateForm');
  assert.doesNotMatch(migrateFormMatch[0], /name="username"/, '#zkMigrateForm 不得携带隐藏 username="admin" 诱发密码管理器覆盖管理员密码');
});
