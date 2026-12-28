// Worker 后端回归测试：限流窗口/锁定期不变量、二次验密与配对码防放大、未分组文本导出、密钥轮换升级覆盖自定义标签。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const ROOT = path.resolve('.');
const workerSrc = readFileSync(path.join(ROOT, 'backend', 'worker.js'), 'utf8') +
  '\nexport { resetSchemaCache, reserveLoginAttempt, recordLoginFailure, purgeExpiredLoginLimits, reserveReauthAttempt, recordReauthFailure, reserveQrLoginCreateAttempt, encryptRecordV2, decryptRecord, TAGS_META_AAD_ID, TAGS_META_KEY, RATE_WINDOW_MS };\n';
const workerMod = await import('data:text/javascript;base64,' + Buffer.from(workerSrc, 'utf8').toString('base64'));
const worker = workerMod.default;

const ADMIN_PASSWORD = 'Adm1n!Passw0rd';
const ENCRYPTION_KEY = 'new-encryption-key-0123456789abcdef-XYZ';
const ENCRYPTION_KEY_OLD = 'old-encryption-key-fedcba9876543210-ABC';
const BASE = 'https://vault.example.com';

function createD1() {
  const raw = new DatabaseSync(':memory:');
  const kind = (sql) => {
    const s = sql.trimStart().toUpperCase();
    return s.startsWith('SELECT') || s.startsWith('PRAGMA') || s.startsWith('WITH') ? 'rows' : 'run';
  };
  class Stmt {
    constructor(sql) { this.sql = sql; this.args = []; }
    bind(...args) { this.args = args; return this; }
    _sync() {
      const st = raw.prepare(this.sql);
      if (kind(this.sql) === 'rows') return { results: st.all(...this.args), success: true, meta: {} };
      const info = st.run(...this.args);
      return { results: [], success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } };
    }
    async all() { return this._sync(); }
    async first(col) {
      const row = raw.prepare(this.sql).get(...this.args);
      return row ? (col ? row[col] : row) : null;
    }
    async run() { return this._sync(); }
  }
  return {
    prepare(sql) { return new Stmt(sql); },
    async batch(stmts) {
      raw.exec('BEGIN');
      try {
        const out = stmts.map((s) => s._sync());
        raw.exec('COMMIT');
        return out;
      } catch (err) {
        try { raw.exec('ROLLBACK'); } catch { /* ignore */ }
        throw err;
      }
    },
    async exec(sql) { raw.exec(sql); return { count: 0, duration: 0 }; },
    _raw: raw,
  };
}

function makeEnv(extraEnv = {}) {
  workerMod.resetSchemaCache();
  const db = createD1();
  const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };
  return {
    env: { DB: db, ADMIN_PASSWORD, ENCRYPTION_KEY, ...extraEnv },
    db,
    ctx,
  };
}

async function call(harness, pathname, opts = {}) {
  const { method = 'GET', body, cookie, csrf, bearer, ip = '198.51.100.10', origin = true, headers: extra = {} } = opts;
  const url = new URL(pathname, BASE);
  const headers = new Headers(extra);
  headers.set('CF-Connecting-IP', ip);
  if (cookie) headers.set('Cookie', cookie);
  if (csrf) headers.set('X-CSRF-Token', csrf);
  if (bearer) headers.set('Authorization', 'Bearer ' + bearer);
  if (origin && method !== 'GET' && method !== 'HEAD') headers.set('Origin', BASE);
  let payload;
  if (body !== undefined) {
    headers.set('Content-Type', 'application/json');
    payload = JSON.stringify(body);
  }
  const res = await worker.fetch(new Request(url.href, { method, headers, body: payload }), harness.env, harness.ctx);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-json */ }
  return { status: res.status, headers: res.headers, text, json };
}

async function login(harness, ip = '198.51.100.11') {
  const res = await call(harness, '/api/login', { method: 'POST', body: { password: ADMIN_PASSWORD }, ip });
  assert.equal(res.status, 200);
  const cookie = (res.headers.get('set-cookie') || '').split(';')[0];
  return { cookie, csrf: res.json.csrfToken };
}

test('限流活跃锁定不可在窗口边界被提前清零，且指数退避可升级至 16m/32m/60m 且不被过期清理抹除', async () => {
  const h = makeEnv();
  // 初始化 schema
  await call(h, '/api/status');
  const req = new Request(`${BASE}/api/login`, {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '198.51.100.90' },
  });
  const t0 = 1_700_000_000_000;
  // 第 1 轮在 t0 失败 4 次，第 5 次在窗口快满（t0 + 14m50s）时触发 60 秒锁定
  for (let i = 0; i < 4; i++) {
    const g = await workerMod.reserveLoginAttempt(h.env, req, t0 + i * 1000);
    assert.equal(g.blocked, false);
    await workerMod.recordLoginFailure(h.env, req, t0 + i * 1000);
  }
  const lockTriggerAt = t0 + workerMod.RATE_WINDOW_MS - 10_000;
  const g5 = await workerMod.reserveLoginAttempt(h.env, req, lockTriggerAt);
  assert.equal(g5.blocked, false);
  const f5 = await workerMod.recordLoginFailure(h.env, req, lockTriggerAt);
  assert.equal(f5.retryAfterSeconds, 60);

  // 刚跨过 15 分钟窗口边界（仅锁定后 11 秒），仍在 60 秒锁定期内，必须保持锁定
  const acrossBoundary = t0 + workerMod.RATE_WINDOW_MS + 1_000;
  const gBlocked = await workerMod.reserveLoginAttempt(h.env, req, acrossBoundary);
  assert.equal(gBlocked.blocked, true, '跨过窗口边界后活跃锁定不得被清除');
  assert.ok(gBlocked.retryAfterSeconds >= 45);

  // 锁定到期后立即跑清理任务，不应抹除冷却期内的 lv 退避级别
  const afterLock1 = lockTriggerAt + 61_000;
  await workerMod.purgeExpiredLoginLimits(h.env, afterLock1);

  // 连续触发多轮失败，验证退避阶梯能顺利爬升至 120s -> 240s -> 480s -> 960s -> 1920s -> 3600s
  let now = afterLock1;
  const expectedLockSecs = [120, 240, 480, 960, 1920, 3600];
  for (const expectedSec of expectedLockSecs) {
    let lockedSec = 0;
    for (let attempt = 0; attempt < 5; attempt++) {
      const g = await workerMod.reserveLoginAttempt(h.env, req, now + attempt * 100);
      assert.equal(g.blocked, false, `expected unlocked before attempt ${attempt} for lock ${expectedSec}s`);
      const f = await workerMod.recordLoginFailure(h.env, req, now + attempt * 100);
      lockedSec = f.retryAfterSeconds;
    }
    assert.equal(lockedSec, expectedSec, `退避锁定应升至 ${expectedSec} 秒`);
    // 在锁定期中段验证跨过 15 分钟窗口后依然锁定
    const midLock = now + Math.floor(expectedSec * 500);
    const midGate = await workerMod.reserveLoginAttempt(h.env, req, midLock);
    assert.equal(midGate.blocked, true, `${expectedSec}s 锁定期中段必须保持锁定`);
    now = now + 400 + expectedSec * 1000 + 1000;
    await workerMod.purgeExpiredLoginLimits(h.env, now);
  }

  // 完整静默满 15 分钟后再尝试，退避级别应自然归零
  const quietAfter = now + workerMod.RATE_WINDOW_MS + 1000;
  await workerMod.purgeExpiredLoginLimits(h.env, quietAfter);
  for (let i = 0; i < 4; i++) {
    const g = await workerMod.reserveLoginAttempt(h.env, req, quietAfter + i * 100);
    assert.equal(g.blocked, false);
    await workerMod.recordLoginFailure(h.env, req, quietAfter + i * 100);
  }
  const gReset = await workerMod.reserveLoginAttempt(h.env, req, quietAfter + 500);
  assert.equal(gReset.blocked, false);
  const fReset = await workerMod.recordLoginFailure(h.env, req, quietAfter + 500);
  assert.equal(fReset.retryAfterSeconds, 60, '完整冷却后退避等级应重置回 60 秒');
});

test('二次验密 IP 桶阻止通过新铸造移动设备放大爆破，且配对码生成受 IP 限流约束', async () => {
  const h = makeEnv();
  const session = await login(h, '198.51.100.20');
  const attackerIp = '198.51.100.77';

  // 先验证配对码生成受限流（连续请求超过阈值会返回 429）
  const pairCodes = [];
  let pairRateLimited = false;
  for (let i = 0; i < 15; i++) {
    const res = await call(h, '/api/mobile/pair/create', {
      method: 'POST',
      cookie: session.cookie,
      csrf: session.csrf,
      ip: '198.51.100.21',
    });
    if (res.status === 429) {
      pairRateLimited = true;
      break;
    }
    assert.equal(res.status, 201);
    pairCodes.push(res.json.pair_code);
  }
  assert.equal(pairRateLimited, true, 'POST /api/mobile/pair/create 应存在每 IP 限流');
  assert.ok(pairCodes.length >= 4, '正常用户仍可生成若干配对码');

  // 使用不同配对码从同一攻击者 IP 兑换 4 台不同设备并轮流爆破 /api/mobile/reauth
  // 若缺少 IP 级二次验密桶，4 台设备各 4 次错误（共 16 次）将全部放行返回 401
  const tokens = [];
  for (let i = 0; i < 4; i++) {
    const ex = await call(h, '/api/mobile/pair/exchange', {
      method: 'POST',
      origin: false,
      ip: attackerIp,
      body: {
        pairCode: pairCodes[i],
        deviceId: `dev-reauth-test-${String(i).padStart(4, '0')}`,
        deviceName: `Phone ${i}`,
      },
    });
    assert.equal(ex.status, 200);
    tokens.push(ex.json.accessToken);
  }

  let blockedByIpReauth = false;
  let totalWrongAccepted = 0;
  for (let d = 0; d < tokens.length && !blockedByIpReauth; d++) {
    for (let k = 0; k < 4; k++) {
      const r = await call(h, '/api/mobile/reauth', {
        method: 'POST',
        origin: false,
        bearer: tokens[d],
        ip: attackerIp,
        body: { password: `wrong-${d}-${k}` },
      });
      if (r.status === 429) {
        blockedByIpReauth = true;
        break;
      }
      assert.equal(r.status, 401);
      totalWrongAccepted++;
    }
  }
  assert.equal(blockedByIpReauth, true, '同一 IP 轮换多台设备爆破二次验密必须在 IP 阈值内触发 429');
  assert.ok(totalWrongAccepted <= 15, `单 IP 跨设备二次验密放行次数过多: ${totalWrongAccepted}`);
});

test('未分组 (__UNTAGGED__) 批量文本导出可正常返回未分组账号，其他保留名称仍返回 400', async () => {
  const h = makeEnv();
  const session = await login(h, '198.51.100.30');

  // 创建一条未分组账号与一条带标签账号
  let res = await call(h, '/api/accounts', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.30',
    body: { account: 'untagged-user', email: 'u@example.com', password: 'Pass-Untagged-1', tags: [] },
  });
  assert.equal(res.status, 201);
  res = await call(h, '/api/accounts', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.30',
    body: { account: 'work-user', email: 't@example.com', password: 'Pass-Tagged-1', tags: ['工作'] },
  });
  assert.equal(res.status, 201);

  // __UNTAGGED__ 必须允许导出，且仅包含未分组账号
  const untaggedRes = await call(h, '/api/accounts/text-export', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.30',
    body: { password: ADMIN_PASSWORD, tag: '__UNTAGGED__' },
  });
  assert.equal(untaggedRes.status, 200, '__UNTAGGED__ 导出不应被误判为非法保留标签');
  assert.equal(untaggedRes.json.count, 1);
  assert.match(untaggedRes.json.text, /untagged-user----Pass-Untagged-1/);
  assert.doesNotMatch(untaggedRes.json.text, /work-user/);

  // 小写变体与其他保留名称仍被拒绝
  for (const reserved of ['__ALL__', '__all__', '__overview__', '__OVERVIEW__', '__untagged__', '全部账号', '未分组']) {
    const r = await call(h, '/api/accounts/text-export', {
      method: 'POST',
      cookie: session.cookie,
      csrf: session.csrf,
      ip: '198.51.100.30',
      body: { password: ADMIN_PASSWORD, tag: reserved },
    });
    assert.equal(r.status, 400, `保留标签 ${reserved} 必须被拒绝`);
    assert.equal(r.json.code, 'reserved_tag_name');
  }
});

test('POST /api/maintenance/upgrade-v1 覆盖 vault_meta.custom_tags 密钥轮换升级且移除旧密钥后标签可读写', async () => {
  // 先用旧密钥环境创建带自定义标签的账号
  const h = makeEnv({ ENCRYPTION_KEY: ENCRYPTION_KEY_OLD });
  let session = await login(h, '198.51.100.40');
  let res = await call(h, '/api/tags', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.40',
    body: { name: '重要分组' },
  });
  assert.equal(res.status, 201);
  res = await call(h, '/api/accounts', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.40',
    body: { account: 'rot-user', email: 'rot@example.com', password: 'Rot-Pass-1', tags: ['重要分组'] },
  });
  assert.equal(res.status, 201);

  // 轮换到新密钥 + 配置 ENCRYPTION_KEY_OLD，重新登录（会话密文由旧密钥切换）
  h.env.ENCRYPTION_KEY = ENCRYPTION_KEY;
  h.env.ENCRYPTION_KEY_OLD = ENCRYPTION_KEY_OLD;
  session = await login(h, '198.51.100.41');

  // dryRun 必须同时检出待升级账号 + 待升级 custom_tags
  res = await call(h, '/api/maintenance/upgrade-v1', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.41',
    body: { password: ADMIN_PASSWORD, dryRun: true },
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.pendingCount, 2, 'dryRun 应包含 1 条账号 + 1 条 custom_tags 元数据');

  // 执行升级
  res = await call(h, '/api/maintenance/upgrade-v1', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.41',
    body: { password: ADMIN_PASSWORD, dryRun: false },
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.upgraded, 2);

  // 彻底移除 ENCRYPTION_KEY_OLD 后，自定义标签必须可正常读取和新增，不得返回 422 tag_metadata_unreadable
  delete h.env.ENCRYPTION_KEY_OLD;
  res = await call(h, '/api/tags', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.41',
    body: { name: '轮换后新标签' },
  });
  assert.equal(res.status, 201, '移除旧密钥后自定义标签写入必须成功');
  assert.ok(res.json.tags.includes('重要分组'));
  assert.ok(res.json.tags.includes('轮换后新标签'));
});

const VALID_KEY_BUNDLE = JSON.parse(readFileSync(path.join(ROOT, 'docs', 'ZK_TEST_VECTORS.json'), 'utf8')).keyBundle.bundle;

test('v2→v3 迁移 start 预检不可解密记录或 custom_tags 时回滚为 legacy 并返回 422', async () => {
  const validBundle = VALID_KEY_BUNDLE;

  // 场景 A：muse_accounts 存在无法解密的旧记录
  {
    const h = makeEnv();
    const session = await login(h, '198.51.100.51');
    h.db._raw.prepare(
      'INSERT INTO muse_accounts (id, payload, created_at, updated_at, version) VALUES (?, ?, 0, 0, 1)'
    ).run('bad-record-1234', 'v2.invalid_iv.invalid_cipher');

    const res = await call(h, '/api/zk/migration/start', {
      method: 'POST',
      cookie: session.cookie,
      csrf: session.csrf,
      ip: '198.51.100.51',
      body: { password: ADMIN_PASSWORD, key_bundle: validBundle },
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.code, 'migration_record_unreadable');
    assert.equal(
      h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key = 'zk_state'").get()?.payload,
      'legacy',
      '存在不可解密账号时必须回滚 zk_state 至 legacy'
    );
    assert.equal(
      h.db._raw.prepare("SELECT COUNT(*) AS n FROM vault_meta WHERE key IN ('zk_key_bundle', 'zk_migration_manifest')").get().n,
      0
    );
  }

  // 场景 B：vault_meta.custom_tags 无法解密
  {
    const h = makeEnv();
    const session = await login(h, '198.51.100.52');
    h.db._raw.prepare(
      "INSERT INTO vault_meta (key, payload, updated_at) VALUES ('custom_tags', ?, 0)"
    ).run('v2.corrupt_iv.corrupt_tags');

    const res = await call(h, '/api/zk/migration/start', {
      method: 'POST',
      cookie: session.cookie,
      csrf: session.csrf,
      ip: '198.51.100.52',
      body: { password: ADMIN_PASSWORD, key_bundle: validBundle },
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.code, 'tag_metadata_unreadable');
    assert.equal(
      h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key = 'zk_state'").get()?.payload,
      'legacy',
      'custom_tags 不可解密时必须回滚 zk_state 至 legacy'
    );
    assert.equal(
      h.db._raw.prepare("SELECT COUNT(*) AS n FROM vault_meta WHERE key IN ('zk_key_bundle', 'zk_migration_manifest')").get().n,
      0
    );
  }
});

test('v2→v3 迁移 finalize 删除 zk_migration_manifest 带 owner 归属条件，并发败者不会误删赢家 manifest', async () => {
  const h = makeEnv();
  const session = await login(h, '198.51.100.53');
  const validBundle = VALID_KEY_BUNDLE;
  const startRes = await call(h, '/api/zk/migration/start', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.53',
    body: { password: ADMIN_PASSWORD, key_bundle: validBundle },
  });
  assert.equal(startRes.status, 201);

  // 拦截 D1 batch：模拟另一并发 finalize 已先认领 owner token（zk_state 变为 migrating:winner）
  const origBatch = h.db.batch.bind(h.db);
  let intercepted = false;
  h.db.batch = async (stmts) => {
    if (!intercepted && stmts.some((s) => /DELETE FROM vault_meta WHERE key = 'zk_migration_manifest'/.test(s.sql))) {
      intercepted = true;
      const manifestDel = stmts.find((s) => /DELETE FROM vault_meta WHERE key = 'zk_migration_manifest'/.test(s.sql));
      assert.match(
        manifestDel.sql,
        /EXISTS\s*\(\s*SELECT 1 FROM vault_meta WHERE key = 'zk_state' AND payload = \?\s*\)/,
        '删除 zk_migration_manifest 必须附带 zk_state owner 归属条件'
      );
      h.db._raw.prepare("UPDATE vault_meta SET payload = 'migrating:winner-owner' WHERE key = 'zk_state'").run();
    }
    return origBatch(stmts);
  };

  const validTagsCipher = 'v3.' + 'A'.repeat(16) + '.' + 'B'.repeat(24);
  const finRes = await call(h, '/api/zk/migration/finalize', {
    method: 'POST',
    cookie: session.cookie,
    csrf: session.csrf,
    ip: '198.51.100.53',
    body: { tags_ciphertext: validTagsCipher },
  });
  assert.equal(intercepted, true);
  assert.equal(finRes.status, 409);
  assert.equal(finRes.json.code, 'migration_finalize_conflict');
  assert.ok(
    h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key = 'zk_migration_manifest'").get(),
    '并发败者绝不能删除属于赢家的 zk_migration_manifest'
  );
});
