// v3 零知识协议、迁移状态机、旧客户端门禁、QR 密钥中转及第二轮审计关键回归的本地动态测试。
// 运行：node .dev/verify-zk.mjs
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';

const ROOT = path.resolve('.');
const WORKER_MJS = path.join(ROOT, '.dev', '.worker-under-test.mjs');
// resetSchemaCache 仅用于同一进程内创建多个独立 D1 测试库时重置 isolate 级初始化缓存。
writeFileSync(WORKER_MJS, readFileSync(path.join(ROOT, 'backend', 'worker.js'), 'utf8') + '\nexport { resetSchemaCache };\n');
const workerModule = await import(pathToFileURL(WORKER_MJS).href + '?t=' + Date.now());
const worker = workerModule.default;
const vectors = JSON.parse(readFileSync(path.join(ROOT, 'docs', 'ZK_TEST_VECTORS.json'), 'utf8'));
const ADMIN_PASSWORD = 'Adm1n!Passw0rd';
const ENCRYPTION_KEY = 'local-dev-encryption-key-0123456789abcdef-XYZ';
const BASE = 'https://vault.example.com';
const te = new TextEncoder();
const b64u = (v) => Buffer.from(v).toString('base64url');
const unb64u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));

let checks = 0;
function ok(condition, message) {
  checks++;
  assert.ok(condition, message);
}
function eq(actual, expected, message) {
  checks++;
  assert.deepEqual(actual, expected, message);
}

function createD1() {
  const raw = new DatabaseSync(':memory:');
  let beforeBatch = null;
  let beforeFirstRead = null;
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
      if (beforeFirstRead) await beforeFirstRead(this.sql, this.args);
      const row = raw.prepare(this.sql).get(...this.args);
      return row ? (col ? row[col] : row) : null;
    }
    async run() { return this._sync(); }
  }
  return {
    prepare(sql) { return new Stmt(sql); },
    async batch(stmts) {
      if (beforeBatch) beforeBatch(stmts);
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
    setBeforeBatch(fn) { beforeBatch = fn; },
    setBeforeFirstRead(fn) { beforeFirstRead = fn; },
  };
}

function makeEnv() {
  workerModule.resetSchemaCache();
  const db = createD1();
  const tasks = [];
  const ctx = { waitUntil(p) { tasks.push(Promise.resolve(p)); } };
  return { env: { DB: db, ADMIN_PASSWORD, ENCRYPTION_KEY }, db, ctx, tasks };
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
  try { json = JSON.parse(text); } catch { /* html */ }
  return { status: res.status, headers: res.headers, text, json };
}

async function login(harness, ip = '198.51.100.11') {
  const res = await call(harness, '/api/login', { method: 'POST', body: { password: ADMIN_PASSWORD }, ip });
  eq(res.status, 200, 'admin login succeeds');
  const cookie = (res.headers.get('set-cookie') || '').split(';')[0];
  return { cookie, csrf: res.json.csrfToken };
}

/**
 * 用可暂停的 ReadableStream 发送分块 JSON（不设 Content-Length），模拟慢请求/无长度超限。
 * 返回 finish() 后才发送剩余部分并关闭；用于复现路由门禁与最终提交之间的 TOCTOU。
 */
async function startStreamedJsonCall(harness, pathname, { cookie, csrf, first, rest = '', ip = '198.51.100.12' }) {
  let controller;
  let canceled = false;
  const stream = new ReadableStream({
    start(c) { controller = c; c.enqueue(te.encode(first)); },
    cancel() { canceled = true; },
  });
  const headers = new Headers({
    'Content-Type': 'application/json',
    Origin: BASE,
    'CF-Connecting-IP': ip,
    Cookie: cookie,
    'X-CSRF-Token': csrf,
  });
  const line = `{"account":"slow@example.com","email":"slow@example.com","password":"Slow-Pass-1"`;
  void line;
  const req = new Request(new URL(pathname, BASE).href, { method: 'POST', headers, body: stream, duplex: 'half' });
  const promise = worker.fetch(req, harness.env, harness.ctx).then(async (response) => {
    const text = await response.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* ignore */ }
    return { status: response.status, headers: response.headers, text, json };
  });
  // 让 Worker 进入 handler 并停在 reader.read()；期间主线程仍可处理其他请求。
  await new Promise((resolve) => setTimeout(resolve, 80));
  return {
    promise,
    get canceled() { return canceled; },
    finish() {
      try {
        if (rest) controller.enqueue(te.encode(rest));
        controller.close();
      } catch { /* stream already cancelled by size guard */ }
      return promise;
    },
  };
}

// ---------- Web Crypto 参考实现（与生成向量的代码相同） ----------
async function pbkdf2(password, salt, iterations) {
  const material = await crypto.subtle.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, 256));
}
async function hkdf(ikm, salt, info) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, 256));
}
async function aesKey(bytes) {
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function encryptV3(keyBytes, plaintext, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(aad), tagLength: 128 }, await aesKey(keyBytes), te.encode(plaintext)));
  return `v3.${b64u(iv)}.${b64u(ct)}`;
}
async function decryptV3(keyBytes, ciphertext, aad) {
  const [ver, ivs, cts] = ciphertext.split('.');
  eq(ver, 'v3', 'cipher prefix');
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(ivs), additionalData: te.encode(aad), tagLength: 128 }, await aesKey(keyBytes), unb64u(cts));
  return new TextDecoder('utf-8', { fatal: true }).decode(plain);
}

const vaultKey = Uint8Array.from(Buffer.from(vectors.keyBundle.plaintextVaultKeyHex, 'hex'));
const bundle = vectors.keyBundle.bundle;
const accountAad = (id) => `accountvault:v3|muse_accounts:account|${id}`;
const tagsAad = vectors.tags.aad;

async function main() {
  // 0. 先独立核对公开向量，确保测试自身的参考实现正确。
  {
    const master = await pbkdf2(vectors.kdf.userKey, unb64u(vectors.kdf.saltB64), vectors.kdf.iterations);
    eq(Buffer.from(master).toString('hex'), vectors.kdf.masterHex, 'vector master');
    const kek = await hkdf(master, unb64u(vectors.kdf.saltB64), te.encode(vectors.kdf.infoKek));
    eq(Buffer.from(kek).toString('hex'), vectors.kdf.kekHex, 'vector kek');
    const kwAad = `accountvault-v3:key-bundle|${vectors.kdf.iterations}|${vectors.kdf.saltB64}`;
    const unwrapped = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(bundle.keyWrap.iv), additionalData: te.encode(kwAad) }, await aesKey(kek), unb64u(bundle.keyWrap.ciphertext)));
    eq(Buffer.from(unwrapped).toString('hex'), vectors.keyBundle.plaintextVaultKeyHex, 'unlock fixed bundle');
    const computedKeyCheck = b64u(new Uint8Array(await crypto.subtle.digest('SHA-256', Buffer.concat([Buffer.from('accountvault-v3:vault-key-check|'), Buffer.from(unwrapped)]))));
    eq(computedKeyCheck, bundle.keyCheck, 'VaultKey commitment keyCheck matches bundle');
    eq(vectors.keyBundle.keyCheckHex, Buffer.from(unb64u(bundle.keyCheck)).toString('hex'), 'vector keyCheck hex consistent');
    eq(await decryptV3(vaultKey, vectors.record.ciphertext, vectors.record.aad), vectors.record.plaintextJson, 'decrypt fixed record');
    eq(JSON.parse(await decryptV3(vaultKey, vectors.tags.ciphertext, vectors.tags.aad)).tags.join(','), '工作,个人', 'decrypt fixed tags');
  }

  // 1. 旧实例兼容、二次验密、迁移状态机与断点续传。
  const h = makeEnv();
  let session = await login(h);
  let res = await call(h, '/api/session', { cookie: session.cookie });
  eq(res.status, 200, 'session status');
  eq(res.json.authenticated, true, 'web session authenticated');
  eq(res.json.zk_enabled, false, 'fresh D1 is legacy');
  eq(res.json.zk_state, 'legacy', 'fresh D1 zk_state legacy');
  const original = [];
  for (const [i, account] of ['alpha@example.com', 'beta@example.com', 'gamma@example.com'].entries()) {
    const created = await call(h, '/api/accounts', {
      method: 'POST', cookie: session.cookie, csrf: session.csrf,
      body: { account, email: account, password: `P@ss-${i}-示例`, totp_secret: i === 0 ? 'JBSWY3DPEHPK3PXP' : '', tags: i === 0 ? ['工作', '个人'] : ['工作'] },
      ip: '198.51.100.21',
    });
    eq(created.status, 201, 'legacy v2 account create');
    original.push({ account, email: account, password: `P@ss-${i}-示例`, totp_secret: i === 0 ? 'JBSWY3DPEHPK3PXP' : '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: i === 0 ? ['工作', '个人'] : ['工作'] });
  }
  res = await call(h, '/api/accounts', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 200, 'legacy list still works before migration');
  eq(res.json.accounts.length, 3, 'legacy list three accounts');
  const rawRows = h.db._raw.prepare('SELECT id FROM muse_accounts ORDER BY id ASC').all();
  const ids = rawRows.map((r) => r.id);
  const sourceDigest = b64u(new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(ids.join('\n')))));

  // 空密码不扣限流额度：四个旧二次验密入口 + 新迁移入口。
  for (const [p, body] of [
    ['/api/accounts/text-export', { password: '', tag: '工作' }],
    ['/api/backup/export', { password: '' }],
    ['/api/backup/import', { password: '', conflictMode: 'skip', backup: {} }],
    ['/api/maintenance/upgrade-v1', { password: '' }],
    ['/api/zk/migration/start', { password: '', key_bundle: bundle }],
  ]) {
    const r = await call(h, p, { method: 'POST', cookie: session.cookie, csrf: session.csrf, body, ip: '198.51.100.22' });
    eq(r.status, 400, 'empty reauth password rejected: ' + p);
    eq(r.json.code, 'password_required', 'empty reauth code: ' + p);
  }
  eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM login_limits_v2').get().n, 0, 'empty passwords never enter rate-limit state');

  // start 必须二次验密。
  res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: 'wrong-password', key_bundle: bundle }, ip: '198.51.100.22' });
  eq(res.status, 401, 'migration start wrong admin password');
  res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '198.51.100.22' });
  eq(res.status, 201, 'migration start success');
  eq(res.json.zk_state, 'migrating', 'state migrating');
  eq(res.json.zk_enabled, false, 'not enabled before finalize');
  eq(res.json.manifest.count, 3, 'manifest count 3');
  eq(res.json.manifest.digest, sourceDigest, 'manifest digest ids sorted LF sha256 b64url');
  eq(res.json.keyBundle, bundle, 'server normalizes exact bundle');
  res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: { junk: true } }, ip: '198.51.100.22' });
  eq(res.status, 200, 'resume ignores a new bundle');
  eq(res.json.resumed, true, 'resume flag');
  eq(res.json.keyBundle.verifier, bundle.verifier, 'resume returns original key bundle');
  eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts WHERE payload LIKE ?').get('v3.%').n, 0, 'no v3 row before chunks');
  res = await call(h, '/api/accounts', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 426, 'legacy API blocked during migration');
  eq(res.json.code, 'migration_in_progress', 'legacy migration code');
  res = await call(h, '/api/zk/migration/source', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 200, 'migration source');
  eq(res.json.records.length, 3, 'source returns three plaintext v2 rows for client-side migration');
  eq(res.json.manifest.digest, sourceDigest, 'source manifest');
  eq(res.json.customTags.sort().join(','), ['个人', '工作'].sort().join(','), 'custom tags exported');

  // 乐观锁冲突：先人为推进其中一行的 version，再用旧版本回写，必须不覆盖。
  const first = res.json.records[0];
  h.db._raw.prepare('UPDATE muse_accounts SET version = version + 1 WHERE id = ?').run(first.id);
  const staleCipher = await encryptV3(vaultKey, JSON.stringify(first.data), accountAad(first.id));
  res = await call(h, '/api/zk/migration/chunk', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { records: [{ id: first.id, ciphertext: staleCipher, version: first.version }] }, ip: '198.51.100.21' });
  eq(res.status, 200, 'chunk conflict returns per-item result');
  eq(res.json.results[0].ok, false, 'stale version rejected');
  eq(res.json.results[0].reason, 'version_conflict', 'conflict reason');
  eq(h.db._raw.prepare("SELECT COUNT(*) AS n FROM muse_accounts WHERE id = ? AND payload LIKE 'v3.%'").get(first.id).n, 0, 'conflict did not overwrite legacy row');

  res = await call(h, '/api/zk/migration/source', { cookie: session.cookie, ip: '198.51.100.21' });
  const refreshed = res.json.records;
  eq(refreshed.find((r) => r.id === first.id).version, first.version + 1, 'source exposes refreshed optimistic version');
  // 先只转换两条，验证 finalize 拒绝不完整迁移。
  const converted = [];
  for (const rec of refreshed.slice(0, 2)) {
    const ciphertext = await encryptV3(vaultKey, JSON.stringify(rec.data), accountAad(rec.id));
    converted.push({ id: rec.id, ciphertext, version: rec.version });
  }
  res = await call(h, '/api/zk/migration/chunk', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { records: converted }, ip: '198.51.100.21' });
  eq(res.status, 200, 'migration chunk partial conversion');
  eq(res.json.appliedCount, 2, 'two records converted');
  res = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: vectors.tags.ciphertext }, ip: '198.51.100.21' });
  eq(res.status, 409, 'finalize rejects incomplete conversion');
  eq(res.json.code, 'migration_incomplete', 'incomplete code');
  eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_enabled'").get(), undefined, 'enabled flag not set on failed finalize');
  // 重放旧版本不能覆盖已经 v3 的行。
  res = await call(h, '/api/zk/migration/chunk', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { records: [converted[0]] }, ip: '198.51.100.21' });
  eq(res.json.results[0].ok, false, 'already converted row not overwritten');
  // 中断后只取剩余 v2；已转换密文只读可见并由客户端解密核对。
  res = await call(h, '/api/zk/migration/source', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.json.records.length, 1, 'resume source returns only remaining legacy row');
  eq(res.json.convertedCount, 2, 'resume reports converted rows');
  const last = res.json.records[0];
  res = await call(h, '/api/zk/migration/chunk', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { records: [{ id: last.id, ciphertext: await encryptV3(vaultKey, JSON.stringify(last.data), accountAad(last.id)), version: last.version }] }, ip: '198.51.100.21' });
  eq(res.json.appliedCount, 1, 'final remaining row converted');
  res = await call(h, '/api/zk/records', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 200, 'migration readback allowed');
  eq(res.json.migrating, true, 'readback flagged migrating');
  eq(res.json.records.length, 3, 'all converted ciphertext visible for client verify');
  const verifiedPlain = [];
  for (const rec of res.json.records) verifiedPlain.push(JSON.parse(await decryptV3(vaultKey, rec.ciphertext, accountAad(rec.id))));
  eq(new Set(verifiedPlain.map((r) => r.email)).size, 3, 'all three decrypt uniquely client-side');
  const readbackIds = res.json.records.map((r) => r.id).sort();
  const readbackDigest = b64u(new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(readbackIds.join('\n')))));
  eq(readbackDigest, sourceDigest, 'client readback id digest matches manifest');
  res = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: vectors.tags.ciphertext }, ip: '198.51.100.21' });
  eq(res.status, 200, 'finalize succeeds after full verification');
  eq(res.json.zk_enabled, true, 'enabled true');
  eq(res.json.zk_state, 'active', 'state active');
  eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_enabled'").get().payload, 'true', 'persisted enabled');
  eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_tags'").get().payload, vectors.tags.ciphertext, 'tags ciphertext persisted');
  eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='custom_tags'").get(), undefined, 'B-02 legacy server-readable custom tags removed atomically on finalize');
  eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get(), undefined, 'HF-FINALIZE-OWNER successful finalize removes manifest via owner-gated DELETE before active switch');
  res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '198.51.100.22' });
  eq(res.status, 409, 'migration permanently rejected after enabled');
  eq(res.json.code, 'zk_already_enabled', 'already enabled code');
  res = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: {}, ip: '198.51.100.22' });
  eq(res.status, 200, 'finalize idempotent after active');
  eq(res.json.already, true, 'finalize already flag');
  res = await call(h, '/api/zk/migration/source', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 409, 'source closed after active');
  res = await call(h, '/api/session', { cookie: session.cookie });
  eq(res.json.zk_enabled, true, 'session exposes enabled to web');

  // 2. 旧 Android 业务接口明确 426。
  for (const [p, method, body] of [
    ['/api/accounts', 'GET', undefined],
    ['/api/totp', 'GET', undefined],
    ['/api/tags', 'GET', undefined],
    ['/api/backup/export', 'POST', { password: ADMIN_PASSWORD }],
    ['/api/accounts/text-export', 'POST', { password: ADMIN_PASSWORD, tag: '工作' }],
  ]) {
    res = await call(h, p, { method, body, cookie: session.cookie, csrf: method === 'POST' ? session.csrf : undefined, ip: '198.51.100.21' });
    eq(res.status, 426, 'legacy v2 endpoint gated: ' + p);
    eq(res.json.code, 'client_upgrade_required', 'upgrade code: ' + p);
    ok(res.json.error.includes('1.4.0'), 'upgrade message names 1.4.0: ' + p);
  }

  // 3. 盲存储 CRUD、乐观锁、增量日志、删除墓碑语义。
  res = await call(h, '/api/zk/status', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 200, 'zk status');
  eq(res.json.keyBundle.verifier, bundle.verifier, 'status returns key bundle to authenticated web');
  res = await call(h, '/api/zk/records', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 200, 'full v3 snapshot');
  eq(res.json.full, true, 'full flag');
  eq(res.json.records.length, 3, 'full snapshot count');
  eq(res.json.tagsCiphertext, vectors.tags.ciphertext, 'full snapshot tags');
  eq(res.json.tagsVersion, 1, 'M-5 tags catalog starts at version 1');
  const fullCursor = res.json.cursor;
  ok(Number.isInteger(fullCursor) && fullCursor >= 3, 'full snapshot cursor from zk_changes');
  const newId = randomUUID();
  const newRecord = { account: 'new-v3@example.com', email: 'new-v3@example.com', password: '新密码-123', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'] };
  const newCipher = await encryptV3(vaultKey, JSON.stringify(newRecord), accountAad(newId));
  res = await call(h, '/api/zk/records', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { id: newId, ciphertext: newCipher }, ip: '198.51.100.21' });
  eq(res.status, 201, 'v3 create');
  eq(res.json.record.version, 1, 'v3 create version 1');
  ok(res.json.record.id === newId, 'v3 create keeps client id for AAD');
  const stored = h.db._raw.prepare('SELECT payload,version,created_at,updated_at FROM muse_accounts WHERE id=?').get(newId);
  ok(stored.payload === newCipher, 'server stores opaque ciphertext verbatim');
  ok(stored.updated_at > 0, 'v3 metadata timestamp numeric for sync');
  res = await call(h, '/api/zk/records', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { id: newId, ciphertext: newCipher }, ip: '198.51.100.21' });
  eq(res.status, 409, 'duplicate id create rejected');
  const updatedRecord = { ...newRecord, password: '更新密码-456', tags: ['工作', '个人'] };
  const updatedCipher = await encryptV3(vaultKey, JSON.stringify(updatedRecord), accountAad(newId));
  res = await call(h, `/api/zk/records/${newId}`, { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { ciphertext: updatedCipher, version: 99 }, ip: '198.51.100.21' });
  eq(res.status, 409, 'stale update conflict');
  eq(res.json.code, 'version_conflict', 'stale update code');
  eq(res.json.currentVersion, 1, 'conflict reports current version');
  eq(h.db._raw.prepare('SELECT payload FROM muse_accounts WHERE id=?').get(newId).payload, newCipher, 'conflict leaves ciphertext untouched');
  res = await call(h, `/api/zk/records/${newId}`, { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { ciphertext: updatedCipher, version: 1 }, ip: '198.51.100.21' });
  eq(res.status, 200, 'v3 update current version');
  eq(res.json.record.version, 2, 'update increments version');
  eq(JSON.parse(await decryptV3(vaultKey, h.db._raw.prepare('SELECT payload FROM muse_accounts WHERE id=?').get(newId).payload, accountAad(newId))).password, '更新密码-456', 'updated cipher decrypts client-side');
  res = await call(h, '/api/zk/records?since=' + fullCursor, { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.status, 200, 'diff pull');
  eq(res.json.full, false, 'diff not full');
  ok(res.json.records.some((r) => r.id === newId && r.version === 2), 'diff returns latest changed row once');
  ok(!res.json.records.some((r) => r.id === ids[0]), 'diff excludes unchanged rows');
  eq(res.json.deletedIds.length, 0, 'no deletions yet');
  const diffCursor = res.json.cursor;
  res = await call(h, `/api/zk/records/${newId}?version=1`, { method: 'DELETE', cookie: session.cookie, csrf: session.csrf, ip: '198.51.100.21' });
  eq(res.status, 409, 'stale delete conflict');
  res = await call(h, `/api/zk/records/${newId}?version=2`, { method: 'DELETE', cookie: session.cookie, csrf: session.csrf, ip: '198.51.100.21' });
  eq(res.status, 200, 'v3 delete with current version');
  eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts WHERE id=?').get(newId).n, 0, 'row physically removed');
  res = await call(h, '/api/zk/records?since=' + diffCursor, { cookie: session.cookie, ip: '198.51.100.21' });
  ok(res.json.deletedIds.includes(newId), 'diff returns deleted id');
  ok(!res.json.records.some((r) => r.id === newId), 'deleted id not in records');
  res = await call(h, '/api/zk/records?since=999999999', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.json.full, true, 'cursor ahead of server falls back to full');
  res = await call(h, '/api/zk/tags', { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { ciphertext: vectors.tags.ciphertext, version: 1 }, ip: '198.51.100.21' });
  eq(res.status, 200, 'v3 tags CAS put with current version');
  eq(res.json.tagsVersion, 2, 'M-5 successful tags put increments version');
  res = await call(h, '/api/zk/tags', { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { ciphertext: vectors.tags.ciphertext, version: 1 }, ip: '203.0.113.21' });
  eq(res.status, 409, 'M-5 stale tags version rejected');
  eq(res.json.code, 'tags_version_conflict', 'M-5 stale tags conflict code');
  eq(res.json.currentVersion, 2, 'M-5 conflict reports current tags version');
  eq(res.json.tagsCiphertext, vectors.tags.ciphertext, 'M-5 conflict returns current catalog ciphertext');
  res = await call(h, '/api/zk/records', { cookie: session.cookie, ip: '198.51.100.21' });
  eq(res.json.tagsVersion, 2, 'M-5 GET snapshot exposes updated tagsVersion');
  res = await call(h, '/api/zk/tags', { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { ciphertext: vectors.tags.ciphertext }, ip: '198.51.100.21' });
  eq(res.status, 400, 'M-5 tags put without version rejected');
  eq(res.json.code, 'tags_version_required', 'M-5 missing tags version code');
  res = await call(h, '/api/zk/tags', { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { ciphertext: 'v3.bad' }, ip: '198.51.100.21' });
  eq(res.status, 400, 'malformed tags ciphertext rejected');
  res = await call(h, '/api/zk/records', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { id: randomUUID(), ciphertext: 'v2.abc.def' }, ip: '198.51.100.21' });
  eq(res.status, 400, 'non-v3 ciphertext rejected by v3 storage');
  ok((await call(h, '/api/zk/records', { ip: '198.51.100.21' })).status === 401, 'v3 storage still requires auth');

  // 4. QR Login：服务端只中转 P-256 封装的 VaultKey；缺失升级提示。
  const webEcdh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const webPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', webEcdh.publicKey));
  eq(webPubRaw.length, 65, 'P-256 raw public key is 65 bytes uncompressed');
  res = await call(h, '/api/qr-login/create', { method: 'POST', body: {}, ip: '198.51.100.30' });
  eq(res.status, 400, 'active QR create requires zk_public_key');
  eq(res.json.code, 'zk_public_key_required', 'missing pubkey code');
  res = await call(h, '/api/qr-login/create', { method: 'POST', body: { zk_public_key: b64u(new Uint8Array(65).fill(5)) }, ip: '198.51.100.30' });
  eq(res.status, 400, 'invalid curve point rejected');
  res = await call(h, '/api/qr-login/create', { method: 'POST', body: { zk_public_key: b64u(webPubRaw) }, ip: '198.51.100.30' });
  eq(res.status, 201, 'active QR create');
  eq(res.json.zk_required, true, 'QR create marks zk_required');
  const qr = res.json;
  // 登录页未登录也能从 /api/session 判断 active。
  res = await call(h, '/api/session', { ip: '198.51.100.30' });
  eq(res.json.authenticated, false, 'unsigned session');
  eq(res.json.zk_enabled, true, 'unsigned session exposes only zk mode flags');
  ok(res.json.keyBundle === undefined, 'unsigned session does not expose key bundle');
  // Android mobile login + inspect。
  res = await call(h, '/api/mobile/login', { method: 'POST', origin: false, body: { password: ADMIN_PASSWORD, deviceId: 'android-zk-test-00000001', deviceName: 'ZK Test Phone' }, ip: '198.51.100.31' });
  eq(res.status, 200, 'mobile login for QR approval');
  const bearer = res.json.accessToken;
  ok(typeof bearer === 'string' && bearer.length > 20, 'mobile access token returned');
  res = await call(h, '/api/qr-login/inspect', { method: 'POST', origin: false, bearer, body: { qr_token: qr.qr_token }, ip: '198.51.100.31' });
  eq(res.status, 200, 'android inspect');
  eq(res.json.zk_required, true, 'inspect zk_required');
  eq(res.json.zk_public_key, b64u(webPubRaw), 'inspect returns Web ephemeral pubkey');
  // 旧客户端 approve（无 sealed key）必须得到明确升级提示。
  res = await call(h, '/api/qr-login/approve', { method: 'POST', origin: false, bearer, body: { qr_token: qr.qr_token, confirm: true }, ip: '198.51.100.31' });
  eq(res.status, 426, 'old client approve on v3 QR rejected');
  eq(res.json.code, 'client_upgrade_required', 'old QR client upgrade code');
  // Android ephemeral ECDH -> HKDF -> encrypt VaultKey.
  const androidEcdh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const androidPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', androidEcdh.publicKey));
  eq(androidPubRaw.length, 65, 'HF-EPK-CURVE valid Android epk is a 65-byte uncompressed P-256 point');
  const webPubKey = await crypto.subtle.importKey('raw', webPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: webPubKey }, androidEcdh.privateKey, 256));
  const wrapKey = await hkdf(shared, te.encode('accountvault-v3-qr-salt'), te.encode('accountvault-v3-qr-wrap'));
  const sealIv = crypto.getRandomValues(new Uint8Array(12));
  const sealCt = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: sealIv, additionalData: te.encode('accountvault-v3:qr-wrap|' + qr.qr_token), tagLength: 128 }, await aesKey(wrapKey), vaultKey));
  const sealed = JSON.stringify({ v: 1, epk: b64u(androidPubRaw), iv: b64u(sealIv), ciphertext: b64u(sealCt) });
  res = await call(h, '/api/qr-login/approve', { method: 'POST', origin: false, bearer, body: { qr_token: qr.qr_token, confirm: true, zk_sealed_key: '{bad' }, ip: '198.51.100.31' });
  eq(res.status, 400, 'malformed sealed key rejected');
  // HF-EPK-CURVE：epk 只过长度/0x04 前缀不够，必须和 Web 临时公钥一样通过 P-256 曲线点校验；无效 epk 不得推进 QR 状态。
  const withEpk = (epkBytes) => JSON.stringify({ v: 1, epk: b64u(epkBytes), iv: b64u(sealIv), ciphertext: b64u(sealCt) });
  const offCurveEpk = new Uint8Array(65);
  offCurveEpk[0] = 0x04;
  offCurveEpk.fill(0x05, 1);
  res = await call(h, '/api/qr-login/approve', { method: 'POST', origin: false, bearer, body: { qr_token: qr.qr_token, confirm: true, zk_sealed_key: withEpk(offCurveEpk) }, ip: '198.51.100.31' });
  eq(res.status, 400, 'HF-EPK-CURVE off-curve 65-byte epk rejected');
  eq(res.json.code, 'invalid_zk_sealed_key', 'HF-EPK-CURVE off-curve epk error code preserved');
  ok(!res.json.min_version && !JSON.stringify(res.json).includes('ciphertext'), 'HF-EPK-CURVE invalid epk response leaks no sealed envelope');
  res = await call(h, '/api/qr-login/approve', { method: 'POST', origin: false, bearer, body: { qr_token: qr.qr_token, confirm: true, zk_sealed_key: withEpk(new Uint8Array(64).fill(0x04)) }, ip: '198.51.100.31' });
  eq(res.status, 400, 'HF-EPK-CURVE 64-byte raw epk rejected');
  eq(res.json.code, 'invalid_zk_sealed_key', 'HF-EPK-CURVE wrong-length epk error code preserved');
  const compressedLikeEpk = new Uint8Array(65);
  compressedLikeEpk.set(androidPubRaw.subarray(1), 1);
  compressedLikeEpk[0] = 0x02;
  res = await call(h, '/api/qr-login/approve', { method: 'POST', origin: false, bearer, body: { qr_token: qr.qr_token, confirm: true, zk_sealed_key: withEpk(compressedLikeEpk) }, ip: '198.51.100.31' });
  eq(res.status, 400, 'HF-EPK-CURVE non-0x04 prefix epk rejected');
  eq(res.json.code, 'invalid_zk_sealed_key', 'HF-EPK-CURVE prefix error code preserved');
  // 连续无效 epk 不能消耗/推进该 QR：随后合法曲线点仍可批准并原样中转信封。
  res = await call(h, '/api/qr-login/approve', { method: 'POST', origin: false, bearer, body: { qr_token: qr.qr_token, confirm: true, zk_sealed_key: sealed }, ip: '198.51.100.31' });
  eq(res.status, 200, 'new android approve with sealed key');
  ok(!JSON.stringify(res.json).includes('ciphertext'), 'approve response does not expose sealed key');
  const storedQr = h.db._raw.prepare("SELECT payload FROM qr_auth_v2 WHERE id LIKE 'qrlogin:%'").all();
  ok(storedQr.length >= 1, 'qr state stored');
  res = await call(h, '/api/qr-login/poll', { method: 'POST', body: { qr_token: qr.qr_token, poll_secret: qr.poll_secret }, ip: '198.51.100.30' });
  eq(res.status, 200, 'web poll consumes approved QR');
  eq(res.json.status, 'consumed', 'poll consumed');
  ok(typeof res.json.csrfToken === 'string' && res.json.csrfToken.length > 10, 'poll issues web CSRF session');
  eq(res.json.zk_required, true, 'poll marks zk_required');
  const delivered = JSON.parse(res.json.zk_sealed_key);
  eq(delivered.epk, b64u(androidPubRaw), 'sealed key carries Android ephemeral pubkey');
  const androidPubKey = await crypto.subtle.importKey('raw', unb64u(delivered.epk), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const webShared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: androidPubKey }, webEcdh.privateKey, 256));
  eq(b64u(webShared), b64u(shared), 'both sides derive identical ECDH secret');
  const webWrapKey = await hkdf(webShared, te.encode('accountvault-v3-qr-salt'), te.encode('accountvault-v3-qr-wrap'));
  const openedVaultKey = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(delivered.iv), additionalData: te.encode('accountvault-v3:qr-wrap|' + qr.qr_token), tagLength: 128 }, await aesKey(webWrapKey), unb64u(delivered.ciphertext)));
  eq(Buffer.from(openedVaultKey).toString('hex'), vectors.keyBundle.plaintextVaultKeyHex, 'Web recovers exact VaultKey via QR');
  // 服务端可见字段中没有 VaultKey 明文；再次 poll 失败（单次消费）。
  ok(!JSON.stringify(await call(h, '/api/zk/status', { cookie: session.cookie })).includes(vectors.keyBundle.plaintextVaultKeyHex), 'server status has no VaultKey');
  res = await call(h, '/api/qr-login/poll', { method: 'POST', body: { qr_token: qr.qr_token, poll_secret: qr.poll_secret }, ip: '198.51.100.30' });
  eq(res.status, 401, 'consumed QR cannot be replayed');
  const newSession = { cookie: (await call(h, '/api/session', { cookie: 'junk' })).status === 200 ? '' : '' };
  void newSession;
  const polledCookie = (await call(h, '/api/session', { cookie: (res.headers.get('set-cookie') || '') })).json;
  // 上面 res 已是重放失败，不再使用其 cookie；回到已知会话做剩余检查即可。
  void polledCookie;

  console.log(`[verify-zk] PASS ${checks} assertions: vectors + migration + blind storage + QR relay`);

  // 5. 审计第二轮后端关键回归（独立 D1，不污染主流程）。
  await auditRegressions();
}

async function auditRegressions() {
  // 5.0 首次迁移认领并发：两个不同密钥包同时 start，只能有一个成为赢家，且绝不覆盖赢家 bundle。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.9');
    const rand = (n) => b64u(crypto.getRandomValues(new Uint8Array(n)));
    const otherBundle = {
      version: 3,
      kdf: { name: 'PBKDF2-HMAC-SHA256', iterations: 600000, salt: rand(32) },
      keyWrap: { alg: 'AES-256-GCM', iv: rand(12), ciphertext: rand(48) },
      verifier: rand(32),
      keyCheck: rand(32),
    };
    const [a, b] = await Promise.all([
      call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.60' }),
      call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: otherBundle }, ip: '203.0.113.61' }),
    ]);
    const statuses = [a.status, b.status].sort().join(',');
    ok(statuses === '200,201' || statuses === '201,409', 'concurrent start: exactly one winner (201), other resumed or told in-progress');
    const winner = a.status === 201 ? a : b;
    const loser = a.status === 201 ? b : a;
    const loserSubmitted = a.status === 200 ? bundle : otherBundle;
    eq(winner.json.resumed, false, 'winner not resumed');
    let loserResult = loser;
    if (loser.status === 409) {
      eq(loser.json.code, 'migration_start_in_progress', 'concurrent loser told to retry while short starting lease held');
      // NEW-R1：赢家认领后先冻结再读 manifest；正常完成后重试 start 必须拿到赢家 bundle。
      loserResult = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: otherBundle }, ip: '203.0.113.61' });
      eq(loserResult.status, 200, 'loser retry after winner publishes is resumed 200');
    } else {
      eq(loser.status, 200, 'loser possibly arrives after publish');
    }
    eq(loserResult.json.resumed, true, 'loser eventually resumed');
    eq(loserResult.json.keyBundle.verifier, winner.json.keyBundle.verifier, 'loser receives winner bundle, never its own');
    const stored = JSON.parse(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_key_bundle'").get().payload);
    eq(stored.verifier, winner.json.keyBundle.verifier, 'D1 bundle equals winner, not overwritten');
    ok(stored.verifier !== loserSubmitted.verifier, 'loser submitted bundle is not stored');
    eq(loserResult.json.keyBundle.verifier, stored.verifier, 'loser response is told to use stored winner bundle');
    let fin = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: null }, ip: '203.0.113.60' });
    eq(fin.status, 400, 'B-04 first finalize requires tags_ciphertext');
    eq(fin.json.code, 'invalid_tags_ciphertext', 'B-04 error code');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get().payload, 'migrating', 'B-04 failed finalize remains migrating');
    fin = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: vectors.tags.ciphertext }, ip: '203.0.113.60' });
    eq(fin.status, 200, 'empty vault finalizes with encrypted empty/custom tags');
    ok(fin.json.already === false, 'first finalize not already');
    fin = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: {}, ip: '203.0.113.61' });
    eq(fin.status, 200, 'already-active finalize idempotent without body tags');
    eq(fin.json.already, true, 'idempotent already true');
  }
  // 5.0e NEW-R1：先在存储层冻结旧写（非 legacy starting 租约），再读取并计算 manifest；窗口内旧 INSERT/DELETE 被拒。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.63');
    let res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'frozen@example.com', email: 'frozen@example.com', password: 'Frozen-Pass-1', tags: [] }, ip: '203.0.113.63' });
    eq(res.status, 201, 'NEW-R1 seed legacy account');
    const manifestSelectSql = 'SELECT id FROM muse_accounts ORDER BY id ASC';
    const originalPrepare = h.env.DB.prepare.bind(h.env.DB);
    let injectionAttempted = false;
    let insertBlocked = null;
    let deleteBlocked = null;
    h.env.DB.prepare = (sql) => {
      if (!injectionAttempted && sql === manifestSelectSql) {
        injectionAttempted = true;
        // 模拟旧客户端恰在「认领后、manifest 读取时」提交 INSERT 与 DELETE；两者都必须被触发器拒绝。
        try { h.db._raw.prepare("INSERT INTO muse_accounts (id,payload,created_at,updated_at,version) VALUES ('race-new-0001','v2.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA',0,0,1)").run(); } catch (e) { insertBlocked = String(e.message || e); }
        try { h.db._raw.prepare("DELETE FROM muse_accounts WHERE id = (SELECT id FROM muse_accounts ORDER BY id LIMIT 1)").run(); } catch (e) { deleteBlocked = String(e.message || e); }
      }
      return originalPrepare(sql);
    };
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.63' });
    h.env.DB.prepare = originalPrepare;
    eq(injectionAttempted, true, 'NEW-R1 hook fired while manifest was being read');
    ok(insertBlocked && insertBlocked.includes('zk_legacy_write_blocked'), 'NEW-R1 legacy INSERT during manifest read blocked at DML layer');
    ok(deleteBlocked && deleteBlocked.includes('zk_legacy_write_blocked'), 'NEW-R1 legacy DELETE during manifest read blocked at DML layer');
    eq(res.status, 201, 'NEW-R1 start succeeds on frozen snapshot');
    eq(res.json.manifest.count, 1, 'NEW-R1 manifest sees exactly frozen original row');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 1, 'NEW-R1 no race insert/delete changed frozen row set');
  }
  // 5.0f NEW-R1 崩溃恢复：starting 租约过期后可被新的 start 原子接管，不永久卡死。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.64');
    h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_state','starting:crashed:1',0)").run();
    // 触发器/旧接口门禁此时已把非 legacy 的 starting 视为不可写。
    assert.throws(() => h.db._raw.prepare("INSERT INTO muse_accounts (id,payload,created_at,updated_at,version) VALUES ('race-dead-0001','v2.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA',0,0,1)").run(), /zk_legacy_write_blocked/);
    const res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.64' });
    eq(res.status, 201, 'NEW-R1 expired starting lease can be taken over by start');
    eq(res.json.manifest.count, 0, 'NEW-R1 takeover manifest count correct');
  }
  // 5.0a B-01：旧 v2 写请求先过路由门禁并停在请求体读取，期间迁移完成；放行后必须被存储层拒绝且零 v2 落库。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.70');
    const slow = await startStreamedJsonCall(h, '/api/accounts', {
      cookie: session.cookie, csrf: session.csrf,
      first: '{"account":"slow@example.com","email":"slow@example.com","password":"Slow-Pass-1"',
      rest: ',"tags":[]}',
      ip: '203.0.113.70',
    });
    let res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.70' });
    eq(res.status, 201, 'B-01 migration start while legacy create is paused');
    eq(res.json.manifest.count, 0, 'B-01 paused legacy create has not committed');
    res = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: vectors.tags.ciphertext }, ip: '203.0.113.70' });
    eq(res.status, 200, 'B-01 finalize active while legacy create still paused');
    const late = await slow.finish();
    eq(late.status, 426, 'B-01 late legacy create rejected with upgrade status');
    eq(late.json.code, 'client_upgrade_required', 'B-01 late legacy create mapped to 426 code');
    ok(late.json.error.includes('旧客户端写入已拒绝'), 'B-01 rejection came from storage guard after handler entry (not only route gate)');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 0, 'B-01 no v2 account committed after active');
    // 存储层自身也阻止任何旧格式 INSERT/UPDATE 绕过应用逻辑。
    assert.throws(
      () => h.db._raw.prepare("INSERT INTO muse_accounts (id,payload,created_at,updated_at,version) VALUES ('bypass-0001','v2.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA',0,0,1)").run(),
      /zk_legacy_write_blocked|not authorized|constraint/i,
      'B-01 trigger blocks direct v2 INSERT after active'
    );
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 0, 'B-01 direct bypass inserted nothing');
  }
  // 5.0b B-03：暂停的旧 finalize 不能在 active 后覆盖更新标签；B-04/B-02 已在主流程与 5.0 覆盖。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.71');
    let res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.71' });
    eq(res.status, 201, 'B-03 empty vault migration started');
    const oldTags = vectors.tags.ciphertext;
    const newestTags = await encryptV3(vaultKey, JSON.stringify({ tags: ['最新标签'] }), tagsAad);
    const slow = await startStreamedJsonCall(h, '/api/zk/migration/finalize', {
      cookie: session.cookie, csrf: session.csrf, first: '{"tags_ciphertext":', rest: JSON.stringify(oldTags) + '}', ip: '203.0.113.71',
    });
    const winnerTags = await encryptV3(vaultKey, JSON.stringify({ tags: ['并发赢家标签'] }), tagsAad);
    res = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: winnerTags }, ip: '203.0.113.72' });
    eq(res.status, 200, 'B-03 second finalize activates');
    ok(res.json.already === false, 'B-03 second finalize is the real winner');
    res = await call(h, '/api/zk/tags', { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { ciphertext: newestTags, version: 1 }, ip: '203.0.113.72' });
    eq(res.status, 200, 'B-03 active client updates tags before stale finalize resumes');
    eq(res.json.tagsVersion, 2, 'B-03 tag update returns incremented version');
    const lateFinal = await slow.finish();
    eq(lateFinal.status, 200, 'B-03 stale finalize returns idempotent success');
    eq(lateFinal.json.already, true, 'B-03 stale finalize must not claim it performed writes');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_tags'").get().payload, newestTags, 'B-03 stale finalize did not roll back newer tags');
    eq(JSON.parse(await decryptV3(vaultKey, newestTags, tagsAad)).tags[0], '最新标签', 'B-03 newest tags still decrypt client-side');
  }
  // 5.0c R-01：无 Content-Length 的分块超大请求体在流式读取阶段立即 413 并 cancel，不先全量缓冲。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.73');
    const huge = '{"account":"a@example.com","password":"' + 'x'.repeat(70 * 1024) + '"}';
    const slow = await startStreamedJsonCall(h, '/api/accounts', { cookie: session.cookie, csrf: session.csrf, first: huge, ip: '203.0.113.73' });
    const res = await slow.promise;
    eq(res.status, 413, 'R-01 oversized streamed body rejected 413');
    await new Promise((resolve) => setTimeout(resolve, 10));
    ok(slow.canceled, 'R-01 reader.cancel propagated to request stream');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 0, 'R-01 oversized stream created nothing');
  }
  // 5.0d R-02/B4：custom_tags 密文损坏时所有旧标签/带标签账号写路径返回 422 且原损坏密文不被覆盖。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.74');
    let res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'keep@example.com', email: 'keep@example.com', password: 'Keep-Pass-1', tags: ['原有标签'] }, ip: '203.0.113.74' });
    eq(res.status, 201, 'R-02 seed tagged account');
    const corrupt = 'v2.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB';
    h.db._raw.prepare("UPDATE vault_meta SET payload = ? WHERE key='custom_tags'").run(corrupt);
    res = await call(h, '/api/tags', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { name: '新标签' }, ip: '203.0.113.74' });
    eq(res.status, 422, 'R-02 create tag rejects corrupt metadata');
    eq(res.json.code, 'tag_metadata_unreadable', 'R-02 code');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='custom_tags'").get().payload, corrupt, 'R-02 corrupt metadata not overwritten');
    res = await call(h, '/api/tags', { method: 'PUT', cookie: session.cookie, csrf: session.csrf, body: { oldName: '原有标签', newName: '重命名' }, ip: '203.0.113.74' });
    eq(res.status, 422, 'R-02 rename tag rejects corrupt metadata');
    res = await call(h, '/api/tags', { method: 'DELETE', cookie: session.cookie, csrf: session.csrf, body: { name: '原有标签' }, ip: '203.0.113.74' });
    eq(res.status, 422, 'R-02 delete tag rejects corrupt metadata');
    res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'new@example.com', email: 'new@example.com', password: 'New-Pass-1', tags: ['新标签'] }, ip: '203.0.113.74' });
    eq(res.status, 422, 'R-02 tagged account create preflight rejects corrupt metadata');
    res = await call(h, '/api/accounts/batch-import', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tag: '新标签', text: 'bulk@example.com----Bulk-Pass-1' }, ip: '203.0.113.74' });
    eq(res.status, 422, 'R-02 batch import preflight rejects corrupt metadata');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 1, 'R-02 no new accounts written when tag metadata unreadable');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='custom_tags'").get().payload, corrupt, 'R-02 corrupt metadata still untouched after all paths');
  }
  // 5.1 M-3 exp 索引、NEW-L3 principal 宽松桶与空密码不扣额度。
  {
    // 5.0g M-1/B1：Bearer 活跃时间 touch 与 refresh 同时 CAS，只发生非凭据字段变化时 refresh 必须重试成功，不能误删设备。
    const h = makeEnv();
    let res = await call(h, '/api/mobile/login', { method: 'POST', origin: false, body: { password: ADMIN_PASSWORD, deviceId: 'b1-race-device-00000001', deviceName: 'B1 Race Probe' }, ip: '203.0.113.80' });
    eq(res.status, 200, 'B1 mobile login');
    const b1Login = res.json;
    let arrivals = 0;
    const waiters = [];
    let armed = true;
    h.db.setBeforeFirstRead(async (sql) => {
      if (armed && sql === 'SELECT payload FROM mobile_devices_v2 WHERE id = ?') {
        arrivals++;
        if (arrivals >= 2) {
          while (waiters.length) waiters.shift()();
        } else {
          await new Promise((resolve) => waiters.push(resolve));
        }
      }
    });
    const realNow = Date.now;
    Date.now = () => realNow() + 61000;
    let getRes;
    let refreshRes;
    try {
      [getRes, refreshRes] = await Promise.all([
        call(h, '/api/mobile/devices', { bearer: b1Login.accessToken, origin: false, ip: '203.0.113.80' }),
        call(h, '/api/mobile/refresh', { method: 'POST', origin: false, body: { deviceId: 'b1-race-device-00000001', refreshToken: b1Login.refreshToken }, ip: '203.0.113.81' }),
      ]);
    } finally {
      armed = false;
      Date.now = realNow;
      h.db.setBeforeFirstRead(null);
    }
    eq(getRes.status, 200, 'B1 concurrent bearer touch still succeeds');
    eq(refreshRes.status, 200, 'B1 refresh retries after benign last_active_at CAS and succeeds');
    ok(typeof refreshRes.json.refreshToken === 'string' && refreshRes.json.refreshToken !== b1Login.refreshToken, 'B1 rotated refresh token issued');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM mobile_devices_v2').get().n, 1, 'B1 device session not deleted by benign touch race');
    res = await call(h, '/api/mobile/refresh', { method: 'POST', origin: false, body: { deviceId: 'b1-race-device-00000001', refreshToken: b1Login.refreshToken }, ip: '203.0.113.81' });
    eq(res.status, 401, 'B1 genuinely old refresh token is still rejected');
    eq(res.json.code, 'refresh_replayed', 'B1 replay code preserved');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM mobile_devices_v2').get().n, 0, 'B1 true replay still revokes device');
  }
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.10');
    let res = await call(h, '/api/login', { method: 'POST', body: { password: 'wrong-password' }, ip: '203.0.113.20' });
    eq(res.status, 401, 'wrong login fails');
    const limitRow = h.db._raw.prepare('SELECT exp FROM login_limits_v2 LIMIT 1').get();
    ok(limitRow && limitRow.exp > Date.now(), 'M-3 limit exp index column is populated in the future');
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: 'wrong', key_bundle: bundle }, ip: '203.0.113.30' });
    eq(res.status, 401, 'first wrong reauth from IP A');
    let last;
    for (let i = 0; i < 29; i++) {
      last = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: 'wrong', key_bundle: bundle }, ip: `203.0.113.${100 + i}` });
      // 第 1 次已在循环外消耗；合计 30 次错误：第 30 次本身可能已触发 principal 锁定并返回 429。
      if (i < 28) eq(last.status, 401, 'wrong reauth distinct IP below principal threshold: ' + i);
    }
    eq(last.status, 429, 'NEW-L3 principal-wide fallback bucket stops multi-IP guessing at 30');
    ok(Number(last.json.retryAfterSeconds) >= 1, 'principal fallback sends retryAfterSeconds');
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.250' });
    eq(res.status, 429, 'principal fallback also blocks fresh IP with correct password until cooldown');
  }
  // 5.2 L-3 保留标签拒绝（含曾漏掉的 __overview__ / 小写 __all__）。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.11');
    for (const tag of ['__ALL__', '__all__', '__overview__', '__OVERVIEW__', '__untagged__', '全部账号', '未分组']) {
      const res = await call(h, '/api/accounts/text-export', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, tag }, ip: '203.0.113.40' });
      eq(res.status, 400, 'reserved export target rejected: ' + tag);
      eq(res.json.code, 'reserved_tag_name', 'reserved export code: ' + tag);
    }
    const untaggedRes = await call(h, '/api/accounts/text-export', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, tag: '__UNTAGGED__' }, ip: '203.0.113.40' });
    eq(untaggedRes.status, 200, 'exact __UNTAGGED__ export remains available');
    const res = await call(h, '/api/accounts/text-export', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, tag: '正常标签' }, ip: '203.0.113.40' });
    eq(res.status, 200, 'non-reserved export remains available');
  }
  // 5.3 NEW-M1：多标签 detach + attach 原子；注入 detach 版本冲突后不能新增重复账号。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.12');
    let res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'shared@example.com', email: 'shared@example.com', password: 'Original-Pass-1', tags: ['工作', '个人'] }, ip: '203.0.113.50' });
    eq(res.status, 201, 'multi-tag source account created');
    const countBefore = h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n;
    let fired = false;
    h.db.setBeforeBatch((stmts) => {
      if (fired) return;
      if (stmts.length === 2 && /^UPDATE muse_accounts SET payload/.test(stmts[0].sql) && /^INSERT INTO muse_accounts[\s\S]+WHERE EXISTS/.test(stmts[1].sql)) {
        fired = true;
        // 模拟另一写入在 detach 执行前推进源行版本，使带旧 version 的 UPDATE 不匹配。
        h.db._raw.prepare('UPDATE muse_accounts SET version = version + 1').run();
      }
    });
    res = await call(h, '/api/accounts/batch-import', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tag: '工作', text: 'shared@example.com----New-Pass-2' }, ip: '203.0.113.50' });
    h.db.setBeforeBatch(null);
    eq(fired, true, 'NEW-M1 conflict injection intercepted detach+attach batch');
    eq(res.status, 409, 'NEW-M1 conflict reported as 409');
    eq(res.json.ok, false, 'NEW-M1 response not ok');
    ok(res.json.writeResult && res.json.writeResult.failed && res.json.writeResult.failed.code === 'unit_conflict', 'response preserves writeResult.failed details');
    ok(Array.isArray(res.json.conflicts) && res.json.conflicts.some((c) => c.action === 'detach' && c.reason === 'conflict'), 'conflict detail identifies detach');
    eq(res.json.attached, 0, 'no attach counted on conflict');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, countBefore, 'NEW-M1 no duplicate account created');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, countBefore, 'only original rows remain');
  }
  // 5.3b NEW-L2：标签元数据写入异常不掩盖已生效的账号写入结果。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.14');
    const originalPrepare = h.env.DB.prepare.bind(h.env.DB);
    h.env.DB.prepare = (sql) => {
      const stmt = originalPrepare(sql);
      if (sql.includes('INSERT INTO vault_meta') && sql.includes('excluded.payload')) {
        const originalBind = stmt.bind.bind(stmt);
        stmt.bind = (...args) => {
          if (args[0] === 'custom_tags') throw new Error('simulated_tag_meta_failure');
          return originalBind(...args);
        };
      }
      return stmt;
    };
    const res = await call(h, '/api/accounts/batch-import', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tag: '新标签', text: 'one@example.com----Pass-123' }, ip: '203.0.113.52' });
    h.env.DB.prepare = originalPrepare;
    eq(res.status, 500, 'NEW-L2 tag metadata failure reported');
    eq(res.json.ok, false, 'NEW-L2 overall not ok');
    eq(res.json.partial, true, 'NEW-L2 partial true');
    eq(res.json.imported, 1, 'NEW-L2 preserves applied account count');
    eq(res.json.failedCount, 0, 'NEW-L2 preserves parse failure count');
    eq(res.json.tagMetaError, 'simulated_tag_meta_failure', 'NEW-L2 exposes tagMetaError after writeResult');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 1, 'NEW-L2 account write actually persisted');
  }
  // 5.4 NEW-M1 正常路径：原子 unit 确实脱离旧标签并新建一条同账号记录。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.13');
    let res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'split@example.com', email: 'split@example.com', password: 'Original-Pass-1', tags: ['工作', '个人'] }, ip: '203.0.113.51' });
    eq(res.status, 201, 'normal detach source created');
    res = await call(h, '/api/accounts/batch-import', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tag: '工作', text: 'split@example.com----New-Pass-2' }, ip: '203.0.113.51' });
    eq(res.status, 200, 'normal detach+attach import succeeds');
    eq(res.json.updated, 1, 'normal detach updated original');
    eq(res.json.attached, 1, 'normal attach inserted clone');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 2, 'normal split has two records');
    res = await call(h, '/api/accounts', { cookie: session.cookie, ip: '203.0.113.51' });
    eq(res.status, 200, 'legacy list after split');
    const work = res.json.accounts.filter((a) => a.tags.includes('工作'));
    const personal = res.json.accounts.filter((a) => a.tags.includes('个人'));
    eq(work.length, 1, 'one account in target tag');
    eq(personal.length, 1, 'one account in remaining tag');
    eq(personal[0].password_length, 'Original-Pass-1'.length, 'remaining tag retains original account password length');
    eq(work[0].password_length, 'New-Pass-2'.length, 'target tag has updated password length');
  }
  // 5.5 HF-FINALIZE-OWNER：并发 finalize 败者的 manifest DELETE 必须带 owner 条件，不能误删并发赢家/已变更状态的 manifest。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.220');
    let res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.220' });
    eq(res.status, 201, 'HF-FINALIZE-OWNER setup migration start 201');
    const winnerManifest = JSON.stringify({ count: 77, digest: 'concurrent-winner-manifest' });
    let injected = false;
    h.db.setBeforeBatch((stmts) => {
      if (injected || !Array.isArray(stmts) || stmts.length !== 6) return;
      if (!stmts[0].sql.includes("payload = 'migrating'") || !stmts.some((s) => s.sql.includes("'zk_migration_manifest'"))) return;
      injected = true;
      // 在本请求 batch 即将开始时，模拟另一个 finalize 赢家已把 zk_state 认领成自己的 owner token 并持有 manifest。
      h.db._raw.prepare("UPDATE vault_meta SET payload = 'migrating:winner-other-owner' WHERE key = 'zk_state'").run();
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_migration_manifest', ?, 0) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload").run(winnerManifest);
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_tags', 'winner-tags-sentinel', 1) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = 1").run();
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_enabled', 'winner-enabled-sentinel', 0) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload").run();
    });
    res = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: vectors.tags.ciphertext }, ip: '203.0.113.220' });
    h.db.setBeforeBatch(null);
    eq(injected, true, 'HF-FINALIZE-OWNER fault injection fired at losing finalize batch');
    eq(res.status, 409, 'HF-FINALIZE-OWNER non-owner finalize returns 409 conflict');
    eq(res.json.code, 'migration_finalize_conflict', 'HF-FINALIZE-OWNER non-owner conflict code');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get()?.payload, winnerManifest, 'HF-FINALIZE-OWNER loser cannot delete winner manifest');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_tags'").get()?.payload, 'winner-tags-sentinel', 'HF-FINALIZE-OWNER loser cannot overwrite winner tags');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_enabled'").get()?.payload, 'winner-enabled-sentinel', 'HF-FINALIZE-OWNER loser cannot set enabled flag');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get()?.payload, 'migrating:winner-other-owner', 'HF-FINALIZE-OWNER loser cannot change winner state');
  }
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.221');
    let res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.221' });
    eq(res.status, 201, 'HF-FINALIZE-OWNER active-race setup migration start 201');
    const activeManifest = JSON.stringify({ count: 88, digest: 'active-winner-manifest' });
    let injected = false;
    h.db.setBeforeBatch((stmts) => {
      if (injected || !Array.isArray(stmts) || stmts.length !== 6) return;
      if (!stmts[0].sql.includes("payload = 'migrating'") || !stmts.some((s) => s.sql.includes("'zk_migration_manifest'"))) return;
      injected = true;
      // 模拟另一个 finalize 赢家已完整切成 active，但仍有一条属于赢家的 manifest（不得被败者无条件清掉）。
      h.db._raw.prepare("UPDATE vault_meta SET payload = 'active' WHERE key = 'zk_state'").run();
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_enabled', 'true', 0) ON CONFLICT(key) DO UPDATE SET payload = 'true'").run();
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_migration_manifest', ?, 0) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload").run(activeManifest);
    });
    res = await call(h, '/api/zk/migration/finalize', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { tags_ciphertext: vectors.tags.ciphertext }, ip: '203.0.113.221' });
    h.db.setBeforeBatch(null);
    eq(injected, true, 'HF-FINALIZE-OWNER active-race injection fired');
    eq(res.status, 200, 'HF-FINALIZE-OWNER already-active winner still returns idempotent 200');
    eq(res.json.already, true, 'HF-FINALIZE-OWNER already flag preserved');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get()?.payload, activeManifest, 'HF-FINALIZE-OWNER loser cannot delete manifest after state became active');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get()?.payload, 'active', 'HF-FINALIZE-OWNER loser cannot alter active state');
  }
  // 5.6 HF-START-PRECHECK：starting 租约内、真正冻结前预检旧 account / tags；坏来源 → 422 且只回滚自己的 starting 为 legacy。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.230');
    let res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'healthy-secret@example.com', email: 'healthy-secret@example.com', password: 'Precheck-Pass-9', tags: ['原有标签'] }, ip: '203.0.113.230' });
    eq(res.status, 201, 'HF-START-PRECHECK seed healthy legacy account');
    const healthyTagsPayload = h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='custom_tags'").get().payload;
    h.db._raw.prepare("INSERT INTO muse_accounts (id,payload,created_at,updated_at,version) VALUES ('broken-acc-0001','v2.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB',0,0,1)").run();
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.230' });
    eq(res.status, 422, 'HF-START-PRECHECK broken legacy account rejects start with 422');
    eq(res.json.code, 'migration_record_unreadable', 'HF-START-PRECHECK broken account code consistent with migration source');
    eq(res.json.recordId, 'broken-acc-0001', 'HF-START-PRECHECK identifies unreadable record id');
    eq(res.json.brokenCount, 1, 'HF-START-PRECHECK brokenCount is 1');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get().payload, 'legacy', 'HF-START-PRECHECK broken account rolls own starting lease back to legacy');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_key_bundle'").get(), undefined, 'HF-START-PRECHECK no key bundle published on failed precheck');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get(), undefined, 'HF-START-PRECHECK no manifest published on failed precheck');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_enabled'").get(), undefined, 'HF-START-PRECHECK not enabled on failed precheck');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='custom_tags'").get().payload, healthyTagsPayload, 'HF-START-PRECHECK healthy tags untouched on failed precheck');
    ok(!res.text.includes('Precheck-Pass-9') && !res.text.includes('healthy-secret@example.com'), 'HF-START-PRECHECK failed precheck response leaks no account plaintext');
    // 回滚后旧客户端门禁/旧写入触发器恢复 legacy；健康旧数据仍可正常列出。
    res = await call(h, '/api/accounts', { cookie: session.cookie, ip: '203.0.113.230' });
    eq(res.status, 200, 'HF-START-PRECHECK legacy API readable again after rollback');
    eq(res.json.accounts.length, 2, 'HF-START-PRECHECK legacy list returns healthy account plus broken placeholder after rollback');
    ok(res.json.accounts.some((a) => a.account === 'healthy-secret@example.com'), 'HF-START-PRECHECK healthy legacy account still listed after rollback');
    res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'after-rollback@example.com', email: 'after-rollback@example.com', password: 'After-Rollback-Pass-1', tags: [] }, ip: '203.0.113.230' });
    eq(res.status, 201, 'HF-START-PRECHECK legacy write unfrozen after rollback');
    eq(h.db._raw.prepare('SELECT COUNT(*) AS n FROM muse_accounts').get().n, 3, 'HF-START-PRECHECK post-rollback legacy insert persisted alongside healthy + broken rows');
    // 修复坏行后可重新 start 成功（无残留 bundle/manifest 干扰）。
    h.db._raw.prepare("DELETE FROM muse_accounts WHERE id='broken-acc-0001'").run();
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.230' });
    eq(res.status, 201, 'HF-START-PRECHECK healthy retry after repair succeeds');
    eq(res.json.manifest.count, 2, 'HF-START-PRECHECK retry manifest contains both healthy accounts');
  }
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.231');
    let res = await call(h, '/api/accounts', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { account: 'tags-secret@example.com', email: 'tags-secret@example.com', password: 'Tags-Precheck-Pass-7', tags: ['原有标签'] }, ip: '203.0.113.231' });
    eq(res.status, 201, 'HF-START-PRECHECK bad-tags seed account');
    const corruptTags = 'v2.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB';
    h.db._raw.prepare("UPDATE vault_meta SET payload = ? WHERE key='custom_tags'").run(corruptTags);
    const accountPayloadBefore = h.db._raw.prepare('SELECT payload FROM muse_accounts').get().payload;
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.231' });
    eq(res.status, 422, 'HF-START-PRECHECK corrupt legacy custom_tags rejects start with 422');
    eq(res.json.code, 'tag_metadata_unreadable', 'HF-START-PRECHECK corrupt tags code consistent with tag metadata guard');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get().payload, 'legacy', 'HF-START-PRECHECK bad tags roll own starting lease back to legacy');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_key_bundle'").get(), undefined, 'HF-START-PRECHECK bad tags publish no key bundle');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get(), undefined, 'HF-START-PRECHECK bad tags publish no manifest');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_enabled'").get(), undefined, 'HF-START-PRECHECK bad tags do not enable zk');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='custom_tags'").get().payload, corruptTags, 'HF-START-PRECHECK corrupt tags ciphertext not overwritten by rollback');
    eq(h.db._raw.prepare('SELECT payload FROM muse_accounts').get().payload, accountPayloadBefore, 'HF-START-PRECHECK account ciphertext untouched on bad tags');
    ok(!res.text.includes('Tags-Precheck-Pass-7') && !res.text.includes('tags-secret@example.com') && !res.text.includes('原有标签'), 'HF-START-PRECHECK bad tags response leaks no plaintext');
  }
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.232');
    h.db._raw.prepare("INSERT INTO muse_accounts (id,payload,created_at,updated_at,version) VALUES ('broken-expired-01','v2.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB',0,0,1)").run();
    h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_state','starting:crashed:1',0)").run();
    let res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.232' });
    eq(res.status, 422, 'HF-START-PRECHECK expired starting lease takeover then unreadable source returns 422');
    eq(res.json.code, 'migration_record_unreadable', 'HF-START-PRECHECK expired takeover unreadable code');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get().payload, 'legacy', 'HF-START-PRECHECK expired takeover rollback returns to legacy');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_key_bundle'").get(), undefined, 'HF-START-PRECHECK expired takeover publishes no bundle');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get(), undefined, 'HF-START-PRECHECK expired takeover publishes no manifest');
  }
  // 5.6b HF-START-PRECHECK：预检失败但租约已被接管/赢家已迁移时，回滚只能 CAS 自己的 token，不得覆盖或删除赢家数据。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.233');
    h.db._raw.prepare("INSERT INTO muse_accounts (id,payload,created_at,updated_at,version) VALUES ('broken-takeover-01','v2.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB',0,0,1)").run();
    const otherOwner = 'starting:other-winner:' + (Date.now() + 30000);
    const otherBundle = '{"winner":"other-bundle"}';
    const otherManifest = '{"count":5,"digest":"other-winner-manifest"}';
    let injected = false;
    h.db.setBeforeBatch((stmts) => {
      if (injected || !Array.isArray(stmts) || stmts.length !== 2) return;
      if (!/SET payload = 'legacy'/.test(stmts[1].sql)) return;
      injected = true;
      // 模拟本请求预检耗时期间租约过期，被另一个 start 原子接管并已写入自己的 bundle / manifest。
      h.db._raw.prepare("UPDATE vault_meta SET payload = ? WHERE key='zk_state'").run(otherOwner);
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_key_bundle', ?, 0) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload").run(otherBundle);
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_migration_manifest', ?, 0) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload").run(otherManifest);
    });
    const res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.233' });
    h.db.setBeforeBatch(null);
    eq(injected, true, 'HF-START-PRECHECK-TAKEOVER rollback batch intercepted');
    eq(res.status, 409, 'HF-START-PRECHECK-TAKEOVER losing precheck owner gets 409');
    eq(res.json.code, 'migration_start_in_progress', 'HF-START-PRECHECK-TAKEOVER conflict code');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get().payload, otherOwner, 'HF-START-PRECHECK-TAKEOVER rollback does not overwrite new starting owner');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_key_bundle'").get().payload, otherBundle, 'HF-START-PRECHECK-TAKEOVER rollback does not delete new owner bundle');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get().payload, otherManifest, 'HF-START-PRECHECK-TAKEOVER rollback does not delete new owner manifest');
  }
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.234');
    h.db._raw.prepare("INSERT INTO muse_accounts (id,payload,created_at,updated_at,version) VALUES ('broken-winner-0001','v2.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB',0,0,1)").run();
    const winnerBundle = { ...bundle, keyCheck: b64u(crypto.getRandomValues(new Uint8Array(32))) };
    const winnerBundleJson = JSON.stringify(winnerBundle);
    const winnerManifest = JSON.stringify({ count: 9, digest: 'winner-completed-manifest' });
    let injected = false;
    h.db.setBeforeBatch((stmts) => {
      if (injected || !Array.isArray(stmts) || stmts.length !== 2) return;
      if (!/SET payload = 'legacy'/.test(stmts[1].sql)) return;
      injected = true;
      // 模拟回滚前另一个 start 已完整发布 migrating 与赢家 bundle / manifest。
      h.db._raw.prepare("UPDATE vault_meta SET payload = 'migrating' WHERE key='zk_state'").run();
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_key_bundle', ?, 0) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload").run(winnerBundleJson);
      h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_migration_manifest', ?, 0) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload").run(winnerManifest);
    });
    const res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.234' });
    h.db.setBeforeBatch(null);
    eq(injected, true, 'HF-START-PRECHECK-RESUMED rollback guard intercepted');
    eq(res.status, 200, 'HF-START-PRECHECK-RESUMED losing precheck request resumes winner as 200');
    eq(res.json.resumed, true, 'HF-START-PRECHECK-RESUMED resumed flag');
    eq(res.json.keyBundle, winnerBundle, 'HF-START-PRECHECK-RESUMED reports winner bundle, not its own');
    eq(res.json.manifest, JSON.parse(winnerManifest), 'HF-START-PRECHECK-RESUMED reports winner manifest');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get().payload, 'migrating', 'HF-START-PRECHECK-RESUMED rollback does not overwrite migrating winner');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_key_bundle'").get().payload, winnerBundleJson, 'HF-START-PRECHECK-RESUMED rollback does not delete winner bundle');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_migration_manifest'").get().payload, winnerManifest, 'HF-START-PRECHECK-RESUMED rollback does not delete winner manifest');
  }
  // 5.7 HF-REAUTH-ORDER：IP 桶已锁定时直接 rate_limited，不再预占/消耗 principal 全局额度，也不绕过 IP 桶。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.240');
    const blockedIp = '203.0.113.241';
    let res;
    for (let i = 0; i < 4; i++) {
      res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: 'wrong-reauth-order', key_bundle: bundle }, ip: blockedIp });
      eq(res.status, 401, 'HF-REAUTH-ORDER wrong password below IP threshold: ' + i);
      eq(res.json.code, 'invalid_password', 'HF-REAUTH-ORDER wrong password code below threshold: ' + i);
    }
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: 'wrong-reauth-order', key_bundle: bundle }, ip: blockedIp });
    eq(res.status, 429, 'HF-REAUTH-ORDER fifth wrong attempt locks the IP bucket');
    eq(res.json.code, 'too_many_attempts', 'HF-REAUTH-ORDER IP lock response code');
    ok(Number(res.json.retryAfterSeconds) >= 1, 'HF-REAUTH-ORDER IP lock reports retryAfterSeconds');
    // IP 已锁后发送超过 principal 阈值(30) 的错误密码请求：必须全部命中 IP 桶，且不消耗 principal 全局额度。
    let ipBlocked = 0;
    for (let i = 0; i < 32; i++) {
      const r = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: 'wrong-reauth-order', key_bundle: bundle }, ip: blockedIp });
      if (r.status === 429 && r.json.code === 'too_many_attempts') ipBlocked++;
    }
    eq(ipBlocked, 32, 'HF-REAUTH-ORDER 32 attempts while IP locked all hit IP-bucket rate_limited');
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: blockedIp });
    eq(res.status, 429, 'HF-REAUTH-ORDER correct password from locked IP still rejected (IP bucket not bypassed)');
    eq(res.json.code, 'too_many_attempts', 'HF-REAUTH-ORDER correct password from locked IP uses rate_limited code');
    eq(h.db._raw.prepare("SELECT payload FROM vault_meta WHERE key='zk_state'").get(), undefined, 'HF-REAUTH-ORDER locked-IP attempts did not start a migration');
    // 若 principal 额度被 locked-IP 请求污染，新 IP 会先撞 principal 锁；修复后新 IP 错密仍 401，正确密码仍可成功。
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: 'wrong-reauth-order', key_bundle: bundle }, ip: '203.0.113.242' });
    eq(res.status, 401, 'HF-REAUTH-ORDER principal quota not consumed by IP-blocked attempts (fresh IP wrong password still 401)');
    eq(res.json.code, 'invalid_password', 'HF-REAUTH-ORDER fresh IP wrong password code unchanged');
    res = await call(h, '/api/zk/migration/start', { method: 'POST', cookie: session.cookie, csrf: session.csrf, body: { password: ADMIN_PASSWORD, key_bundle: bundle }, ip: '203.0.113.243' });
    eq(res.status, 201, 'HF-REAUTH-ORDER fresh IP with correct password still succeeds after IP-lock noise');
    eq(res.json.zk_state, 'migrating', 'HF-REAUTH-ORDER successful reauth still starts migration');
  }
  // 5.8 HF-STARTING-GATE：zk_state=starting（含租约与归一化后的裸 starting）时旧客户端请求返回 migration_in_progress，而非 client_upgrade_required；active 对照保持 426 client_upgrade_required。
  {
    const h = makeEnv();
    const session = await login(h, '203.0.113.250');
    const rawStarting = 'starting:clientgate:' + (Date.now() + 30000);
    h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_state', ?, 0)").run(rawStarting);
    const legacyCalls = [
      ['GET', '/api/accounts', undefined],
      ['GET', '/api/totp', undefined],
      ['GET', '/api/tags', undefined],
      ['POST', '/api/accounts', { account: 'gate@example.com', email: 'gate@example.com', password: 'Gate-Pass-1', tags: [] }],
      ['POST', '/api/backup/export', { password: ADMIN_PASSWORD }],
    ];
    let res;
    for (const [method, p, body] of legacyCalls) {
      res = await call(h, p, { method, body, cookie: session.cookie, csrf: method === 'POST' ? session.csrf : undefined, ip: '203.0.113.251' });
      eq(res.status, 426, 'HF-STARTING-GATE starting lease legacy API status 426: ' + method + ' ' + p);
      eq(res.json.code, 'migration_in_progress', 'HF-STARTING-GATE starting lease code is migration_in_progress: ' + method + ' ' + p);
      eq(res.json.zk_state, 'starting', 'HF-STARTING-GATE starting lease exposes normalized state: ' + method + ' ' + p);
      eq(res.json.zk_enabled, false, 'HF-STARTING-GATE starting lease not enabled: ' + method + ' ' + p);
    }
    // 无租约后缀的裸 starting 经 readZkVaultState 仍归一化为 starting。
    h.db._raw.prepare("UPDATE vault_meta SET payload = 'starting' WHERE key='zk_state'").run();
    res = await call(h, '/api/accounts', { cookie: session.cookie, ip: '203.0.113.251' });
    eq(res.status, 426, 'HF-STARTING-GATE bare starting legacy API status 426');
    eq(res.json.code, 'migration_in_progress', 'HF-STARTING-GATE bare starting code is migration_in_progress');
    eq(res.json.zk_state, 'starting', 'HF-STARTING-GATE bare starting normalized');
    // 对照：真正启用（zk_enabled=true）后仍是 426 client_upgrade_required，不是无差别放宽门禁。
    h.db._raw.prepare("INSERT INTO vault_meta (key,payload,updated_at) VALUES ('zk_enabled','true',0) ON CONFLICT(key) DO UPDATE SET payload = 'true'").run();
    res = await call(h, '/api/accounts', { cookie: session.cookie, ip: '203.0.113.251' });
    eq(res.status, 426, 'HF-STARTING-GATE active legacy API still 426');
    eq(res.json.code, 'client_upgrade_required', 'HF-STARTING-GATE active remains client_upgrade_required');
    eq(res.json.zk_state, 'active', 'HF-STARTING-GATE active normalized to active');
    ok(res.json.error.includes('1.4.0'), 'HF-STARTING-GATE active upgrade message still names 1.4.0');
  }
  console.log(`[verify-zk] PASS audit regressions: M-3/NEW-L3/L-3/NEW-M1 (total ${checks})`);
}

if (!existsSync(path.join(ROOT, 'docs', 'ZK_TEST_VECTORS.json'))) throw new Error('missing vectors');
await main();
console.log(`[verify-zk] ALL PASS (${checks} assertions)`);
