/**
 * Muse Vault - Security Hardened Edition v2 (Single-File Bundle)
 * 由 scripts/build.mjs 自动构建，源码位于 src/ 目录。
 * 绑定要求：
 * - D1 Database: DB
 * - Secret: ADMIN_PASSWORD (>= 6 位，含大小写英文字母、数字、特殊字符)
 * - Secret: ENCRYPTION_KEY (>= 32 字节 UTF-8 高强度随机密钥)
 */

/* ==================== MODULE: src/crypto.js ==================== */

/**
 * 加密与密钥派生模块 (AES-256-GCM + HKDF-SHA256 + AAD)
 * - 强制 ENCRYPTION_KEY 至少 32 字节（按 UTF-8 字节长度计算）
 * - v2 密文：独立 96-bit 随机 IV + AAD 绑定记录 ID 与上下文
 * - 兼容读取旧版 v1 密文（无 AAD，使用 v1 HKDF 上下文）
 */

const MIN_ENCRYPTION_KEY_BYTES = 32;
const IV_BYTE_LENGTH = 12; // 96-bit
const GCM_TAG_MIN_BYTES = 16; // 128-bit auth tag

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getUtf8ByteLength(str) {
  if (typeof str !== 'string') return 0;
  return textEncoder.encode(str).byteLength;
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(b64url) {
  if (typeof b64url !== 'string' || !/^[A-Za-z0-9_-]+$/.test(b64url)) {
    throw new Error('Base64Url 格式无效');
  }
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64url.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function randomTokenBase64Url(byteLength = 32) {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

async function sha256Base64Url(input) {
  const buf = await crypto.subtle.digest('SHA-256', textEncoder.encode(String(input)));
  return bytesToBase64Url(new Uint8Array(buf));
}

async function constantTimeEqual(a, b) {
  const aHash = new Uint8Array(await crypto.subtle.digest('SHA-256', textEncoder.encode(String(a))));
  const bHash = new Uint8Array(await crypto.subtle.digest('SHA-256', textEncoder.encode(String(b))));
  if (typeof crypto.subtle.timingSafeEqual === 'function') {
    return crypto.subtle.timingSafeEqual(aHash, bHash);
  }
  let diff = 0;
  for (let i = 0; i < aHash.length; i++) {
    diff |= aHash[i] ^ bHash[i];
  }
  return diff === 0;
}

/**
 * 派生 v2 AES-256-GCM 密钥 (HKDF-SHA256)
 */
async function deriveAesKeyV2(secret, saltText = 'muse-vault-d1-encryption-salt-v2', infoText = 'muse-account-record-aes-256-gcm-v2') {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode(saltText),
      info: textEncoder.encode(infoText),
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * 派生旧版 v1 AES-256-GCM 密钥（仅用于兼容解密历史数据）
 */
async function deriveAesKeyV1(secret) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode('muse-vault-d1-encryption-salt-v1'),
      info: textEncoder.encode('muse-account-record-aes-256-gcm'),
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

/**
 * 派生 HMAC-SHA256 密钥 (HKDF-SHA256)
 */
async function deriveHmacKey(secret, saltText, infoText) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode(saltText),
      info: textEncoder.encode(infoText),
    },
    keyMaterial,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify']
  );
}

/**
 * 构造 AAD：绑定记录 ID、密文版本与上下文，防止密文被跨记录调换或篡改
 */
function buildRecordAad(recordId, version = 'v2', context = 'muse_accounts') {
  if (typeof recordId !== 'string' || !recordId) {
    throw new Error('记录 ID 无效，无法构造 AAD');
  }
  return textEncoder.encode(`${context}|${version}|${recordId}`);
}

/**
 * 使用 v2 格式加密记录（AES-256-GCM + 随机 96-bit IV + AAD）
 */
async function encryptRecordV2(recordId, data, secret) {
  const key = await deriveAesKeyV2(secret);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTE_LENGTH));
  const aad = buildRecordAad(recordId, 'v2', 'muse_accounts');
  const plaintext = textEncoder.encode(JSON.stringify(data));
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    plaintext
  );
  return `v2.${bytesToBase64Url(iv)}.${bytesToBase64Url(new Uint8Array(cipherBuffer))}`;
}

/**
 * 解密记录：
 * - 支持 v2（带 AAD 验证）
 * - 兼容旧版 v1（无 AAD）
 * - 支持可选旧密钥 ENCRYPTION_KEY_OLD 仅用于受控密钥轮换期间只读回退
 */
async function decryptRecord(recordId, payload, primarySecret, fallbackSecret = null) {
  if (typeof payload !== 'string') {
    throw new Error('密文数据类型无效');
  }
  const parts = payload.split('.');
  if (parts.length !== 3) {
    throw new Error('密文分段格式无效');
  }

  const [version, ivB64, ctB64] = parts;
  if (version !== 'v2' && version !== 'v1') {
    throw new Error(`不支持的密文版本: ${version}`);
  }

  const iv = base64UrlToBytes(ivB64);
  if (iv.byteLength !== IV_BYTE_LENGTH) {
    throw new Error('IV 长度不符合 96-bit 要求');
  }

  const ciphertext = base64UrlToBytes(ctB64);
  if (ciphertext.byteLength < GCM_TAG_MIN_BYTES) {
    throw new Error('密文长度不足，缺少 GCM 认证标签');
  }

  const secretsToTry = [primarySecret];
  if (typeof fallbackSecret === 'string' && fallbackSecret.length > 0 && fallbackSecret !== primarySecret) {
    secretsToTry.push(fallbackSecret);
  }

  let lastError = null;
  for (let i = 0; i < secretsToTry.length; i++) {
    const secret = secretsToTry[i];
    const usedFallbackKey = i > 0;
    try {
      let plainBuffer;
      if (version === 'v2') {
        const key = await deriveAesKeyV2(secret);
        const aad = buildRecordAad(recordId, 'v2', 'muse_accounts');
        plainBuffer = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv, additionalData: aad },
          key,
          ciphertext
        );
      } else {
        const key = await deriveAesKeyV1(secret);
        plainBuffer = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv },
          key,
          ciphertext
        );
      }
      const parsed = JSON.parse(textDecoder.decode(plainBuffer));
      return {
        data: parsed,
        version,
        usedFallbackKey,
      };
    } catch (err) {
      lastError = err;
    }
  }

  throw lastError || new Error('记录解密失败');
}

/* ==================== MODULE: src/totp.js ==================== */

/**
 * 标准 RFC 6238 TOTP 模块
 * - 支持 Base32 解码
 * - 支持 SHA-1 / SHA-256 / SHA-512 算法
 * - 支持 6 位和 8 位验证码
 * - 完整解析 otpauth://totp/... URI 中的 secret、algorithm、digits、period
 */

const SUPPORTED_ALGORITHMS = {
  SHA1: 'SHA-1',
  'SHA-1': 'SHA-1',
  SHA256: 'SHA-256',
  'SHA-256': 'SHA-256',
  SHA512: 'SHA-512',
  'SHA-512': 'SHA-512',
};

const CANONICAL_ALGORITHMS = new Set(['SHA1', 'SHA256', 'SHA512']);
const SUPPORTED_DIGITS = new Set([6, 8]);
const MIN_PERIOD = 15;
const MAX_PERIOD = 300;
const DEFAULT_TOTP_CONFIG = {
  algorithm: 'SHA1',
  digits: 6,
  period: 30,
};

function normalizeAlgorithm(raw) {
  if (!raw) return 'SHA1';
  const upper = String(raw).trim().toUpperCase().replace('-', '');
  if (!CANONICAL_ALGORITHMS.has(upper)) {
    return null;
  }
  return upper;
}

function parseTotpInput(rawInput, explicitConfig = {}) {
  const input = typeof rawInput === 'string' ? rawInput.trim() : '';
  if (!input) {
    return { error: '请输入 2FA 种子或 otpauth:// 链接' };
  }
  if (input.length > 1024) {
    return { error: '2FA 种子或链接长度超出限制' };
  }

  let secret = input;
  let algorithm = explicitConfig.algorithm ?? DEFAULT_TOTP_CONFIG.algorithm;
  let digits = explicitConfig.digits ?? DEFAULT_TOTP_CONFIG.digits;
  let period = explicitConfig.period ?? DEFAULT_TOTP_CONFIG.period;
  let labelAccount = '';

  if (/^otpauth:\/\//i.test(input)) {
    let parsedUrl;
    try {
      parsedUrl = new URL(input);
    } catch {
      return { error: 'otpauth:// 链接格式无效' };
    }
    if (parsedUrl.hostname.toLowerCase() !== 'totp') {
      return { error: '仅支持 otpauth://totp/ 类型的动态令牌' };
    }
    const uriSecret = parsedUrl.searchParams.get('secret');
    if (!uriSecret) {
      return { error: 'otpauth:// 链接中缺少 secret 参数' };
    }
    secret = uriSecret.trim();

    const uriAlgo = parsedUrl.searchParams.get('algorithm');
    if (uriAlgo) {
      algorithm = uriAlgo;
    }

    const uriDigits = parsedUrl.searchParams.get('digits');
    if (uriDigits) {
      digits = Number(uriDigits);
    }

    const uriPeriod = parsedUrl.searchParams.get('period');
    if (uriPeriod) {
      period = Number(uriPeriod);
    }

    const rawLabel = decodeURIComponent((parsedUrl.pathname || '').replace(/^\/+/, ''));
    if (rawLabel) {
      labelAccount = rawLabel.includes(':') ? rawLabel.split(':').slice(1).join(':').trim() : rawLabel.trim();
    }
  }

  const normalizedAlgo = normalizeAlgorithm(algorithm);
  if (!normalizedAlgo) {
    return { error: 'TOTP 算法仅支持 SHA1、SHA256 或 SHA512' };
  }

  const numericDigits = Number(digits);
  if (!Number.isInteger(numericDigits) || !SUPPORTED_DIGITS.has(numericDigits)) {
    return { error: 'TOTP 验证码位数仅支持 6 位或 8 位' };
  }

  const numericPeriod = Number(period);
  if (!Number.isInteger(numericPeriod) || numericPeriod < MIN_PERIOD || numericPeriod > MAX_PERIOD) {
    return { error: `TOTP 刷新周期须为 ${MIN_PERIOD} 至 ${MAX_PERIOD} 秒之间的整数` };
  }

  const cleanedSecret = secret.replace(/[\s-]/g, '').replace(/=+$/g, '').toUpperCase();
  if (cleanedSecret.length < 8 || cleanedSecret.length > 256 || !/^[A-Z2-7]+$/.test(cleanedSecret)) {
    return { error: '2FA 种子格式不正确：须为至少 8 位合法 Base32 字符（A-Z、2-7）' };
  }

  const decodedBytes = base32Decode(cleanedSecret);
  if (!decodedBytes || decodedBytes.byteLength < 5) {
    return { error: '2FA 种子解码失败，请检查内容是否完整' };
  }

  return {
    secret: cleanedSecret,
    algorithm: normalizedAlgo,
    digits: numericDigits,
    period: numericPeriod,
    labelAccount,
  };
}

function base32Decode(cleanBase32) {
  const clean = String(cleanBase32 || '').replace(/[\s-]/g, '').replace(/=+$/g, '').toUpperCase();
  if (!clean || !/^[A-Z2-7]+$/.test(clean)) return null;

  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const output = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = alphabet.indexOf(clean[i]);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

async function generateTotpCode(secret, options = {}, timestampMs = Date.now()) {
  const keyBytes = base32Decode(secret);
  if (!keyBytes || keyBytes.byteLength === 0) {
    throw new Error('无效的 Base32 密钥');
  }

  const algorithmKey = normalizeAlgorithm(options.algorithm || DEFAULT_TOTP_CONFIG.algorithm) || 'SHA1';
  const webCryptoHash = SUPPORTED_ALGORITHMS[algorithmKey] || 'SHA-1';
  const digits = SUPPORTED_DIGITS.has(Number(options.digits)) ? Number(options.digits) : 6;
  const period = Number.isInteger(Number(options.period)) && Number(options.period) >= MIN_PERIOD && Number(options.period) <= MAX_PERIOD
    ? Number(options.period)
    : 30;

  const counter = Math.floor(timestampMs / 1000 / period);
  const counterBytes = new Uint8Array(8);
  let temp = counter;
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = temp & 0xff;
    temp = Math.floor(temp / 256);
  }

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: webCryptoHash },
    false,
    ['sign']
  );

  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, counterBytes));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const mod = Math.pow(10, digits);
  return String(binary % mod).padStart(digits, '0');
}

async function generateCurrentAndNextTotp(secret, options = {}, nowMs = Date.now()) {
  const period = Number.isInteger(Number(options.period)) && Number(options.period) >= MIN_PERIOD && Number(options.period) <= MAX_PERIOD
    ? Number(options.period)
    : 30;
  const digits = SUPPORTED_DIGITS.has(Number(options.digits)) ? Number(options.digits) : 6;
  const algorithm = normalizeAlgorithm(options.algorithm || DEFAULT_TOTP_CONFIG.algorithm) || 'SHA1';

  const currentWindow = Math.floor(nowMs / 1000 / period);
  const currentCode = await generateTotpCode(secret, { algorithm, digits, period }, currentWindow * period * 1000);
  const nextCode = await generateTotpCode(secret, { algorithm, digits, period }, (currentWindow + 1) * period * 1000);

  return {
    code: currentCode,
    nextCode,
    window: currentWindow,
    period,
    digits,
    algorithm,
  };
}

/* ==================== MODULE: src/database.js ==================== */

/**
 * D1 数据库访问与非破坏性自动初始化模块
 * - 保留原有 DB 绑定名称与 muse_accounts 表（确保旧数据无缝平滑升级）
 * - 兼容已有旧表结构，自动补充 version 列（乐观锁）
 * - 创建服务端会话表 admin_sessions、持久化限流表 login_rate_limits 与加密元数据表 vault_meta
 */

let schemaReadyPromise = null;

function resetSchemaCache() {
  schemaReadyPromise = null;
}

async function ensureDatabaseSchema(db) {
  if (!schemaReadyPromise) {
    schemaReadyPromise = initSchema(db).catch((err) => {
      schemaReadyPromise = null;
      throw err;
    });
  }
  return schemaReadyPromise;
}

async function initSchema(db) {
  // 1. 账号主表（与原版完全兼容，绝不破坏历史数据）
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS muse_accounts (
        id TEXT PRIMARY KEY,
        payload TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        version INTEGER NOT NULL DEFAULT 1
      )`
    )
    .run();

  const columnsRes = await db.prepare('PRAGMA table_info(muse_accounts)').all();
  const colNames = new Set((columnsRes?.results || []).map((c) => c.name));
  if (!colNames.has('version')) {
    await db
      .prepare('ALTER TABLE muse_accounts ADD COLUMN version INTEGER NOT NULL DEFAULT 1')
      .run();
  }

  // 2. 服务端可撤销会话表
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS admin_sessions (
        sid TEXT PRIMARY KEY,
        csrf_token TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_active_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        ua_hash TEXT NOT NULL DEFAULT ''
      )`
    )
    .run();

  // 3. 持久化登录防爆破限流表（单 IP + 全局限流）
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS login_rate_limits (
        scope_key TEXT PRIMARY KEY,
        fail_count INTEGER NOT NULL DEFAULT 0,
        window_start INTEGER NOT NULL,
        locked_until INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      )`
    )
    .run();

  // 4. 加密元数据表（用于保存自定义标签等非明文配置）
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS vault_meta (
        key TEXT PRIMARY KEY,
        payload TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      )`
    )
    .run();
}

async function listRawAccounts(db) {
  const res = await db
    .prepare('SELECT id, payload, created_at, updated_at, version FROM muse_accounts ORDER BY updated_at DESC')
    .all();
  return res?.results || [];
}

async function getRawAccountById(db, id) {
  return db
    .prepare('SELECT id, payload, created_at, updated_at, version FROM muse_accounts WHERE id = ?')
    .bind(id)
    .first();
}

async function insertRawAccount(db, { id, payload, createdAt, updatedAt }) {
  const res = await db
    .prepare(
      'INSERT INTO muse_accounts (id, payload, created_at, updated_at, version) VALUES (?, ?, ?, ?, 1)'
    )
    .bind(id, payload, createdAt, updatedAt)
    .run();
  if (!res || res.success === false) {
    throw new Error('数据库写入失败');
  }
  return res;
}

async function updateRawAccountWithVersion(db, { id, payload, updatedAt, expectedVersion }) {
  const res = await db
    .prepare(
      'UPDATE muse_accounts SET payload = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?'
    )
    .bind(payload, updatedAt, id, expectedVersion)
    .run();
  if (!res || res.success === false) {
    throw new Error('数据库更新失败');
  }
  return res.meta?.changes ?? 0;
}

async function deleteRawAccountById(db, id) {
  const res = await db
    .prepare('DELETE FROM muse_accounts WHERE id = ?')
    .bind(id)
    .run();
  if (!res || res.success === false) {
    throw new Error('数据库删除失败');
  }
  return res.meta?.changes ?? 0;
}

async function getVaultMeta(db, key) {
  return db
    .prepare('SELECT key, payload, updated_at FROM vault_meta WHERE key = ?')
    .bind(key)
    .first();
}

async function setVaultMeta(db, key, payload, updatedAt) {
  const res = await db
    .prepare(
      `INSERT INTO vault_meta (key, payload, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at`
    )
    .bind(key, payload, updatedAt)
    .run();
  if (!res || res.success === false) {
    throw new Error('元数据写入失败');
  }
  return res;
}

/* ==================== MODULE: src/security.js ==================== */

/**
 * 安全防护模块
 * - 运行时环境与密钥强度校验（每次请求强制执行）
 * - HTTPS 强制策略（生产默认强制，禁止仅凭客户端协议降级 Secure）
 * - D1 持久化登录限流（单 IP + 全局限流 + 指数退避）
 * - CSRF 防护（Origin/Sec-Fetch-Site 校验 + 服务端会话 CSRF Token）
 * - 严格 Content-Type 与请求体大小限制
 * - 安全响应头与基于 Nonce 的严格 CSP（无 unsafe-inline）
 */


const MAX_API_BODY_BYTES = 64 * 1024; // 64 KB
const MAX_BACKUP_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

// 登录限流参数（持久化于 D1）
const RATE_WINDOW_MS = 15 * 60 * 1000; // 15 分钟窗口
const IP_FAIL_THRESHOLD = 5;
const GLOBAL_FAIL_THRESHOLD = 15;
const BASE_LOCKOUT_SECONDS = 60;
const MAX_LOCKOUT_SECONDS = 3600; // 最长锁定 1 小时

/* ==================== 配置与密码强度校验 ==================== */

function validateAdminPasswordStrength(password) {
  const missing = [];
  if (typeof password !== 'string' || password.length === 0) {
    return { valid: false, missing: ['未设置环境变量 ADMIN_PASSWORD'] };
  }
  if (password.length < 6) {
    missing.push('长度至少为 6 位');
  }
  if (!/[A-Z]/.test(password)) {
    missing.push('至少包含 1 个大写英文字母 (A-Z)');
  }
  if (!/[a-z]/.test(password)) {
    missing.push('至少包含 1 个小写英文字母 (a-z)');
  }
  if (!/[0-9]/.test(password)) {
    missing.push('至少包含 1 个数字 (0-9)');
  }
  if (!/[^A-Za-z0-9\s]/.test(password)) {
    missing.push('至少包含 1 个特殊字符（如 !@#$%^&* 等）');
  }
  return { valid: missing.length === 0, missing };
}

function validateRuntimeConfig(env) {
  const details = [];

  if (!env?.DB) {
    details.push('缺少 D1 数据库绑定：请在 Worker 设置中绑定变量名为 DB 的 D1 数据库。');
  }

  const pwdCheck = validateAdminPasswordStrength(env?.ADMIN_PASSWORD);
  if (!pwdCheck.valid) {
    details.push(`ADMIN_PASSWORD 强度不符合要求：${pwdCheck.missing.join('；')}。`);
  }

  const encKey = typeof env?.ENCRYPTION_KEY === 'string' ? env.ENCRYPTION_KEY : '';
  const encKeyBytes = getUtf8ByteLength(encKey);
  if (encKeyBytes < MIN_ENCRYPTION_KEY_BYTES) {
    details.push(
      `ENCRYPTION_KEY 强度不足：当前 UTF-8 字节长度为 ${encKeyBytes} 字节（字符长度 ${encKey.length}），必须至少为 ${MIN_ENCRYPTION_KEY_BYTES} 字节高强度随机密钥。`
    );
  }

  if (details.length > 0) {
    return {
      message: '系统安全配置未通过校验，服务已暂停使用',
      details,
    };
  }
  return null;
}

function isInsecureLocalDevAllowed(env) {
  return String(env?.ALLOW_INSECURE_LOCAL_DEV || '').toLowerCase() === 'true';
}

function enforceHttps(request, env) {
  if (isInsecureLocalDevAllowed(env)) {
    return null;
  }
  const url = new URL(request.url);
  const forwardedProto = (request.headers.get('X-Forwarded-Proto') || '').toLowerCase();
  const isHttps = url.protocol === 'https:' || forwardedProto === 'https';
  if (!isHttps) {
    return jsonResponse({ error: '生产环境强制使用 HTTPS 访问' }, 403);
  }
  return null;
}

/* ==================== 安全响应头 & CSP ==================== */

function generateCspNonce() {
  return randomTokenBase64Url(16);
}

function buildSecurityHeaders({ isHtml = false, cspNonce = null, isHttps = true } = {}) {
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    Pragma: 'no-cache',
  };

  if (isHttps) {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }

  if (isHtml && cspNonce) {
    headers['Content-Security-Policy'] = [
      "default-src 'none'",
      `script-src 'nonce-${cspNonce}'`,
      `style-src 'nonce-${cspNonce}'`,
      "img-src 'self' data:",
      "connect-src 'self'",
      "font-src 'self'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "object-src 'none'",
    ].join('; ');
  } else {
    headers['Content-Security-Policy'] = "default-src 'none'; frame-ancestors 'none'";
  }

  return headers;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...buildSecurityHeaders({ isHtml: false }),
      'Content-Type': 'application/json; charset=utf-8',
      ...extraHeaders,
    },
  });
}

function htmlResponse(html, status = 200, cspNonce = null, extraHeaders = {}) {
  return new Response(html, {
    status,
    headers: {
      ...buildSecurityHeaders({ isHtml: true, cspNonce }),
      'Content-Type': 'text/html; charset=utf-8',
      ...extraHeaders,
    },
  });
}

/* ==================== 请求体大小与 Content-Type 校验 ==================== */

async function readJsonBodySafe(request, maxBytes = MAX_API_BODY_BYTES) {
  const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    return { error: 'Content-Type 必须为 application/json', status: 415 };
  }

  const contentLengthHeader = request.headers.get('Content-Length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { error: `请求体过大，最大允许 ${Math.floor(maxBytes / 1024)} KB`, status: 413 };
    }
  }

  const rawText = await request.text();
  const actualBytes = getUtf8ByteLength(rawText);
  if (actualBytes > maxBytes) {
    return { error: `请求体过大，最大允许 ${Math.floor(maxBytes / 1024)} KB`, status: 413 };
  }

  if (!rawText.trim()) {
    return { error: '请求体不能为空', status: 400 };
  }

  try {
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { error: '请求体必须为 JSON 对象', status: 400 };
    }
    return { data: parsed };
  } catch {
    return { error: '请求体 JSON 格式无效', status: 400 };
  }
}

/* ==================== CSRF 与请求来源验证 ==================== */

function validateOrigin(request) {
  const url = new URL(request.url);
  const expectedOrigin = url.origin;

  const secFetchSite = (request.headers.get('Sec-Fetch-Site') || '').toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return { ok: false, error: '拒绝跨站请求 (Sec-Fetch-Site)' };
  }

  const origin = request.headers.get('Origin');
  if (origin) {
    if (origin !== expectedOrigin) {
      return { ok: false, error: '请求来源 Origin 不匹配' };
    }
    return { ok: true };
  }

  const referer = request.headers.get('Referer');
  if (referer) {
    try {
      const refOrigin = new URL(referer).origin;
      if (refOrigin === expectedOrigin) {
        return { ok: true };
      }
    } catch {
      // fall through
    }
    return { ok: false, error: '请求来源 Referer 不匹配' };
  }

  // 禁止无 Origin/Referer 的状态修改请求绕过（除非携带自定义 X-Requested-With 且非跨站）
  return { ok: false, error: '缺少合法的请求来源头 (Origin)' };
}

async function validateCsrf(request, session) {
  const originCheck = validateOrigin(request);
  if (!originCheck.ok) {
    return originCheck;
  }

  const headerToken = request.headers.get('X-CSRF-Token') || '';
  if (!headerToken || !session?.csrf_token) {
    return { ok: false, error: '缺少 CSRF 校验令牌' };
  }

  const valid = await constantTimeEqual(headerToken, session.csrf_token);
  if (!valid) {
    return { ok: false, error: 'CSRF 校验令牌无效' };
  }
  return { ok: true };
}

/* ==================== D1 持久化登录限流（IP + 全局） ==================== */

async function getClientIpScopeKey(request) {
  const ip =
    request.headers.get('CF-Connecting-IP') ||
    request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
    'unknown';
  const hashed = await sha256Base64Url(`ip:${ip}`);
  return `ip:${hashed.slice(0, 32)}`;
}

async function checkSingleScopeLimit(db, scopeKey, nowMs) {
  const row = await db
    .prepare('SELECT fail_count, window_start, locked_until FROM login_rate_limits WHERE scope_key = ?')
    .bind(scopeKey)
    .first();

  if (!row) return { blocked: false, retryAfterSeconds: 0 };

  if (row.locked_until > nowMs) {
    return {
      blocked: true,
      retryAfterSeconds: Math.max(1, Math.ceil((row.locked_until - nowMs) / 1000)),
    };
  }
  return { blocked: false, retryAfterSeconds: 0 };
}

async function recordSingleScopeFailure(db, scopeKey, threshold, nowMs) {
  const row = await db
    .prepare('SELECT fail_count, window_start, locked_until FROM login_rate_limits WHERE scope_key = ?')
    .bind(scopeKey)
    .first();

  let failCount = 1;
  let windowStart = nowMs;
  let lockedUntil = 0;

  if (row && nowMs - row.window_start < RATE_WINDOW_MS) {
    failCount = row.fail_count + 1;
    windowStart = row.window_start;
  }

  if (failCount >= threshold) {
    const exponent = Math.min(failCount - threshold, 6);
    const lockSeconds = Math.min(BASE_LOCKOUT_SECONDS * Math.pow(2, exponent), MAX_LOCKOUT_SECONDS);
    lockedUntil = nowMs + lockSeconds * 1000;
  }

  await db
    .prepare(
      `INSERT INTO login_rate_limits (scope_key, fail_count, window_start, locked_until, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(scope_key) DO UPDATE SET
         fail_count = excluded.fail_count,
         window_start = excluded.window_start,
         locked_until = excluded.locked_until,
         updated_at = excluded.updated_at`
    )
    .bind(scopeKey, failCount, windowStart, lockedUntil, nowMs)
    .run();

  return {
    failCount,
    lockedUntil,
    retryAfterSeconds: lockedUntil > nowMs ? Math.ceil((lockedUntil - nowMs) / 1000) : 0,
  };
}

async function checkLoginRateLimit(db, request, nowMs = Date.now()) {
  const ipKey = await getClientIpScopeKey(request);
  const globalKey = 'global:admin';

  const [ipCheck, globalCheck] = await Promise.all([
    checkSingleScopeLimit(db, ipKey, nowMs),
    checkSingleScopeLimit(db, globalKey, nowMs),
  ]);

  if (ipCheck.blocked || globalCheck.blocked) {
    const retryAfterSeconds = Math.max(ipCheck.retryAfterSeconds, globalCheck.retryAfterSeconds);
    return { blocked: true, retryAfterSeconds };
  }
  return { blocked: false, retryAfterSeconds: 0 };
}

async function recordLoginFailure(db, request, nowMs = Date.now()) {
  const ipKey = await getClientIpScopeKey(request);
  const globalKey = 'global:admin';

  const [ipRes, globalRes] = await Promise.all([
    recordSingleScopeFailure(db, ipKey, IP_FAIL_THRESHOLD, nowMs),
    recordSingleScopeFailure(db, globalKey, GLOBAL_FAIL_THRESHOLD, nowMs),
  ]);

  return {
    retryAfterSeconds: Math.max(ipRes.retryAfterSeconds, globalRes.retryAfterSeconds),
  };
}

async function clearIpLoginFailures(db, request) {
  const ipKey = await getClientIpScopeKey(request);
  await db.prepare('DELETE FROM login_rate_limits WHERE scope_key = ?').bind(ipKey).run();
}

/* ==================== MODULE: src/auth.js ==================== */

/**
 * 认证与服务端可撤销会话管理模块
 * - HMAC-SHA256 签名会话令牌，密钥同时绑定 ADMIN_PASSWORD 与 ENCRYPTION_KEY
 * - 服务端 D1 存储会话状态，支持空闲超时、绝对过期、主动撤销与全部撤销
 * - 生产环境强制 Secure + HttpOnly + SameSite=Strict Cookie，不依赖客户端协议降级
 */



const SESSION_ABSOLUTE_TTL_SECONDS = 8 * 3600; // 8 小时绝对有效期
const SESSION_IDLE_TIMEOUT_SECONDS = 30 * 60; // 30 分钟空闲超时
const SESSION_TOUCH_INTERVAL_MS = 60 * 1000; // 每 60 秒节流更新 last_active_at


function getSessionCookieName(env) {
  return isInsecureLocalDevAllowed(env) ? 'muse_session' : '__Host-muse_session';
}

function buildSessionCookieHeader(env, token, maxAgeSeconds) {
  const name = getSessionCookieName(env);
  const securePart = isInsecureLocalDevAllowed(env) ? '' : '; Secure';
  return `${name}=${token}; HttpOnly${securePart}; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

function parseCookies(cookieHeader) {
  const map = {};
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        map[key] = decodeURIComponent(val);
      } catch {
        map[key] = val;
      }
    }
  }
  return map;
}

async function getSessionSigningKey(env) {
  // 密码或加密密钥任意变更时，所有旧会话签名立即失效
  const material = `${env.ENCRYPTION_KEY}\n${env.ADMIN_PASSWORD}`;
  return deriveHmacKey(material, 'muse-vault-session-salt-v2', 'muse-vault-session-hmac-v2');
}

async function verifyAdminPassword(inputPassword, env) {
  if (typeof inputPassword !== 'string' || inputPassword.length === 0 || inputPassword.length > 512) {
    return false;
  }
  return constantTimeEqual(inputPassword, env.ADMIN_PASSWORD);
}

async function signSessionPayload(env, sid, expSec) {
  const body = bytesToBase64Url(textEncoder.encode(JSON.stringify({ sid, exp: expSec, v: 2 })));
  const key = await getSessionSigningKey(env);
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(body));
  return `${body}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

async function createServerSession(request, env, nowMs = Date.now()) {
  const sid = randomTokenBase64Url(32);
  const csrfToken = randomTokenBase64Url(32);
  const expiresAt = nowMs + SESSION_ABSOLUTE_TTL_SECONDS * 1000;
  const uaHash = await sha256Base64Url(request.headers.get('User-Agent') || 'unknown');

  const res = await env.DB.prepare(
    `INSERT INTO admin_sessions (sid, csrf_token, created_at, last_active_at, expires_at, revoked, ua_hash)
     VALUES (?, ?, ?, ?, ?, 0, ?)`
  )
    .bind(sid, csrfToken, nowMs, nowMs, expiresAt, uaHash.slice(0, 32))
    .run();

  if (!res || res.success === false) {
    throw new Error('创建会话失败');
  }

  // 顺手清理已过期或已撤销的旧会话记录，避免表无限增长
  await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at < ? OR revoked = 1')
    .bind(nowMs - 3600 * 1000)
    .run()
    .catch(() => {});

  const token = await signSessionPayload(env, sid, Math.floor(expiresAt / 1000));
  return { sid, csrfToken, token, expiresAt };
}

async function verifySession(request, env, nowMs = Date.now()) {
  const cookies = parseCookies(request.headers.get('Cookie') || '');
  const token = cookies[getSessionCookieName(env)];
  if (!token) return null;

  const parts = token.split('.');
  if (parts.length !== 2) return null;

  const [bodyB64, sigB64] = parts;
  let parsed;
  try {
    const key = await getSessionSigningKey(env);
    const sigBytes = base64UrlToBytes(sigB64);
    const validSig = await crypto.subtle.verify('HMAC', key, sigBytes, textEncoder.encode(bodyB64));
    if (!validSig) return null;

    parsed = JSON.parse(textDecoder.decode(base64UrlToBytes(bodyB64)));
    if (parsed?.v !== 2 || typeof parsed.sid !== 'string' || typeof parsed.exp !== 'number') {
      return null;
    }
    if (parsed.exp * 1000 <= nowMs) {
      return null;
    }
  } catch {
    return null;
  }

  const row = await env.DB.prepare(
    'SELECT sid, csrf_token, created_at, last_active_at, expires_at, revoked FROM admin_sessions WHERE sid = ?'
  )
    .bind(parsed.sid)
    .first();

  if (!row || row.revoked !== 0) {
    return null;
  }

  // 检查绝对过期
  if (row.expires_at <= nowMs) {
    await env.DB.prepare('UPDATE admin_sessions SET revoked = 1 WHERE sid = ?').bind(row.sid).run().catch(() => {});
    return null;
  }

  // 检查空闲超时
  if (nowMs - row.last_active_at > SESSION_IDLE_TIMEOUT_SECONDS * 1000) {
    await env.DB.prepare('UPDATE admin_sessions SET revoked = 1 WHERE sid = ?').bind(row.sid).run().catch(() => {});
    return null;
  }

  // 节流更新活跃时间
  if (nowMs - row.last_active_at >= SESSION_TOUCH_INTERVAL_MS) {
    await env.DB.prepare('UPDATE admin_sessions SET last_active_at = ? WHERE sid = ?')
      .bind(nowMs, row.sid)
      .run()
      .catch(() => {});
  }

  return {
    sid: row.sid,
    csrf_token: row.csrf_token,
    created_at: row.created_at,
    expires_at: row.expires_at,
    last_active_at: row.last_active_at,
  };
}

async function handleLogin(request, env, nowMs = Date.now()) {
  const originCheck = validateOrigin(request);
  if (!originCheck.ok) {
    return jsonResponse({ error: originCheck.error }, 403);
  }

  const rateCheck = await checkLoginRateLimit(env.DB, request, nowMs);
  if (rateCheck.blocked) {
    return jsonResponse(
      {
        error: `尝试次数过多，请 ${rateCheck.retryAfterSeconds} 秒后再试`,
        retryAfterSeconds: rateCheck.retryAfterSeconds,
      },
      429,
      { 'Retry-After': String(rateCheck.retryAfterSeconds) }
    );
  }

  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const inputPassword = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!inputPassword) {
    return jsonResponse({ error: '请输入管理员密码' }, 400);
  }

  const ok = await verifyAdminPassword(inputPassword, env);
  if (!ok) {
    const failRes = await recordLoginFailure(env.DB, request, nowMs);
    if (failRes.retryAfterSeconds > 0) {
      return jsonResponse(
        {
          error: `登录失败次数过多，账户已临时锁定 ${failRes.retryAfterSeconds} 秒`,
          retryAfterSeconds: failRes.retryAfterSeconds,
        },
        429,
        { 'Retry-After': String(failRes.retryAfterSeconds) }
      );
    }
    return jsonResponse({ error: '密码错误，请检查后重试' }, 401);
  }

  // 登录成功：清理当前 IP 失败计数；如携带旧会话则主动撤销以防会话固定
  await clearIpLoginFailures(env.DB, request);
  const previousSession = await verifySession(request, env, nowMs);
  if (previousSession) {
    await env.DB.prepare('UPDATE admin_sessions SET revoked = 1 WHERE sid = ?')
      .bind(previousSession.sid)
      .run()
      .catch(() => {});
  }

  const session = await createServerSession(request, env, nowMs);
  const cookieHeader = buildSessionCookieHeader(env, session.token, SESSION_ABSOLUTE_TTL_SECONDS);

  return jsonResponse(
    {
      ok: true,
      csrfToken: session.csrfToken,
      serverNow: nowMs,
      expiresAt: session.expiresAt,
      idleTimeoutSeconds: SESSION_IDLE_TIMEOUT_SECONDS,
    },
    200,
    { 'Set-Cookie': cookieHeader }
  );
}

async function handleLogout(request, env, session) {
  if (session?.sid) {
    await env.DB.prepare('UPDATE admin_sessions SET revoked = 1 WHERE sid = ?')
      .bind(session.sid)
      .run()
      .catch(() => {});
  }
  const clearCookie = buildSessionCookieHeader(env, '', 0);
  return jsonResponse({ ok: true }, 200, { 'Set-Cookie': clearCookie });
}

async function handleRevokeAllSessions(env) {
  await env.DB.prepare('UPDATE admin_sessions SET revoked = 1 WHERE revoked = 0').run();
  const clearCookie = buildSessionCookieHeader(env, '', 0);
  return jsonResponse({ ok: true, message: '已撤销所有会话，请重新登录' }, 200, {
    'Set-Cookie': clearCookie,
  });
}

/* ==================== MODULE: src/accounts.js ==================== */

/**
 * 账号 CRUD、标签管理与 账号----密码----2fa 批量导入导出模块
 * - 列表/新增/编辑接口仅返回元数据（含 tags），不返回密码与 2FA 种子明文
 * - 支持自定义平台标签（加密存于 vault_meta）、重命名与删除
 * - 支持 账号----密码----2fa 格式批量导入与验密导出
 */






const RECORD_ID_REGEX = /^[a-zA-Z0-9-]{8,64}$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_ACCOUNT_LEN = 128;
const MAX_EMAIL_LEN = 254;
const MAX_PASSWORD_LEN = 512;
const MAX_TAG_LEN = 32;
const MAX_TAGS_PER_ACCOUNT = 20;
const MAX_BATCH_IMPORT_LINES = 500;
const TAGS_META_KEY = 'custom_tags';
const TAGS_META_AAD_ID = 'vault-meta-custom-tags';

function isValidRecordId(id) {
  return typeof id === 'string' && RECORD_ID_REGEX.test(id);
}

function normalizeTags(rawTags) {
  if (!Array.isArray(rawTags)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawTags) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim().slice(0, MAX_TAG_LEN);
    if (!trimmed) continue;
    if (trimmed === '未分组' || trimmed === '全部账号') continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
    if (out.length >= MAX_TAGS_PER_ACCOUNT) break;
  }
  return out;
}

async function loadSavedCustomTags(env) {
  const row = await getVaultMeta(env.DB, TAGS_META_KEY);
  if (!row) return [];
  try {
    const dec = await decryptRecord(TAGS_META_AAD_ID, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
    return normalizeTags(dec.data?.tags || []);
  } catch {
    return [];
  }
}

async function saveCustomTags(env, tags) {
  const clean = normalizeTags(tags);
  const payload = await encryptRecordV2(TAGS_META_AAD_ID, { tags: clean }, env.ENCRYPTION_KEY);
  await setVaultMeta(env.DB, TAGS_META_KEY, payload, Date.now());
  return clean;
}

async function mergeCustomTags(env, newTags) {
  if (!newTags || newTags.length === 0) return;
  const existing = await loadSavedCustomTags(env);
  const seen = new Set(existing.map((t) => t.toLowerCase()));
  let changed = false;
  for (const t of newTags) {
    if (!seen.has(t.toLowerCase())) {
      existing.push(t);
      seen.add(t.toLowerCase());
      changed = true;
    }
  }
  if (changed) {
    await saveCustomTags(env, existing);
  }
}

function validateAndNormalizeAccount(raw, existingData = null) {
  const account = typeof raw?.account === 'string' ? raw.account.trim() : '';
  const email = typeof raw?.email === 'string' ? raw.email.trim() : '';

  if (account.length > MAX_ACCOUNT_LEN) {
    return { error: `账号长度不能超过 ${MAX_ACCOUNT_LEN} 个字符` };
  }
  if (email.length > MAX_EMAIL_LEN) {
    return { error: `邮箱长度不能超过 ${MAX_EMAIL_LEN} 个字符` };
  }
  if (email && !EMAIL_REGEX.test(email)) {
    return { error: '邮箱格式不正确' };
  }
  if (!account && !email) {
    return { error: '账号和邮箱至少填写一项' };
  }

  let password = typeof raw?.password === 'string' ? raw.password : '';
  if (!password && existingData) {
    password = existingData.password || '';
  }
  if (!password) {
    return { error: '请输入账号密码' };
  }
  if (password.length > MAX_PASSWORD_LEN) {
    return { error: `密码长度不能超过 ${MAX_PASSWORD_LEN} 个字符` };
  }

  let totpSecret = '';
  let totpAlgorithm = existingData?.totp_algorithm || DEFAULT_TOTP_CONFIG.algorithm;
  let totpDigits = existingData?.totp_digits || DEFAULT_TOTP_CONFIG.digits;
  let totpPeriod = existingData?.totp_period || DEFAULT_TOTP_CONFIG.period;

  const rawTotpInput = typeof raw?.totp_secret === 'string' ? raw.totp_secret.trim() : '';
  if (raw?.clear_totp === true) {
    totpSecret = '';
    totpAlgorithm = DEFAULT_TOTP_CONFIG.algorithm;
    totpDigits = DEFAULT_TOTP_CONFIG.digits;
    totpPeriod = DEFAULT_TOTP_CONFIG.period;
  } else if (rawTotpInput) {
    const parsedTotp = parseTotpInput(rawTotpInput, {
      algorithm: raw?.totp_algorithm,
      digits: raw?.totp_digits,
      period: raw?.totp_period,
    });
    if (parsedTotp.error) {
      return { error: parsedTotp.error };
    }
    totpSecret = parsedTotp.secret;
    totpAlgorithm = parsedTotp.algorithm;
    totpDigits = parsedTotp.digits;
    totpPeriod = parsedTotp.period;
  } else if (existingData?.totp_secret) {
    const rechecked = parseTotpInput(existingData.totp_secret, {
      algorithm: raw?.totp_algorithm ?? totpAlgorithm,
      digits: raw?.totp_digits ?? totpDigits,
      period: raw?.totp_period ?? totpPeriod,
    });
    if (rechecked.error) {
      return { error: rechecked.error };
    }
    totpSecret = rechecked.secret;
    totpAlgorithm = rechecked.algorithm;
    totpDigits = rechecked.digits;
    totpPeriod = rechecked.period;
  } else {
    // 允许 2FA 种子空缺
    totpSecret = '';
    totpAlgorithm = DEFAULT_TOTP_CONFIG.algorithm;
    totpDigits = DEFAULT_TOTP_CONFIG.digits;
    totpPeriod = DEFAULT_TOTP_CONFIG.period;
  }

  const tags = Array.isArray(raw?.tags)
    ? normalizeTags(raw.tags)
    : normalizeTags(existingData?.tags || []);

  return {
    data: {
      account,
      email,
      password,
      totp_secret: totpSecret,
      totp_algorithm: totpAlgorithm,
      totp_digits: totpDigits,
      totp_period: totpPeriod,
      tags,
    },
  };
}

function toAccountMetadata(row, decrypted, meta = {}) {
  return {
    id: row.id,
    account: decrypted.account || '',
    email: decrypted.email || '',
    tags: normalizeTags(decrypted.tags || []),
    has_password: Boolean(decrypted.password),
    password_length: (decrypted.password || '').length,
    has_totp: Boolean(decrypted.totp_secret),
    totp_secret_length: (decrypted.totp_secret || '').length,
    totp_algorithm: decrypted.totp_algorithm || DEFAULT_TOTP_CONFIG.algorithm,
    totp_digits: decrypted.totp_digits || DEFAULT_TOTP_CONFIG.digits,
    totp_period: decrypted.totp_period || DEFAULT_TOTP_CONFIG.period,
    encryption_version: meta.version || 'v2',
    used_fallback_key: Boolean(meta.usedFallbackKey),
    version: row.version ?? 1,
    created_at: row.created_at,
    updated_at: row.updated_at,
    broken: false,
  };
}

/**
 * 列出账号元数据与自定义标签列表（不返回密码与 2FA 种子明文）
 */
async function handleListAccounts(env) {
  const [rows, customTags] = await Promise.all([
    listRawAccounts(env.DB),
    loadSavedCustomTags(env),
  ]);

  const accounts = [];
  let decryptFailedCount = 0;
  let legacyV1Count = 0;
  const tagSet = new Map();
  for (const t of customTags) {
    tagSet.set(t.toLowerCase(), t);
  }

  for (const row of rows) {
    try {
      const res = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      if (res.version === 'v1') legacyV1Count++;
      const meta = toAccountMetadata(row, res.data, res);
      for (const t of meta.tags) {
        if (!tagSet.has(t.toLowerCase())) tagSet.set(t.toLowerCase(), t);
      }
      accounts.push(meta);
    } catch {
      decryptFailedCount++;
      accounts.push({
        id: row.id,
        account: '',
        email: '',
        tags: [],
        has_password: false,
        password_length: 0,
        has_totp: false,
        totp_secret_length: 0,
        totp_algorithm: DEFAULT_TOTP_CONFIG.algorithm,
        totp_digits: DEFAULT_TOTP_CONFIG.digits,
        totp_period: DEFAULT_TOTP_CONFIG.period,
        encryption_version: 'unknown',
        used_fallback_key: false,
        version: row.version ?? 1,
        created_at: row.created_at,
        updated_at: row.updated_at,
        broken: true,
      });
    }
  }

  return jsonResponse(
    {
      accounts,
      tags: Array.from(tagSet.values()),
      decryptFailedCount,
      legacyV1Count,
      serverNow: Date.now(),
    },
    200
  );
}

/**
 * 服务端基于权威时间批量计算 TOTP 验证码
 */
async function handleGetTotpCodes(env) {
  const nowMs = Date.now();
  const rows = await listRawAccounts(env.DB);
  const codes = {};

  for (const row of rows) {
    try {
      const res = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      if (res.data?.totp_secret) {
        codes[row.id] = await generateCurrentAndNextTotp(
          res.data.totp_secret,
          {
            algorithm: res.data.totp_algorithm || DEFAULT_TOTP_CONFIG.algorithm,
            digits: res.data.totp_digits || DEFAULT_TOTP_CONFIG.digits,
            period: res.data.totp_period || DEFAULT_TOTP_CONFIG.period,
          },
          nowMs
        );
      }
    } catch {
      codes[row.id] = { error: true };
    }
  }

  return jsonResponse({ serverNow: nowMs, codes }, 200);
}

/**
 * 按需读取单条记录的敏感字段
 */
async function handleRevealAccountSecret(id, request, env) {
  if (!isValidRecordId(id)) {
    return jsonResponse({ error: '无效的记录 ID 格式' }, 400);
  }

  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const fields = Array.isArray(bodyRes.data?.fields) ? bodyRes.data.fields : ['password', 'totp_secret'];
  const allowed = new Set(['password', 'totp_secret']);
  const requested = fields.filter((f) => allowed.has(f));
  if (requested.length === 0) {
    return jsonResponse({ error: '未指定有效的敏感字段' }, 400);
  }

  const row = await getRawAccountById(env.DB, id);
  if (!row) {
    return jsonResponse({ error: '账号记录不存在' }, 404);
  }

  let decrypted;
  try {
    decrypted = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
  } catch {
    return jsonResponse({ error: '该记录解密失败，原始密文已保留且未被覆盖' }, 422);
  }

  const result = { id: row.id };
  if (requested.includes('password')) {
    result.password = decrypted.data.password || '';
  }
  if (requested.includes('totp_secret')) {
    result.totp_secret = decrypted.data.totp_secret || '';
  }

  return jsonResponse(result, 200);
}

/**
 * 批量读取明文（用户主动点击“全部显示明文”）
 */
async function handleRevealAllSecrets(env) {
  const rows = await listRawAccounts(env.DB);
  const secrets = {};

  for (const row of rows) {
    try {
      const decrypted = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      secrets[row.id] = {
        password: decrypted.data.password || '',
        totp_secret: decrypted.data.totp_secret || '',
      };
    } catch {
      // 跳过损坏记录
    }
  }

  return jsonResponse({ secrets }, 200);
}

/**
 * 新增账号（仅返回元数据）
 */
async function handleCreateAccount(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const parsed = validateAndNormalizeAccount(bodyRes.data, null);
  if (parsed.error) {
    return jsonResponse({ error: parsed.error }, 400);
  }

  const id = crypto.randomUUID();
  const now = Date.now();
  const encryptedPayload = await encryptRecordV2(id, parsed.data, env.ENCRYPTION_KEY);

  await insertRawAccount(env.DB, {
    id,
    payload: encryptedPayload,
    createdAt: now,
    updatedAt: now,
  });

  if (parsed.data.tags.length > 0) {
    await mergeCustomTags(env, parsed.data.tags);
  }

  return jsonResponse(
    {
      account: toAccountMetadata(
        { id, created_at: now, updated_at: now, version: 1 },
        parsed.data,
        { version: 'v2', usedFallbackKey: false }
      ),
    },
    201
  );
}

/**
 * 更新账号（乐观锁防并发覆盖）
 */
async function handleUpdateAccount(id, request, env) {
  if (!isValidRecordId(id)) {
    return jsonResponse({ error: '无效的记录 ID 格式' }, 400);
  }

  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const existing = await getRawAccountById(env.DB, id);
  if (!existing) {
    return jsonResponse({ error: '账号记录不存在' }, 404);
  }

  let existingDecrypted;
  try {
    existingDecrypted = await decryptRecord(existing.id, existing.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
  } catch {
    return jsonResponse(
      { error: '该记录当前无法解密，为保护数据完整性已禁止覆盖更新，请先确认 ENCRYPTION_KEY' },
      422
    );
  }

  const expectedVersion = Number(bodyRes.data?.version);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return jsonResponse({ error: '缺少有效的记录版本号 (version)，请刷新后重试' }, 400);
  }

  const parsed = validateAndNormalizeAccount(bodyRes.data, existingDecrypted.data);
  if (parsed.error) {
    return jsonResponse({ error: parsed.error }, 400);
  }

  const now = Date.now();
  const encryptedPayload = await encryptRecordV2(id, parsed.data, env.ENCRYPTION_KEY);

  const changes = await updateRawAccountWithVersion(env.DB, {
    id,
    payload: encryptedPayload,
    updatedAt: now,
    expectedVersion,
  });

  if (changes === 0) {
    return jsonResponse({ error: '该记录已被其他操作修改，请刷新页面后重新编辑' }, 409);
  }

  if (parsed.data.tags.length > 0) {
    await mergeCustomTags(env, parsed.data.tags);
  }

  return jsonResponse(
    {
      account: toAccountMetadata(
        { id, created_at: existing.created_at, updated_at: now, version: expectedVersion + 1 },
        parsed.data,
        { version: 'v2', usedFallbackKey: false }
      ),
    },
    200
  );
}

/**
 * 删除账号
 */
async function handleDeleteAccount(id, env) {
  if (!isValidRecordId(id)) {
    return jsonResponse({ error: '无效的记录 ID 格式' }, 400);
  }

  const changes = await deleteRawAccountById(env.DB, id);
  if (changes === 0) {
    return jsonResponse({ error: '账号记录不存在' }, 404);
  }
  return jsonResponse({ ok: true, id }, 200);
}

/* ==================== 自定义标签管理 API ==================== */

async function handleListTags(env) {
  const tags = await loadSavedCustomTags(env);
  return jsonResponse({ tags }, 200);
}

async function handleCreateTag(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const rawName = typeof bodyRes.data?.name === 'string' ? bodyRes.data.name.trim() : '';
  if (!rawName || rawName.length > MAX_TAG_LEN) {
    return jsonResponse({ error: `标签名称不能为空且不能超过 ${MAX_TAG_LEN} 个字符` }, 400);
  }
  if (rawName === '未分组' || rawName === '全部账号') {
    return jsonResponse({ error: '不能使用系统保留分组名' }, 400);
  }

  const existing = await loadSavedCustomTags(env);
  if (existing.some((t) => t.toLowerCase() === rawName.toLowerCase())) {
    return jsonResponse({ error: '该标签已存在' }, 409);
  }
  const updated = await saveCustomTags(env, [...existing, rawName]);
  return jsonResponse({ ok: true, tags: updated }, 201);
}

async function handleRenameTag(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const oldName = typeof bodyRes.data?.oldName === 'string' ? bodyRes.data.oldName.trim() : '';
  const newName = typeof bodyRes.data?.newName === 'string' ? bodyRes.data.newName.trim() : '';
  if (!oldName || !newName || newName.length > MAX_TAG_LEN) {
    return jsonResponse({ error: `标签名称不能为空且不能超过 ${MAX_TAG_LEN} 个字符` }, 400);
  }
  if (newName === '未分组' || newName === '全部账号') {
    return jsonResponse({ error: '不能使用系统保留分组名' }, 400);
  }

  const existingTags = await loadSavedCustomTags(env);
  const replaced = existingTags.map((t) => (t.toLowerCase() === oldName.toLowerCase() ? newName : t));
  if (!replaced.some((t) => t.toLowerCase() === newName.toLowerCase())) {
    replaced.push(newName);
  }
  const updatedTags = await saveCustomTags(env, replaced);

  // 同步更新所有关联账号的标签
  const rows = await listRawAccounts(env.DB);
  let updatedAccounts = 0;
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const currentTags = normalizeTags(dec.data.tags || []);
      if (currentTags.some((t) => t.toLowerCase() === oldName.toLowerCase())) {
        const nextTags = normalizeTags(
          currentTags.map((t) => (t.toLowerCase() === oldName.toLowerCase() ? newName : t))
        );
        const nextData = { ...dec.data, tags: nextTags };
        const newPayload = await encryptRecordV2(row.id, nextData, env.ENCRYPTION_KEY);
        await updateRawAccountWithVersion(env.DB, {
          id: row.id,
          payload: newPayload,
          updatedAt: Date.now(),
          expectedVersion: row.version ?? 1,
        });
        updatedAccounts++;
      }
    } catch {
      // 跳过无法解密的记录，不覆盖
    }
  }

  return jsonResponse({ ok: true, tags: updatedTags, updatedAccounts }, 200);
}

async function handleDeleteTag(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const name = typeof bodyRes.data?.name === 'string' ? bodyRes.data.name.trim() : '';
  if (!name) return jsonResponse({ error: '缺少标签名称' }, 400);

  const existingTags = await loadSavedCustomTags(env);
  const remaining = existingTags.filter((t) => t.toLowerCase() !== name.toLowerCase());
  const updatedTags = await saveCustomTags(env, remaining);

  const rows = await listRawAccounts(env.DB);
  let updatedAccounts = 0;
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const currentTags = normalizeTags(dec.data.tags || []);
      if (currentTags.some((t) => t.toLowerCase() === name.toLowerCase())) {
        const nextTags = currentTags.filter((t) => t.toLowerCase() !== name.toLowerCase());
        const nextData = { ...dec.data, tags: nextTags };
        const newPayload = await encryptRecordV2(row.id, nextData, env.ENCRYPTION_KEY);
        await updateRawAccountWithVersion(env.DB, {
          id: row.id,
          payload: newPayload,
          updatedAt: Date.now(),
          expectedVersion: row.version ?? 1,
        });
        updatedAccounts++;
      }
    } catch {
      // 跳过损坏记录
    }
  }

  return jsonResponse({ ok: true, tags: updatedTags, updatedAccounts }, 200);
}

/* ==================== 账号----密码----2fa 批量导入与导出 ==================== */

function getAccountEmailKey(account, email) {
  const e = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const a = typeof account === 'string' ? account.trim().toLowerCase() : '';
  return e || a;
}

function rowBelongsToGroup(itemTags, targetTag) {
  if (targetTag === '__UNTAGGED__') {
    return itemTags.length === 0;
  }
  return itemTags.some((t) => t.toLowerCase() === targetTag.toLowerCase());
}

async function handleBatchTextImport(request, env) {
  const bodyRes = await readJsonBodySafe(request, MAX_BACKUP_BODY_BYTES);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const rawTag = typeof bodyRes.data?.tag === 'string' ? bodyRes.data.tag.trim() : '';
  if (!rawTag || rawTag === '__ALL__' || rawTag === '全部账号') {
    return jsonResponse(
      { error: '文本导入仅支持在具体标签分组内进行，请先进入目标标签分组后再导入' },
      400
    );
  }

  const targetTag = rawTag === '__UNTAGGED__' ? '__UNTAGGED__' : rawTag.slice(0, MAX_TAG_LEN);
  const targetTags = targetTag === '__UNTAGGED__' ? [] : normalizeTags([targetTag]);

  const text = typeof bodyRes.data?.text === 'string' ? bodyRes.data.text : '';
  if (!text.trim()) {
    return jsonResponse({ error: '请输入要导入的内容（每行格式：账号----密码----2fa 或 账号----密码）' }, 400);
  }

  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  if (lines.length === 0) {
    return jsonResponse({ error: '未检测到有效数据行' }, 400);
  }
  if (lines.length > MAX_BATCH_IMPORT_LINES) {
    return jsonResponse({ error: `单次最多导入 ${MAX_BATCH_IMPORT_LINES} 条记录` }, 400);
  }

  // 第一阶段：解析全部行，并在批次内按「账号/邮箱」维度去重覆盖（后行覆盖前行）
  const dedupedMap = new Map();
  let dedupedInBatch = 0;
  const errors = [];

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const parts = lines[i].split('----');
    let rawAccount = '';
    let rawEmail = '';
    let rawPassword = '';
    let rawTotp = '';

    if (parts.length === 2) {
      // 账号----密码（无 2FA）
      rawAccount = parts[0].trim();
      rawEmail = EMAIL_REGEX.test(rawAccount) ? rawAccount : '';
      rawPassword = parts[1];
      rawTotp = '';
    } else if (parts.length === 3) {
      // 账号----密码----2fa 或 账号----密码----（2FA 空缺）
      rawAccount = parts[0].trim();
      rawEmail = EMAIL_REGEX.test(rawAccount) ? rawAccount : '';
      rawPassword = parts[1];
      rawTotp = parts[2].trim();
    } else if (parts.length === 4) {
      // 兼容 账号----邮箱----密码----2fa（2FA 可空）
      rawAccount = parts[0].trim();
      rawEmail = parts[1].trim();
      rawPassword = parts[2];
      rawTotp = parts[3].trim();
    } else {
      errors.push(`第 ${lineNo} 行格式不正确，支持「账号----密码----2fa」、「账号----密码----」或「账号----密码」`);
      continue;
    }

    const parsed = validateAndNormalizeAccount(
      {
        account: rawAccount,
        email: rawEmail,
        password: rawPassword,
        totp_secret: rawTotp,
        tags: targetTags,
      },
      null
    );

    if (parsed.error) {
      errors.push(`第 ${lineNo} 行校验失败：${parsed.error}`);
      continue;
    }

    const key = getAccountEmailKey(parsed.data.account, parsed.data.email);
    if (dedupedMap.has(key)) {
      dedupedInBatch++;
    }
    dedupedMap.set(key, parsed.data);
  }

  // 第二阶段：扫描当前标签分组内的已有记录，按「账号/邮箱」维度去重覆盖
  const existingRows = await listRawAccounts(env.DB);
  const existingGroupMap = new Map();

  for (const row of existingRows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const itemTags = normalizeTags(dec.data.tags || []);
      if (!rowBelongsToGroup(itemTags, targetTag)) continue;

      const key = getAccountEmailKey(dec.data.account, dec.data.email);
      if (key && !existingGroupMap.has(key)) {
        existingGroupMap.set(key, { row, data: dec.data, tags: itemTags });
      }
    } catch {
      // 跳过损坏记录，不覆盖
    }
  }

  let imported = 0;
  let updated = 0;

  for (const [key, itemData] of dedupedMap.entries()) {
    const match = existingGroupMap.get(key);
    const now = Date.now();

    if (match) {
      if (targetTag === '__UNTAGGED__' || match.tags.length <= 1) {
        // 仅属于当前分组 -> 原地去重覆盖更新
        const mergedData = {
          ...itemData,
          tags: targetTags,
        };
        const encryptedPayload = await encryptRecordV2(match.row.id, mergedData, env.ENCRYPTION_KEY);
        await updateRawAccountWithVersion(env.DB, {
          id: match.row.id,
          payload: encryptedPayload,
          updatedAt: now,
          expectedVersion: match.row.version ?? 1,
        });
        updated++;
      } else {
        // 原记录同时属于多个标签分组 -> 从原记录剥离当前标签（保护其他平台），并在当前分组写入新记录
        const remainingTags = match.tags.filter((t) => t.toLowerCase() !== targetTag.toLowerCase());
        const detachedData = { ...match.data, tags: remainingTags };
        const detachedPayload = await encryptRecordV2(match.row.id, detachedData, env.ENCRYPTION_KEY);
        await updateRawAccountWithVersion(env.DB, {
          id: match.row.id,
          payload: detachedPayload,
          updatedAt: now,
          expectedVersion: match.row.version ?? 1,
        });

        const newId = crypto.randomUUID();
        const encryptedPayload = await encryptRecordV2(newId, itemData, env.ENCRYPTION_KEY);
        await insertRawAccount(env.DB, {
          id: newId,
          payload: encryptedPayload,
          createdAt: now,
          updatedAt: now,
        });
        updated++;
      }
    } else {
      const id = crypto.randomUUID();
      const encryptedPayload = await encryptRecordV2(id, itemData, env.ENCRYPTION_KEY);
      await insertRawAccount(env.DB, {
        id,
        payload: encryptedPayload,
        createdAt: now,
        updatedAt: now,
      });
      imported++;
    }
  }

  if ((imported > 0 || updated > 0) && targetTags.length > 0) {
    await mergeCustomTags(env, targetTags);
  }

  return jsonResponse(
    {
      ok: true,
      tag: targetTag,
      total: lines.length,
      imported,
      updated,
      dedupedInBatch,
      failedCount: errors.length,
      errors: errors.slice(0, 20),
    },
    200
  );
}

async function handleBatchTextExport(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!(await verifyAdminPassword(password, env))) {
    return jsonResponse({ error: '管理员密码验证失败，无法导出' }, 401);
  }

  const filterTag = typeof bodyRes.data?.tag === 'string' ? bodyRes.data.tag.trim() : '';
  if (!filterTag || filterTag === '__ALL__' || filterTag === '全部账号') {
    return jsonResponse(
      { error: '文本格式导出仅支持在具体标签分组内进行；如需整体导出包含标签的全部数据，请使用「备份/恢复」导出加密 JSON' },
      400
    );
  }

  // listRawAccounts 按 updated_at DESC 排序，按账号/邮箱去重时最新记录覆盖旧记录
  const rows = await listRawAccounts(env.DB);
  const seenKeys = new Set();
  const lines = [];
  let dedupedCount = 0;
  let brokenCount = 0;

  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const itemTags = normalizeTags(dec.data.tags || []);
      if (!rowBelongsToGroup(itemTags, filterTag)) continue;

      const dedupeKey = getAccountEmailKey(dec.data.account, dec.data.email);
      if (dedupeKey && seenKeys.has(dedupeKey)) {
        dedupedCount++;
        continue;
      }
      if (dedupeKey) seenKeys.add(dedupeKey);

      const acc = dec.data.account || dec.data.email || '';
      const pwd = dec.data.password || '';
      const totp = dec.data.totp_secret || '';
      lines.push(totp ? `${acc}----${pwd}----${totp}` : `${acc}----${pwd}`);
    } catch {
      brokenCount++;
    }
  }

  return jsonResponse(
    {
      ok: true,
      tag: filterTag,
      count: lines.length,
      dedupedCount,
      brokenCount,
      text: lines.join('\n'),
    },
    200
  );
}

/* ==================== MODULE: src/backup.js ==================== */

/**
 * 加密备份、安全恢复与受控 v1->v2 迁移模块
 * - 导出前强制重新验证管理员密码
 * - 完整保留账号的 tags 标签分组信息
 * - 恢复前完整校验格式、版本、HMAC 签名和解密结果，任一步失败均不改动现有 D1 数据
 */







const BACKUP_FORMAT = 'muse-vault-encrypted-backup';
const BACKUP_VERSION = 2;

async function deriveBackupKeys(encryptionKey, saltB64) {
  const aesKey = await deriveAesKeyV2(
    encryptionKey,
    `muse-vault-backup-salt:${saltB64}`,
    'muse-vault-backup-aes-256-gcm-v2'
  );
  const hmacKey = await deriveHmacKey(
    encryptionKey,
    `muse-vault-backup-hmac-salt:${saltB64}`,
    'muse-vault-backup-integrity-v2'
  );
  return { aesKey, hmacKey };
}

function buildBackupAad(version, exportedAt, recordCount) {
  return textEncoder.encode(`${BACKUP_FORMAT}|v${version}|${exportedAt}|${recordCount}`);
}

async function handleExportBackup(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!(await verifyAdminPassword(password, env))) {
    return jsonResponse({ error: '管理员密码验证失败，无法导出备份' }, 401);
  }

  const rows = await listRawAccounts(env.DB);
  const decryptedRecords = [];
  const brokenIds = [];

  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      decryptedRecords.push({
        id: row.id,
        account: dec.data.account || '',
        email: dec.data.email || '',
        password: dec.data.password || '',
        totp_secret: dec.data.totp_secret || '',
        totp_algorithm: dec.data.totp_algorithm || DEFAULT_TOTP_CONFIG.algorithm,
        totp_digits: dec.data.totp_digits || DEFAULT_TOTP_CONFIG.digits,
        totp_period: dec.data.totp_period || DEFAULT_TOTP_CONFIG.period,
        tags: normalizeTags(dec.data.tags || []),
        created_at: row.created_at,
        updated_at: row.updated_at,
      });
    } catch {
      brokenIds.push(row.id);
    }
  }

  if (brokenIds.length > 0) {
    return jsonResponse(
      {
        error: `存在 ${brokenIds.length} 条无法解密的记录，已中止备份以防止生成不完整的备份文件`,
        brokenCount: brokenIds.length,
      },
      422
    );
  }

  const exportedAt = new Date().toISOString();
  const salt = randomTokenBase64Url(16);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTE_LENGTH));
  const { aesKey, hmacKey } = await deriveBackupKeys(env.ENCRYPTION_KEY, salt);
  const aad = buildBackupAad(BACKUP_VERSION, exportedAt, decryptedRecords.length);

  const plaintext = textEncoder.encode(JSON.stringify({ records: decryptedRecords }));
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    plaintext
  );

  const ivB64 = bytesToBase64Url(iv);
  const ctB64 = bytesToBase64Url(new Uint8Array(cipherBuffer));
  const macInput = `${BACKUP_FORMAT}|${BACKUP_VERSION}|${exportedAt}|${decryptedRecords.length}|${salt}|${ivB64}|${ctB64}`;
  const macBuffer = await crypto.subtle.sign('HMAC', hmacKey, textEncoder.encode(macInput));

  const backupEnvelope = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    exported_at: exportedAt,
    record_count: decryptedRecords.length,
    kdf: 'HKDF-SHA256',
    cipher: 'AES-256-GCM',
    salt,
    iv: ivB64,
    ciphertext: ctB64,
    integrity_hmac: bytesToBase64Url(new Uint8Array(macBuffer)),
    notice: '此备份文件已使用当前 ENCRYPTION_KEY 加密，恢复时必须使用相同的 ENCRYPTION_KEY。请妥善保管密钥与备份文件。',
  };

  return jsonResponse({ backup: backupEnvelope }, 200);
}

async function handleImportBackup(request, env) {
  const bodyRes = await readJsonBodySafe(request, MAX_BACKUP_BODY_BYTES);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!(await verifyAdminPassword(password, env))) {
    return jsonResponse({ error: '管理员密码验证失败，无法执行恢复' }, 401);
  }

  const conflictMode = bodyRes.data?.conflictMode || 'skip';
  if (!['skip', 'merge-new', 'overwrite'].includes(conflictMode)) {
    return jsonResponse({ error: '无效的冲突处理策略' }, 400);
  }

  const backup = bodyRes.data?.backup;
  if (!backup || typeof backup !== 'object') {
    return jsonResponse({ error: '缺少有效的备份文件对象' }, 400);
  }

  if (backup.format !== BACKUP_FORMAT || backup.version !== BACKUP_VERSION) {
    return jsonResponse({ error: '备份文件格式或版本不受支持' }, 400);
  }

  if (
    typeof backup.exported_at !== 'string' ||
    typeof backup.record_count !== 'number' ||
    typeof backup.salt !== 'string' ||
    typeof backup.iv !== 'string' ||
    typeof backup.ciphertext !== 'string' ||
    typeof backup.integrity_hmac !== 'string'
  ) {
    return jsonResponse({ error: '备份文件结构不完整' }, 400);
  }

  let records;
  try {
    const ivBytes = base64UrlToBytes(backup.iv);
    if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
      throw new Error('IV 长度无效');
    }
    const ctBytes = base64UrlToBytes(backup.ciphertext);
    const macBytes = base64UrlToBytes(backup.integrity_hmac);

    const { aesKey, hmacKey } = await deriveBackupKeys(env.ENCRYPTION_KEY, backup.salt);
    const macInput = `${BACKUP_FORMAT}|${BACKUP_VERSION}|${backup.exported_at}|${backup.record_count}|${backup.salt}|${backup.iv}|${backup.ciphertext}`;
    const macValid = await crypto.subtle.verify('HMAC', hmacKey, macBytes, textEncoder.encode(macInput));
    if (!macValid) {
      throw new Error('备份完整性校验失败（HMAC 不匹配或密钥错误）');
    }

    const aad = buildBackupAad(backup.version, backup.exported_at, backup.record_count);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: ivBytes, additionalData: aad },
      aesKey,
      ctBytes
    );
    const parsed = JSON.parse(textDecoder.decode(plainBuf));
    if (!Array.isArray(parsed?.records) || parsed.records.length !== backup.record_count) {
      throw new Error('备份记录数量与声明不一致');
    }

    records = parsed.records.map((rec, idx) => {
      let totpCheck = {
        secret: '',
        algorithm: DEFAULT_TOTP_CONFIG.algorithm,
        digits: DEFAULT_TOTP_CONFIG.digits,
        period: DEFAULT_TOTP_CONFIG.period,
      };
      const rawSecret = typeof rec.totp_secret === 'string' ? rec.totp_secret.trim() : '';
      if (rawSecret) {
        totpCheck = parseTotpInput(rawSecret, {
          algorithm: rec.totp_algorithm,
          digits: rec.totp_digits,
          period: rec.totp_period,
        });
        if (totpCheck.error) {
          throw new Error(`第 ${idx + 1} 条记录的 2FA 配置无效：${totpCheck.error}`);
        }
      }
      if (!rec.account && !rec.email) {
        throw new Error(`第 ${idx + 1} 条记录缺少账号与邮箱`);
      }
      if (!rec.password) {
        throw new Error(`第 ${idx + 1} 条记录缺少密码`);
      }
      return {
        id: typeof rec.id === 'string' && /^[a-zA-Z0-9-]{8,64}$/.test(rec.id) ? rec.id : crypto.randomUUID(),
        data: {
          account: String(rec.account || '').trim().slice(0, 128),
          email: String(rec.email || '').trim().slice(0, 254),
          password: String(rec.password).slice(0, 512),
          totp_secret: totpCheck.secret,
          totp_algorithm: totpCheck.algorithm,
          totp_digits: totpCheck.digits,
          totp_period: totpCheck.period,
          tags: normalizeTags(rec.tags || []),
        },
        created_at: Number(rec.created_at) || Date.now(),
        updated_at: Number(rec.updated_at) || Date.now(),
      };
    });
  } catch (err) {
    return jsonResponse(
      {
        error: `备份校验或解密失败，现有数据未被修改：${err instanceof Error ? err.message : '校验错误'}`,
      },
      400
    );
  }

  let imported = 0;
  let skipped = 0;
  let overwritten = 0;

  for (const rec of records) {
    const existing = await getRawAccountById(env.DB, rec.id);
    if (!existing) {
      const payload = await encryptRecordV2(rec.id, rec.data, env.ENCRYPTION_KEY);
      await insertRawAccount(env.DB, {
        id: rec.id,
        payload,
        createdAt: rec.created_at,
        updatedAt: rec.updated_at,
      });
      imported++;
    } else if (conflictMode === 'skip') {
      skipped++;
    } else if (conflictMode === 'merge-new') {
      const newId = crypto.randomUUID();
      const payload = await encryptRecordV2(newId, rec.data, env.ENCRYPTION_KEY);
      await insertRawAccount(env.DB, {
        id: newId,
        payload,
        createdAt: rec.created_at,
        updatedAt: Date.now(),
      });
      imported++;
    } else if (conflictMode === 'overwrite') {
      const payload = await encryptRecordV2(rec.id, rec.data, env.ENCRYPTION_KEY);
      await updateRawAccountWithVersion(env.DB, {
        id: rec.id,
        payload,
        updatedAt: Date.now(),
        expectedVersion: existing.version ?? 1,
      });
      overwritten++;
    }
  }

  return jsonResponse(
    {
      ok: true,
      totalInBackup: records.length,
      imported,
      skipped,
      overwritten,
    },
    200
  );
}

async function handleUpgradeV1Records(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!(await verifyAdminPassword(password, env))) {
    return jsonResponse({ error: '管理员密码验证失败' }, 401);
  }

  const dryRun = Boolean(bodyRes.data?.dryRun);
  const rows = await listRawAccounts(env.DB);
  const toUpgrade = [];
  let brokenCount = 0;

  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      if (dec.version === 'v1' || dec.usedFallbackKey) {
        toUpgrade.push({ row, data: dec.data });
      }
    } catch {
      brokenCount++;
    }
  }

  if (brokenCount > 0) {
    return jsonResponse(
      {
        error: `完整性预检未通过：有 ${brokenCount} 条记录无法解密，已中止升级且未修改任何数据`,
        brokenCount,
      },
      422
    );
  }

  if (dryRun) {
    return jsonResponse({ ok: true, dryRun: true, pendingCount: toUpgrade.length }, 200);
  }

  let upgraded = 0;
  for (const item of toUpgrade) {
    const newPayload = await encryptRecordV2(item.row.id, item.data, env.ENCRYPTION_KEY);
    await decryptRecord(item.row.id, newPayload, env.ENCRYPTION_KEY);
    const changes = await updateRawAccountWithVersion(env.DB, {
      id: item.row.id,
      payload: newPayload,
      updatedAt: Date.now(),
      expectedVersion: item.row.version ?? 1,
    });
    if (changes > 0) upgraded++;
  }

  return jsonResponse({ ok: true, dryRun: false, upgraded }, 200);
}

/* ==================== MODULE: src/frontend.js ==================== */

/**
 * 通用账号密码与 2FA 管理后台前端模块
 * - 总览优先：登录后先看总览与标签分组，点击标签分组进入对应账号列表
 * - 默认横向长条列表视图（带下拉折叠详情抽屉），支持切换卡片视图
 * - 多标签管理：支持自定义平台标签、重命名、删除及多标签归属
 * - 双模式搜索：总览支持跨标签全局搜索；标签组内仅搜索当前分组
 * - 支持 账号----密码----2fa 批量导入与验密导出，保留加密备份恢复
 * - 零 innerHTML 拼接 + 严格 CSP Nonce + 浅色/深色主题 + 自动锁定 + 剪贴板保护
 */

function escapeHtmlServer(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderConfigErrorPage(configError, cspNonce) {
  const nonceAttr = escapeHtmlServer(cspNonce || '');
  const items = (configError.details || [])
    .map((d) => `<li>${escapeHtmlServer(d)}</li>`)
    .join('');

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>配置校验未通过 - 账号与 2FA 管理后台</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="shortcut icon" href="/favicon.ico" />
  <style nonce="${nonceAttr}">
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
      background: radial-gradient(circle at top left, #eef2ff 0%, #f8fafc 45%, #fef2f2 100%);
      color: #0f172a;
    }
    .card {
      width: 100%;
      max-width: 580px;
      background: #ffffff;
      border: 1px solid #fecaca;
      border-radius: 20px;
      padding: 36px 32px;
      box-shadow: 0 20px 50px rgba(15, 23, 42, 0.08);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      padding: 6px 12px;
      border-radius: 999px;
      background: #fef2f2;
      color: #dc2626;
      font-size: 13px;
      font-weight: 600;
      margin-bottom: 18px;
    }
    h1 { font-size: 22px; font-weight: 700; margin-bottom: 12px; color: #111827; }
    p { font-size: 14px; color: #475569; line-height: 1.65; margin-bottom: 18px; }
    ul {
      background: #fff7ed;
      border: 1px solid #fed7aa;
      border-radius: 12px;
      padding: 16px 18px 16px 34px;
      color: #9a3412;
      font-size: 14px;
      line-height: 1.75;
    }
    .hint { margin-top: 20px; font-size: 13px; color: #64748b; }
    code {
      background: #f1f5f9;
      padding: 2px 6px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      color: #334155;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">安全校验未通过</div>
    <h1>${escapeHtmlServer(configError.message)}</h1>
    <p>为保障私人账号库安全，系统检测到当前环境变量未满足最低安全要求，已自动拒绝访问。请在 Cloudflare Worker 设置中修正以下配置后刷新页面：</p>
    <ul>${items}</ul>
    <p class="hint">所需配置：<code>DB</code>（D1 绑定）、<code>ADMIN_PASSWORD</code>（至少 6 位且含大小写字母、数字和特殊字符）、<code>ENCRYPTION_KEY</code>（至少 32 字节 UTF-8 高强度随机密钥）。</p>
  </div>
</body>
</html>`;
}

function renderAppPage(isAuthenticated, cspNonce) {
  const nonceAttr = escapeHtmlServer(cspNonce || '');
  return `<!DOCTYPE html>
<html lang="zh-CN" data-theme="system">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>账号密码与 2FA 管理后台</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="shortcut icon" href="/favicon.ico" />
  <style nonce="${nonceAttr}">
    :root {
      --bg: #f6f8fc;
      --bg-accent-1: rgba(99, 102, 241, 0.12);
      --bg-accent-2: rgba(14, 165, 233, 0.10);
      --surface: #ffffff;
      --surface-glass: rgba(255, 255, 255, 0.92);
      --surface-soft: #f8fafc;
      --border: #e2e8f0;
      --border-strong: #cbd5e1;
      --text: #0f172a;
      --text-secondary: #475569;
      --text-muted: #94a3b8;
      --primary: #4f46e5;
      --primary-hover: #4338ca;
      --primary-soft: #eef2ff;
      --primary-border: #c7d2fe;
      --totp-bg-1: #eef2ff;
      --totp-bg-2: #f5f3ff;
      --totp-border: #e0e7ff;
      --totp-ink: #1e1b4b;
      --danger: #ef4444;
      --danger-soft: #fef2f2;
      --danger-border: #fecaca;
      --danger-ink: #b91c1c;
      --warning-soft: #fffbeb;
      --warning-border: #fde68a;
      --warning-ink: #92400e;
      --success: #059669;
      --radius-lg: 18px;
      --radius-md: 12px;
      --radius-sm: 8px;
      --shadow-sm: 0 2px 8px rgba(15, 23, 42, 0.05);
      --shadow-md: 0 12px 32px rgba(15, 23, 42, 0.09);
      --shadow-lg: 0 24px 60px rgba(15, 23, 42, 0.16);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }

    [data-theme="dark"] {
      --bg: #0b1120;
      --bg-accent-1: rgba(99, 102, 241, 0.18);
      --bg-accent-2: rgba(14, 165, 233, 0.14);
      --surface: #131c31;
      --surface-glass: rgba(19, 28, 49, 0.92);
      --surface-soft: #1b2640;
      --border: #263451;
      --border-strong: #374a70;
      --text: #f1f5f9;
      --text-secondary: #cbd5e1;
      --text-muted: #94a3b8;
      --primary: #818cf8;
      --primary-hover: #6366f1;
      --primary-soft: rgba(99, 102, 241, 0.18);
      --primary-border: rgba(129, 140, 248, 0.4);
      --totp-bg-1: rgba(79, 70, 229, 0.18);
      --totp-bg-2: rgba(124, 58, 237, 0.16);
      --totp-border: rgba(129, 140, 248, 0.3);
      --totp-ink: #e0e7ff;
      --danger: #f87171;
      --danger-soft: rgba(239, 68, 68, 0.15);
      --danger-border: rgba(248, 113, 113, 0.4);
      --danger-ink: #fca5a5;
      --warning-soft: rgba(245, 158, 11, 0.14);
      --warning-border: rgba(251, 191, 36, 0.35);
      --warning-ink: #fcd34d;
      --success: #10b981;
      --shadow-sm: 0 2px 8px rgba(0, 0, 0, 0.28);
      --shadow-md: 0 12px 32px rgba(0, 0, 0, 0.42);
      --shadow-lg: 0 24px 60px rgba(0, 0, 0, 0.56);
    }

    @media (prefers-color-scheme: dark) {
      [data-theme="system"] {
        --bg: #0b1120;
        --bg-accent-1: rgba(99, 102, 241, 0.18);
        --bg-accent-2: rgba(14, 165, 233, 0.14);
        --surface: #131c31;
        --surface-glass: rgba(19, 28, 49, 0.92);
        --surface-soft: #1b2640;
        --border: #263451;
        --border-strong: #374a70;
        --text: #f1f5f9;
        --text-secondary: #cbd5e1;
        --text-muted: #94a3b8;
        --primary: #818cf8;
        --primary-hover: #6366f1;
        --primary-soft: rgba(99, 102, 241, 0.18);
        --primary-border: rgba(129, 140, 248, 0.4);
        --totp-bg-1: rgba(79, 70, 229, 0.18);
        --totp-bg-2: rgba(124, 58, 237, 0.16);
        --totp-border: rgba(129, 140, 248, 0.3);
        --totp-ink: #e0e7ff;
        --danger: #f87171;
        --danger-soft: rgba(239, 68, 68, 0.15);
        --danger-border: rgba(248, 113, 113, 0.4);
        --danger-ink: #fca5a5;
        --warning-soft: rgba(245, 158, 11, 0.14);
        --warning-border: rgba(251, 191, 36, 0.35);
        --warning-ink: #fcd34d;
        --success: #10b981;
        --shadow-sm: 0 2px 8px rgba(0, 0, 0, 0.28);
        --shadow-md: 0 12px 32px rgba(0, 0, 0, 0.42);
        --shadow-lg: 0 24px 60px rgba(0, 0, 0, 0.56);
      }
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      background:
        radial-gradient(circle at 12% 10%, var(--bg-accent-1), transparent 36%),
        radial-gradient(circle at 88% 15%, var(--bg-accent-2), transparent 34%),
        var(--bg);
      color: var(--text);
      line-height: 1.5;
    }

    .hidden { display: none !important; }
    .min-w-0 { min-width: 0; }
    .modal-sm { max-width: 410px; }
    .modal-lg { max-width: 580px; }
    .modal-body-text { font-size: 14px; color: var(--text-secondary); line-height: 1.65; }
    .mt-12 { margin-top: 12px; }
    .mt-16 { margin-top: 16px; }
    .divider { height: 1px; background: var(--border); margin: 18px 0; }

    /* ---------- 登录视图 ---------- */
    .login-wrapper {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .login-card {
      width: 100%;
      max-width: 420px;
      background: var(--surface-glass);
      backdrop-filter: blur(16px);
      border: 1px solid var(--border);
      border-radius: 24px;
      padding: 40px 34px 36px;
      box-shadow: var(--shadow-lg);
    }
    .brand-logo {
      width: 52px;
      height: 52px;
      border-radius: 16px;
      background: linear-gradient(135deg, #4f46e5 0%, #7c3aed 100%);
      display: flex;
      align-items: center;
      justify-content: center;
      color: #ffffff;
      box-shadow: 0 10px 24px rgba(79, 70, 229, 0.32);
      margin-bottom: 20px;
    }
    .login-title { font-size: 23px; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 6px; }
    .login-subtitle { font-size: 14px; color: var(--text-secondary); margin-bottom: 26px; }

    .form-group { margin-bottom: 15px; }
    .form-label { display: block; font-size: 13px; font-weight: 600; color: var(--text-secondary); margin-bottom: 7px; }
    .form-grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
    .input-wrap { position: relative; display: flex; align-items: center; }

    .input, .select, .textarea {
      width: 100%;
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      background: var(--surface);
      font-size: 14px;
      color: var(--text);
      transition: border-color 0.16s, box-shadow 0.16s;
      outline: none;
    }
    .input, .select { height: 42px; padding: 0 13px; }
    .textarea { min-height: 130px; padding: 11px 13px; resize: vertical; line-height: 1.55; }
    .input.with-icon { padding-right: 44px; }
    .input.mono, .textarea.mono { font-family: var(--mono); font-size: 13px; }
    .input:focus, .select:focus, .textarea:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.18);
    }

    .input-icon-btn {
      position: absolute;
      right: 7px;
      width: 30px;
      height: 30px;
      border: none;
      background: transparent;
      color: var(--text-muted);
      border-radius: 8px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .input-icon-btn:hover { background: var(--surface-soft); color: var(--text); }

    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      height: 38px;
      padding: 0 14px;
      border-radius: var(--radius-md);
      border: 1px solid transparent;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.16s, border-color 0.16s, transform 0.14s, opacity 0.16s;
      white-space: nowrap;
    }
    .btn:focus-visible, .icon-btn:focus-visible, .mini-btn:focus-visible {
      outline: 2px solid var(--primary);
      outline-offset: 2px;
    }
    .btn-primary {
      background: linear-gradient(135deg, #4f46e5 0%, #6366f1 100%);
      color: #ffffff;
      box-shadow: 0 6px 16px rgba(79, 70, 229, 0.24);
    }
    .btn-primary:hover { background: linear-gradient(135deg, #4338ca 0%, #4f46e5 100%); transform: translateY(-1px); }
    .btn-primary:disabled, .btn-secondary:disabled, .btn-danger:disabled { opacity: 0.6; cursor: not-allowed; transform: none; }
    .btn-secondary { background: var(--surface); border-color: var(--border); color: var(--text); }
    .btn-secondary:hover { background: var(--surface-soft); border-color: var(--border-strong); }
    .btn-danger { background: #dc2626; color: #ffffff; }
    .btn-danger:hover { background: #b91c1c; }
    .btn-full { width: 100%; height: 42px; }

    .error-banner {
      margin-bottom: 16px;
      padding: 11px 14px;
      border-radius: 10px;
      background: var(--danger-soft);
      border: 1px solid var(--danger-border);
      color: var(--danger-ink);
      font-size: 13px;
      line-height: 1.55;
    }
    .warn-banner {
      margin-bottom: 16px;
      padding: 11px 14px;
      border-radius: 10px;
      background: var(--warning-soft);
      border: 1px solid var(--warning-border);
      color: var(--warning-ink);
      font-size: 13px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }

    /* ---------- 后台主视图 ---------- */
    .dashboard { max-width: 1240px; margin: 0 auto; padding: 24px 20px 64px; }

    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      flex-wrap: wrap;
      margin-bottom: 20px;
      padding: 16px 20px;
      background: var(--surface-glass);
      backdrop-filter: blur(12px);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
    }
    .topbar-left { display: flex; align-items: center; gap: 13px; }
    .topbar-icon {
      width: 42px;
      height: 42px;
      border-radius: 12px;
      background: linear-gradient(135deg, #4f46e5 0%, #7c3aed 100%);
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .topbar-title { font-size: 18px; font-weight: 700; letter-spacing: -0.01em; }
    .topbar-meta { font-size: 12.5px; color: var(--text-secondary); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 2px; }
    .topbar-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

    .pill {
      display: inline-flex;
      align-items: center;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 600;
      background: var(--primary-soft);
      color: var(--primary);
    }
    .pill-warn { background: var(--warning-soft); color: var(--warning-ink); }

    /* ---------- 总览统计与标签分组卡片 ---------- */
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .stat-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 16px 20px;
      box-shadow: var(--shadow-sm);
    }
    .stat-label { font-size: 12.5px; color: var(--text-muted); font-weight: 600; }
    .stat-value { font-size: 26px; font-weight: 700; color: var(--text); margin-top: 4px; }

    .section-heading {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin: 18px 0 12px;
    }
    .section-title { font-size: 15px; font-weight: 700; color: var(--text); }

    .groups-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 14px;
    }
    .group-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 18px;
      box-shadow: var(--shadow-sm);
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 10px;
      text-align: left;
      transition: transform 0.16s ease, box-shadow 0.16s ease, border-color 0.16s ease;
    }
    .group-card:hover {
      transform: translateY(-2px);
      box-shadow: var(--shadow-md);
      border-color: var(--primary-border);
    }
    .group-card-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .group-icon {
      width: 38px;
      height: 38px;
      border-radius: 11px;
      background: var(--primary-soft);
      color: var(--primary);
      font-weight: 700;
      font-size: 15px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .group-count {
      font-size: 12px;
      font-weight: 700;
      padding: 3px 10px;
      border-radius: 999px;
      background: var(--surface-soft);
      border: 1px solid var(--border);
      color: var(--text-secondary);
    }
    .group-name {
      font-size: 16px;
      font-weight: 700;
      color: var(--text);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .group-desc { font-size: 12.5px; color: var(--text-muted); }

    /* ---------- 分组面包屑与工具栏 ---------- */
    .group-header-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 16px;
      padding: 12px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--shadow-sm);
    }
    .group-header-left { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
    .group-header-title { font-size: 16px; font-weight: 700; }

    .toolbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 16px;
    }
    .search-box { position: relative; flex: 1; min-width: 220px; max-width: 460px; }
    .search-box svg { position: absolute; left: 13px; top: 50%; transform: translateY(-50%); color: var(--text-muted); pointer-events: none; }
    .search-box .input { padding-left: 38px; height: 40px; }
    .toolbar-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

    .view-switch {
      display: inline-flex;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 3px;
      gap: 3px;
    }
    .view-switch-btn {
      height: 30px;
      padding: 0 11px;
      border: none;
      border-radius: 8px;
      background: transparent;
      color: var(--text-secondary);
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
    }
    .view-switch-btn:hover { color: var(--text); background: var(--surface-soft); }
    .view-switch-btn.active { background: var(--primary); color: #ffffff; }

    /* ---------- 标签徽章 ---------- */
    .tag-badges { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; margin-top: 4px; }
    .tag-badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      background: var(--primary-soft);
      color: var(--primary);
      border: 1px solid var(--primary-border);
      cursor: pointer;
    }
    .tag-badge:hover { opacity: 0.85; }

    .tag-picker { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
    .tag-chip {
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface-soft);
      color: var(--text-secondary);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .tag-chip.selected {
      background: var(--primary);
      border-color: var(--primary);
      color: #ffffff;
    }

    /* ---------- 账号卡片与横向列表 ---------- */
    .cards-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
      gap: 16px;
    }
    .cards-grid.list-view { display: flex; flex-direction: column; gap: 10px; }

    .account-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 18px;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 13px;
      transition: transform 0.16s ease, box-shadow 0.16s ease, border-color 0.16s ease;
    }
    .account-card:hover { transform: translateY(-2px); box-shadow: var(--shadow-md); border-color: var(--primary-border); }
    .account-card.broken-card, .account-row.broken-card { border-color: var(--danger-border); }

    .card-header { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
    .card-title-wrap { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .avatar {
      width: 38px;
      height: 38px;
      border-radius: 11px;
      background: var(--primary-soft);
      color: var(--primary);
      font-weight: 700;
      font-size: 15px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .card-name { font-size: 15.5px; font-weight: 700; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .card-sub { font-size: 12px; color: var(--text-muted); margin-top: 2px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .card-actions { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }

    .icon-btn {
      width: 32px;
      height: 32px;
      border-radius: 8px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-secondary);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .icon-btn:hover { background: var(--surface-soft); border-color: var(--border); color: var(--text); }
    .icon-btn.danger:hover { background: var(--danger-soft); border-color: var(--danger-border); color: var(--danger); }

    /* 横向列表行 */
    .account-row {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--shadow-sm);
      overflow: hidden;
      transition: border-color 0.16s ease, box-shadow 0.16s ease;
    }
    .account-row:hover { border-color: var(--primary-border); box-shadow: var(--shadow-md); }
    .row-main {
      display: grid;
      grid-template-columns: minmax(190px, 1.3fr) minmax(170px, 1.1fr) auto auto;
      align-items: center;
      gap: 14px;
      padding: 12px 16px;
    }
    .row-identity { display: flex; align-items: center; gap: 11px; min-width: 0; }
    .row-identity .avatar { width: 36px; height: 36px; border-radius: 10px; font-size: 14px; }
    .row-email { font-size: 12.5px; color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-top: 1px; }

    .row-quick-pwd {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      padding: 6px 10px;
      background: var(--surface-soft);
      border: 1px solid var(--border);
      border-radius: 9px;
    }
    .row-quick-label { font-size: 11.5px; color: var(--text-muted); font-weight: 600; flex-shrink: 0; }
    .row-quick-val { font-family: var(--mono); font-size: 13px; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; min-width: 0; }
    .row-quick-val.masked { letter-spacing: 0.12em; color: var(--text-secondary); }

    .row-totp {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 6px 12px;
      background: linear-gradient(135deg, var(--totp-bg-1) 0%, var(--totp-bg-2) 100%);
      border: 1px solid var(--totp-border);
      border-radius: 11px;
      flex-shrink: 0;
    }
    .row-totp .totp-code { font-size: 19px; letter-spacing: 0.09em; }
    .row-totp .totp-code.code-8 { font-size: 16.5px; }
    .row-totp .countdown-ring { width: 32px; height: 32px; }
    .row-totp .countdown-ring svg { width: 32px; height: 32px; }
    .row-totp .countdown-text { font-size: 10.5px; }

    .row-actions { display: flex; align-items: center; gap: 5px; flex-shrink: 0; }
    .expand-btn {
      height: 32px;
      padding: 0 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface-soft);
      color: var(--text-secondary);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 5px;
    }
    .expand-btn:hover { border-color: var(--primary); color: var(--primary); background: var(--primary-soft); }
    .expand-chevron { display: inline-block; transition: transform 0.18s ease; }
    .account-row.expanded .expand-chevron { transform: rotate(180deg); }

    .row-drawer { border-top: 1px solid var(--border); background: var(--surface-soft); padding: 14px 16px; }
    .row-drawer-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
    .row-drawer-meta { margin-top: 10px; font-size: 12px; color: var(--text-muted); display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }

    /* TOTP 区块 */
    .totp-panel {
      background: linear-gradient(135deg, var(--totp-bg-1) 0%, var(--totp-bg-2) 100%);
      border: 1px solid var(--totp-border);
      border-radius: 14px;
      padding: 12px 14px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .totp-left { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
    .totp-label { font-size: 11px; font-weight: 600; color: var(--primary); }
    .totp-code {
      font-family: var(--mono);
      font-size: 24px;
      font-weight: 700;
      letter-spacing: 0.1em;
      color: var(--totp-ink);
      cursor: pointer;
      background: transparent;
      border: none;
      padding: 0;
      text-align: left;
    }
    .totp-code.code-8 { font-size: 20px; }
    .totp-code.expiring { color: var(--danger); }
    .totp-right { display: flex; align-items: center; gap: 9px; flex-shrink: 0; }

    .countdown-ring { position: relative; width: 38px; height: 38px; display: flex; align-items: center; justify-content: center; }
    .countdown-ring svg { transform: rotate(-90deg); width: 38px; height: 38px; }
    .ring-bg { fill: none; stroke: rgba(99, 102, 241, 0.2); stroke-width: 3.5; }
    .ring-fg { fill: none; stroke: var(--primary); stroke-width: 3.5; stroke-linecap: round; transition: stroke-dashoffset 0.25s linear, stroke 0.2s; }
    .ring-fg.expiring { stroke: var(--danger); }
    .countdown-text { position: absolute; font-family: var(--mono); font-size: 11.5px; font-weight: 700; color: var(--totp-ink); }

    /* 字段明细 */
    .field-list { display: flex; flex-direction: column; gap: 8px; }
    .field-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 8px 12px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
    }
    .field-content { min-width: 0; flex: 1; }
    .field-name { font-size: 11.5px; color: var(--text-muted); font-weight: 600; margin-bottom: 2px; }
    .field-value { font-size: 13.5px; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .field-value.mono { font-family: var(--mono); font-size: 13px; }
    .field-value.masked { letter-spacing: 0.14em; color: var(--text-secondary); }
    .field-btns { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }

    .mini-btn {
      height: 27px;
      padding: 0 8px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text-secondary);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }
    .mini-btn:hover { border-color: var(--primary); color: var(--primary); background: var(--primary-soft); }

    /* 标签管理列表 */
    .tag-manage-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 9px 12px;
      border: 1px solid var(--border);
      border-radius: 10px;
      background: var(--surface-soft);
      margin-bottom: 8px;
    }
    .tag-manage-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
    .tag-manage-name { font-size: 14px; font-weight: 600; color: var(--text); }
    .inline-add-row { display: flex; gap: 8px; }

    /* 分页、空状态、弹窗、Toast */
    .pagination { margin-top: 20px; display: flex; align-items: center; justify-content: center; gap: 12px; font-size: 13.5px; color: var(--text-secondary); }
    .empty-state { text-align: center; padding: 52px 24px; background: var(--surface-glass); border: 1px dashed var(--border-strong); border-radius: var(--radius-lg); color: var(--text-secondary); }
    .empty-state h3 { font-size: 17px; color: var(--text); margin: 10px 0 6px; }
    .empty-state p { font-size: 14px; margin-bottom: 16px; }

    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.52);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 18px;
      z-index: 1000;
      overflow-y: auto;
    }
    .modal {
      width: 100%;
      max-width: 520px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 24px;
      box-shadow: var(--shadow-lg);
      max-height: 92vh;
      overflow-y: auto;
    }
    .modal-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 18px; }
    .modal-title { font-size: 18px; font-weight: 700; }
    .row-totp-empty { min-width: 152px; min-height: 32px; }
    .totp-panel-empty { min-height: 54px; border-style: dashed; opacity: 0.45; }
    .btn-row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .group-scope-pill { display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: 999px; background: var(--primary-soft); color: var(--primary); font-size: 13px; font-weight: 600; margin-bottom: 12px; }
    .modal-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }

    .seed-preview {
      margin-top: 8px;
      padding: 8px 12px;
      border-radius: 9px;
      background: var(--primary-soft);
      color: var(--primary);
      font-size: 12.5px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .seed-preview code { font-family: var(--mono); font-size: 15px; font-weight: 700; letter-spacing: 0.1em; }
    .help-text { font-size: 12px; color: var(--text-muted); margin-top: 5px; line-height: 1.5; }

    .toast-container { position: fixed; right: 18px; bottom: 18px; display: flex; flex-direction: column; gap: 8px; z-index: 2000; max-width: min(360px, calc(100vw - 36px)); }
    .toast { padding: 11px 16px; border-radius: 12px; background: #0f172a; color: #ffffff; font-size: 13.5px; font-weight: 500; box-shadow: var(--shadow-md); }
    .toast.error { background: #dc2626; }
    .toast.success { background: #059669; }

    @media (max-width: 960px) {
      .row-main { grid-template-columns: minmax(0, 1fr) auto; row-gap: 10px; }
      .row-quick-pwd { display: none; }
    }
    @media (max-width: 640px) {
      .dashboard { padding: 14px 12px 56px; }
      .stats-grid { grid-template-columns: 1fr; }
      .cards-grid { grid-template-columns: 1fr; }
      .row-main { grid-template-columns: 1fr; gap: 10px; padding: 12px 14px; }
      .row-totp { justify-content: space-between; }
      .row-actions { justify-content: flex-end; }
      .row-drawer-grid { grid-template-columns: 1fr; }
      .topbar-actions { width: 100%; }
      .topbar-actions .btn { flex: 1; padding: 0 9px; font-size: 12px; }
      .toolbar-right { width: 100%; }
      .form-grid-3 { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <!-- 登录页面 -->
  <section id="loginView" class="login-wrapper ${isAuthenticated ? 'hidden' : ''}">
    <div class="login-card">
      <div class="brand-logo" aria-hidden="true">
        <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        </svg>
      </div>
      <h1 class="login-title">账号与 2FA 管理后台</h1>
      <p class="login-subtitle">通用加密账号保险箱 · 标签分组管理 + 实时动态验证码</p>

      <div id="loginError" class="error-banner hidden" role="alert"></div>

      <form id="loginForm" autocomplete="off">
        <div class="form-group">
          <label class="form-label" for="adminPassword">管理员密码</label>
          <div class="input-wrap">
            <input id="adminPassword" type="password" class="input with-icon" placeholder="请输入管理员密码" autocomplete="current-password" required />
            <button type="button" class="input-icon-btn" id="toggleLoginPwd" title="显示或隐藏密码" aria-label="显示或隐藏密码">👁</button>
          </div>
        </div>
        <button id="loginSubmitBtn" type="submit" class="btn btn-primary btn-full">解锁进入后台</button>
      </form>
    </div>
  </section>

  <!-- 后台管理页面 -->
  <main id="dashboardView" class="dashboard ${isAuthenticated ? '' : 'hidden'}">
    <header class="topbar">
      <div class="topbar-left">
        <div class="topbar-icon" aria-hidden="true">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 2L2 7l10 5 10-5-10-5z"></path>
            <path d="M2 17l10 5 10-5"></path>
            <path d="M2 12l10 5 10-5"></path>
          </svg>
        </div>
        <div>
          <div class="topbar-title">账号密码与 2FA 管理后台</div>
          <div class="topbar-meta">
            <span class="pill" id="accountCountBadge">0 个账号</span>
            <span id="clockSyncBadge" class="pill">时钟校准中...</span>
          </div>
        </div>
      </div>
      <div class="topbar-actions">
        <button id="addAccountBtn" class="btn btn-primary" type="button">新增账号</button>
        <button id="tagManageBtn" class="btn btn-secondary" type="button">标签管理</button>
        <button id="backupModalBtn" class="btn btn-secondary" type="button">加密备份</button>
        <button id="settingsModalBtn" class="btn btn-secondary" type="button">安全设置</button>
        <button id="themeToggleBtn" class="btn btn-secondary" type="button">主题: 跟随系统</button>
        <button id="lockNowBtn" class="btn btn-secondary" type="button">锁定</button>
        <button id="logoutBtn" class="btn btn-secondary" type="button">退出</button>
      </div>
    </header>

    <div id="decryptWarnBanner" class="error-banner hidden" role="alert"></div>
    <div id="legacyV1Banner" class="warn-banner hidden">
      <span id="legacyV1Text"></span>
      <button id="upgradeV1Btn" class="btn btn-secondary" type="button">受控升级至 v2 密文</button>
    </div>

    <div id="loadingBanner" class="empty-state hidden">
      <h3>正在安全加载账号数据...</h3>
      <p>正在校验服务端会话并同步权威时钟。</p>
    </div>

    <!-- 1. 总览视图（默认入口） -->
    <section id="overviewSection">
      <div class="stats-grid">
        <div class="stat-card">
          <div class="stat-label">账号总数</div>
          <div class="stat-value" id="statTotalAccounts">0</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">标签分组数</div>
          <div class="stat-value" id="statTotalTags">0</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">未分组账号</div>
          <div class="stat-value" id="statUntagged">0</div>
        </div>
      </div>

      <div class="toolbar">
        <div class="search-box">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input id="globalSearchInput" type="search" class="input" placeholder="全局跨标签搜索账号、邮箱或标签名..." aria-label="全局搜索" />
        </div>
        <div class="toolbar-right">
          <button id="overviewRefreshBtn" class="btn btn-secondary" type="button">刷新</button>
        </div>
      </div>

      <div id="overviewGroupsBlock">
        <div class="section-heading">
          <h2 class="section-title">标签分组总览（点击分组进入查看账号）</h2>
          <button id="overviewNewTagBtn" class="btn btn-secondary" type="button">+ 新建标签</button>
        </div>
        <div id="groupsContainer" class="groups-grid"></div>
      </div>

      <div id="globalSearchResultsBlock" class="hidden">
        <div class="section-heading">
          <h2 class="section-title" id="globalSearchTitle">全局搜索结果</h2>
          <div class="view-switch" role="group" aria-label="切换搜索结果视图">
            <button id="globalViewListBtn" class="view-switch-btn active" type="button">列表视图</button>
            <button id="globalViewCardsBtn" class="view-switch-btn" type="button">卡片视图</button>
          </div>
        </div>
        <div id="globalSearchContainer" class="cards-grid list-view"></div>
        <div id="globalSearchEmpty" class="empty-state hidden">
          <h3>没有匹配的账号</h3>
          <p>跨标签全局搜索未找到包含该关键词的账号、邮箱或标签。</p>
        </div>
      </div>
    </section>

    <!-- 2. 标签分组详情视图（点击分组进入） -->
    <section id="groupDetailSection" class="hidden">
      <div class="group-header-bar">
        <div class="group-header-left">
          <button id="backToOverviewBtn" class="btn btn-secondary" type="button">← 返回总览</button>
          <h2 class="group-header-title" id="activeGroupTitle">标签分组</h2>
          <span class="pill" id="activeGroupCountBadge">0 个账号</span>
        </div>
        <div class="toolbar-right">
          <div class="view-switch" role="group" aria-label="切换展示视图">
            <button id="viewListBtn" class="view-switch-btn active" type="button" aria-pressed="true">列表视图</button>
            <button id="viewCardsBtn" class="view-switch-btn" type="button" aria-pressed="false">卡片视图</button>
          </div>
          <button id="groupTextIoBtn" class="btn btn-secondary hidden" type="button">导入 / 导出</button>
          <button id="toggleAllSecretsBtn" class="btn btn-secondary" type="button">全部显示明文</button>
          <button id="refreshBtn" class="btn btn-secondary" type="button">刷新</button>
        </div>
      </div>

      <div class="toolbar">
        <div class="search-box">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input id="groupSearchInput" type="search" class="input" placeholder="仅搜索当前分组内的账号或邮箱..." aria-label="当前分组内搜索" />
        </div>
      </div>

      <div id="accountsContainer" class="cards-grid list-view"></div>
      <div id="paginationBar" class="pagination hidden">
        <button id="prevPageBtn" class="btn btn-secondary" type="button">上一页</button>
        <span id="pageInfoText">第 1 / 1 页</span>
        <button id="nextPageBtn" class="btn btn-secondary" type="button">下一页</button>
      </div>

      <div id="emptyState" class="empty-state hidden">
        <h3 id="emptyTitle">该分组暂无账号</h3>
        <p id="emptyDesc">点击“新增账号”或“批量导入/导出”向当前分组添加账号。</p>
        <button id="emptyAddBtn" class="btn btn-primary" type="button">向此分组新增账号</button>
      </div>
    </section>
  </main>

  <!-- 新增 / 编辑账号弹窗 -->
  <div id="accountModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
    <div class="modal">
      <div class="modal-header">
        <h2 id="modalTitle" class="modal-title">新增账号</h2>
        <button type="button" class="icon-btn" id="closeModalBtn" aria-label="关闭弹窗">✕</button>
      </div>
      <div id="modalError" class="error-banner hidden" role="alert"></div>

      <form id="accountForm" autocomplete="off">
        <input type="hidden" id="editAccountId" />
        <input type="hidden" id="editAccountVersion" />
        <div class="form-group">
          <label class="form-label" for="fieldAccount">账号名称</label>
          <input id="fieldAccount" type="text" class="input" maxlength="128" placeholder="例如：user_01 或平台用户名" />
        </div>
        <div class="form-group">
          <label class="form-label" for="fieldEmail">邮箱</label>
          <input id="fieldEmail" type="email" class="input" maxlength="254" placeholder="例如：user@example.com" />
        </div>
        <div class="form-group">
          <label class="form-label" for="fieldPassword">密码</label>
          <div class="input-wrap">
            <input id="fieldPassword" type="password" class="input with-icon mono" maxlength="512" autocomplete="new-password" placeholder="请输入账号密码" />
            <button type="button" class="input-icon-btn" id="toggleModalPwd" title="显示或隐藏密码" aria-label="显示或隐藏密码">👁</button>
          </div>
          <p id="editPwdHint" class="help-text hidden">编辑模式下留空则保留原密码不变。</p>
        </div>
        <div class="form-group">
          <label class="form-label" for="fieldTotpSecret">2FA 种子（可选，支持 Base32 或完整 otpauth://totp/ 链接）</label>
          <input id="fieldTotpSecret" type="text" class="input mono" maxlength="1024" autocomplete="off" placeholder="可选；例如 JBSWY3DPEHPK3PXP 或粘贴 otpauth:// 链接" />
          <p id="editSeedHint" class="help-text hidden">编辑模式下留空则保持原有 2FA 种子不变；若原账号未设置 2FA，可在此直接补充。</p>
          <div id="seedPreview" class="seed-preview hidden">
            <span id="seedPreviewLabel">实时验证码预览</span>
            <code id="seedPreviewCode">------</code>
          </div>
        </div>
        <div class="form-group">
          <label class="form-label">所属标签分组（可多选，亦可直接输入自定义新标签）</label>
          <div id="modalTagPicker" class="tag-picker"></div>
          <input id="fieldCustomTags" type="text" class="input" placeholder="输入新标签（多个用英文逗号 , 分隔，如：Google, 工作）" />
        </div>
        <div class="form-grid-3">
          <div class="form-group">
            <label class="form-label" for="fieldTotpAlgorithm">算法</label>
            <select id="fieldTotpAlgorithm" class="select">
              <option value="SHA1">SHA1 (默认)</option>
              <option value="SHA256">SHA256</option>
              <option value="SHA512">SHA512</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label" for="fieldTotpDigits">位数</label>
            <select id="fieldTotpDigits" class="select">
              <option value="6">6 位 (默认)</option>
              <option value="8">8 位</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label" for="fieldTotpPeriod">周期(秒)</label>
            <input id="fieldTotpPeriod" type="number" class="input" min="15" max="300" value="30" />
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="cancelModalBtn">取消</button>
          <button type="submit" class="btn btn-primary" id="saveAccountBtn">保存账号</button>
        </div>
      </form>
    </div>
  </div>

  <!-- 标签管理弹窗 -->
  <div id="tagManageModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="tagManageTitle">
    <div class="modal">
      <div class="modal-header">
        <h2 id="tagManageTitle" class="modal-title">平台与自定义标签管理</h2>
        <button type="button" class="icon-btn" id="closeTagManageBtn" aria-label="关闭弹窗">✕</button>
      </div>
      <div id="tagManageError" class="error-banner hidden" role="alert"></div>
      <div class="form-group">
        <label class="form-label" for="newTagNameInput">新建自定义标签</label>
        <div class="inline-add-row">
          <input id="newTagNameInput" type="text" class="input" maxlength="32" placeholder="例如：Google、GitHub、Discord、X..." />
          <button id="createTagBtn" type="button" class="btn btn-primary">添加</button>
        </div>
        <div id="presetTagChips" class="tag-picker mt-12"></div>
      </div>
      <div class="divider"></div>
      <div id="tagManageList"></div>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="doneTagManageBtn">关闭</button>
      </div>
    </div>
  </div>

  <!-- 分组内批量导入 / 导出弹窗 (账号----密码----2fa) -->
  <div id="textIoModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="textIoTitle">
    <div class="modal modal-lg">
      <div class="modal-header">
        <h2 id="textIoTitle" class="modal-title">分组内批量导入与导出</h2>
        <button type="button" class="icon-btn" id="closeTextIoBtn" aria-label="关闭弹窗">✕</button>
      </div>
      <div id="textIoError" class="error-banner hidden" role="alert"></div>
      <div id="textIoGroupBadge" class="group-scope-pill">当前分组：-</div>

      <div class="form-group">
        <label class="form-label" for="batchImportText">批量导入（一行一个，支持 <code>账号----密码----2fa</code>、<code>账号----密码----</code>、<code>账号----密码</code>）</label>
        <textarea id="batchImportText" class="textarea mono" placeholder="user1@example.com----MyPass123!----JBSWY3DPEHPK3PXP&#10;user2@example.com----NoTotpPass#2----&#10;user3@example.com----PlainPass#3"></textarea>
        <div class="mt-12">
          <input id="batchImportFile" type="file" accept=".txt,text/plain" class="input" aria-label="选择 TXT 文件导入" />
        </div>
        <p class="help-text">支持直接粘贴或选择 .txt 文件（一行一个）。导入仅作用于当前标签分组，并按「账号/邮箱」维度自动去重覆盖。</p>
      </div>
      <button id="doBatchImportBtn" type="button" class="btn btn-primary btn-full">加密导入当前分组</button>

      <div class="divider"></div>

      <div class="form-group">
        <label class="form-label" for="textExportPwd">导出当前分组（一行一个，按账号/邮箱自动去重覆盖）</label>
        <input id="textExportPwd" type="password" class="input" autocomplete="current-password" placeholder="请输入管理员密码以验证身份" />
        <p class="help-text">注意：文本格式仅限在标签分组内导出。如需整体导出全部平台账号及标签，请使用顶部「加密备份」导出数据库加密 JSON。</p>
      </div>
      <div class="btn-row-2">
        <button id="doTextCopyExportBtn" type="button" class="btn btn-secondary">复制到剪贴板</button>
        <button id="doTextExportBtn" type="button" class="btn btn-secondary">导出为 .txt 文件</button>
      </div>

      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="cancelTextIoBtn">关闭</button>
      </div>
    </div>
  </div>

  <!-- 删除确认弹窗 -->
  <div id="deleteModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="deleteModalTitle">
    <div class="modal modal-sm">
      <div class="modal-header">
        <h2 id="deleteModalTitle" class="modal-title">确认删除账号</h2>
        <button type="button" class="icon-btn" id="closeDeleteBtn" aria-label="关闭弹窗">✕</button>
      </div>
      <p id="deleteConfirmText" class="modal-body-text"></p>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="cancelDeleteBtn">取消</button>
        <button type="button" class="btn btn-danger" id="confirmDeleteBtn">确认删除</button>
      </div>
    </div>
  </div>

  <!-- 安全设置弹窗 -->
  <div id="settingsModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="settingsModalTitle">
    <div class="modal">
      <div class="modal-header">
        <h2 id="settingsModalTitle" class="modal-title">安全与锁定设置</h2>
        <button type="button" class="icon-btn" id="closeSettingsBtn" aria-label="关闭弹窗">✕</button>
      </div>
      <div class="form-group">
        <label class="form-label" for="settingIdleMinutes">闲置自动锁定时间</label>
        <select id="settingIdleMinutes" class="select">
          <option value="1">1 分钟</option>
          <option value="5">5 分钟（推荐）</option>
          <option value="15">15 分钟</option>
          <option value="30">30 分钟</option>
          <option value="0">仅依赖服务端 30 分钟空闲超时</option>
        </select>
      </div>
      <div class="form-group">
        <label class="form-label" for="settingHiddenLock">页面切入后台时锁定策略</label>
        <select id="settingHiddenLock" class="select">
          <option value="immediate">切到后台立即锁定</option>
          <option value="60">切到后台 60 秒后锁定（推荐）</option>
          <option value="off">不额外锁定</option>
        </select>
      </div>
      <div class="form-group">
        <label class="form-label" for="settingClipboardSeconds">复制敏感内容后自动清除剪贴板</label>
        <select id="settingClipboardSeconds" class="select">
          <option value="15">15 秒后清除</option>
          <option value="30">30 秒后清除（推荐）</option>
          <option value="60">60 秒后清除</option>
          <option value="0">不自动清除</option>
        </select>
        <p class="help-text">自动清除前会比对剪贴板内容，仅在内容仍等于本系统复制的值时才执行清空。</p>
      </div>
      <div class="divider"></div>
      <div class="form-group">
        <label class="form-label">会话安全</label>
        <p class="help-text">可一键撤销所有服务端有效会话，强制全部设备重新登录。</p>
        <button id="revokeAllSessionsBtn" type="button" class="btn btn-danger mt-12">撤销所有有效会话</button>
      </div>
      <div class="modal-footer">
        <button type="button" class="btn btn-primary" id="saveSettingsBtn">保存设置</button>
      </div>
    </div>
  </div>

  <!-- 加密备份与恢复弹窗 -->
  <div id="backupModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="backupModalTitle">
    <div class="modal">
      <div class="modal-header">
        <h2 id="backupModalTitle" class="modal-title">加密备份与安全恢复</h2>
        <button type="button" class="icon-btn" id="closeBackupBtn" aria-label="关闭弹窗">✕</button>
      </div>
      <div id="backupError" class="error-banner hidden" role="alert"></div>
      <p class="help-text">备份文件仅包含 AES-256-GCM 密文与 HMAC-SHA256 完整性签名（含全部标签信息）。恢复时必须使用相同的 <strong>ENCRYPTION_KEY</strong>。</p>
      <div class="form-group mt-16">
        <label class="form-label" for="backupAdminPassword">重新验证管理员密码</label>
        <input id="backupAdminPassword" type="password" class="input" autocomplete="current-password" placeholder="请输入当前管理员密码" />
      </div>
      <button id="doExportBackupBtn" type="button" class="btn btn-primary btn-full">导出加密备份 (.json)</button>
      <div class="divider"></div>
      <div class="form-group">
        <label class="form-label" for="backupFileInput">选择加密备份文件恢复</label>
        <input id="backupFileInput" type="file" accept="application/json,.json" class="input" />
      </div>
      <div class="form-group">
        <label class="form-label" for="backupConflictMode">遇到同 ID 记录时的处理策略</label>
        <select id="backupConflictMode" class="select">
          <option value="skip">跳过已存在记录（推荐，绝不覆盖）</option>
          <option value="merge-new">保留旧记录并以新 ID 导入</option>
          <option value="overwrite">覆盖已存在记录（谨慎）</option>
        </select>
      </div>
      <button id="doImportBackupBtn" type="button" class="btn btn-secondary btn-full">校验完整性并恢复备份</button>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="cancelBackupBtn">关闭</button>
      </div>
    </div>
  </div>

  <div id="toastContainer" class="toast-container" aria-live="polite"></div>

  <script nonce="${nonceAttr}">
    const PAGE_SIZE = 12;
    const PREF_KEY = 'vault_ui_prefs_v3';
    const PRESET_PLATFORMS = ['Google', 'GitHub', 'X', 'Discord', 'TikTok', 'PayPal', 'OpenAI', 'Apple'];

    const state = {
      authenticated: ${isAuthenticated ? 'true' : 'false'},
      csrfToken: '',
      accounts: [],
      tags: [],
      totpMap: {},
      secretCache: new Map(),
      revealed: new Set(),
      expandedRows: new Set(),
      allRevealed: false,
      currentGroup: null, // null = 总览; '__ALL__' = 全部账号; '__UNTAGGED__' = 未分组; 其他 = 具体标签名
      globalSearch: '',
      groupSearch: '',
      page: 1,
      modalSelectedTags: new Set(),
      importSelectedTags: new Set(),
      serverOffsetMs: 0,
      deletingId: null,
      totpTimer: null,
      totpRefreshing: false,
      lastActivityAt: Date.now(),
      idleTimer: null,
      hiddenTimer: null,
      clipboardTimer: null,
      lastCopiedValue: null,
      prefs: {
        theme: 'system',
        viewMode: 'list', // 默认横向长条列表视图
        idleMinutes: 5,
        hiddenLock: '60',
        clipboardSeconds: 30,
      },
    };

    const $ = (id) => document.getElementById(id);

    /* ---------- 非敏感 UI 偏好 ---------- */
    function loadPrefs() {
      try {
        const raw = localStorage.getItem(PREF_KEY);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (['system', 'light', 'dark'].includes(parsed.theme)) state.prefs.theme = parsed.theme;
          if (['cards', 'list'].includes(parsed.viewMode)) state.prefs.viewMode = parsed.viewMode;
          if ([0, 1, 5, 15, 30].includes(Number(parsed.idleMinutes))) state.prefs.idleMinutes = Number(parsed.idleMinutes);
          if (['immediate', '60', 'off'].includes(parsed.hiddenLock)) state.prefs.hiddenLock = parsed.hiddenLock;
          if ([0, 15, 30, 60].includes(Number(parsed.clipboardSeconds))) state.prefs.clipboardSeconds = Number(parsed.clipboardSeconds);
        }
      } catch {
        // 忽略
      }
      applyTheme();
      applyViewModeUi();
    }

    function savePrefs() {
      try {
        localStorage.setItem(PREF_KEY, JSON.stringify(state.prefs));
      } catch {
        // 忽略
      }
    }

    function applyTheme() {
      document.documentElement.setAttribute('data-theme', state.prefs.theme);
      const labelMap = { system: '主题: 跟随系统', light: '主题: 浅色', dark: '主题: 深色' };
      const btn = $('themeToggleBtn');
      if (btn) btn.textContent = labelMap[state.prefs.theme] || '主题: 跟随系统';
    }

    function applyViewModeUi() {
      const isList = state.prefs.viewMode === 'list';
      for (const cid of ['accountsContainer', 'globalSearchContainer']) {
        const c = $(cid);
        if (c) c.classList.toggle('list-view', isList);
      }
      for (const [listId, cardsId] of [['viewListBtn', 'viewCardsBtn'], ['globalViewListBtn', 'globalViewCardsBtn']]) {
        const lb = $(listId);
        const cb = $(cardsId);
        if (lb) {
          lb.classList.toggle('active', isList);
          lb.setAttribute('aria-pressed', String(isList));
        }
        if (cb) {
          cb.classList.toggle('active', !isList);
          cb.setAttribute('aria-pressed', String(!isList));
        }
      }
    }

    /* ---------- Toast ---------- */
    function showToast(message, type = 'default') {
      const el = document.createElement('div');
      el.className = 'toast' + (type !== 'default' ? ' ' + type : '');
      el.textContent = String(message || '');
      $('toastContainer').appendChild(el);
      setTimeout(() => el.remove(), 2600);
    }

    /* ---------- 剪贴板保护 ---------- */
    async function copyText(text, label, isSensitive = false) {
      let copied = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
          copied = true;
        }
      } catch {
        copied = false;
      }
      if (!copied) {
        try {
          const ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', 'true');
          document.body.appendChild(ta);
          ta.select();
          copied = document.execCommand('copy');
          ta.remove();
        } catch {
          copied = false;
        }
      }
      if (!copied) {
        showToast('复制失败，请检查浏览器剪贴板权限', 'error');
        return;
      }
      const sec = state.prefs.clipboardSeconds;
      if (isSensitive && sec > 0) {
        showToast((label || '内容') + '已复制（' + sec + ' 秒后尝试自动清空）', 'success');
        scheduleClipboardClear(text, sec);
      } else {
        showToast((label || '内容') + '已复制', 'success');
      }
    }

    function scheduleClipboardClear(expectedText, seconds) {
      if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
      state.lastCopiedValue = expectedText;
      state.clipboardTimer = setTimeout(async () => {
        state.clipboardTimer = null;
        const target = state.lastCopiedValue;
        state.lastCopiedValue = null;
        if (!target) return;
        if (!navigator.clipboard || typeof navigator.clipboard.readText !== 'function' || typeof navigator.clipboard.writeText !== 'function') {
          showToast('当前浏览器不支持自动读取校验剪贴板，请手动清理敏感内容');
          return;
        }
        try {
          const current = await navigator.clipboard.readText();
          if (current === target) {
            await navigator.clipboard.writeText('');
            showToast('剪贴板中的敏感内容已自动清除');
          }
        } catch {
          showToast('浏览器限制自动清空剪贴板，请留意手动清理');
        }
      }, seconds * 1000);
    }

    /* ---------- 敏感状态清理与自动锁定 ---------- */
    function wipeSensitiveState() {
      state.accounts = [];
      state.tags = [];
      state.totpMap = {};
      state.secretCache.clear();
      state.revealed.clear();
      state.expandedRows.clear();
      state.allRevealed = false;
      state.currentGroup = null;
      state.deletingId = null;
      $('accountsContainer').replaceChildren();
      $('globalSearchContainer').replaceChildren();
      $('groupsContainer').replaceChildren();
      $('toggleAllSecretsBtn').textContent = '全部显示明文';
      for (const mid of ['accountModal', 'deleteModal', 'settingsModal', 'backupModal', 'tagManageModal', 'textIoModal']) {
        $(mid).classList.add('hidden');
      }
      $('fieldPassword').value = '';
      $('fieldTotpSecret').value = '';
      $('backupAdminPassword').value = '';
      $('textExportPwd').value = '';
      $('batchImportText').value = '';
      stopTotpLoop();
    }

    async function lockVault(reasonMessage = '已锁定，请重新验证管理员密码') {
      const hadCsrf = state.csrfToken;
      state.authenticated = false;
      state.csrfToken = '';
      wipeSensitiveState();
      $('loginView').classList.remove('hidden');
      $('dashboardView').classList.add('hidden');
      stopAutoLockWatchers();
      if (hadCsrf) {
        fetch('/api/logout', { method: 'POST', headers: { 'X-CSRF-Token': hadCsrf } }).catch(() => {});
      }
      if (reasonMessage) showToast(reasonMessage);
    }

    function touchActivity() { state.lastActivityAt = Date.now(); }

    function startAutoLockWatchers() {
      stopAutoLockWatchers();
      state.lastActivityAt = Date.now();
      state.idleTimer = setInterval(() => {
        if (!state.authenticated) return;
        const mins = state.prefs.idleMinutes;
        if (mins > 0 && Date.now() - state.lastActivityAt >= mins * 60 * 1000) {
          lockVault('闲置超时，已自动锁定并清理敏感数据');
        }
      }, 5000);
    }

    function stopAutoLockWatchers() {
      if (state.idleTimer) { clearInterval(state.idleTimer); state.idleTimer = null; }
      if (state.hiddenTimer) { clearTimeout(state.hiddenTimer); state.hiddenTimer = null; }
    }

    ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll'].forEach((evt) => {
      window.addEventListener(evt, touchActivity, { passive: true });
    });

    document.addEventListener('visibilitychange', () => {
      if (!state.authenticated) return;
      if (document.visibilityState === 'hidden') {
        stopTotpLoop();
        if (state.prefs.hiddenLock === 'immediate') {
          lockVault('页面切入后台，已立即锁定');
        } else if (state.prefs.hiddenLock === '60') {
          if (state.hiddenTimer) clearTimeout(state.hiddenTimer);
          state.hiddenTimer = setTimeout(() => {
            if (document.visibilityState === 'hidden' && state.authenticated) {
              lockVault('页面长时间处于后台，已自动锁定');
            }
          }, 60 * 1000);
        }
      } else {
        if (state.hiddenTimer) { clearTimeout(state.hiddenTimer); state.hiddenTimer = null; }
        touchActivity();
        startTotpLoop();
        refreshTotpCodes();
      }
    });

    /* ---------- 客户端 TOTP 预览引擎 ---------- */
    function parseTotpInputClient(raw) {
      const input = String(raw || '').trim();
      if (!input) return { empty: true };
      let secret = input;
      let algorithm = $('fieldTotpAlgorithm').value || 'SHA1';
      let digits = Number($('fieldTotpDigits').value) || 6;
      let period = Number($('fieldTotpPeriod').value) || 30;
      let parsedFromUri = false;

      if (/^otpauth:\\/\\//i.test(input)) {
        try {
          const u = new URL(input);
          if (u.hostname.toLowerCase() !== 'totp') return { error: '仅支持 otpauth://totp/ 链接' };
          secret = (u.searchParams.get('secret') || '').trim();
          if (!secret) return { error: '链接缺少 secret 参数' };
          const a = (u.searchParams.get('algorithm') || 'SHA1').toUpperCase().replace('-', '');
          if (['SHA1', 'SHA256', 'SHA512'].includes(a)) algorithm = a;
          const d = Number(u.searchParams.get('digits'));
          if (d === 6 || d === 8) digits = d;
          const p = Number(u.searchParams.get('period'));
          if (Number.isInteger(p) && p >= 15 && p <= 300) period = p;
          parsedFromUri = true;
        } catch {
          return { error: 'otpauth:// 链接格式无效' };
        }
      }

      const clean = secret.replace(/[\\s-]/g, '').replace(/=+$/g, '').toUpperCase();
      if (clean.length < 8 || !/^[A-Z2-7]+$/.test(clean)) {
        return { error: '种子格式无效（需至少 8 位 Base32 字符）' };
      }
      return { secret: clean, algorithm, digits, period, parsedFromUri };
    }

    function base32ToBytesClient(clean) {
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
      let bits = 0, value = 0;
      const out = [];
      for (let i = 0; i < clean.length; i++) {
        const idx = alphabet.indexOf(clean[i]);
        if (idx === -1) return null;
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
      }
      return new Uint8Array(out);
    }

    async function computeClientTotpPreview(parsed) {
      const keyBytes = base32ToBytesClient(parsed.secret);
      if (!keyBytes || keyBytes.length < 5) return null;
      const hashMap = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
      const nowMs = Date.now() + state.serverOffsetMs;
      const counter = Math.floor(nowMs / 1000 / parsed.period);
      const buf = new Uint8Array(8);
      let temp = counter;
      for (let i = 7; i >= 0; i--) { buf[i] = temp & 0xff; temp = Math.floor(temp / 256); }
      const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: hashMap[parsed.algorithm] || 'SHA-1' }, false, ['sign']);
      const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
      const offset = hmac[hmac.length - 1] & 0x0f;
      const bin =
        ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
      return String(bin % Math.pow(10, parsed.digits)).padStart(parsed.digits, '0');
    }

    function formatTotpCode(code, digits = 6) {
      if (!code || code.length < 6) return digits === 8 ? '---- ----' : '--- ---';
      const mid = Math.floor(code.length / 2);
      return code.slice(0, mid) + ' ' + code.slice(mid);
    }

    /* ---------- API 封装 ---------- */
    async function apiFetch(url, options = {}) {
      const method = (options.method || 'GET').toUpperCase();
      const headers = { ...(options.headers || {}) };
      if (options.body !== undefined) headers['Content-Type'] = 'application/json';
      if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(method) && state.csrfToken) {
        headers['X-CSRF-Token'] = state.csrfToken;
      }
      const res = await fetch(url, { ...options, method, headers });
      const data = await res.json().catch(() => ({}));
      if (res.status === 503) {
        window.location.reload();
        throw new Error(data.error || '系统配置校验未通过');
      }
      if (res.status === 401 && url !== '/api/login' && !options.skipAuthRedirect) {
        await lockVault('会话已过期或被撤销，请重新登录');
        throw new Error(data.error || '未登录');
      }
      if (!res.ok) throw new Error(data.error || '请求失败 (' + res.status + ')');
      return data;
    }

    function syncClock(serverNow) {
      if (typeof serverNow === 'number' && Number.isFinite(serverNow)) {
        state.serverOffsetMs = serverNow - Date.now();
        const badge = $('clockSyncBadge');
        const diffSec = Math.round(state.serverOffsetMs / 1000);
        badge.textContent = Math.abs(diffSec) <= 1 ? '服务端时钟已校准' : '时钟偏差已校准 (' + (diffSec > 0 ? '+' : '') + diffSec + 's)';
        badge.classList.remove('pill-warn');
      }
    }

    async function bootstrapSession() {
      try {
        const res = await apiFetch('/api/session');
        syncClock(res.serverNow);
        if (res.authenticated && res.csrfToken) {
          state.csrfToken = res.csrfToken;
          enterDashboard();
        } else {
          state.authenticated = false;
          $('loginView').classList.remove('hidden');
          $('dashboardView').classList.add('hidden');
        }
      } catch {
        $('clockSyncBadge').textContent = '离线/使用本地时钟';
        $('clockSyncBadge').classList.add('pill-warn');
      }
    }

    function enterDashboard() {
      state.authenticated = true;
      state.currentGroup = null; // 登录后始终先进入总览
      $('loginView').classList.add('hidden');
      $('dashboardView').classList.remove('hidden');
      startAutoLockWatchers();
      loadAccounts();
    }

    /* ---------- 加载账号与标签 ---------- */
    async function loadAccounts() {
      $('loadingBanner').classList.remove('hidden');
      try {
        const data = await apiFetch('/api/accounts');
        syncClock(data.serverNow);
        state.accounts = data.accounts || [];
        state.tags = data.tags || [];

        const warn = $('decryptWarnBanner');
        if (data.decryptFailedCount > 0) {
          warn.textContent = '安全警告：有 ' + data.decryptFailedCount + ' 条记录无法使用当前密钥解密。原始密文已完整保留，未被覆盖。';
          warn.classList.remove('hidden');
        } else {
          warn.classList.add('hidden');
        }

        const v1Banner = $('legacyV1Banner');
        if (data.legacyV1Count > 0) {
          $('legacyV1Text').textContent = '检测到 ' + data.legacyV1Count + ' 条旧版 v1 密文记录（已安全兼容读取），建议受控升级至带 AAD 绑定的 v2 密文。';
          v1Banner.classList.remove('hidden');
        } else {
          v1Banner.classList.add('hidden');
        }

        await refreshTotpCodes();
        renderCurrentScreen();
        startTotpLoop();
      } catch (err) {
        showToast(err.message || '加载账号失败', 'error');
      } finally {
        $('loadingBanner').classList.add('hidden');
      }
    }

    async function refreshTotpCodes() {
      if (!state.authenticated || state.totpRefreshing) return;
      state.totpRefreshing = true;
      try {
        const data = await apiFetch('/api/totp');
        syncClock(data.serverNow);
        state.totpMap = data.codes || {};
        updateTotpDom();
      } catch {
        $('clockSyncBadge').textContent = '时钟同步暂不可用';
        $('clockSyncBadge').classList.add('pill-warn');
      } finally {
        state.totpRefreshing = false;
      }
    }

    function updateTotpDom() {
      const nowSec = (Date.now() + state.serverOffsetMs) / 1000;
      const circumference = 2 * Math.PI * 16;
      let needServerRefresh = false;

      const nodes = document.querySelectorAll('[data-totp-id]');
      for (const card of nodes) {
        const id = card.getAttribute('data-totp-id');
        const entry = state.totpMap[id];
        const codeEl = card.querySelector('.totp-code');
        const textEl = card.querySelector('.countdown-text');
        const ringEl = card.querySelector('.ring-fg');
        if (!entry || entry.error) {
          if (codeEl) codeEl.textContent = '不可用';
          continue;
        }
        const period = entry.period || 30;
        const currentWindow = Math.floor(nowSec / period);
        const remaining = period - (Math.floor(nowSec) % period);
        const isExpiring = remaining <= 5;

        let activeCode = null;
        if (currentWindow === entry.window) activeCode = entry.code;
        else if (currentWindow === entry.window + 1) { activeCode = entry.nextCode; needServerRefresh = true; }
        else needServerRefresh = true;

        if (codeEl) {
          codeEl.textContent = activeCode ? formatTotpCode(activeCode, entry.digits) : '同步中...';
          codeEl.dataset.rawCode = activeCode || '';
          codeEl.classList.toggle('expiring', isExpiring && Boolean(activeCode));
        }
        if (textEl) textEl.textContent = String(remaining);
        if (ringEl) {
          const offset = circumference * (1 - remaining / period);
          ringEl.setAttribute('stroke-dasharray', circumference.toFixed(2));
          ringEl.setAttribute('stroke-dashoffset', offset.toFixed(2));
          ringEl.classList.toggle('expiring', isExpiring);
        }
      }

      if (needServerRefresh) refreshTotpCodes();
      if (!$('accountModal').classList.contains('hidden')) updateModalSeedPreview();
    }

    function startTotpLoop() {
      stopTotpLoop();
      updateTotpDom();
      state.totpTimer = setInterval(updateTotpDom, 1000);
    }

    function stopTotpLoop() {
      if (state.totpTimer) { clearInterval(state.totpTimer); state.totpTimer = null; }
    }

    /* ---------- 分组归属辅助 ---------- */
    function accountMatchesGroup(item, groupKey) {
      if (groupKey === '__ALL__') return true;
      const itemTags = Array.isArray(item.tags) ? item.tags : [];
      if (groupKey === '__UNTAGGED__') return itemTags.length === 0;
      return itemTags.some((t) => t.toLowerCase() === String(groupKey).toLowerCase());
    }

    function accountMatchesKeyword(item, keyword, includeTags = false) {
      if (!keyword) return true;
      const q = keyword.trim().toLowerCase();
      if (!q) return true;
      if ((item.account || '').toLowerCase().includes(q)) return true;
      if ((item.email || '').toLowerCase().includes(q)) return true;
      if (includeTags && Array.isArray(item.tags)) {
        if (item.tags.some((t) => t.toLowerCase().includes(q))) return true;
      }
      return false;
    }

    function openGroup(groupKey) {
      state.currentGroup = groupKey;
      state.groupSearch = '';
      state.page = 1;
      $('groupSearchInput').value = '';
      renderCurrentScreen();
    }

    function backToOverview() {
      state.currentGroup = null;
      state.page = 1;
      renderCurrentScreen();
    }

    /* ---------- 渲染路由（总览 vs 分组详情） ---------- */
    function renderCurrentScreen() {
      $('accountCountBadge').textContent = state.accounts.length + ' 个账号';
      applyViewModeUi();

      if (state.currentGroup === null) {
        $('overviewSection').classList.remove('hidden');
        $('groupDetailSection').classList.add('hidden');
        renderOverview();
      } else {
        $('overviewSection').classList.add('hidden');
        $('groupDetailSection').classList.remove('hidden');
        renderGroupDetail();
      }
      updateTotpDom();
    }

    function renderOverview() {
      const untaggedCount = state.accounts.filter((a) => !a.tags || a.tags.length === 0).length;
      $('statTotalAccounts').textContent = String(state.accounts.length);
      $('statTotalTags').textContent = String(state.tags.length);
      $('statUntagged').textContent = String(untaggedCount);

      const q = state.globalSearch.trim();
      const groupsBlock = $('overviewGroupsBlock');
      const searchBlock = $('globalSearchResultsBlock');

      if (q) {
        groupsBlock.classList.add('hidden');
        searchBlock.classList.remove('hidden');
        renderGlobalSearchResults(q);
        return;
      }

      groupsBlock.classList.remove('hidden');
      searchBlock.classList.add('hidden');

      const container = $('groupsContainer');
      container.replaceChildren();
      const frag = document.createDocumentFragment();

      // 1) 各个自定义/平台标签分组卡片
      for (const tag of state.tags) {
        const count = state.accounts.filter((a) => accountMatchesGroup(a, tag)).length;
        frag.appendChild(buildGroupCard(tag, tag, count, '点击进入该标签分组'));
      }

      // 2) 未分组卡片（当存在未打标签的账号时展示）
      if (untaggedCount > 0) {
        frag.appendChild(buildGroupCard('__UNTAGGED__', '未分组', untaggedCount, '尚未设置平台标签的账号'));
      }

      // 3) 全部账号快捷入口
      frag.appendChild(buildGroupCard('__ALL__', '全部账号', state.accounts.length, '跨分组浏览所有账号记录'));

      container.appendChild(frag);
    }

    function buildGroupCard(groupKey, title, count, desc) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'group-card';
      btn.dataset.openGroup = groupKey;

      const top = document.createElement('div');
      top.className = 'group-card-top';

      const icon = document.createElement('div');
      icon.className = 'group-icon';
      icon.textContent = groupKey === '__ALL__' ? '全' : groupKey === '__UNTAGGED__' ? '未' : title.slice(0, 1).toUpperCase();

      const badge = document.createElement('span');
      badge.className = 'group-count';
      badge.textContent = count + ' 个账号';

      top.append(icon, badge);

      const nameEl = document.createElement('div');
      nameEl.className = 'group-name';
      nameEl.textContent = title;

      const descEl = document.createElement('div');
      descEl.className = 'group-desc';
      descEl.textContent = desc;

      btn.append(top, nameEl, descEl);
      return btn;
    }

    function renderGlobalSearchResults(keyword) {
      const matched = state.accounts.filter((item) => accountMatchesKeyword(item, keyword, true));
      $('globalSearchTitle').textContent = '全局跨标签搜索结果（共 ' + matched.length + ' 条）';

      const container = $('globalSearchContainer');
      const empty = $('globalSearchEmpty');
      container.replaceChildren();

      if (matched.length === 0) {
        empty.classList.remove('hidden');
        return;
      }
      empty.classList.add('hidden');
      const isList = state.prefs.viewMode === 'list';
      const frag = document.createDocumentFragment();
      for (const item of matched) {
        frag.appendChild(isList ? buildAccountRow(item, true) : buildAccountCard(item, true));
      }
      container.appendChild(frag);
    }

    function renderGroupDetail() {
      const gk = state.currentGroup;
      const groupTitle = gk === '__ALL__' ? '全部账号' : gk === '__UNTAGGED__' ? '未分组' : '标签分组：' + gk;
      $('activeGroupTitle').textContent = groupTitle;
      $('groupTextIoBtn').classList.toggle('hidden', !gk || gk === '__ALL__');

      // 严格仅筛选当前分组内的账号（多标签账号会出现在各自所属分组，但在组内搜索只展示当前分组内的记录）
      const inGroup = state.accounts.filter((item) => accountMatchesGroup(item, gk));
      $('activeGroupCountBadge').textContent = inGroup.length + ' 个账号';

      const filtered = inGroup.filter((item) => accountMatchesKeyword(item, state.groupSearch, false));

      const container = $('accountsContainer');
      const empty = $('emptyState');
      const paginationBar = $('paginationBar');
      container.replaceChildren();

      if (filtered.length === 0) {
        paginationBar.classList.add('hidden');
        empty.classList.remove('hidden');
        if (inGroup.length === 0) {
          $('emptyTitle').textContent = '当前分组暂无账号';
          $('emptyDesc').textContent = '点击下方按钮向此分组添加账号，或使用批量导入功能。';
          $('emptyAddBtn').classList.remove('hidden');
        } else {
          $('emptyTitle').textContent = '当前分组内没有匹配结果';
          $('emptyDesc').textContent = '仅在当前分组内检索，如需跨标签查找请返回总览使用全局搜索。';
          $('emptyAddBtn').classList.add('hidden');
        }
        return;
      }

      empty.classList.add('hidden');
      const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
      if (state.page > totalPages) state.page = totalPages;
      const start = (state.page - 1) * PAGE_SIZE;
      const pageItems = filtered.slice(start, start + PAGE_SIZE);

      const isList = state.prefs.viewMode === 'list';
      const frag = document.createDocumentFragment();
      for (const item of pageItems) {
        frag.appendChild(isList ? buildAccountRow(item, false) : buildAccountCard(item, false));
      }
      container.appendChild(frag);

      if (totalPages > 1) {
        paginationBar.classList.remove('hidden');
        $('pageInfoText').textContent = '第 ' + state.page + ' / ' + totalPages + ' 页（共 ' + filtered.length + ' 条）';
        $('prevPageBtn').disabled = state.page <= 1;
        $('nextPageBtn').disabled = state.page >= totalPages;
      } else {
        paginationBar.classList.add('hidden');
      }
    }

    /* ---------- 安全 DOM 构建账号行 / 卡片 ---------- */
    function maskValue(len) { return '•'.repeat(Math.min(Math.max(len || 8, 8), 16)); }
    function isFieldRevealed(id, field) { return state.allRevealed || state.revealed.has(id + ':' + field); }

    function createSvgIcon(type) {
      const ns = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('width', '15');
      svg.setAttribute('height', '15');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '2');
      if (type === 'edit') {
        const p1 = document.createElementNS(ns, 'path');
        p1.setAttribute('d', 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7');
        const p2 = document.createElementNS(ns, 'path');
        p2.setAttribute('d', 'M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z');
        svg.append(p1, p2);
      } else {
        const pl = document.createElementNS(ns, 'polyline');
        pl.setAttribute('points', '3 6 5 6 21 6');
        const p = document.createElementNS(ns, 'path');
        p.setAttribute('d', 'M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6');
        svg.append(pl, p);
      }
      return svg;
    }

    function buildTagBadges(tags) {
      const wrap = document.createElement('div');
      wrap.className = 'tag-badges';
      if (!tags || tags.length === 0) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'tag-badge';
        b.dataset.action = 'jump-group';
        b.dataset.group = '__UNTAGGED__';
        b.textContent = '未分组';
        wrap.appendChild(b);
        return wrap;
      }
      for (const t of tags) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'tag-badge';
        b.dataset.action = 'jump-group';
        b.dataset.group = t;
        b.textContent = t;
        wrap.appendChild(b);
      }
      return wrap;
    }

    function buildFieldRow(item, label, field, valueText, isMono, isMasked, showToggle) {
      const row = document.createElement('div');
      row.className = 'field-row';
      const content = document.createElement('div');
      content.className = 'field-content';
      const nameEl = document.createElement('div');
      nameEl.className = 'field-name';
      nameEl.textContent = label;
      const valEl = document.createElement('div');
      valEl.className = 'field-value' + (isMono ? ' mono' : '') + (isMasked ? ' masked' : '');
      valEl.textContent = valueText;
      valEl.title = isMasked ? '已隐藏' : valueText;
      content.append(nameEl, valEl);

      const btns = document.createElement('div');
      btns.className = 'field-btns';
      if (showToggle) {
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'mini-btn';
        toggleBtn.dataset.action = 'toggle';
        toggleBtn.dataset.field = field;
        toggleBtn.dataset.id = item.id;
        toggleBtn.textContent = isMasked ? '查看' : '隐藏';
        btns.appendChild(toggleBtn);
      }
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'mini-btn';
      copyBtn.dataset.action = 'copy';
      copyBtn.dataset.field = field;
      copyBtn.dataset.id = item.id;
      copyBtn.textContent = '复制';
      btns.appendChild(copyBtn);

      row.append(content, btns);
      return row;
    }

    function buildCountdownRing(period) {
      const ringWrap = document.createElement('div');
      ringWrap.className = 'countdown-ring';
      ringWrap.title = '剩余有效秒数';
      const ns = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('viewBox', '0 0 40 40');
      const bgCircle = document.createElementNS(ns, 'circle');
      bgCircle.setAttribute('class', 'ring-bg');
      bgCircle.setAttribute('cx', '20');
      bgCircle.setAttribute('cy', '20');
      bgCircle.setAttribute('r', '16');
      const fgCircle = document.createElementNS(ns, 'circle');
      fgCircle.setAttribute('class', 'ring-fg');
      fgCircle.setAttribute('cx', '20');
      fgCircle.setAttribute('cy', '20');
      fgCircle.setAttribute('r', '16');
      svg.append(bgCircle, fgCircle);
      const countText = document.createElement('span');
      countText.className = 'countdown-text';
      countText.textContent = String(period || 30);
      ringWrap.append(svg, countText);
      return ringWrap;
    }

    function buildAccountRow(item, showTagsInline = false) {
      const rowEl = document.createElement('article');
      const isExpanded = state.expandedRows.has(item.id);
      rowEl.className = 'account-row' + (item.broken ? ' broken-card' : '') + (isExpanded ? ' expanded' : '');
      if (!item.broken && item.has_totp) rowEl.setAttribute('data-totp-id', item.id);

      const main = document.createElement('div');
      main.className = 'row-main';

      const identity = document.createElement('div');
      identity.className = 'row-identity';
      const title = item.broken ? '解密失败记录' : (item.account || item.email || '未命名账号');
      const avatar = document.createElement('div');
      avatar.className = 'avatar';
      avatar.textContent = item.broken ? '!' : title.slice(0, 1).toUpperCase();

      const idTextWrap = document.createElement('div');
      idTextWrap.className = 'min-w-0';
      const nameEl = document.createElement('div');
      nameEl.className = 'card-name';
      nameEl.textContent = title;
      nameEl.title = title;

      const emailEl = document.createElement('div');
      emailEl.className = 'row-email';
      emailEl.textContent = item.broken
        ? 'ID: ' + item.id
        : (item.email || '未填写邮箱') + (item.encryption_version === 'v1' ? ' · v1 旧密文' : '');
      emailEl.title = item.email || '';

      idTextWrap.append(nameEl, emailEl);
      if (!item.broken && (showTagsInline || (item.tags && item.tags.length > 0))) {
        idTextWrap.appendChild(buildTagBadges(item.tags));
      }
      identity.append(avatar, idTextWrap);
      main.appendChild(identity);

      if (item.broken) {
        const errSpan = document.createElement('div');
        errSpan.className = 'row-email';
        errSpan.textContent = '无法解密，原始密文已保留';
        const spacer = document.createElement('div');
        const actions = document.createElement('div');
        actions.className = 'row-actions';
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'icon-btn danger';
        delBtn.dataset.action = 'delete';
        delBtn.dataset.id = item.id;
        delBtn.title = '删除账号';
        delBtn.appendChild(createSvgIcon('delete'));
        actions.appendChild(delBtn);
        main.append(errSpan, spacer, actions);
        rowEl.appendChild(main);
        return rowEl;
      }

      const cached = state.secretCache.get(item.id) || {};
      const pwdShown = isFieldRevealed(item.id, 'password') && typeof cached.password === 'string';
      const seedShown = isFieldRevealed(item.id, 'totp_secret') && typeof cached.totp_secret === 'string';

      const quickPwd = document.createElement('div');
      quickPwd.className = 'row-quick-pwd';
      const qLabel = document.createElement('span');
      qLabel.className = 'row-quick-label';
      qLabel.textContent = '密码';
      const qVal = document.createElement('span');
      qVal.className = 'row-quick-val' + (pwdShown ? '' : ' masked');
      qVal.textContent = pwdShown ? cached.password : maskValue(item.password_length);
      const qToggle = document.createElement('button');
      qToggle.type = 'button';
      qToggle.className = 'mini-btn';
      qToggle.dataset.action = 'toggle';
      qToggle.dataset.field = 'password';
      qToggle.dataset.id = item.id;
      qToggle.textContent = pwdShown ? '隐藏' : '查看';
      const qCopy = document.createElement('button');
      qCopy.type = 'button';
      qCopy.className = 'mini-btn';
      qCopy.dataset.action = 'copy';
      qCopy.dataset.field = 'password';
      qCopy.dataset.id = item.id;
      qCopy.textContent = '复制';
      quickPwd.append(qLabel, qVal, qToggle, qCopy);
      main.appendChild(quickPwd);

      if (item.has_totp) {
        const totpBox = document.createElement('div');
        totpBox.className = 'row-totp';
        const totpCode = document.createElement('button');
        totpCode.type = 'button';
        totpCode.className = 'totp-code' + (item.totp_digits === 8 ? ' code-8' : '');
        totpCode.dataset.action = 'copy-totp';
        totpCode.dataset.id = item.id;
        totpCode.title = '点击复制 2FA 验证码';
        totpCode.textContent = item.totp_digits === 8 ? '---- ----' : '--- ---';
        const copyOtpBtn = document.createElement('button');
        copyOtpBtn.type = 'button';
        copyOtpBtn.className = 'mini-btn';
        copyOtpBtn.dataset.action = 'copy-totp';
        copyOtpBtn.dataset.id = item.id;
        copyOtpBtn.textContent = '复制';
        totpBox.append(totpCode, buildCountdownRing(item.totp_period), copyOtpBtn);
        main.appendChild(totpBox);
      } else {
        const emptyTotpBox = document.createElement('div');
        emptyTotpBox.className = 'row-totp-empty';
        emptyTotpBox.setAttribute('aria-hidden', 'true');
        main.appendChild(emptyTotpBox);
      }

      const actions = document.createElement('div');
      actions.className = 'row-actions';
      const expandBtn = document.createElement('button');
      expandBtn.type = 'button';
      expandBtn.className = 'expand-btn';
      expandBtn.dataset.action = 'expand-row';
      expandBtn.dataset.id = item.id;
      expandBtn.setAttribute('aria-expanded', String(isExpanded));
      const expandText = document.createElement('span');
      expandText.textContent = isExpanded ? '收起' : '详情';
      const chevron = document.createElement('span');
      chevron.className = 'expand-chevron';
      chevron.textContent = '▾';
      expandBtn.append(expandText, chevron);

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'icon-btn';
      editBtn.dataset.action = 'edit';
      editBtn.dataset.id = item.id;
      editBtn.title = '编辑账号';
      editBtn.appendChild(createSvgIcon('edit'));

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'icon-btn danger';
      delBtn.dataset.action = 'delete';
      delBtn.dataset.id = item.id;
      delBtn.title = '删除账号';
      delBtn.appendChild(createSvgIcon('delete'));

      actions.append(expandBtn, editBtn, delBtn);
      main.appendChild(actions);
      rowEl.appendChild(main);

      if (isExpanded) {
        const drawer = document.createElement('div');
        drawer.className = 'row-drawer';
        const grid = document.createElement('div');
        grid.className = 'row-drawer-grid';
        grid.appendChild(buildFieldRow(item, '账号', 'account', item.account || '-', false, false, false));
        grid.appendChild(buildFieldRow(item, '邮箱', 'email', item.email || '-', false, false, false));
        grid.appendChild(buildFieldRow(item, '密码', 'password', pwdShown ? cached.password : maskValue(item.password_length), true, !pwdShown, true));
        if (item.has_totp) {
          grid.appendChild(buildFieldRow(item, '2FA 种子', 'totp_secret', seedShown ? cached.totp_secret : maskValue(item.totp_secret_length), true, !seedShown, true));
        } else {
          grid.appendChild(buildEmptyFieldRow('2FA 种子'));
        }

        const meta = document.createElement('div');
        meta.className = 'row-drawer-meta';
        const updatedText = new Date(item.updated_at).toLocaleString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
        const leftMeta = document.createElement('span');
        leftMeta.textContent = item.has_totp
          ? ('TOTP 参数：' + item.totp_algorithm + ' · ' + item.totp_digits + ' 位 · ' + item.totp_period + ' 秒周期')
          : '2FA：未设置（可在编辑中随时添加）';
        const rightMeta = document.createElement('span');
        rightMeta.textContent = '更新于 ' + updatedText + ' · 密文 ' + item.encryption_version;
        meta.append(leftMeta, rightMeta);
        drawer.append(grid, meta);
        rowEl.appendChild(drawer);
      }

      return rowEl;
    }

    function buildEmptyFieldRow(label) {
      const row = document.createElement('div');
      row.className = 'field-row';
      const labelEl = document.createElement('span');
      labelEl.className = 'field-label';
      labelEl.textContent = label;
      const valEl = document.createElement('span');
      valEl.className = 'field-value';
      valEl.textContent = '';
      row.append(labelEl, valEl);
      return row;
    }

    function buildAccountCard(item) {
      const card = document.createElement('article');
      card.className = 'account-card' + (item.broken ? ' broken-card' : '');
      if (!item.broken && item.has_totp) card.setAttribute('data-totp-id', item.id);

      const header = document.createElement('div');
      header.className = 'card-header';
      const titleWrap = document.createElement('div');
      titleWrap.className = 'card-title-wrap';
      const title = item.broken ? '解密失败记录' : (item.account || item.email || '未命名账号');
      const avatar = document.createElement('div');
      avatar.className = 'avatar';
      avatar.textContent = item.broken ? '!' : title.slice(0, 1).toUpperCase();

      const metaWrap = document.createElement('div');
      metaWrap.className = 'min-w-0';
      const nameEl = document.createElement('div');
      nameEl.className = 'card-name';
      nameEl.textContent = title;
      const subEl = document.createElement('div');
      subEl.className = 'card-sub';
      subEl.textContent = '更新于 ' + new Date(item.updated_at).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
      metaWrap.append(nameEl, subEl);
      if (!item.broken) metaWrap.appendChild(buildTagBadges(item.tags));
      titleWrap.append(avatar, metaWrap);

      const actions = document.createElement('div');
      actions.className = 'card-actions';
      if (!item.broken) {
        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'icon-btn';
        editBtn.dataset.action = 'edit';
        editBtn.dataset.id = item.id;
        editBtn.title = '编辑账号';
        editBtn.appendChild(createSvgIcon('edit'));
        actions.appendChild(editBtn);
      }
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'icon-btn danger';
      delBtn.dataset.action = 'delete';
      delBtn.dataset.id = item.id;
      delBtn.title = '删除账号';
      delBtn.appendChild(createSvgIcon('delete'));
      actions.appendChild(delBtn);

      header.append(titleWrap, actions);
      card.appendChild(header);

      if (item.broken) {
        const errBox = document.createElement('div');
        errBox.className = 'error-banner';
        errBox.textContent = '此记录无法解密（ID: ' + item.id + '）。原始密文已保留。';
        card.appendChild(errBox);
        return card;
      }

      if (item.has_totp) {
        const totpPanel = document.createElement('div');
        totpPanel.className = 'totp-panel';
        const totpLeft = document.createElement('div');
        totpLeft.className = 'totp-left';
        const totpLabel = document.createElement('span');
        totpLabel.className = 'totp-label';
        totpLabel.textContent = '实时 2FA 验证码';
        const totpCode = document.createElement('button');
        totpCode.type = 'button';
        totpCode.className = 'totp-code' + (item.totp_digits === 8 ? ' code-8' : '');
        totpCode.dataset.action = 'copy-totp';
        totpCode.dataset.id = item.id;
        totpCode.textContent = item.totp_digits === 8 ? '---- ----' : '--- ---';
        totpLeft.append(totpLabel, totpCode);

        const totpRight = document.createElement('div');
        totpRight.className = 'totp-right';
        const copyOtpBtn = document.createElement('button');
        copyOtpBtn.type = 'button';
        copyOtpBtn.className = 'mini-btn';
        copyOtpBtn.dataset.action = 'copy-totp';
        copyOtpBtn.dataset.id = item.id;
        copyOtpBtn.textContent = '复制';
        totpRight.append(buildCountdownRing(item.totp_period), copyOtpBtn);
        totpPanel.append(totpLeft, totpRight);
        card.appendChild(totpPanel);
      } else {
        const emptyPanel = document.createElement('div');
        emptyPanel.className = 'totp-panel totp-panel-empty';
        emptyPanel.setAttribute('aria-hidden', 'true');
        card.appendChild(emptyPanel);
      }

      const fieldList = document.createElement('div');
      fieldList.className = 'field-list';
      const cached = state.secretCache.get(item.id) || {};
      const pwdShown = isFieldRevealed(item.id, 'password') && typeof cached.password === 'string';
      const seedShown = isFieldRevealed(item.id, 'totp_secret') && typeof cached.totp_secret === 'string';

      fieldList.appendChild(buildFieldRow(item, '账号', 'account', item.account || '-', false, false, false));
      fieldList.appendChild(buildFieldRow(item, '邮箱', 'email', item.email || '-', false, false, false));
      fieldList.appendChild(buildFieldRow(item, '密码', 'password', pwdShown ? cached.password : maskValue(item.password_length), true, !pwdShown, true));
      if (item.has_totp) {
        fieldList.appendChild(buildFieldRow(item, '2FA 种子', 'totp_secret', seedShown ? cached.totp_secret : maskValue(item.totp_secret_length), true, !seedShown, true));
      } else {
        fieldList.appendChild(buildEmptyFieldRow('2FA 种子'));
      }
      card.appendChild(fieldList);
      return card;
    }

    async function ensureSecretLoaded(id, field) {
      const existing = state.secretCache.get(id) || {};
      if (typeof existing[field] === 'string') return existing[field];
      const res = await apiFetch('/api/accounts/' + encodeURIComponent(id) + '/reveal', {
        method: 'POST',
        body: JSON.stringify({ fields: [field] }),
      });
      const merged = { ...existing, ...res };
      state.secretCache.set(id, merged);
      return merged[field] || '';
    }

    /* ---------- 弹窗辅助（账号 / 标签管理 / 批量导入导出） ---------- */
    function renderTagPicker(containerId, selectedSet) {
      const wrap = $(containerId);
      wrap.replaceChildren();
      if (state.tags.length === 0) {
        const hint = document.createElement('span');
        hint.className = 'help-text';
        hint.textContent = '暂无已有标签，可在下方输入框直接输入新标签';
        wrap.appendChild(hint);
        return;
      }
      for (const tag of state.tags) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'tag-chip' + (selectedSet.has(tag) ? ' selected' : '');
        chip.textContent = tag;
        chip.addEventListener('click', () => {
          if (selectedSet.has(tag)) selectedSet.delete(tag);
          else selectedSet.add(tag);
          renderTagPicker(containerId, selectedSet);
        });
        wrap.appendChild(chip);
      }
    }

    function openAccountModal(item = null) {
      $('modalError').classList.add('hidden');
      $('editAccountId').value = item ? item.id : '';
      $('editAccountVersion').value = item ? String(item.version || 1) : '';
      $('modalTitle').textContent = item ? '编辑账号' : '新增账号';
      $('fieldAccount').value = item ? item.account : '';
      $('fieldEmail').value = item ? item.email : '';
      $('fieldPassword').value = '';
      $('fieldPassword').type = 'password';
      $('fieldPassword').required = !item;
      $('fieldTotpSecret').value = '';
      $('fieldTotpSecret').required = false;
      $('fieldTotpAlgorithm').value = item ? (item.totp_algorithm || 'SHA1') : 'SHA1';
      $('fieldTotpDigits').value = String(item ? (item.totp_digits || 6) : 6);
      $('fieldTotpPeriod').value = String(item ? (item.totp_period || 30) : 30);
      $('fieldCustomTags').value = '';
      $('editPwdHint').classList.toggle('hidden', !item);
      $('editSeedHint').classList.toggle('hidden', !item);
      $('seedPreview').classList.add('hidden');

      state.modalSelectedTags = new Set();
      if (item && Array.isArray(item.tags)) {
        for (const t of item.tags) state.modalSelectedTags.add(t);
      } else if (!item && state.currentGroup && state.currentGroup !== '__ALL__' && state.currentGroup !== '__UNTAGGED__') {
        state.modalSelectedTags.add(state.currentGroup);
      }
      renderTagPicker('modalTagPicker', state.modalSelectedTags);

      $('accountModal').classList.remove('hidden');
      $('fieldAccount').focus();
    }

    function closeAccountModal() {
      $('accountModal').classList.add('hidden');
      $('fieldPassword').value = '';
      $('fieldTotpSecret').value = '';
    }

    async function updateModalSeedPreview() {
      const raw = $('fieldTotpSecret').value.trim();
      const preview = $('seedPreview');
      if (!raw) { preview.classList.add('hidden'); return; }
      const parsed = parseTotpInputClient(raw);
      preview.classList.remove('hidden');
      if (parsed.error) {
        $('seedPreviewLabel').textContent = parsed.error;
        $('seedPreviewCode').textContent = '无效';
        return;
      }
      if (parsed.parsedFromUri) {
        $('fieldTotpAlgorithm').value = parsed.algorithm;
        $('fieldTotpDigits').value = String(parsed.digits);
        $('fieldTotpPeriod').value = String(parsed.period);
      }
      const code = await computeClientTotpPreview(parsed).catch(() => null);
      $('seedPreviewLabel').textContent = '实时预览 (' + parsed.algorithm + ' · ' + parsed.digits + '位 · ' + parsed.period + 's)';
      $('seedPreviewCode').textContent = code ? formatTotpCode(code, parsed.digits) : '无效';
    }

    function openTagManageModal() {
      $('tagManageError').classList.add('hidden');
      $('newTagNameInput').value = '';
      renderTagManageContent();
      $('tagManageModal').classList.remove('hidden');
      $('newTagNameInput').focus();
    }

    function renderTagManageContent() {
      // 常用平台快捷添加
      const presetWrap = $('presetTagChips');
      presetWrap.replaceChildren();
      for (const pName of PRESET_PLATFORMS) {
        if (state.tags.some((t) => t.toLowerCase() === pName.toLowerCase())) continue;
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'tag-chip';
        chip.textContent = '+ ' + pName;
        chip.addEventListener('click', () => createCustomTag(pName));
        presetWrap.appendChild(chip);
      }

      const list = $('tagManageList');
      list.replaceChildren();
      if (state.tags.length === 0) {
        const empty = document.createElement('p');
        empty.className = 'help-text';
        empty.textContent = '暂无标签，请在上方输入名称或点击常用平台快速添加。';
        list.appendChild(empty);
        return;
      }

      for (const tag of state.tags) {
        const row = document.createElement('div');
        row.className = 'tag-manage-row';

        const left = document.createElement('div');
        left.className = 'tag-manage-left';
        const nameEl = document.createElement('span');
        nameEl.className = 'tag-manage-name';
        nameEl.textContent = tag;
        const countEl = document.createElement('span');
        countEl.className = 'pill';
        const cnt = state.accounts.filter((a) => accountMatchesGroup(a, tag)).length;
        countEl.textContent = cnt + ' 个账号';
        left.append(nameEl, countEl);

        const btns = document.createElement('div');
        btns.className = 'field-btns';

        const renameBtn = document.createElement('button');
        renameBtn.type = 'button';
        renameBtn.className = 'mini-btn';
        renameBtn.textContent = '重命名';
        renameBtn.addEventListener('click', async () => {
          const newName = window.prompt('将标签 “' + tag + '” 重命名为：', tag);
          if (!newName || newName.trim() === tag) return;
          try {
            await apiFetch('/api/tags', { method: 'PUT', body: JSON.stringify({ oldName: tag, newName: newName.trim() }) });
            if (state.currentGroup === tag) state.currentGroup = newName.trim();
            showToast('标签已重命名', 'success');
            await loadAccounts();
            renderTagManageContent();
          } catch (err) {
            $('tagManageError').textContent = err.message || '重命名失败';
            $('tagManageError').classList.remove('hidden');
          }
        });

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'mini-btn';
        delBtn.textContent = '删除';
        delBtn.addEventListener('click', async () => {
          if (!window.confirm('删除标签 “' + tag + '” 后，该标签下的账号不会被删除，仅移除此标签。确定继续？')) return;
          try {
            await apiFetch('/api/tags', { method: 'DELETE', body: JSON.stringify({ name: tag }) });
            if (state.currentGroup === tag) state.currentGroup = null;
            showToast('标签已删除', 'success');
            await loadAccounts();
            renderTagManageContent();
          } catch (err) {
            $('tagManageError').textContent = err.message || '删除失败';
            $('tagManageError').classList.remove('hidden');
          }
        });

        btns.append(renameBtn, delBtn);
        row.append(left, btns);
        list.appendChild(row);
      }
    }

    async function createCustomTag(name) {
      $('tagManageError').classList.add('hidden');
      const clean = String(name || '').trim();
      if (!clean) return;
      try {
        await apiFetch('/api/tags', { method: 'POST', body: JSON.stringify({ name: clean }) });
        $('newTagNameInput').value = '';
        showToast('已创建标签：' + clean, 'success');
        await loadAccounts();
        renderTagManageContent();
      } catch (err) {
        $('tagManageError').textContent = err.message || '创建标签失败';
        $('tagManageError').classList.remove('hidden');
      }
    }

    function openTextIoModal() {
      const gk = state.currentGroup;
      if (!gk || gk === '__ALL__') {
        showToast('文本导入/导出仅支持在具体标签分组内进行；整体导出请使用「加密备份」', 'error');
        return;
      }
      $('textIoError').classList.add('hidden');
      $('batchImportText').value = '';
      $('batchImportFile').value = '';
      $('textExportPwd').value = '';
      const groupLabel = gk === '__UNTAGGED__' ? '未分组' : gk;
      $('textIoGroupBadge').textContent = '当前标签分组：' + groupLabel + '（按账号/邮箱自动去重覆盖）';
      $('textIoModal').classList.remove('hidden');
    }

    function openDeleteModal(item) {
      state.deletingId = item.id;
      const label = item.account || item.email || item.id;
      $('deleteConfirmText').textContent = '确定要永久删除账号 “' + label + '” 吗？此操作无法撤销。';
      $('deleteModal').classList.remove('hidden');
    }

    function closeDeleteModal() {
      state.deletingId = null;
      $('deleteModal').classList.add('hidden');
    }

    /* ---------- 账号容器事件委托（总览全局搜索结果 & 分组详情共用） ---------- */
    async function handleAccountContainerClick(e) {
      const target = e.target.closest('[data-action]');
      if (!target) return;
      const action = target.dataset.action;

      if (action === 'jump-group') {
        const grp = target.dataset.group;
        if (grp) openGroup(grp);
        return;
      }

      const id = target.dataset.id;
      const field = target.dataset.field;
      const item = state.accounts.find((a) => a.id === id);
      if (!item) return;

      if (action === 'expand-row') {
        if (state.expandedRows.has(id)) state.expandedRows.delete(id);
        else state.expandedRows.add(id);
        renderCurrentScreen();
      } else if (action === 'edit') {
        openAccountModal(item);
      } else if (action === 'delete') {
        openDeleteModal(item);
      } else if (action === 'toggle' && field) {
        const key = id + ':' + field;
        if (isFieldRevealed(id, field)) {
          if (state.allRevealed) {
            state.allRevealed = false;
            $('toggleAllSecretsBtn').textContent = '全部显示明文';
            for (const acc of state.accounts) {
              if (!acc.broken) {
                state.revealed.add(acc.id + ':password');
                state.revealed.add(acc.id + ':totp_secret');
              }
            }
          }
          state.revealed.delete(key);
          const cached = state.secretCache.get(id);
          if (cached) {
            delete cached[field];
            if (!cached.password && !cached.totp_secret) state.secretCache.delete(id);
          }
          renderCurrentScreen();
        } else {
          try {
            await ensureSecretLoaded(id, field);
            state.revealed.add(key);
            renderCurrentScreen();
          } catch (err) {
            showToast(err.message || '读取明文失败', 'error');
          }
        }
      } else if (action === 'copy' && field) {
        const labelMap = { account: '账号', email: '邮箱', password: '密码', totp_secret: '2FA 种子' };
        const isSensitive = field === 'password' || field === 'totp_secret';
        try {
          const val = isSensitive ? await ensureSecretLoaded(id, field) : (item[field] || '');
          if (!val) { showToast('该字段为空', 'error'); return; }
          await copyText(val, labelMap[field], isSensitive);
          if (isSensitive && !isFieldRevealed(id, field)) {
            const cached = state.secretCache.get(id);
            if (cached) {
              delete cached[field];
              if (!cached.password && !cached.totp_secret) state.secretCache.delete(id);
            }
          }
        } catch (err) {
          showToast(err.message || '复制失败', 'error');
        }
      } else if (action === 'copy-totp') {
        const card = target.closest('[data-totp-id]');
        const codeEl = card ? card.querySelector('.totp-code') : null;
        const rawCode = codeEl ? codeEl.dataset.rawCode : '';
        if (!rawCode) { showToast('验证码正在同步中，请稍候', 'error'); return; }
        await copyText(rawCode, '2FA 验证码', true);
      }
    }

    /* ---------- 全局事件绑定 ---------- */
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeAccountModal();
        closeDeleteModal();
        $('settingsModal').classList.add('hidden');
        $('backupModal').classList.add('hidden');
        $('tagManageModal').classList.add('hidden');
        $('textIoModal').classList.add('hidden');
      }
    });

    $('toggleLoginPwd').addEventListener('click', () => {
      const input = $('adminPassword');
      input.type = input.type === 'password' ? 'text' : 'password';
    });
    $('toggleModalPwd').addEventListener('click', () => {
      const input = $('fieldPassword');
      input.type = input.type === 'password' ? 'text' : 'password';
    });

    function setViewMode(mode) {
      if (state.prefs.viewMode === mode) return;
      state.prefs.viewMode = mode;
      savePrefs();
      renderCurrentScreen();
    }
    $('viewListBtn').addEventListener('click', () => setViewMode('list'));
    $('viewCardsBtn').addEventListener('click', () => setViewMode('cards'));
    $('globalViewListBtn').addEventListener('click', () => setViewMode('list'));
    $('globalViewCardsBtn').addEventListener('click', () => setViewMode('cards'));

    $('themeToggleBtn').addEventListener('click', () => {
      const order = ['system', 'light', 'dark'];
      state.prefs.theme = order[(order.indexOf(state.prefs.theme) + 1) % order.length];
      savePrefs();
      applyTheme();
    });

    $('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('loginSubmitBtn');
      const errBox = $('loginError');
      errBox.classList.add('hidden');
      btn.disabled = true;
      btn.textContent = '验证中...';
      try {
        const res = await apiFetch('/api/login', {
          method: 'POST',
          body: JSON.stringify({ password: $('adminPassword').value }),
        });
        $('adminPassword').value = '';
        state.csrfToken = res.csrfToken || '';
        syncClock(res.serverNow);
        enterDashboard();
        showToast('登录成功', 'success');
      } catch (err) {
        errBox.textContent = err.message || '登录失败';
        errBox.classList.remove('hidden');
      } finally {
        btn.disabled = false;
        btn.textContent = '解锁进入后台';
      }
    });

    $('lockNowBtn').addEventListener('click', () => lockVault('已手动锁定并清理内存中的敏感数据'));
    $('logoutBtn').addEventListener('click', () => lockVault('已安全退出登录'));

    $('groupsContainer').addEventListener('click', (e) => {
      const card = e.target.closest('[data-open-group]');
      if (card) openGroup(card.dataset.openGroup);
    });
    $('backToOverviewBtn').addEventListener('click', backToOverview);

    $('globalSearchInput').addEventListener('input', (e) => {
      state.globalSearch = e.target.value;
      renderOverview();
      updateTotpDom();
    });

    $('groupSearchInput').addEventListener('input', (e) => {
      state.groupSearch = e.target.value;
      state.page = 1;
      renderGroupDetail();
      updateTotpDom();
    });

    $('accountsContainer').addEventListener('click', handleAccountContainerClick);
    $('globalSearchContainer').addEventListener('click', handleAccountContainerClick);

    $('addAccountBtn').addEventListener('click', () => openAccountModal(null));
    $('emptyAddBtn').addEventListener('click', () => openAccountModal(null));
    $('closeModalBtn').addEventListener('click', closeAccountModal);
    $('cancelModalBtn').addEventListener('click', closeAccountModal);
    $('closeDeleteBtn').addEventListener('click', closeDeleteModal);
    $('cancelDeleteBtn').addEventListener('click', closeDeleteModal);

    $('tagManageBtn').addEventListener('click', openTagManageModal);
    $('overviewNewTagBtn').addEventListener('click', openTagManageModal);
    $('closeTagManageBtn').addEventListener('click', () => $('tagManageModal').classList.add('hidden'));
    $('doneTagManageBtn').addEventListener('click', () => $('tagManageModal').classList.add('hidden'));
    $('createTagBtn').addEventListener('click', () => createCustomTag($('newTagNameInput').value));

    $('groupTextIoBtn').addEventListener('click', openTextIoModal);
    $('closeTextIoBtn').addEventListener('click', () => $('textIoModal').classList.add('hidden'));
    $('cancelTextIoBtn').addEventListener('click', () => $('textIoModal').classList.add('hidden'));

    $('batchImportFile').addEventListener('change', async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      $('batchImportText').value = await f.text();
    });

    $('doBatchImportBtn').addEventListener('click', async () => {
      const errBox = $('textIoError');
      errBox.classList.add('hidden');
      const tag = state.currentGroup;
      if (!tag || tag === '__ALL__') {
        errBox.textContent = '仅支持在具体标签分组内导入';
        errBox.classList.remove('hidden');
        return;
      }
      const text = $('batchImportText').value;
      if (!text.trim()) {
        errBox.textContent = '请粘贴或选择包含 账号----密码----2fa（或 账号----密码）的文本内容';
        errBox.classList.remove('hidden');
        return;
      }

      const btn = $('doBatchImportBtn');
      btn.disabled = true;
      btn.textContent = '导入中...';
      try {
        const res = await apiFetch('/api/accounts/batch-import', {
          method: 'POST',
          body: JSON.stringify({ text, tag }),
        });
        const summary = '新增 ' + res.imported + ' 条，去重覆盖 ' + (res.updated || 0) + ' 条' + (res.dedupedInBatch ? '（批次内去重 ' + res.dedupedInBatch + ' 条）' : '');
        if (res.failedCount > 0) {
          errBox.textContent = summary + '，失败 ' + res.failedCount + ' 条：' + (res.errors || []).join('；');
          errBox.classList.remove('hidden');
        } else {
          $('textIoModal').classList.add('hidden');
          showToast('导入完成：' + summary, 'success');
        }
        await loadAccounts();
      } catch (err) {
        errBox.textContent = err.message || '批量导入失败';
        errBox.classList.remove('hidden');
      } finally {
        btn.disabled = false;
        btn.textContent = '加密导入当前分组';
      }
    });

    async function runGroupTextExport(mode) {
      const errBox = $('textIoError');
      errBox.classList.add('hidden');
      const tag = state.currentGroup;
      if (!tag || tag === '__ALL__') {
        errBox.textContent = '仅支持在具体标签分组内导出；整体导出请使用「加密备份」';
        errBox.classList.remove('hidden');
        return;
      }
      const password = $('textExportPwd').value;
      if (!password) {
        errBox.textContent = '请先输入管理员密码以验证身份';
        errBox.classList.remove('hidden');
        return;
      }
      const btn = mode === 'copy' ? $('doTextCopyExportBtn') : $('doTextExportBtn');
      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = '处理中...';
      try {
        const res = await apiFetch('/api/accounts/text-export', {
          method: 'POST',
          body: JSON.stringify({ password, tag }),
          skipAuthRedirect: true,
        });
        const exportText = res.text || '';
        if (!exportText) {
          showToast('当前分组暂无可导出的账号记录', 'error');
          return;
        }
        if (mode === 'copy') {
          await copyText(exportText, '当前分组 ' + res.count + ' 条账号文本', true);
        } else {
          const blob = new Blob([exportText], { type: 'text/plain;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          const safeTag = tag === '__UNTAGGED__' ? 'untagged' : tag.replace(/[^a-zA-Z0-9\u4e00-\u9fa5_-]/g, '_');
          a.href = url;
          a.download = 'accounts-' + safeTag + '-' + new Date().toISOString().slice(0, 10) + '.txt';
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
          const dedupeNote = res.dedupedCount ? '（已按账号/邮箱去重 ' + res.dedupedCount + ' 条）' : '';
          showToast('已导出 ' + res.count + ' 条记录为 .txt' + dedupeNote, 'success');
        }
        $('textExportPwd').value = '';
      } catch (err) {
        errBox.textContent = err.message || '导出失败';
        errBox.classList.remove('hidden');
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    }

    $('doTextCopyExportBtn').addEventListener('click', () => runGroupTextExport('copy'));
    $('doTextExportBtn').addEventListener('click', () => runGroupTextExport('download'));

    $('fieldTotpSecret').addEventListener('input', updateModalSeedPreview);
    $('fieldTotpAlgorithm').addEventListener('change', updateModalSeedPreview);
    $('fieldTotpDigits').addEventListener('change', updateModalSeedPreview);
    $('fieldTotpPeriod').addEventListener('input', updateModalSeedPreview);

    $('prevPageBtn').addEventListener('click', () => { if (state.page > 1) { state.page--; renderCurrentScreen(); } });
    $('nextPageBtn').addEventListener('click', () => { state.page++; renderCurrentScreen(); });

    $('refreshBtn').addEventListener('click', () => { loadAccounts(); showToast('已刷新'); });
    $('overviewRefreshBtn').addEventListener('click', () => { loadAccounts(); showToast('已刷新'); });

    $('toggleAllSecretsBtn').addEventListener('click', async () => {
      if (state.allRevealed) {
        state.allRevealed = false;
        state.revealed.clear();
        state.secretCache.clear();
        $('toggleAllSecretsBtn').textContent = '全部显示明文';
        renderCurrentScreen();
        return;
      }
      const btn = $('toggleAllSecretsBtn');
      btn.disabled = true;
      btn.textContent = '加载中...';
      try {
        const res = await apiFetch('/api/accounts/reveal-all', { method: 'POST', body: JSON.stringify({}) });
        for (const [id, val] of Object.entries(res.secrets || {})) state.secretCache.set(id, val);
        state.allRevealed = true;
        btn.textContent = '全部隐藏明文';
        renderCurrentScreen();
      } catch (err) {
        showToast(err.message || '读取明文失败', 'error');
        btn.textContent = '全部显示明文';
      } finally {
        btn.disabled = false;
      }
    });

    $('accountForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = $('modalError');
      const saveBtn = $('saveAccountBtn');
      errBox.classList.add('hidden');

      const extraTags = $('fieldCustomTags').value.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
      const tags = Array.from(new Set([...state.modalSelectedTags, ...extraTags]));

      const id = $('editAccountId').value;
      const version = Number($('editAccountVersion').value) || 1;
      const payload = {
        account: $('fieldAccount').value,
        email: $('fieldEmail').value,
        password: $('fieldPassword').value,
        totp_secret: $('fieldTotpSecret').value,
        totp_algorithm: $('fieldTotpAlgorithm').value,
        totp_digits: Number($('fieldTotpDigits').value),
        totp_period: Number($('fieldTotpPeriod').value),
        tags,
      };
      if (id) payload.version = version;

      saveBtn.disabled = true;
      saveBtn.textContent = '保存中...';
      try {
        if (id) {
          await apiFetch('/api/accounts/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify(payload) });
          state.secretCache.delete(id);
          showToast('账号已更新', 'success');
        } else {
          await apiFetch('/api/accounts', { method: 'POST', body: JSON.stringify(payload) });
          showToast('账号已加密保存', 'success');
        }
        closeAccountModal();
        await loadAccounts();
      } catch (err) {
        errBox.textContent = err.message || '保存失败';
        errBox.classList.remove('hidden');
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = '保存账号';
      }
    });

    $('confirmDeleteBtn').addEventListener('click', async () => {
      if (!state.deletingId) return;
      const btn = $('confirmDeleteBtn');
      btn.disabled = true;
      btn.textContent = '删除中...';
      try {
        await apiFetch('/api/accounts/' + encodeURIComponent(state.deletingId), { method: 'DELETE' });
        state.secretCache.delete(state.deletingId);
        closeDeleteModal();
        showToast('账号已删除', 'success');
        await loadAccounts();
      } catch (err) {
        showToast(err.message || '删除失败', 'error');
      } finally {
        btn.disabled = false;
        btn.textContent = '确认删除';
      }
    });

    /* ---------- 安全设置 & 加密备份 ---------- */
    $('settingsModalBtn').addEventListener('click', () => {
      $('settingIdleMinutes').value = String(state.prefs.idleMinutes);
      $('settingHiddenLock').value = state.prefs.hiddenLock;
      $('settingClipboardSeconds').value = String(state.prefs.clipboardSeconds);
      $('settingsModal').classList.remove('hidden');
    });
    $('closeSettingsBtn').addEventListener('click', () => $('settingsModal').classList.add('hidden'));
    $('saveSettingsBtn').addEventListener('click', () => {
      state.prefs.idleMinutes = Number($('settingIdleMinutes').value);
      state.prefs.hiddenLock = $('settingHiddenLock').value;
      state.prefs.clipboardSeconds = Number($('settingClipboardSeconds').value);
      savePrefs();
      $('settingsModal').classList.add('hidden');
      showToast('安全设置已保存', 'success');
    });
    $('revokeAllSessionsBtn').addEventListener('click', async () => {
      try {
        await apiFetch('/api/sessions/revoke-all', { method: 'POST', body: JSON.stringify({}) });
        await lockVault('已撤销所有有效会话，请重新登录');
      } catch (err) {
        showToast(err.message || '撤销会话失败', 'error');
      }
    });

    $('backupModalBtn').addEventListener('click', () => {
      $('backupError').classList.add('hidden');
      $('backupAdminPassword').value = '';
      $('backupFileInput').value = '';
      $('backupModal').classList.remove('hidden');
    });
    $('closeBackupBtn').addEventListener('click', () => $('backupModal').classList.add('hidden'));
    $('cancelBackupBtn').addEventListener('click', () => $('backupModal').classList.add('hidden'));

    $('doExportBackupBtn').addEventListener('click', async () => {
      const errBox = $('backupError');
      errBox.classList.add('hidden');
      const password = $('backupAdminPassword').value;
      if (!password) { errBox.textContent = '请先输入管理员密码以验证身份'; errBox.classList.remove('hidden'); return; }
      const btn = $('doExportBackupBtn');
      btn.disabled = true;
      btn.textContent = '正在生成加密备份...';
      try {
        const res = await apiFetch('/api/backup/export', { method: 'POST', body: JSON.stringify({ password }), skipAuthRedirect: true });
        const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'vault-encrypted-backup-' + new Date().toISOString().slice(0, 10) + '.json';
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        $('backupAdminPassword').value = '';
        showToast('加密备份已导出（共 ' + res.backup.record_count + ' 条）', 'success');
      } catch (err) {
        errBox.textContent = err.message || '导出失败';
        errBox.classList.remove('hidden');
      } finally {
        btn.disabled = false;
        btn.textContent = '导出加密备份 (.json)';
      }
    });

    $('doImportBackupBtn').addEventListener('click', async () => {
      const errBox = $('backupError');
      errBox.classList.add('hidden');
      const password = $('backupAdminPassword').value;
      const file = $('backupFileInput').files[0];
      if (!password) { errBox.textContent = '请输入管理员密码以验证身份'; errBox.classList.remove('hidden'); return; }
      if (!file) { errBox.textContent = '请先选择一个加密备份 .json 文件'; errBox.classList.remove('hidden'); return; }
      const btn = $('doImportBackupBtn');
      btn.disabled = true;
      btn.textContent = '校验并恢复中...';
      try {
        const backupObj = JSON.parse(await file.text());
        const res = await apiFetch('/api/backup/import', {
          method: 'POST',
          body: JSON.stringify({ password, conflictMode: $('backupConflictMode').value, backup: backupObj }),
          skipAuthRedirect: true,
        });
        $('backupAdminPassword').value = '';
        $('backupFileInput').value = '';
        $('backupModal').classList.add('hidden');
        showToast('恢复完成：新增 ' + res.imported + ' 条，跳过 ' + res.skipped + ' 条，覆盖 ' + res.overwritten + ' 条', 'success');
        await loadAccounts();
      } catch (err) {
        errBox.textContent = err.message || '备份恢复失败';
        errBox.classList.remove('hidden');
      } finally {
        btn.disabled = false;
        btn.textContent = '校验完整性并恢复备份';
      }
    });

    $('upgradeV1Btn').addEventListener('click', async () => {
      const pwd = window.prompt('请输入管理员密码以执行 v1 -> v2 受控升级：');
      if (!pwd) return;
      try {
        const res = await apiFetch('/api/maintenance/upgrade-v1', {
          method: 'POST',
          body: JSON.stringify({ password: pwd, dryRun: false }),
          skipAuthRedirect: true,
        });
        showToast('成功将 ' + res.upgraded + ' 条旧版记录升级至 v2 密文', 'success');
        await loadAccounts();
      } catch (err) {
        showToast(err.message || '升级失败', 'error');
      }
    });

    loadPrefs();
    bootstrapSession();
  </script>
</body>
</html>`;
}

/* ==================== MODULE: src/worker.js ==================== */

/**
 * 通用账号密码与 2FA 管理系统（安全加固版 v2） - Cloudflare Worker 入口与路由分发
 */







const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#4f46e5"/>
      <stop offset="100%" stop-color="#7c3aed"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="16" fill="url(#g)"/>
  <path d="M32 13L48 20V31C48 41.5 41.2 49.4 32 52C22.8 49.4 16 41.5 16 31V20L32 13Z" fill="none" stroke="#ffffff" stroke-width="3.6" stroke-linejoin="round"/>
  <circle cx="32" cy="29.5" r="4.5" fill="#ffffff"/>
  <path d="M32 34V41.5" stroke="#ffffff" stroke-width="3.6" stroke-linecap="round"/>
</svg>`;

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const pathname = url.pathname;
      const method = request.method.toUpperCase();
      const isApi = pathname.startsWith('/api/');

      // 0. 站点图标（支持 /favicon.svg 与 /favicon.ico）
      if ((pathname === '/favicon.svg' || pathname === '/favicon.ico') && method === 'GET') {
        return new Response(FAVICON_SVG, {
          status: 200,
          headers: {
            'Content-Type': 'image/svg+xml; charset=utf-8',
            'Cache-Control': 'public, max-age=86400',
            'X-Content-Type-Options': 'nosniff',
          },
        });
      }

      // 1. 生产环境强制 HTTPS
      const httpsError = enforceHttps(request, env);
      if (httpsError) {
        return httpsError;
      }

      // 2. 每次请求严格校验环境变量与密码/密钥强度
      const configError = validateRuntimeConfig(env);
      if (configError) {
        if (isApi) {
          return jsonResponse({ error: configError.message, details: configError.details }, 503);
        }
        const nonce = generateCspNonce();
        return htmlResponse(renderConfigErrorPage(configError, nonce), 503, nonce);
      }

      // 3. 自动非破坏性初始化数据库表结构
      await ensureDatabaseSchema(env.DB);

      // 4. 登录接口
      if (pathname === '/api/login' && method === 'POST') {
        return handleLogin(request, env);
      }

      // 5. 校验服务端会话
      const session = await verifySession(request, env);

      if (pathname === '/api/session' && method === 'GET') {
        if (!session) {
          return jsonResponse({ authenticated: false, serverNow: Date.now() }, 200);
        }
        return jsonResponse(
          {
            authenticated: true,
            csrfToken: session.csrf_token,
            serverNow: Date.now(),
            expiresAt: session.expires_at,
            idleTimeoutSeconds: SESSION_IDLE_TIMEOUT_SECONDS,
          },
          200
        );
      }

      if (pathname === '/api/logout' && method === 'POST') {
        if (session) {
          const csrfCheck = await validateCsrf(request, session);
          if (!csrfCheck.ok) {
            return jsonResponse({ error: csrfCheck.error }, 403);
          }
        }
        return handleLogout(request, env, session);
      }

      // 6. 受保护 API 路由
      if (isApi) {
        if (!session) {
          return jsonResponse({ error: '未登录或会话已失效，请重新登录' }, 401);
        }

        const isStateChanging = method === 'POST' || method === 'PUT' || method === 'DELETE' || method === 'PATCH';
        if (isStateChanging) {
          const csrfCheck = await validateCsrf(request, session);
          if (!csrfCheck.ok) {
            return jsonResponse({ error: csrfCheck.error }, 403);
          }
        }

        if (pathname === '/api/sessions/revoke-all' && method === 'POST') {
          return handleRevokeAllSessions(env);
        }

        // 标签管理接口
        if (pathname === '/api/tags') {
          if (method === 'GET') return handleListTags(env);
          if (method === 'POST') return handleCreateTag(request, env);
          if (method === 'PUT') return handleRenameTag(request, env);
          if (method === 'DELETE') return handleDeleteTag(request, env);
        }

        // 账号接口
        if (pathname === '/api/accounts' && method === 'GET') {
          return handleListAccounts(env);
        }

        if (pathname === '/api/accounts' && method === 'POST') {
          return handleCreateAccount(request, env);
        }

        if (pathname === '/api/accounts/batch-import' && method === 'POST') {
          return handleBatchTextImport(request, env);
        }

        if (pathname === '/api/accounts/text-export' && method === 'POST') {
          return handleBatchTextExport(request, env);
        }

        if (pathname === '/api/totp' && method === 'GET') {
          return handleGetTotpCodes(env);
        }

        if (pathname === '/api/accounts/reveal-all' && method === 'POST') {
          return handleRevealAllSecrets(env);
        }

        const revealMatch = pathname.match(/^\/api\/accounts\/([^/]+)\/reveal$/);
        if (revealMatch && method === 'POST') {
          return handleRevealAccountSecret(revealMatch[1], request, env);
        }

        const accountMatch = pathname.match(/^\/api\/accounts\/([^/]+)$/);
        if (accountMatch) {
          const id = accountMatch[1];
          if (method === 'PUT') {
            return handleUpdateAccount(id, request, env);
          }
          if (method === 'DELETE') {
            return handleDeleteAccount(id, env);
          }
        }

        if (pathname === '/api/backup/export' && method === 'POST') {
          return handleExportBackup(request, env);
        }

        if (pathname === '/api/backup/import' && method === 'POST') {
          return handleImportBackup(request, env);
        }

        if (pathname === '/api/maintenance/upgrade-v1' && method === 'POST') {
          return handleUpgradeV1Records(request, env);
        }

        return jsonResponse({ error: '接口不存在' }, 404);
      }

      // 7. 页面路由
      if ((pathname === '/' || pathname === '/login') && method === 'GET') {
        const nonce = generateCspNonce();
        return htmlResponse(renderAppPage(Boolean(session), nonce), 200, nonce);
      }

      return new Response('Not Found', { status: 404 });
    } catch (err) {
      console.error('[VaultError]', err instanceof Error ? err.name : 'UnknownError');
      return jsonResponse({ error: '服务器内部错误，请稍后重试' }, 500);
    }
  },
};
