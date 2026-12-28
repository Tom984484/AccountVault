/**
 * 账号保险箱（AccountVault） Cloudflare Worker 单文件实现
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
// 同一 isolate 内按 (密钥 + salt + info) 缓存已派生的 CryptoKey：
// HKDF 派生一次即可复用，避免每条记录都重新 importKey + deriveKey（结果完全相同，不改变任何加密行为）。
const derivedAesKeyCache = new Map();
const DERIVED_AES_KEY_CACHE_MAX = 64;

async function deriveAesKeyV2(secret, saltText = 'muse-vault-d1-encryption-salt-v2', infoText = 'muse-account-record-aes-256-gcm-v2') {
  const cacheKey = 'v2|' + saltText + '|' + infoText + '|' + secret;
  const hit = derivedAesKeyCache.get(cacheKey);
  if (hit) return hit;
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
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
  if (derivedAesKeyCache.size >= DERIVED_AES_KEY_CACHE_MAX) derivedAesKeyCache.clear();
  derivedAesKeyCache.set(cacheKey, key);
  return key;
}

/**
 * 派生旧版 v1 AES-256-GCM 密钥（仅用于兼容解密历史数据）
 */
async function deriveAesKeyV1(secret) {
  const cacheKey = 'v1|' + secret;
  const hit = derivedAesKeyCache.get(cacheKey);
  if (hit) return hit;
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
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
  if (derivedAesKeyCache.size >= DERIVED_AES_KEY_CACHE_MAX) derivedAesKeyCache.clear();
  derivedAesKeyCache.set(cacheKey, key);
  return key;
}

/**
 * 派生 HMAC-SHA256 密钥 (HKDF-SHA256)
 */
const derivedHmacKeyCache = new Map();
const DERIVED_HMAC_KEY_CACHE_MAX = 64;

async function deriveHmacKey(secret, saltText, infoText) {
  const cacheKey = saltText + '|' + infoText + '|' + secret;
  const hit = derivedHmacKeyCache.get(cacheKey);
  if (hit) return hit;
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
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
  if (derivedHmacKeyCache.size >= DERIVED_HMAC_KEY_CACHE_MAX) derivedHmacKeyCache.clear();
  derivedHmacKeyCache.set(cacheKey, key);
  return key;
}

/**
 * 由密钥派生的不可逆索引（用于加密行的主键 / 查找键）：
 * 相同输入得到相同 id，但拿到 D1 里的 id 无法反推输入（IP、会话 sid 等）。
 */
async function keyedIndexId(env, domain, value) {
  const key = await deriveHmacKey(env.ENCRYPTION_KEY, 'muse-vault-index-salt-v1', 'muse-vault-index-' + domain);
  const mac = await crypto.subtle.sign('HMAC', key, textEncoder.encode(domain + '\n' + value));
  return domain + ':' + bytesToBase64Url(new Uint8Array(mac)).slice(0, 43);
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
 * v2 加密表使用独立的表名 AAD 上下文（Info）。历史密文全部使用 muse_accounts，
 * 读取时由记录 ID 前缀确定新表上下文并优先尝试，再回退旧的 muse_accounts，兼容未重写旧行。
 */
function resolveRecordAadContext(recordId, explicitContext = null) {
  if (typeof explicitContext === 'string' && explicitContext) return explicitContext;
  const id = String(recordId || '');
  if (id.startsWith('session:')) return 'admin_sessions_v2';
  if (id.startsWith('limit:')) return 'login_limits_v2';
  if (id.startsWith('mdev:')) return 'mobile_devices_v2';
  if (id.startsWith('pair:')) return 'mobile_pair_codes_v2';
  if (id.startsWith('qrlogin:')) return 'qr_auth_v2';
  if (id === 'vault-meta-custom-tags') return 'vault_meta';
  return 'muse_accounts';
}

/**
 * 使用 v2 格式加密记录（AES-256-GCM + 随机 96-bit IV + AAD）
 */
async function encryptRecordV2(recordId, data, secret, context = null) {
  const key = await deriveAesKeyV2(secret);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTE_LENGTH));
  const aad = buildRecordAad(recordId, 'v2', resolveRecordAadContext(recordId, context));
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
async function decryptRecord(recordId, payload, primarySecret, fallbackSecret = null, context = null) {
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

  const primaryContext = resolveRecordAadContext(recordId, context);
  const contextsToTry = primaryContext === 'muse_accounts' ? ['muse_accounts'] : [primaryContext, 'muse_accounts'];
  let lastError = null;
  for (let c = 0; c < contextsToTry.length; c++) {
    for (let i = 0; i < secretsToTry.length; i++) {
      const secret = secretsToTry[i];
      const usedFallbackKey = i > 0;
      try {
        let plainBuffer;
        if (version === 'v2') {
          const key = await deriveAesKeyV2(secret);
          const aad = buildRecordAad(recordId, 'v2', contextsToTry[c]);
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
          usedLegacyContext: contextsToTry[c] !== primaryContext,
        };
      } catch (err) {
        lastError = err;
      }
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

    // 标签部分可能包含恶意/损坏的百分号编码（如 %E0%A4%A）；解码失败必须返回结构化字段错误，不能抛出 URIError 变成 500。
    let rawLabel = '';
    try {
      rawLabel = decodeURIComponent((parsedUrl.pathname || '').replace(/^\/+/, ''));
    } catch {
      return { error: 'otpauth:// 链接的标签编码无效' };
    }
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

// 同一 isolate 内按 (种子 + 哈希算法) 缓存 HMAC CryptoKey，省掉每次计算都重新 importKey
const totpHmacKeyCache = new Map();
const TOTP_HMAC_KEY_CACHE_MAX = 512;

async function getTotpHmacKey(secret, webCryptoHash) {
  const cacheKey = webCryptoHash + '|' + secret;
  const hit = totpHmacKeyCache.get(cacheKey);
  if (hit) return hit;
  const keyBytes = base32Decode(secret);
  if (!keyBytes || keyBytes.byteLength === 0) {
    throw new Error('无效的 Base32 密钥');
  }
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: webCryptoHash },
    false,
    ['sign']
  );
  if (totpHmacKeyCache.size >= TOTP_HMAC_KEY_CACHE_MAX) totpHmacKeyCache.clear();
  totpHmacKeyCache.set(cacheKey, cryptoKey);
  return cryptoKey;
}

async function generateTotpCode(secret, options = {}, timestampMs = Date.now()) {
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

  const cryptoKey = await getTotpHmacKey(secret, webCryptoHash);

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

/**
 * 一次性生成从当前时间窗口开始的连续多个窗口验证码。
 * 前端可按窗口序号直接取用，不必每到换码就回服务端要一次。
 */
async function generateTotpWindowList(secret, options = {}, nowMs = Date.now(), windows = 2) {
  const period = Number.isInteger(Number(options.period)) && Number(options.period) >= MIN_PERIOD && Number(options.period) <= MAX_PERIOD
    ? Number(options.period)
    : 30;
  const digits = SUPPORTED_DIGITS.has(Number(options.digits)) ? Number(options.digits) : 6;
  const algorithm = normalizeAlgorithm(options.algorithm || DEFAULT_TOTP_CONFIG.algorithm) || 'SHA1';
  const count = Math.min(10, Math.max(1, Math.floor(Number(windows)) || 2));

  const currentWindow = Math.floor(nowMs / 1000 / period);
  const codes = [];
  for (let i = 0; i < count; i++) {
    codes.push(await generateTotpCode(secret, { algorithm, digits, period }, (currentWindow + i) * period * 1000));
  }

  return {
    window: currentWindow,
    period,
    digits,
    algorithm,
    codes,
    // 兼容部署前就已打开的旧页面（旧前端读的是单窗口的 code / nextCode）
    code: codes[0],
    nextCode: codes[1] || '',
  };
}

/* ==================== MODULE: src/database.js ==================== */

/**
 * D1 数据库访问与非破坏性自动初始化模块
 * - 保留原有 DB 绑定名称与 muse_accounts 表（确保旧数据无缝平滑升级）
 * - 兼容已有旧表结构，自动补充 version 列（乐观锁）
 * - 会话、登录限流、账号时间戳一律密文入库：D1 里不再保存明文会话信息与时间记录
 * - 首次运行会把旧的明文会话 / 限流表迁移或清理，并把账号的创建/更新时间挪进密文
 */

let schemaReadyPromise = null;

function resetSchemaCache() {
  schemaReadyPromise = null;
}

async function ensureDatabaseSchema(db, env) {
  if (!schemaReadyPromise) {
    schemaReadyPromise = initSchema(db, env).catch((err) => {
      schemaReadyPromise = null;
      throw err;
    });
  }
  return schemaReadyPromise;
}

async function initSchema(db, env) {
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

  // 2. 服务端可撤销会话（加密）：id = 会话 sid 的密钥索引，payload = v2 密文
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS admin_sessions_v2 (
        id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      )`
    )
    .run();

  // 3. 持久化登录防爆破限流（加密）：id = 限流维度（IP / 全局）的密钥索引，payload = v2 密文
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS login_limits_v2 (
        id TEXT PRIMARY KEY,
        payload TEXT NOT NULL,
        exp INTEGER NOT NULL DEFAULT 0
      )`
    )
    .run();
  // M-3：exp 是加密状态中到期时间的明文索引列，只用于清理前过滤，不承载其他语义。
  const limitColumns = await db.prepare('PRAGMA table_info(login_limits_v2)').all();
  const limitColNames = new Set((limitColumns?.results || []).map((c) => c.name));
  if (!limitColNames.has('exp')) {
    await db.prepare('ALTER TABLE login_limits_v2 ADD COLUMN exp INTEGER NOT NULL DEFAULT 0').run();
  }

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

  // 5. 原生移动端长期会话设备表（加密）：id = keyedIndexId(env, 'mdev', deviceId)
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS mobile_devices_v2 (
        id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      )`
    )
    .run();

  // 6. 网页端扫码绑定的一次性配对码（加密、60 秒过期、单次使用）
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS mobile_pair_codes_v2 (
        id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      )`
    )
    .run();

  // 7. 网页登录二维码状态机（加密 D1）：pending -> scanned -> approved -> consumed / expired
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS qr_auth_v2 (
        id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      )`
    )
    .run();

  // 8. v3 零客户端的增量变更日志：只记录记录 ID 与序号，不保存任何业务字段。
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS zk_changes (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        record_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        changed_at INTEGER NOT NULL
      )`
    )
    .run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_zk_changes_record ON zk_changes(record_id)').run();

  // B-01：把 v3 状态门禁下沉到 DML 本身，堵住「旧请求已过路由检查、等请求体时迁移完成后再落库」的 TOCTOU。
  // 只要 zk_state 不再是 legacy，任何写入 muse_accounts 的非 v3 新 payload 都在存储层 ABORT；
  // 迁移中把 v2 条件更新为 v3（NEW 为 v3）不受影响。旧 DELETE 另在 SQL 中限定 payload NOT LIKE 'v3.%'。
  const zkGuardSqls = [
    `CREATE TRIGGER IF NOT EXISTS trg_zk_guard_account_insert
     BEFORE INSERT ON muse_accounts
     WHEN NEW.payload NOT LIKE 'v3.%'
       AND COALESCE((SELECT payload FROM vault_meta WHERE key = 'zk_state'), 'legacy') <> 'legacy'
     BEGIN SELECT RAISE(ABORT, 'zk_legacy_write_blocked'); END`,
    `CREATE TRIGGER IF NOT EXISTS trg_zk_guard_account_update
     BEFORE UPDATE OF payload ON muse_accounts
     WHEN NEW.payload NOT LIKE 'v3.%'
       AND COALESCE((SELECT payload FROM vault_meta WHERE key = 'zk_state'), 'legacy') <> 'legacy'
     BEGIN SELECT RAISE(ABORT, 'zk_legacy_write_blocked'); END`,
    `CREATE TRIGGER IF NOT EXISTS trg_zk_guard_account_delete
     BEFORE DELETE ON muse_accounts
     WHEN OLD.payload NOT LIKE 'v3.%'
       AND COALESCE((SELECT payload FROM vault_meta WHERE key = 'zk_state'), 'legacy') <> 'legacy'
     BEGIN SELECT RAISE(ABORT, 'zk_legacy_write_blocked'); END`,
    `CREATE TRIGGER IF NOT EXISTS trg_zk_guard_legacy_tag_insert
     BEFORE INSERT ON vault_meta
     WHEN NEW.key = 'custom_tags' AND NEW.payload NOT LIKE 'v3.%'
       AND COALESCE((SELECT payload FROM vault_meta WHERE key = 'zk_state'), 'legacy') <> 'legacy'
     BEGIN SELECT RAISE(ABORT, 'zk_legacy_write_blocked'); END`,
    `CREATE TRIGGER IF NOT EXISTS trg_zk_guard_legacy_tag_update
     BEFORE UPDATE OF payload ON vault_meta
     WHEN NEW.key = 'custom_tags' AND NEW.payload NOT LIKE 'v3.%'
       AND COALESCE((SELECT payload FROM vault_meta WHERE key = 'zk_state'), 'legacy') <> 'legacy'
     BEGIN SELECT RAISE(ABORT, 'zk_legacy_write_blocked'); END`,
  ];
  for (const sql of zkGuardSqls) await db.prepare(sql).run();

  // 9. 旧明文表迁移 / 清理（幂等）
  if (env && env.ENCRYPTION_KEY) {
    await migrateLegacyPlaintextTables(db, env);
    await cleanupReservedInternalTags(db, env).catch(() => {});
  }
}

/**
 * 一次性迁移：把旧版明文表里的内容搬进加密表 / 清掉，并把账号的明文时间戳挪进密文。
 * 幂等：没有旧数据时不会产生任何写入。
 */
async function migrateLegacyPlaintextTables(db, env) {
  // 每个库只需要迁移一次：完成后写一个无关紧要的标记行，后面的 isolate 直接跳过
  const done = await db.prepare("SELECT key FROM vault_meta WHERE key = 'storage_v2_migrated'").first();
  if (done) return;
  // 已进入 v3 的库不再执行旧列清零/重写，避免尝试解密 v3 或在迁移中写入 v2。
  const zkStateRow = await getVaultMeta(db, 'zk_state');
  if (zkStateRow && zkStateRow.payload !== 'legacy') return;

  // a) 旧会话表：把未过期的会话加密搬进 admin_sessions_v2，然后删掉旧表
  const legacyTable = await db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'admin_sessions'")
    .first();
  if (legacyTable) {
    const res = await db
      .prepare('SELECT sid, csrf_token, created_at, last_active_at, expires_at, revoked, ua_hash FROM admin_sessions')
      .all();
    const rows = res?.results || [];
    const now = Date.now();
    const stmts = [];
    for (const r of rows) {
      if (r.revoked === 1 || !r.expires_at || r.expires_at <= now) continue;
      try {
        const id = await keyedIndexId(env, 'session', String(r.sid));
        const payload = await encryptRecordV2(
          id,
          {
            csrf_token: r.csrf_token,
            created_at: r.created_at,
            last_active_at: r.last_active_at,
            expires_at: r.expires_at,
            revoked: 0,
          },
          env.ENCRYPTION_KEY
        );
        stmts.push(
          db.prepare('INSERT INTO admin_sessions_v2 (id, payload) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET payload = excluded.payload').bind(id, payload)
        );
      } catch {
        // 跳过坏行
      }
    }
    for (let i = 0; i < stmts.length; i += CLEANUP_BATCH_SIZE) {
      await db.batch(stmts.slice(i, i + CLEANUP_BATCH_SIZE));
    }
    await db.prepare('DROP TABLE IF EXISTS admin_sessions').run();
  }

  // b) 旧限流表只是临时计数，直接删除（限流状态会重置，不影响账号数据）
  await db.prepare('DROP TABLE IF EXISTS login_rate_limits').run();

  // c) vault_meta 的 updated_at 不再保留明文时间
  await db.prepare('UPDATE vault_meta SET updated_at = 0 WHERE updated_at != 0').run();

  // d) 账号的 created_at / updated_at：写进密文 payload，并把明文列清零
  const pending = await db
    .prepare('SELECT id, payload, created_at, updated_at FROM muse_accounts WHERE created_at != 0 OR updated_at != 0')
    .all();
  const rows = pending?.results || [];
  let stmts = [];
  const flush = async () => {
    if (stmts.length > 0) {
      await db.batch(stmts);
      stmts = [];
    }
  };
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const data = dec.data || {};
      const createdAt = typeof data.created_at === 'number' ? data.created_at : row.created_at || Date.now();
      const updatedAt = typeof data.updated_at === 'number' ? data.updated_at : row.updated_at || createdAt;
      const payload = await encryptRecordV2(
        row.id,
        { ...data, created_at: createdAt, updated_at: updatedAt },
        env.ENCRYPTION_KEY
      );
      stmts.push(
        db.prepare('UPDATE muse_accounts SET payload = ?, created_at = 0, updated_at = 0 WHERE id = ?').bind(payload, row.id)
      );
      if (stmts.length >= 100) await flush();
    } catch {
      // 解不开的记录保持原样，不覆盖
    }
  }
  await flush();

  await db
    .prepare("INSERT INTO vault_meta (key, payload, updated_at) VALUES ('storage_v2_migrated', '1', 0) ON CONFLICT(key) DO NOTHING")
    .run();
}

/**
 * 一次性清理历史误写入的内部保留标签（尤其 __OVERVIEW__）：
 * 从账号密文与自定义标签列表中移除，避免网页端点击该标签被当作保留 scope 跳回总览。
 * 使用 vault_meta 标记保证只执行一次；读取时 normalizeTags 也同步过滤，双层兜底。
 */
async function cleanupReservedInternalTags(db, env) {
  // v3 迁移中/启用后旧清理器不得再以服务端密钥重写 v2 账号或标签；新客户端自己维护标签。
  const zkMaintenanceState = await getVaultMeta(db, 'zk_state');
  if (zkMaintenanceState && zkMaintenanceState.payload !== 'legacy') return;
  const done = await db
    .prepare("SELECT key FROM vault_meta WHERE key = 'internal_tag_cleanup_v1'")
    .first();
  if (done) return;

  const res = await db
    .prepare('SELECT id, payload, created_at, updated_at, version FROM muse_accounts')
    .all();
  const stmts = [];
  for (const row of res?.results || []) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const data = dec.data || {};
      const originalTags = Array.isArray(data.tags) ? data.tags : [];
      const hadReserved = originalTags.some(
        (t) => typeof t === 'string' && INTERNAL_TAG_SENTINELS.has(t.trim().toLowerCase())
      );
      if (!hadReserved) continue;
      const next = {
        ...data,
        tags: normalizeTags(originalTags),
        created_at: typeof data.created_at === 'number' ? data.created_at : row.created_at,
        updated_at: typeof data.updated_at === 'number' ? data.updated_at : row.updated_at,
      };
      const payload = await encryptRecordV2(row.id, next, env.ENCRYPTION_KEY);
      stmts.push(
        updateRawAccountStmt(db, {
          id: row.id,
          payload,
          expectedVersion: Number(row.version) || 1,
        })
      );
    } catch {
      // 解不开的记录原样保留，交由正常列表的 broken 处理
    }
  }
  for (let i = 0; i < stmts.length; i += CLEANUP_BATCH_SIZE) {
    await db.batch(stmts.slice(i, i + CLEANUP_BATCH_SIZE));
  }

  const tagsRow = await getVaultMeta(db, TAGS_META_KEY);
  if (tagsRow) {
    try {
      const dec = await decryptRecord(
        TAGS_META_AAD_ID,
        tagsRow.payload,
        env.ENCRYPTION_KEY,
        env.ENCRYPTION_KEY_OLD
      );
      const original = Array.isArray(dec.data?.tags) ? dec.data.tags : [];
      const hadReserved = original.some(
        (t) => typeof t === 'string' && INTERNAL_TAG_SENTINELS.has(t.trim().toLowerCase())
      );
      if (hadReserved) await saveCustomTags(env, normalizeTags(original));
    } catch {
      // 标签元数据损坏时保持原样
    }
  }

  await db
    .prepare("INSERT INTO vault_meta (key, payload, updated_at) VALUES ('internal_tag_cleanup_v1', '1', 0) ON CONFLICT(key) DO NOTHING")
    .run();
}

async function listRawAccounts(db) {
  const res = await db
    .prepare('SELECT id, payload, created_at, updated_at, version FROM muse_accounts ORDER BY updated_at DESC')
    .all();
  return res?.results || [];
}

// 按 ID 集合读取（每批最多 50 个绑定参数，避开 D1 单条语句最多 100 个参数的限制）
async function listRawAccountsByIds(db, ids) {
  const out = [];
  const CHUNK = 50;
  for (let i = 0; i < ids.length; i += CHUNK) {
    const chunk = ids.slice(i, i + CHUNK);
    const placeholders = chunk.map(() => '?').join(',');
    const res = await db
      .prepare(`SELECT id, payload, created_at, updated_at, version FROM muse_accounts WHERE id IN (${placeholders})`)
      .bind(...chunk)
      .all();
    for (const row of res?.results || []) out.push(row);
  }
  return out;
}

async function getRawAccountById(db, id) {
  return db
    .prepare('SELECT id, payload, created_at, updated_at, version FROM muse_accounts WHERE id = ?')
    .bind(id)
    .first();
}

async function insertRawAccount(db, { id, payload }) {
  const res = await db
    .prepare(
      'INSERT INTO muse_accounts (id, payload, created_at, updated_at, version) VALUES (?, ?, 0, 0, 1)'
    )
    .bind(id, payload)
    .run();
  if (!res || res.success === false || (res.meta?.changes ?? 0) !== 1) {
    throw new Error('数据库写入失败');
  }
  return res;
}

async function updateRawAccountWithVersion(db, { id, payload, expectedVersion }) {
  const res = await db
    .prepare(
      'UPDATE muse_accounts SET payload = ?, created_at = 0, updated_at = 0, version = version + 1 WHERE id = ? AND version = ?'
    )
    .bind(payload, id, expectedVersion)
    .run();
  if (!res || res.success === false) {
    throw new Error('数据库更新失败');
  }
  return res.meta?.changes ?? 0;
}

async function deleteRawAccountById(db, id) {
  const res = await db
    // 旧 v2 删除只可命中仍为 legacy 密文的行；即使慢请求在迁移完成后才执行，也不能删掉已转换的 v3 行。
    .prepare("DELETE FROM muse_accounts WHERE id = ? AND payload NOT LIKE 'v3.%'")
    .bind(id)
    .run();
  if (!res || res.success === false) {
    throw new Error('数据库删除失败');
  }
  return res.meta?.changes ?? 0;
}

// 供 env.DB.batch() 使用的语句构造器：批量写入只占「一次查询」额度（D1 免费版单次请求查询数有限）
function insertRawAccountStmt(db, { id, payload }) {
  return db
    .prepare('INSERT INTO muse_accounts (id, payload, created_at, updated_at, version) VALUES (?, ?, 0, 0, 1)')
    .bind(id, payload);
}

function updateRawAccountStmt(db, { id, payload, expectedVersion }) {
  return db
    .prepare('UPDATE muse_accounts SET payload = ?, created_at = 0, updated_at = 0, version = version + 1 WHERE id = ? AND version = ?')
    .bind(payload, id, expectedVersion);
}

function isZkLegacyWriteBlockedError(err) {
  const parts = [err?.message, err?.cause?.message, err?.stack, String(err || '')];
  return parts.some((part) => typeof part === 'string' && part.includes('zk_legacy_write_blocked'));
}

/**
 * 仅当同批前序 detach 已经生效（源记录达到 detachedVersion 且 payload 精确等于剥离结果）时才插入。
 * 它把「更新旧记录」和「插入新记录」变成有因果条件的同一原子组，冲突时不会只执行 attach 造成重复。
 */
function insertRawAccountAfterDetachStmt(db, { id, payload, sourceId, sourcePayload, detachedVersion }) {
  return db
    .prepare(
      `INSERT INTO muse_accounts (id, payload, created_at, updated_at, version)
       SELECT ?, ?, 0, 0, 1
       WHERE EXISTS (SELECT 1 FROM muse_accounts WHERE id = ? AND payload = ? AND version = ?)`
    )
    .bind(id, payload, sourceId, sourcePayload, detachedVersion);
}

/**
 * M-5：按逻辑原子组（unit）分批写入并逐条校验 D1 返回的 meta.changes。
 * - 入参每个元素可以是单条 op，也可以是 op 数组；数组是一个 unit，永不跨 db.batch 边界。
 * - 每条 op = { stmt, expectChanges=1, verify?, meta? }；只有 changes 等于预期才算 applied。
 * - 单个 unit 超过 100 条直接拒绝；其余 unit 按顺序累积到最多 100 条后提交。
 * - changes 为 0（版本冲突 / 条件不满足）或异常值进入 conflicts，调用方必须如实报告，不能计入成功数。
 * - 某一批 db.batch 抛错 / 返回结果数量不符时立即停止；之前已确认的批次保留在 applied。
 * - options.stopOnConflict=true 时任一 unit 有冲突就停止后续 unit，并在 failed 中保留该 unit 的错误明细。
 * - 兼容极简本地 D1 mock（结果没有数值 meta.changes）时，可用 op.verify() 回读确认；真实 D1 永远走 changes 校验。
 */
async function runCheckedWriteBatch(db, opsOrUnits, options = {}) {
  const stopOnConflict = options?.stopOnConflict === true;
  const units = (opsOrUnits || []).map((entry) => (Array.isArray(entry) ? entry : [entry]));
  const applied = [];
  const conflicts = [];
  let unitIndex = 0;
  let opIndex = 0;
  while (unitIndex < units.length) {
    const batchUnits = [];
    const batchStartUnit = unitIndex;
    let stmtCount = 0;
    while (unitIndex < units.length) {
      const unit = units[unitIndex];
      if (unit.length === 0) {
        unitIndex++;
        continue;
      }
      if (unit.length > CLEANUP_BATCH_SIZE) {
        return {
          applied,
          conflicts,
          failed: {
            message: `逻辑写入组过大（${unit.length} 条，单组最多 ${CLEANUP_BATCH_SIZE} 条），已拒绝执行`,
            code: 'unit_too_large',
            startIndex: opIndex,
            unitIndex,
          },
        };
      }
      if (stmtCount + unit.length > CLEANUP_BATCH_SIZE) break;
      batchUnits.push({ unit, ordinal: unitIndex });
      stmtCount += unit.length;
      unitIndex++;
      // fail-fast 模式下每个逻辑组单独提交：同一批里若已执行后续 unit，就无法在冲突后真正停止它们。
      if (stopOnConflict) break;
    }
    if (batchUnits.length === 0) continue;
    const flat = [];
    for (const item of batchUnits) {
      for (const op of item.unit) flat.push({ op, unitOrdinal: item.ordinal });
    }
    let results;
    try {
      results = await db.batch(flat.map((item) => item.op.stmt));
    } catch (err) {
      // 旧写请求在存储层被 v3 状态门禁（trigger）拒绝时，交给顶层统一映射为 426 客户端升级提示。
      if (isZkLegacyWriteBlockedError(err)) throw err;
      return {
        applied,
        conflicts,
        failed: {
          message: err instanceof Error ? err.message : String(err),
          code: 'batch_error',
          startIndex: opIndex,
          unitIndex: batchStartUnit,
        },
      };
    }
    if (!Array.isArray(results) || results.length !== flat.length) {
      return {
        applied,
        conflicts,
        failed: {
          message: '批量写入返回结果数量不匹配',
          code: 'result_count_mismatch',
          startIndex: opIndex,
          unitIndex: batchStartUnit,
        },
      };
    }
    for (let j = 0; j < flat.length; j++) {
      const op = flat[j].op;
      const result = results[j];
      const meta = op.meta || {};
      let outcome = 'applied';
      if (!result || result.success === false) {
        outcome = 'write_failed';
      } else {
        const rawChanges = result.meta ? result.meta.changes : undefined;
        if (typeof rawChanges !== 'number' || !Number.isFinite(rawChanges)) {
          let verified = false;
          if (typeof op.verify === 'function') {
            try {
              verified = Boolean(await op.verify());
            } catch {
              verified = false;
            }
          }
          outcome = verified ? 'applied' : 'unverified';
        } else if (rawChanges === (op.expectChanges ?? 1)) {
          outcome = 'applied';
        } else if (rawChanges === 0) {
          outcome = 'conflict';
        } else {
          outcome = 'unexpected_changes';
          conflicts.push({ ...meta, reason: outcome, changes: rawChanges });
          continue;
        }
      }
      if (outcome === 'applied') applied.push(meta);
      else conflicts.push({ ...meta, reason: outcome });
    }
    opIndex += flat.length;
    if (stopOnConflict && conflicts.length > 0) {
      return {
        applied,
        conflicts,
        failed: {
          message: '逻辑写入组因并发冲突未完整生效，已停止后续写入',
          code: 'unit_conflict',
          conflict: true,
          details: conflicts.map((c) => ({ id: c.id || '', action: c.action || c.kind || 'write', reason: c.reason })),
        },
      };
    }
  }
  return { applied, conflicts, failed: null };
}

async function accountPayloadMatches(db, id, expectedPayload) {
  const row = await db.prepare('SELECT payload FROM muse_accounts WHERE id = ?').bind(id).first();
  return Boolean(row && row.payload === expectedPayload);
}

async function getVaultMeta(db, key) {
  return db
    .prepare('SELECT key, payload, updated_at FROM vault_meta WHERE key = ?')
    .bind(key)
    .first();
}

async function setVaultMeta(db, key, payload) {
  const res = await db
    .prepare(
      `INSERT INTO vault_meta (key, payload, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at`
    )
    .bind(key, payload, 0)
    .run();
  if (!res || res.success === false || (res.meta?.changes ?? 0) !== 1) {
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

// 登录限流参数（加密后持久化于 D1）
const RATE_WINDOW_MS = 15 * 60 * 1000; // 15 分钟窗口
const IP_FAIL_THRESHOLD = 5; // 每个窗口内单个 IP 的尝试次数上限，超过即锁定
const GLOBAL_SOFT_THRESHOLD = 12; // 窗口内全站累计失败超过它后，只给「失败响应」加延迟，不再锁死管理员
const GLOBAL_MAX_DELAY_MS = 2000;
const BASE_LOCKOUT_SECONDS = 60;
const MAX_LOCKOUT_SECONDS = 3600; // 最长锁定 1 小时
const FAIL_CLOSED_RETRY_AFTER_SECONDS = 3; // CAS 冲突耗尽 / 限流状态不可写时的保底等待时长（fail-closed）
const REAUTH_FAIL_THRESHOLD = 5; // 二次验密独立命名空间：每个窗口内同一「会话/设备 + IP」的尝试次数上限
const CLEANUP_BATCH_SIZE = 100; // 所有清理/批量写入按 ≤100 条分片，避免单条 D1 语句参数/子请求过大

/* ==================== 配置与密码强度校验 ==================== */

function validateAdminPasswordStrength(password) {
  const missing = [];
  const recommendedMinLength = 12;
  if (typeof password !== 'string' || password.length === 0) {
    return { valid: false, missing: ['未设置环境变量 ADMIN_PASSWORD'], recommendedMinLength };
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
  return { valid: missing.length === 0, missing, recommendedMinLength };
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
    // 安全提示：绝不回显实际字节数/字符数（未认证访问者可见 503 响应），只给出最低要求。
    details.push(
      `ENCRYPTION_KEY 长度不足，必须至少为 ${MIN_ENCRYPTION_KEY_BYTES} 字节（UTF-8）的高强度随机密钥。`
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

const LOCAL_DEV_LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function isLoopbackRequestHost(request) {
  try {
    return LOCAL_DEV_LOOPBACK_HOSTNAMES.has(new URL(request.url).hostname.toLowerCase());
  } catch {
    return false;
  }
}

/**
 * 非安全本地开发模式必须同时满足：显式开关 + 请求 URL 的主机名是回环地址。
 * 仅设置环境变量而暴露在非回环主机（生产误配 / 通过反代或隧道转发）时一律不降级 HTTPS 与 Cookie。
 */
function isInsecureLocalDevAllowed(env, request) {
  if (String(env?.ALLOW_INSECURE_LOCAL_DEV || '').toLowerCase() !== 'true') return false;
  return Boolean(request) && isLoopbackRequestHost(request);
}

function enforceHttps(request, env) {
  if (isInsecureLocalDevAllowed(env, request)) {
    return null;
  }
  // 只以 Worker 实际接收到的 URL 协议为准；不再信任客户端可伪造的 X-Forwarded-Proto。
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return jsonResponse({ error: '请求地址无效' }, 400);
  }
  if (url.protocol !== 'https:') {
    return jsonResponse({ error: '生产环境强制使用 HTTPS 访问' }, 403);
  }
  return null;
}

/* ==================== 安全响应头 & CSP ==================== */

function generateCspNonce() {
  return randomTokenBase64Url(16);
}

// HSTS 由入口按本次请求的真实协议统一附加（见 applyTransportSecurityHeaders），
// 因此这里的默认值是不输出 HSTS，避免本地 HTTP 开发响应误带 HSTS。
function buildSecurityHeaders({ isHtml = false, cspNonce = null, isHttps = false } = {}) {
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

  // B2：流式读取并累加原始字节，超限立即 cancel；绝不先把无 Content-Length 的超大请求体全量缓冲。
  if (!request.body) return { error: '请求体不能为空', status: 400 };
  const reader = request.body.getReader();
  const chunks = [];
  let actualBytes = 0;
  let tooLarge = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      actualBytes += value.byteLength;
      if (actualBytes > maxBytes) {
        tooLarge = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
    }
  } catch {
    return { error: '读取请求体失败', status: 400 };
  } finally {
    try { reader.releaseLock(); } catch { /* ignore */ }
  }
  if (tooLarge) {
    return { error: `请求体过大，最大允许 ${Math.floor(maxBytes / 1024)} KB`, status: 413 };
  }
  const merged = new Uint8Array(actualBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let rawText;
  try {
    rawText = new TextDecoder('utf-8', { fatal: true }).decode(merged);
  } catch {
    return { error: '请求体不是有效的 UTF-8 文本', status: 400 };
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

/* ==================== D1 持久化登录限流（加密存储：单 IP 锁定 + 全站失败降速） ==================== */

/**
 * 客户端 IP（用于限流分桶）：
 * - Cloudflare 生产环境只信任由边缘写入的 CF-Connecting-IP，绝不读取客户端可控的 X-Forwarded-For。
 * - 仅当显式开启 ALLOW_INSECURE_LOCAL_DEV 且请求主机为回环地址时，才允许本地 Node 运行器回退到
 *   X-Forwarded-For 首项（便于本地测试多 IP），否则退回 127.0.0.1。
 * - 其余情况（无 CF 头的直接访问）统一归入 'unknown' 桶，由限流整体兜底。
 */
function getClientIp(request, env = null) {
  const cfConnectingIp = (request.headers.get('CF-Connecting-IP') || '').trim();
  if (cfConnectingIp) return cfConnectingIp.slice(0, 128);
  if (env && isInsecureLocalDevAllowed(env, request)) {
    const forwarded = (request.headers.get('X-Forwarded-For') || '').split(',')[0].trim();
    if (forwarded && forwarded.length <= 64) return forwarded;
    return '127.0.0.1';
  }
  return 'unknown';
}

function getClientIpScopeKey(request, env = null) {
  return `ip:${getClientIp(request, env)}`;
}

function maskClientIp(ip) {
  const value = String(ip || '').trim();
  if (!value || value === 'unknown') return '未知';
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) {
    const parts = value.split('.');
    return `${parts[0]}.${parts[1]}.${parts[2]}.x`;
  }
  if (value.includes(':')) {
    const parts = value.split(':').filter(Boolean);
    return parts.slice(0, 4).join(':') + '::';
  }
  return '未知';
}

/**
 * 仅用于登录页/设备列表的环境摘要，不保存完整 UA 到任何可展示字段。
 */
function describeBrowser(userAgent) {
  const ua = String(userAgent || '');
  let browser = '未知浏览器';
  let m = /Edg\/([\d.]+)/i.exec(ua);
  if (m) {
    browser = `Microsoft Edge ${m[1].split('.')[0]}`;
  } else if ((m = /OPR\/([\d.]+)/i.exec(ua))) {
    browser = `Opera ${m[1].split('.')[0]}`;
  } else if ((m = /Firefox\/([\d.]+)/i.exec(ua))) {
    browser = `Firefox ${m[1].split('.')[0]}`;
  } else if ((m = /Chrome\/([\d.]+)/i.exec(ua))) {
    browser = `Chrome ${m[1].split('.')[0]}`;
  } else if ((m = /Version\/([\d.]+).*Safari/i.exec(ua))) {
    browser = `Safari ${m[1].split('.')[0]}`;
  } else if (/Safari/i.test(ua)) {
    browser = 'Safari';
  }

  let os = '未知系统';
  if (/Windows/i.test(ua)) os = 'Windows';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/Linux/i.test(ua)) os = 'Linux';
  return { browser, os };
}

const LOGIN_LIMIT_GLOBAL_SCOPE = 'global:admin';

async function readLimitState(env, id) {
  const row = await env.DB.prepare('SELECT payload FROM login_limits_v2 WHERE id = ?').bind(id).first();
  if (!row) return { payload: null, state: null };
  try {
    const dec = await decryptRecord(id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
    return { payload: row.payload, state: dec.data || null };
  } catch {
    return { payload: row.payload, state: null };
  }
}

/**
 * 比较并交换（CAS）更新限流状态：只有 payload 还是刚读到的那份才写入，写不进去就重读重算。
 * 这样并发登录失败不会像「读-改-写」那样丢计数；代价只是冲突时重试。
 */
async function mutateLimitState(env, id, mutator) {
  for (let i = 0; i < 6; i++) {
    const cur = await readLimitState(env, id);
    const next = mutator(cur.state);
    if (!next) return { ok: true, state: cur.state };
    const payload = await encryptRecordV2(id, next, env.ENCRYPTION_KEY);
    // M-3：exp 同时写入加密状态（客户端不可见）和明文索引列，清理时只读取候选行再解密。
    const exp = Number.isFinite(Number(next.exp)) ? Math.max(0, Math.floor(Number(next.exp))) : 0;
    let changed = 0;
    if (cur.payload === null) {
      const res = await env.DB.prepare(
        'INSERT INTO login_limits_v2 (id, payload, exp) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING'
      )
        .bind(id, payload, exp)
        .run();
      changed = res?.meta?.changes ?? 0;
    } else {
      const res = await env.DB.prepare('UPDATE login_limits_v2 SET payload = ?, exp = ? WHERE id = ? AND payload = ?')
        .bind(payload, exp, id, cur.payload)
        .run();
      changed = res?.meta?.changes ?? 0;
    }
    if (changed > 0) return { ok: true, state: next };
  }
  return { ok: false, state: null };
}

function lockSecondsForLevel(level) {
  return Math.min(BASE_LOCKOUT_SECONDS * Math.pow(2, Math.min(Math.max(level - 1, 0), 6)), MAX_LOCKOUT_SECONDS);
}

/**
 * 登录前置闸门：原子地「预占」一次尝试名额。
 * - 锁定期内直接拒绝（不消耗名额、也不校验密码）
 * - 并发请求同时涌进来时，多出来的会被名额上限挡住并立即上锁，不会因为并发而绕过次数限制
 * - 锁定到期后重新给一轮名额，并保留 lockLevel，下一次锁得更久（指数退避）
 */
async function reserveLoginAttempt(env, request, nowMs = Date.now()) {
  const ipKey = getClientIpScopeKey(request, env);
  const id = await keyedIndexId(env, 'limit', ipKey);
  const result = { blocked: false, retryAfterSeconds: 0 };

  const mutation = await mutateLimitState(env, id, (cur) => {
    let n = 0;
    let w = nowMs;
    let l = 0;
    let lv = 0;
    if (cur) {
      n = Number(cur.n) || 0;
      w = Number(cur.w) || nowMs;
      l = Number(cur.l) || 0;
      lv = Number(cur.lv) || 0;
      // 先判断活跃锁定期，防止跨过计数窗口边界时提前清空尚未结束的退避锁定
      if (l > nowMs) {
        result.blocked = true;
        result.retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
        return null; // 锁定期内：只读不写
      }
      if (l > 0) {
        // 锁定刚到期：若距锁结束已静默满一整个窗口则重置退避等级，否则保留 lv 开启下一轮
        if (nowMs - l >= RATE_WINDOW_MS) {
          n = 0; w = nowMs; l = 0; lv = 0;
        } else {
          n = 0; w = nowMs; l = 0;
        }
      } else if (nowMs - w >= RATE_WINDOW_MS) {
        n = 0; w = nowMs; l = 0; lv = 0;
      }
    }
    n += 1;
    if (n > IP_FAIL_THRESHOLD) {
      lv += 1;
      const lockSec = lockSecondsForLevel(lv);
      l = nowMs + lockSec * 1000;
      result.blocked = true;
      result.retryAfterSeconds = lockSec;
    }
    const exp = l > 0 ? Math.max(w + RATE_WINDOW_MS, l + RATE_WINDOW_MS) : w + RATE_WINDOW_MS;
    return { n, w, l, lv, exp };
  });
  // H-1：CAS 重试耗尽（mutation.ok === false）时绝不能放行——按 fail-closed 直接拒绝并给出保底等待时长。
  if (!mutation.ok) {
    result.blocked = true;
    result.retryAfterSeconds = Math.max(result.retryAfterSeconds, FAIL_CLOSED_RETRY_AFTER_SECONDS);
  }

  return result;
}

/**
 * 密码校验失败后调用：达到阈值时上锁（指数退避），并给全站失败计数加一，返回需要给这次失败响应加的延迟。
 */
async function recordLoginFailure(env, request, nowMs = Date.now()) {
  const ipKey = getClientIpScopeKey(request, env);
  const id = await keyedIndexId(env, 'limit', ipKey);
  let retryAfterSeconds = 0;

  const mutation = await mutateLimitState(env, id, (cur) => {
    const st = cur ? { ...cur } : { n: 1, w: nowMs, l: 0, lv: 0 };
    const n = Number(st.n) || 1;
    const l = Number(st.l) || 0;
    if (l > nowMs) {
      retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
      return null;
    }
    if (n >= IP_FAIL_THRESHOLD) {
      const lv = (Number(st.lv) || 0) + 1;
      const lockSec = lockSecondsForLevel(lv);
      const lockUntil = nowMs + lockSec * 1000;
      const w = Number(st.w) || nowMs;
      retryAfterSeconds = lockSec;
      // 保留退避等级至锁定结束后满一个静默窗口，避免定期清理提前删除并重置 lv
      return { ...st, lv, l: lockUntil, exp: Math.max(w + RATE_WINDOW_MS, lockUntil + RATE_WINDOW_MS) };
    }
    return null; // 还没到阈值：名额已在进入登录时原子预占过，这里不用再写
  });
  // 失败计数写入未能确认（并发冲突耗尽）时同样按 fail-closed 返回保底等待时长，避免静默丢失退避状态。
  if (!mutation.ok) {
    retryAfterSeconds = Math.max(retryAfterSeconds, FAIL_CLOSED_RETRY_AFTER_SECONDS);
  }

  const delayMs = await bumpGlobalFailure(env, nowMs);
  return { retryAfterSeconds, delayMs };
}

// 全站失败计数：只用来给「失败响应」加延迟（拖慢分布式撞库），不再用它把管理员整体锁在门外
async function bumpGlobalFailure(env, nowMs) {
  const id = await keyedIndexId(env, 'limit', LOGIN_LIMIT_GLOBAL_SCOPE);
  let count = 0;
  const r = await mutateLimitState(env, id, (cur) => {
    let n = 0;
    let w = nowMs;
    if (cur) {
      n = Number(cur.n) || 0;
      w = Number(cur.w) || nowMs;
      if (nowMs - w >= RATE_WINDOW_MS) { n = 0; w = nowMs; }
    }
    n += 1;
    count = n;
    return { n, w, l: 0, lv: 0, exp: w + RATE_WINDOW_MS };
  });
  if (!r.ok || count <= GLOBAL_SOFT_THRESHOLD) return 0;
  return Math.min(GLOBAL_MAX_DELAY_MS, 150 * (count - GLOBAL_SOFT_THRESHOLD));
}

async function clearIpLoginFailures(env, request) {
  const ipKey = getClientIpScopeKey(request, env);
  const id = await keyedIndexId(env, 'limit', ipKey);
  await env.DB.prepare('DELETE FROM login_limits_v2 WHERE id = ?').bind(id).run().catch(() => {});
}

/* ==================== H-2：管理员密码二次验密独立限流 ==================== */

/**
 * 二次验密限流命名空间：principal（网页会话 sid 或移动设备 storeId）+ 客户端 IP。
 * 与主登录的 `ip:<ip>` / `global:admin` 完全隔离：这里成功/失败都不会重置或清除主登录计数。
 */
function getReauthScopeKey(request, env, session, mobileAuth) {
  const principal = getReauthPrincipal(mobileAuth, session);
  if (!principal) return '';
  return `reauth:${principal}|ip:${getClientIp(request, env)}`;
}

function getReauthPrincipal(mobileAuth, session) {
  if (mobileAuth?.storeId) return `mdev:${mobileAuth.storeId}`;
  if (session?.sid) return `session:${session.sid}`;
  return '';
}

function getReauthPrincipalKey(mobileAuth, session) {
  const principal = getReauthPrincipal(mobileAuth, session);
  return principal ? `reauth-principal:${principal}` : '';
}

function getReauthIpKey(request, env) {
  return `reauth-ip:${getClientIp(request, env)}`;
}

// 仅按会话/设备计数的宽松兜底：同一 principal 从多个 IP 轮换时也不能无限猜密码。
const REAUTH_PRINCIPAL_FAIL_THRESHOLD = 30;
// 仅按客户端 IP 计数的跨会话/跨设备兜底：防止单 IP 通过新铸造设备或会话放大二次验密尝试次数。
const REAUTH_IP_FAIL_THRESHOLD = 15;

async function reserveReauthAttempt(env, scopeKey, nowMs = Date.now(), threshold = REAUTH_FAIL_THRESHOLD) {
  const id = await keyedIndexId(env, 'limit', scopeKey);
  const result = { blocked: false, retryAfterSeconds: 0 };
  const mutation = await mutateLimitState(env, id, (cur) => {
    let n = 0;
    let w = nowMs;
    let l = 0;
    let lv = 0;
    if (cur) {
      n = Number(cur.n) || 0;
      w = Number(cur.w) || nowMs;
      l = Number(cur.l) || 0;
      lv = Number(cur.lv) || 0;
      if (l > nowMs) {
        result.blocked = true;
        result.retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
        return null;
      }
      if (l > 0) {
        if (nowMs - l >= RATE_WINDOW_MS) {
          n = 0; w = nowMs; l = 0; lv = 0;
        } else {
          n = 0; w = nowMs; l = 0;
        }
      } else if (nowMs - w >= RATE_WINDOW_MS) {
        n = 0; w = nowMs; l = 0; lv = 0;
      }
    }
    n += 1;
    if (n > threshold) {
      lv += 1;
      const lockSec = lockSecondsForLevel(lv);
      l = nowMs + lockSec * 1000;
      result.blocked = true;
      result.retryAfterSeconds = lockSec;
    }
    const exp = l > 0 ? Math.max(w + RATE_WINDOW_MS, l + RATE_WINDOW_MS) : w + RATE_WINDOW_MS;
    return { n, w, l, lv, exp };
  });
  if (!mutation.ok) {
    result.blocked = true;
    result.retryAfterSeconds = Math.max(result.retryAfterSeconds, FAIL_CLOSED_RETRY_AFTER_SECONDS);
  }
  return result;
}

async function recordReauthFailure(env, scopeKey, nowMs = Date.now(), threshold = REAUTH_FAIL_THRESHOLD) {
  const id = await keyedIndexId(env, 'limit', scopeKey);
  let retryAfterSeconds = 0;
  const mutation = await mutateLimitState(env, id, (cur) => {
    const st = cur ? { ...cur } : { n: 1, w: nowMs, l: 0, lv: 0 };
    const n = Number(st.n) || 1;
    const l = Number(st.l) || 0;
    if (l > nowMs) {
      retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
      return null;
    }
    if (n >= threshold) {
      const lv = (Number(st.lv) || 0) + 1;
      const lockSec = lockSecondsForLevel(lv);
      const lockUntil = nowMs + lockSec * 1000;
      const w = Number(st.w) || nowMs;
      retryAfterSeconds = lockSec;
      return { ...st, lv, l: lockUntil, exp: Math.max(w + RATE_WINDOW_MS, lockUntil + RATE_WINDOW_MS) };
    }
    return null;
  });
  if (!mutation.ok) {
    retryAfterSeconds = Math.max(retryAfterSeconds, FAIL_CLOSED_RETRY_AFTER_SECONDS);
  }
  return { retryAfterSeconds };
}

async function clearReauthFailures(env, scopeKey) {
  const id = await keyedIndexId(env, 'limit', scopeKey);
  await env.DB.prepare('DELETE FROM login_limits_v2 WHERE id = ?').bind(id).run().catch(() => {});
}

/**
 * 统一的「先预占、再验密、失败退避、成功清零」二次验密闸门。
 * 返回 { ok: true } 或 { ok: false, reason: 'rate_limited', retryAfterSeconds } / { ok: false, reason: 'wrong_password' }。
 */
async function verifyAdminPasswordForReauth(request, env, session, mobileAuth, inputPassword, nowMs = Date.now()) {
  // 空密码/非字符串直接拒绝，不进入任何限流计数，避免无成本刷掉合法用户额度。
  if (typeof inputPassword !== 'string' || inputPassword.length === 0) {
    return { ok: false, reason: 'password_required' };
  }
  const scopeKey = getReauthScopeKey(request, env, session, mobileAuth);
  if (!scopeKey) return { ok: false, reason: 'rate_limited', retryAfterSeconds: FAIL_CLOSED_RETRY_AFTER_SECONDS };
  const ipKey = getReauthIpKey(request, env);
  const principalKey = getReauthPrincipalKey(mobileAuth, session);
  // 先校验按 IP 的跨设备/跨会话桶，再校验「主体 + IP」桶，最后校验跨 IP 主体桶：
  // 任一前置 IP 桶锁定即直接拒绝，不再污染后续跨 IP 主体计数，也不为抛弃式设备写入新记录。
  const ipGate = await reserveReauthAttempt(env, ipKey, nowMs, REAUTH_IP_FAIL_THRESHOLD);
  if (ipGate.blocked) {
    return { ok: false, reason: 'rate_limited', retryAfterSeconds: ipGate.retryAfterSeconds || 0 };
  }
  const gate = await reserveReauthAttempt(env, scopeKey, nowMs);
  if (gate.blocked) {
    return { ok: false, reason: 'rate_limited', retryAfterSeconds: gate.retryAfterSeconds || 0 };
  }
  const principalGate = principalKey
    ? await reserveReauthAttempt(env, principalKey, nowMs, REAUTH_PRINCIPAL_FAIL_THRESHOLD)
    : { blocked: false, retryAfterSeconds: 0 };
  if (principalGate.blocked) {
    return { ok: false, reason: 'rate_limited', retryAfterSeconds: principalGate.retryAfterSeconds || 0 };
  }
  const valid = await verifyAdminPassword(inputPassword, env);
  if (!valid) {
    const ipFail = await recordReauthFailure(env, ipKey, nowMs, REAUTH_IP_FAIL_THRESHOLD);
    const fail = await recordReauthFailure(env, scopeKey, nowMs);
    const principalFail = principalKey
      ? await recordReauthFailure(env, principalKey, nowMs, REAUTH_PRINCIPAL_FAIL_THRESHOLD)
      : { retryAfterSeconds: 0 };
    const delayMs = await bumpGlobalFailure(env, nowMs);
    if (delayMs > 0) await sleepMs(delayMs);
    const retryAfterSeconds = Math.max(
      ipFail.retryAfterSeconds || 0,
      fail.retryAfterSeconds || 0,
      principalFail.retryAfterSeconds || 0
    );
    if (retryAfterSeconds > 0) {
      return { ok: false, reason: 'rate_limited', retryAfterSeconds };
    }
    return { ok: false, reason: 'wrong_password' };
  }
  await clearReauthFailures(env, ipKey);
  await clearReauthFailures(env, scopeKey);
  if (principalKey) await clearReauthFailures(env, principalKey);
  return { ok: true };
}

function missingReauthPasswordResponse(verb = '继续操作') {
  return jsonResponse({ error: '请输入管理员密码', code: 'password_required' }, 400);
}

function reauthRateLimitedResponse(retryAfterSeconds) {
  const seconds = Math.max(1, Number(retryAfterSeconds) || FAIL_CLOSED_RETRY_AFTER_SECONDS);
  return jsonResponse(
    {
      error: `尝试次数过多，请 ${seconds} 秒后再试`,
      code: 'too_many_attempts',
      retryAfterSeconds: seconds,
    },
    429,
    { 'Retry-After': String(seconds) }
  );
}

/* ==================== L-1：未认证端点宽松 IP 限流（独立命名空间） ==================== */

const LOOSE_IP_WINDOW_MS = 60 * 1000; // 宽松限流固定 1 分钟窗口
const QR_LOGIN_POLL_IP_LIMIT = 120; // 每 IP 每分钟最多轮询 120 次（正常 2 秒一轮 ≈ 30 次/分钟）
const MOBILE_PAIR_EXCHANGE_IP_LIMIT = 30; // 每 IP 每分钟最多尝试兑换 30 次配对码
const MOBILE_REFRESH_IP_LIMIT = 60; // 每 IP 每分钟最多尝试刷新 60 次

/**
 * 固定窗口 IP 限流：使用加密 login_limits_v2 的原子 CAS 预占，与主登录/二次验密计数完全隔离。
 * 达到上限后不再写入（retryAfterSeconds 指向当前窗口结束时间）；CAS 耗尽时 fail-closed。
 */
async function enforceLooseIpRateLimit(env, request, bucket, limit, windowMs, nowMs = Date.now()) {
  const id = await keyedIndexId(env, 'limit', `loose:${bucket}|ip:${getClientIp(request, env)}`);
  const result = { blocked: false, retryAfterSeconds: 0 };
  const mutation = await mutateLimitState(env, id, (cur) => {
    let n = 0;
    let w = nowMs;
    if (cur) {
      n = Number(cur.n) || 0;
      w = Number(cur.w) || nowMs;
      if (nowMs - w >= windowMs) { n = 0; w = nowMs; }
    }
    if (n >= limit) {
      result.blocked = true;
      result.retryAfterSeconds = Math.max(1, Math.ceil((w + windowMs - nowMs) / 1000));
      return null;
    }
    // 宽松桶按自身窗口（1 分钟）到期，不能套用 15 分钟的 RATE_WINDOW_MS。
    return { n: n + 1, w, l: 0, lv: 0, exp: w + windowMs };
  });
  if (!mutation.ok) {
    result.blocked = true;
    result.retryAfterSeconds = Math.max(result.retryAfterSeconds, FAIL_CLOSED_RETRY_AFTER_SECONDS);
  }
  return result;
}

function looseRateLimitResponse(gate) {
  const seconds = Math.max(1, Number(gate.retryAfterSeconds) || FAIL_CLOSED_RETRY_AFTER_SECONDS);
  return jsonResponse(
    {
      error: `请求过于频繁，请 ${seconds} 秒后再试`,
      code: 'rate_limited',
      retryAfterSeconds: seconds,
    },
    429,
    { 'Retry-After': String(seconds) }
  );
}

/* ==================== M-3：过期限流状态清理 + 粗粒度后台维护 ==================== */

/**
 * 清理过期的限流状态（含 login_limits_v2 的登录 / 二次验密 / 宽松 / 二维码创建等所有命名空间）：
 * - 锁定未到期（l > now）或仍处于 RATE_WINDOW_MS 窗口内的记录保留；
 * - 用「读到的 payload」做条件删除（CAS），避免把清理期间刚被并发刷新的新状态误删；
 * - 单条坏记录只会被当作过期清理，不会中断整轮清理；分片 ≤100 条。
 */
async function purgeExpiredLoginLimits(env, nowMs = Date.now()) {
  // 先由索引列筛出候选，避免每轮清理解密所有尚未到期的限流状态；历史无 exp 的记录仍需回退解析。
  const res = await env.DB.prepare(
    'SELECT id, payload, exp FROM login_limits_v2 WHERE exp = 0 OR exp < ?'
  ).bind(nowMs).all();
  const rows = res?.results || [];
  const dead = [];
  for (const row of rows) {
    let expired = false;
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      const w = Number(rec.w) || 0;
      const l = Number(rec.l) || 0;
      const storedExp = Number(row.exp) || Number(rec.exp) || 0;
      const expiry = storedExp > 0
        ? storedExp
        : Math.max(w > 0 ? w + RATE_WINDOW_MS : 0, l > 0 ? l : 0);
      expired = !Number.isFinite(expiry) || expiry <= nowMs;
    } catch {
      expired = true;
    }
    if (expired) dead.push({ id: row.id, payload: row.payload });
  }
  for (let i = 0; i < dead.length; i += CLEANUP_BATCH_SIZE) {
    await env.DB.batch(
      dead
        .slice(i, i + CLEANUP_BATCH_SIZE)
        .map((item) => env.DB.prepare('DELETE FROM login_limits_v2 WHERE id = ? AND payload = ?').bind(item.id, item.payload))
    );
  }
}

const COARSE_MAINTENANCE_INTERVAL_MS = 5 * 60 * 1000; // 每个 isolate 最多 5 分钟触发一次粗粒度清理
let lastCoarseMaintenanceAt = 0;

async function runCoarseMaintenance(env, nowMs = Date.now()) {
  await purgeExpiredLoginLimits(env, nowMs).catch(() => {});
  await purgeExpiredSessions(env, nowMs).catch(() => {});
  await purgeExpiredMobileDevices(env, nowMs).catch(() => {});
  await purgeExpiredMobilePairCodes(env, nowMs).catch(() => {});
  await purgeExpiredQrLoginRecords(env, nowMs).catch(() => {});
}

function scheduleCoarseMaintenance(env, ctx, nowMs = Date.now()) {
  if (!ctx || typeof ctx.waitUntil !== 'function') return;
  if (nowMs - lastCoarseMaintenanceAt < COARSE_MAINTENANCE_INTERVAL_MS) return;
  lastCoarseMaintenanceAt = nowMs;
  try {
    ctx.waitUntil(runCoarseMaintenance(env, nowMs).catch(() => {}));
  } catch {
    lastCoarseMaintenanceAt = 0;
  }
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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


function getSessionCookieName(env, request) {
  return isInsecureLocalDevAllowed(env, request) ? 'muse_session' : '__Host-muse_session';
}

function buildSessionCookieHeader(env, token, maxAgeSeconds, request) {
  const name = getSessionCookieName(env, request);
  const securePart = isInsecureLocalDevAllowed(env, request) ? '' : '; Secure';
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

// 会话存储（加密）：D1 里只存「sid 的密钥索引 + v2 密文」，看不到 sid、CSRF 令牌、UA、任何时间
async function sessionStoreId(env, sid) {
  return keyedIndexId(env, 'session', sid);
}

async function purgeExpiredSessions(env, nowMs = Date.now()) {
  const res = await env.DB.prepare('SELECT id, payload FROM admin_sessions_v2').all();
  const rows = res?.results || [];
  const dead = [];
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      if (rec.revoked === 1 || !rec.expires_at || rec.expires_at <= nowMs) dead.push(row.id);
    } catch {
      dead.push(row.id); // 解不开的会话记录没有用，清掉
    }
  }
  if (dead.length === 0) return;
  for (let i = 0; i < dead.length; i += CLEANUP_BATCH_SIZE) {
    await env.DB.batch(
      dead.slice(i, i + CLEANUP_BATCH_SIZE).map((id) => env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(id))
    );
  }
}

async function createServerSession(request, env, nowMs = Date.now()) {
  const sid = randomTokenBase64Url(32);
  const csrfToken = randomTokenBase64Url(32);
  const expiresAt = nowMs + SESSION_ABSOLUTE_TTL_SECONDS * 1000;
  const uaText = request.headers.get('User-Agent') || 'unknown';
  const browserInfo = describeBrowser(uaText);

  const id = await sessionStoreId(env, sid);
  const payload = await encryptRecordV2(
    id,
    {
      csrf_token: csrfToken,
      created_at: nowMs,
      last_active_at: nowMs,
      expires_at: expiresAt,
      revoked: 0,
      // M-7：不再写入从未被校验的 ua_hash；会话绑定依赖 HttpOnly 签名 Cookie + 服务端可撤销记录。
      browser: browserInfo.browser,
      os: browserInfo.os,
      ip_masked: maskClientIp(getClientIp(request, env)),
    },
    env.ENCRYPTION_KEY
  );

  const res = await env.DB.prepare('INSERT INTO admin_sessions_v2 (id, payload) VALUES (?, ?)').bind(id, payload).run();
  if (!res || res.success === false || (res.meta?.changes ?? 0) !== 1) {
    throw new Error('创建会话失败');
  }

  // M-3：不在创建会话的热路径同步全表扫描清理；过期/撤销记录由 ctx.waitUntil 粗粒度维护负责，
  // 本请求自己的过期判定在 verifySession 中按单条记录精确处理。

  const token = await signSessionPayload(env, sid, Math.floor(expiresAt / 1000));
  return { sid, csrfToken, token, expiresAt };
}

async function verifySession(request, env, nowMs = Date.now()) {
  const cookies = parseCookies(request.headers.get('Cookie') || '');
  const token = cookies[getSessionCookieName(env, request)];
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

  const id = await sessionStoreId(env, parsed.sid);
  const row = await env.DB.prepare('SELECT payload FROM admin_sessions_v2 WHERE id = ?').bind(id).first();
  if (!row) return null;

  let rec;
  try {
    rec = (await decryptRecord(id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD)).data;
  } catch {
    return null;
  }
  if (!rec || rec.revoked !== 0) {
    return null;
  }

  // 检查绝对过期
  if (rec.expires_at <= nowMs) {
    await env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return null;
  }

  // 检查空闲超时
  if (nowMs - rec.last_active_at > SESSION_IDLE_TIMEOUT_SECONDS * 1000) {
    await env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return null;
  }

  // 节流更新活跃时间
  if (nowMs - rec.last_active_at >= SESSION_TOUCH_INTERVAL_MS) {
    rec = { ...rec, last_active_at: nowMs };
    const payload = await encryptRecordV2(id, rec, env.ENCRYPTION_KEY);
    await env.DB.prepare('UPDATE admin_sessions_v2 SET payload = ? WHERE id = ?')
      .bind(payload, id)
      .run()
      .catch(() => {});
  }

  return {
    sid: parsed.sid,
    csrf_token: rec.csrf_token,
    created_at: rec.created_at,
    expires_at: rec.expires_at,
    last_active_at: rec.last_active_at,
  };
}

async function handleLogin(request, env, nowMs = Date.now()) {
  const originCheck = validateOrigin(request);
  if (!originCheck.ok) {
    return jsonResponse({ error: originCheck.error }, 403);
  }

  // 进门前先原子预占一次尝试名额；锁定期内或并发超额会在这里被挡住
  const gate = await reserveLoginAttempt(env, request, nowMs);
  if (gate.blocked) {
    return jsonResponse(
      {
        error: `尝试次数过多，请 ${gate.retryAfterSeconds} 秒后再试`,
        retryAfterSeconds: gate.retryAfterSeconds,
      },
      429,
      { 'Retry-After': String(gate.retryAfterSeconds) }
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
    const failRes = await recordLoginFailure(env, request, nowMs);
    if (failRes.delayMs > 0) await sleepMs(failRes.delayMs);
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
  await clearIpLoginFailures(env, request);
  const previousSession = await verifySession(request, env, nowMs);
  if (previousSession) {
    const prevId = await sessionStoreId(env, previousSession.sid);
    await env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?')
      .bind(prevId)
      .run()
      .catch(() => {});
  }

  const session = await createServerSession(request, env, nowMs);
  const cookieHeader = buildSessionCookieHeader(env, session.token, SESSION_ABSOLUTE_TTL_SECONDS, request);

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
    const id = await sessionStoreId(env, session.sid);
    // L-9 联动：服务端撤销失败绝不能吞成 200。响应必须为非 2xx，让前端不得误称“已退出”；
    // 仍返回清除 Cookie 作为纵深防御（浏览器端凭证被清掉，但界面必须提示失败并允许重试）。
    let res;
    try {
      res = await env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(id).run();
    } catch {
      res = null;
    }
    if (!res || res.success === false || typeof res.meta?.changes !== 'number') {
      return jsonResponse(
        { error: '退出登录未完成：服务端会话撤销失败，请重试', code: 'logout_failed' },
        500,
        { 'Set-Cookie': buildSessionCookieHeader(env, '', 0, request) }
      );
    }
    // changes === 0 表示该会话已被并发请求撤销：目标已达成，可按成功处理。
  }
  const clearCookie = buildSessionCookieHeader(env, '', 0, request);
  return jsonResponse({ ok: true }, 200, { 'Set-Cookie': clearCookie });
}

async function handleRevokeAllSessions(env, request) {
  const revokeAllFailed = () => jsonResponse(
    { error: '撤销全部会话未完成（部分会话可能仍有效），请重试', code: 'revoke_all_failed' },
    500
  );
  try {
    // Info：四个表的清理放入同一个 D1 batch 事务，任何一条失败整组回滚，不存在部分撤销却报成功的窗口。
    // 移动端长期会话、未使用配对码、网页扫码状态一并作废；全表 DELETE 的 changes 可为 0（本就为空）。
    const results = await env.DB.batch([
      env.DB.prepare('DELETE FROM admin_sessions_v2'),
      env.DB.prepare('DELETE FROM mobile_devices_v2'),
      env.DB.prepare('DELETE FROM mobile_pair_codes_v2'),
      env.DB.prepare('DELETE FROM qr_auth_v2'),
    ]);
    if (
      !Array.isArray(results) ||
      results.length !== 4 ||
      results.some((res) => !res || res.success === false || typeof res.meta?.changes !== 'number')
    ) {
      return revokeAllFailed();
    }
  } catch {
    // batch 抛错时由 D1 保证整批回滚；仍返回失败，不清理 Cookie、不虚报成功。
    return revokeAllFailed();
  }
  const clearCookie = buildSessionCookieHeader(env, '', 0, request);
  return jsonResponse({ ok: true, message: '已撤销所有会话，请重新登录' }, 200, {
    'Set-Cookie': clearCookie,
  });
}

/* ==================== 原生移动端长期会话（Bearer）与扫码绑定 ==================== */

const MOBILE_ACCESS_TTL_MS = 15 * 60 * 1000; // Access Token：15 分钟
const MOBILE_REFRESH_TTL_MS = 60 * 24 * 60 * 60 * 1000; // Refresh Token：60 天滑动有效
const MOBILE_DEVICE_ID_REGEX = /^[A-Za-z0-9_-]{16,128}$/;
const MOBILE_PAIR_CODE_REGEX = /^[A-Za-z0-9_-]{20,128}$/;
const MOBILE_PAIR_TTL_MS = 60 * 1000; // 扫码配对码：60 秒
const MOBILE_DEVICE_TOUCH_INTERVAL_MS = 60 * 1000;

function isValidMobileDeviceId(value) {
  return typeof value === 'string' && MOBILE_DEVICE_ID_REGEX.test(value);
}

function sanitizeMobileDeviceName(raw) {
  let name = typeof raw === 'string'
    ? raw.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim()
    : '';
  if (!name) name = 'Android 设备';
  if (name.length > 64) name = name.slice(0, 64);
  return name;
}

/**
 * 移动端登录 / 刷新 / 配对兑换接口不接受任何浏览器来源头。
 * 原生 OkHttp 不会发送 Origin / Referer / Sec-Fetch-*，因此可据此拒绝网页脚本调用。
 */
function rejectBrowserOriginForMobileAuth(request) {
  for (const name of ['origin', 'referer', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest']) {
    if (request.headers.get(name)) {
      return jsonResponse({ error: '移动端认证接口仅允许原生 App 调用，已拒绝浏览器来源请求' }, 403);
    }
  }
  return null;
}

function rejectCrossSiteBrowserCredential(request) {
  let requestOrigin;
  try {
    requestOrigin = new URL(request.url).origin;
  } catch {
    return jsonResponse({ error: '请求地址无效' }, 400);
  }
  const origin = request.headers.get('Origin');
  if (origin) {
    try {
      if (new URL(origin).origin !== requestOrigin) {
        return jsonResponse({ error: '拒绝跨站浏览器调用' }, 403);
      }
    } catch {
      return jsonResponse({ error: '拒绝无效来源的浏览器调用' }, 403);
    }
  }
  const secFetchSite = (request.headers.get('Sec-Fetch-Site') || '').toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return jsonResponse({ error: '拒绝跨站浏览器调用 (Sec-Fetch-Site)' }, 403);
  }
  return null;
}

function extractBearerToken(request) {
  const raw = request.headers.get('Authorization');
  if (!raw) return '';
  const match = /^Bearer\s+([A-Za-z0-9._~+\/-]+=*)$/i.exec(raw.trim());
  return match ? match[1] : '';
}

async function getMobileAccessSigningKey(env) {
  // 与网页会话相同的绑定材料：任意修改 ADMIN_PASSWORD / ENCRYPTION_KEY，旧 Access Token 立刻验签失败
  const material = `${env.ENCRYPTION_KEY}\n${env.ADMIN_PASSWORD}`;
  return deriveHmacKey(material, 'muse-vault-mobile-access-salt-v1', 'muse-vault-mobile-access-hmac-v1');
}

async function getMobileRefreshSigningKey(env) {
  const material = `${env.ENCRYPTION_KEY}\n${env.ADMIN_PASSWORD}`;
  return deriveHmacKey(material, 'muse-vault-mobile-refresh-salt-v1', 'muse-vault-mobile-refresh-sign-v1');
}

async function getMobileRefreshHashKey(env) {
  const material = `${env.ENCRYPTION_KEY}\n${env.ADMIN_PASSWORD}`;
  return deriveHmacKey(material, 'muse-vault-mobile-refresh-salt-v1', 'muse-vault-mobile-refresh-hash-v1');
}

async function signMobileAccessToken(env, storeId, nowMs) {
  const iat = Math.floor(nowMs / 1000);
  const exp = Math.floor((nowMs + MOBILE_ACCESS_TTL_MS) / 1000);
  const body = bytesToBase64Url(
    textEncoder.encode(JSON.stringify({ v: 1, typ: 'mobile_access', did: storeId, iat, exp }))
  );
  const key = await getMobileAccessSigningKey(env);
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(body));
  return {
    token: `${body}.${bytesToBase64Url(new Uint8Array(sig))}`,
    expiresAt: exp * 1000,
  };
}

async function createMobileRefreshToken(env, deviceId, generation) {
  const nonce = randomTokenBase64Url(32);
  const key = await getMobileRefreshSigningKey(env);
  const input = `muse-mobile-refresh-v1\n${deviceId}\n${generation}\n${nonce}`;
  const mac = await crypto.subtle.sign('HMAC', key, textEncoder.encode(input));
  return `m1.${generation}.${nonce}.${bytesToBase64Url(new Uint8Array(mac))}`;
}

function parseMobileRefreshToken(token) {
  if (typeof token !== 'string' || token.length > 256) return null;
  const match = /^m1\.([0-9]{1,9})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!match) return null;
  const generation = Number(match[1]);
  if (!Number.isSafeInteger(generation) || generation < 1) return null;
  return { generation, nonce: match[2], mac: match[3] };
}

async function verifyMobileRefreshSignature(env, deviceId, parsed) {
  try {
    const key = await getMobileRefreshSigningKey(env);
    const input = `muse-mobile-refresh-v1\n${deviceId}\n${parsed.generation}\n${parsed.nonce}`;
    return await crypto.subtle.verify(
      'HMAC',
      key,
      base64UrlToBytes(parsed.mac),
      textEncoder.encode(input)
    );
  } catch {
    return false;
  }
}

async function hashMobileRefreshToken(env, token) {
  const key = await getMobileRefreshHashKey(env);
  const mac = await crypto.subtle.sign('HMAC', key, textEncoder.encode(token));
  return bytesToBase64Url(new Uint8Array(mac));
}

async function signOutMobileSessionResponse(env, storeId, deviceId, deviceName, generation, refreshToken, refreshExpiresAt, nowMs) {
  const access = await signMobileAccessToken(env, storeId, nowMs);
  return {
    ok: true,
    tokenType: 'Bearer',
    accessToken: access.token,
    accessExpiresAt: access.expiresAt,
    expiresIn: Math.floor(MOBILE_ACCESS_TTL_MS / 1000),
    refreshToken,
    refreshExpiresAt,
    serverNow: nowMs,
    deviceId,
    deviceName,
    refreshGeneration: generation,
  };
}

/**
 * 创建设备长期会话。D1 只保存 keyedIndexId + v2 密文，refreshToken 明文不落库。
 * Refresh Token 内含签名代次（generation）：服务端只需保存当前 hash 与代次，
 * 任意已轮换的旧 Token 再次出现时都能被识别为重放，无需保存明文历史。
 */
async function createMobileDeviceSession(env, deviceId, deviceName, nowMs) {
  const id = await keyedIndexId(env, 'mdev', deviceId);
  const generation = 1;
  const refreshToken = await createMobileRefreshToken(env, deviceId, generation);
  const refreshHash = await hashMobileRefreshToken(env, refreshToken);
  const safeName = sanitizeMobileDeviceName(deviceName);
  const rec = {
    device_id: deviceId,
    device_name: safeName,
    refresh_hash: refreshHash,
    refresh_generation: generation,
    created_at: nowMs,
    last_active_at: nowMs,
    expires_at: nowMs + MOBILE_REFRESH_TTL_MS,
    revoked: 0,
  };
  const payload = await encryptRecordV2(id, rec, env.ENCRYPTION_KEY);
  const res = await env.DB.prepare(
    `INSERT INTO mobile_devices_v2 (id, payload) VALUES (?, ?)
     ON CONFLICT(id) DO UPDATE SET payload = excluded.payload`
  )
    .bind(id, payload)
    .run();
  if (!res || res.success === false || (res.meta?.changes ?? 0) !== 1) {
    throw new Error('创建设备会话失败');
  }
  return signOutMobileSessionResponse(
    env,
    id,
    deviceId,
    safeName,
    generation,
    refreshToken,
    rec.expires_at,
    nowMs
  );
}

async function purgeExpiredMobileDevices(env, nowMs = Date.now()) {
  const res = await env.DB.prepare('SELECT id, payload FROM mobile_devices_v2').all();
  const rows = res?.results || [];
  const dead = [];
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      if (rec.revoked !== 0 || !rec.expires_at || rec.expires_at <= nowMs) {
        dead.push(row.id);
      }
    } catch {
      // 解不开的记录已经无法使用；清理掉避免长期占用表空间
      dead.push(row.id);
    }
  }
  for (let i = 0; i < dead.length; i += CLEANUP_BATCH_SIZE) {
    await env.DB.batch(
      dead.slice(i, i + CLEANUP_BATCH_SIZE).map((id) => env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id))
    );
  }
}

async function verifyMobileBearer(request, env, nowMs = Date.now()) {
  const token = extractBearerToken(request);
  if (!token) {
    return { ok: false, status: 401, error: '未提供有效的 Bearer 访问令牌', code: 'invalid_token' };
  }

  const crossSiteError = rejectCrossSiteBrowserCredential(request);
  if (crossSiteError) {
    return { ok: false, status: 403, error: '拒绝跨站浏览器调用 Bearer 凭证', code: 'cross_site_blocked' };
  }

  const parts = token.split('.');
  if (parts.length !== 2) {
    return { ok: false, status: 401, error: '访问令牌格式无效', code: 'invalid_token' };
  }

  let parsed;
  try {
    const key = await getMobileAccessSigningKey(env);
    const signatureOk = await crypto.subtle.verify(
      'HMAC',
      key,
      base64UrlToBytes(parts[1]),
      textEncoder.encode(parts[0])
    );
    if (!signatureOk) {
      return { ok: false, status: 401, error: '访问令牌签名无效', code: 'invalid_token' };
    }
    parsed = JSON.parse(textDecoder.decode(base64UrlToBytes(parts[0])));
    if (
      parsed?.v !== 1 ||
      parsed?.typ !== 'mobile_access' ||
      typeof parsed?.did !== 'string' ||
      !/^mdev:[A-Za-z0-9_-]{43}$/.test(parsed.did) ||
      typeof parsed?.exp !== 'number'
    ) {
      return { ok: false, status: 401, error: '访问令牌载荷无效', code: 'invalid_token' };
    }
  } catch {
    return { ok: false, status: 401, error: '访问令牌无效', code: 'invalid_token' };
  }

  if (parsed.exp * 1000 <= nowMs) {
    return { ok: false, status: 401, error: '访问令牌已过期', code: 'token_expired' };
  }

  const row = await env.DB.prepare('SELECT payload FROM mobile_devices_v2 WHERE id = ?')
    .bind(parsed.did)
    .first();
  if (!row) {
    return { ok: false, status: 401, error: '设备会话不存在或已被撤销', code: 'device_revoked' };
  }

  let rec;
  try {
    rec = (await decryptRecord(parsed.did, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD)).data;
  } catch {
    return { ok: false, status: 401, error: '设备会话当前无法解密，请重新登录', code: 'device_unreadable' };
  }
  if (!rec || rec.revoked !== 0) {
    return { ok: false, status: 401, error: '设备会话已被撤销', code: 'device_revoked' };
  }
  if (!rec.expires_at || rec.expires_at <= nowMs) {
    await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(parsed.did).run().catch(() => {});
    return { ok: false, status: 401, error: '设备会话已过期，请重新登录', code: 'device_expired' };
  }

  // 节流更新活跃时间；使用 payload CAS，避免和并发刷新发生覆盖
  if (nowMs - Number(rec.last_active_at || 0) >= MOBILE_DEVICE_TOUCH_INTERVAL_MS) {
    try {
      const next = { ...rec, last_active_at: nowMs };
      const nextPayload = await encryptRecordV2(parsed.did, next, env.ENCRYPTION_KEY);
      await env.DB.prepare(
        'UPDATE mobile_devices_v2 SET payload = ? WHERE id = ? AND payload = ?'
      )
        .bind(nextPayload, parsed.did, row.payload)
        .run()
        .catch(() => {});
    } catch {
      // 活跃时间更新失败不影响本次合法请求
    }
  }

  return {
    ok: true,
    auth: {
      storeId: parsed.did,
      deviceId: typeof rec.device_id === 'string' ? rec.device_id : '',
      deviceName: sanitizeMobileDeviceName(rec.device_name),
      createdAt: rec.created_at,
      lastActiveAt: nowMs,
      refreshExpiresAt: rec.expires_at,
    },
  };
}

async function handleMobileLogin(request, env, nowMs = Date.now()) {
  const browserBlocked = rejectBrowserOriginForMobileAuth(request);
  if (browserBlocked) return browserBlocked;

  // 与网页登录共用同一套 D1 加密限流：IP 维度原子预占 + 失败指数退避 + 全站延迟
  const gate = await reserveLoginAttempt(env, request, nowMs);
  if (gate.blocked) {
    return jsonResponse(
      {
        error: `尝试次数过多，请 ${gate.retryAfterSeconds} 秒后再试`,
        retryAfterSeconds: gate.retryAfterSeconds,
      },
      429,
      { 'Retry-After': String(gate.retryAfterSeconds) }
    );
  }

  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const inputPassword = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  const deviceId = typeof bodyRes.data?.deviceId === 'string' ? bodyRes.data.deviceId.trim() : '';
  if (!isValidMobileDeviceId(deviceId)) {
    return jsonResponse({ error: 'deviceId 格式无效' }, 400);
  }
  if (!inputPassword) {
    return jsonResponse({ error: '请输入管理员密码' }, 400);
  }

  const ok = await verifyAdminPassword(inputPassword, env);
  if (!ok) {
    const failRes = await recordLoginFailure(env, request, nowMs);
    if (failRes.delayMs > 0) await sleepMs(failRes.delayMs);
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

  await clearIpLoginFailures(env, request);
  const issued = await createMobileDeviceSession(
    env,
    deviceId,
    sanitizeMobileDeviceName(bodyRes.data?.deviceName),
    nowMs
  );
  return jsonResponse(issued, 200);
}

async function handleMobileRefresh(request, env, nowMs = Date.now()) {
  const browserBlocked = rejectBrowserOriginForMobileAuth(request);
  if (browserBlocked) return browserBlocked;

  // L-1：未认证刷新接口按 IP 宽松限流，保护 HMAC 验签与 D1 查询资源；不影响主登录计数。
  const refreshGate = await enforceLooseIpRateLimit(env, request, 'mobile-refresh', MOBILE_REFRESH_IP_LIMIT, LOOSE_IP_WINDOW_MS, nowMs);
  if (refreshGate.blocked) return looseRateLimitResponse(refreshGate);

  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const deviceId = typeof bodyRes.data?.deviceId === 'string' ? bodyRes.data.deviceId.trim() : '';
  const refreshToken = typeof bodyRes.data?.refreshToken === 'string' ? bodyRes.data.refreshToken.trim() : '';
  if (!isValidMobileDeviceId(deviceId) || !refreshToken) {
    return jsonResponse({ error: '缺少有效的设备标识或刷新令牌' }, 400);
  }

  const parsedToken = parseMobileRefreshToken(refreshToken);
  if (!parsedToken || !(await verifyMobileRefreshSignature(env, deviceId, parsedToken))) {
    return jsonResponse({ error: '刷新令牌无效', code: 'invalid_refresh' }, 401);
  }

  const id = await keyedIndexId(env, 'mdev', deviceId);
  const row = await env.DB.prepare('SELECT payload FROM mobile_devices_v2 WHERE id = ?').bind(id).first();
  if (!row) {
    return jsonResponse({ error: '设备会话不存在或已被撤销，请重新登录', code: 'device_revoked' }, 401);
  }

  let rec;
  try {
    rec = (await decryptRecord(id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD)).data;
  } catch {
    await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse({ error: '设备会话无法读取，请重新登录', code: 'device_unreadable' }, 401);
  }
  if (!rec || rec.revoked !== 0) {
    await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse({ error: '设备会话已被撤销，请重新登录', code: 'device_revoked' }, 401);
  }
  if (!rec.expires_at || rec.expires_at <= nowMs) {
    await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse({ error: '设备会话已过期，请重新登录', code: 'device_expired' }, 401);
  }

  const currentGeneration = Number(rec.refresh_generation) || 1;
  if (parsedToken.generation < currentGeneration) {
    // 真正的旧 Refresh Token 被重放：立即吊销整个设备会话，拒绝并删除记录
    await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse(
      { error: '检测到已轮换的刷新令牌被重放，设备会话已立即吊销，请重新登录', code: 'refresh_replayed' },
      401
    );
  }
  if (parsedToken.generation !== currentGeneration) {
    return jsonResponse({ error: '刷新令牌代次无效', code: 'invalid_refresh' }, 401);
  }

  const suppliedHash = await hashMobileRefreshToken(env, refreshToken);
  if (!rec.refresh_hash || !(await constantTimeEqual(suppliedHash, rec.refresh_hash))) {
    return jsonResponse({ error: '刷新令牌无效或已被轮换', code: 'invalid_refresh' }, 401);
  }

  // Refresh Token Rotation：生成下一代令牌并原子覆盖旧 hash（CAS 防止并发双花）
  const nextGeneration = currentGeneration + 1;
  const newRefreshToken = await createMobileRefreshToken(env, deviceId, nextGeneration);
  const newRefreshHash = await hashMobileRefreshToken(env, newRefreshToken);
  const nextExpiresAt = nowMs + MOBILE_REFRESH_TTL_MS;
  // B1：payload CAS 失败不必然是重放。Bearer 活跃时间更新也可能并发推进 payload。
  // CAS 失败后回读：只要 generation 与 refresh_hash 未变（仅 last_active_at 等非凭据字段变化），
  // 就以最新 payload 重新计算并重试；只有新 generation/hash 或具体吊销态才按重放吊销。
  let currentRow = row;
  let currentRec = rec;
  let updated = false;
  for (let attempt = 0; attempt < 5; attempt++) {
    const next = {
      ...currentRec,
      refresh_hash: newRefreshHash,
      refresh_generation: nextGeneration,
      last_active_at: nowMs,
      expires_at: nextExpiresAt,
      revoked: 0,
    };
    const nextPayload = await encryptRecordV2(id, next, env.ENCRYPTION_KEY);
    const updateRes = await env.DB.prepare(
      'UPDATE mobile_devices_v2 SET payload = ? WHERE id = ? AND payload = ?'
    )
      .bind(nextPayload, id, currentRow.payload)
      .run();
    if (updateRes && updateRes.success !== false && (updateRes.meta?.changes ?? 0) === 1) {
      updated = true;
      break;
    }
    // CAS 失败：读回当前行并判断是良性并发 touch 还是真正的 refresh 竞争/重放。
    const freshRow = await env.DB.prepare('SELECT payload FROM mobile_devices_v2 WHERE id = ?').bind(id).first();
    if (!freshRow) {
      return jsonResponse({ error: '设备会话已被撤销，请重新登录', code: 'device_revoked' }, 401);
    }
    let freshRec;
    try {
      freshRec = (await decryptRecord(id, freshRow.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD)).data;
    } catch {
      await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
      return jsonResponse({ error: '设备会话无法读取，请重新登录', code: 'device_unreadable' }, 401);
    }
    if (!freshRec || freshRec.revoked !== 0 || !freshRec.expires_at || freshRec.expires_at <= nowMs) {
      await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
      return jsonResponse({ error: '设备会话已被撤销或过期，请重新登录', code: 'device_revoked' }, 401);
    }
    const freshGeneration = Number(freshRec.refresh_generation) || 1;
    const freshHashMatches = Boolean(freshRec.refresh_hash) && (await constantTimeEqual(suppliedHash, freshRec.refresh_hash));
    if (freshGeneration === currentGeneration && freshHashMatches) {
      // 只有 Bearer touch 等非凭据字段变了：沿用当前仍有效的 refresh，安全重试 CAS。
      currentRow = freshRow;
      currentRec = freshRec;
      continue;
    }
    // generation 前进或 hash 变化：同一旧 refresh 被真正并发双花/重放，吊销整个设备并拒绝。
    await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse(
      { error: '刷新令牌已被并发使用，设备会话已吊销，请重新登录', code: 'refresh_replayed' },
      401
    );
  }
  if (!updated) {
    // 多次良性 CAS 竞争仍未写入：不吊销、不签发新令牌，客户端可重试同一 refresh。
    return jsonResponse({ error: '设备会话正被并发更新，请稍后重试', code: 'refresh_conflict' }, 409);
  }
  rec = currentRec;

  return jsonResponse(
    await signOutMobileSessionResponse(
      env,
      id,
      deviceId,
      sanitizeMobileDeviceName(rec.device_name),
      nextGeneration,
      newRefreshToken,
      nextExpiresAt,
      nowMs
    ),
    200
  );
}

async function handleMobileLogout(env, mobileAuth) {
  if (mobileAuth?.storeId) {
    // L-9 联动：设备会话撤销失败不得返回成功（否则 App 会误以为已登出）。
    let res;
    try {
      res = await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(mobileAuth.storeId).run();
    } catch {
      res = null;
    }
    if (!res || res.success === false || typeof res.meta?.changes !== 'number') {
      return jsonResponse(
        { error: '退出未完成：服务端设备会话撤销失败，请重试', code: 'logout_failed' },
        500
      );
    }
    // changes === 0：该设备会话已被并发撤销，目标已达成。
  }
  return jsonResponse({ ok: true, message: '已退出当前设备并撤销其长期会话' }, 200);
}

/**
 * H-2 新增：移动端无生物识别时的管理员密码回退验证（仅 Bearer）。
 * - 请求：POST /api/mobile/reauth，JSON { password }
 * - 成功：200 仅 { ok: true }；不返回/不轮换任何令牌、不修改 refresh 代次或过期时间。
 * - 密码错误：401 { error, code: 'invalid_password' }；限流/锁定：429 + Retry-After + retryAfterSeconds。
 * - 独立限流命名空间：Bearer 设备 storeId + 客户端 IP；成功仅清零本命名空间。
 */
async function handleMobileReauth(request, env, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!password) {
    return jsonResponse({ error: '请输入管理员密码', code: 'password_required' }, 400);
  }

  const reauth = await verifyAdminPasswordForReauth(request, env, null, mobileAuth, password, nowMs);
  if (!reauth.ok) {
    if (reauth.reason === 'rate_limited') return reauthRateLimitedResponse(reauth.retryAfterSeconds);
    return jsonResponse({ error: '管理员密码错误', code: 'invalid_password' }, 401);
  }
  return jsonResponse({ ok: true }, 200);
}

async function handleListMobileDevices(env, currentStoreId = null, nowMs = Date.now()) {
  // M-3：只做本请求必需的列表读取；过期/损坏记录的批量清理交给粗粒度后台维护，不再每次列表额外全表解密。
  const res = await env.DB.prepare('SELECT id, payload FROM mobile_devices_v2').all();
  const rows = res?.results || [];
  const devices = [];
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      if (rec.revoked !== 0 || !rec.expires_at || rec.expires_at <= nowMs) continue;
      devices.push({
        deviceId: typeof rec.device_id === 'string' ? rec.device_id : '',
        deviceName: sanitizeMobileDeviceName(rec.device_name),
        createdAt: Number(rec.created_at) || 0,
        lastActiveAt: Number(rec.last_active_at) || 0,
        expiresAt: Number(rec.expires_at) || 0,
        current: Boolean(currentStoreId && row.id === currentStoreId),
      });
    } catch {
      // 跳过损坏行（purge 已在上方清理）
    }
  }
  devices.sort((a, b) => b.lastActiveAt - a.lastActiveAt);
  return jsonResponse({ devices, serverNow: nowMs }, 200);
}

async function handleDeleteMobileDevice(rawDeviceId, env, currentStoreId = null) {
  let deviceId = rawDeviceId;
  try {
    deviceId = decodeURIComponent(rawDeviceId);
  } catch {
    // 保留原始值，交给格式校验拒绝
  }
  if (!isValidMobileDeviceId(deviceId)) {
    return jsonResponse({ error: '无效的设备标识' }, 400);
  }
  const id = await keyedIndexId(env, 'mdev', deviceId);
  let res;
  try {
    res = await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run();
  } catch {
    res = null;
  }
  if (!res || res.success === false || typeof res.meta?.changes !== 'number') {
    return jsonResponse({ error: '设备会话撤销失败，请稍后重试', code: 'device_delete_failed' }, 500);
  }
  if (res.meta.changes === 0) {
    return jsonResponse({ error: '设备会话不存在或已失效' }, 404);
  }
  return jsonResponse({
    ok: true,
    deviceId,
    currentDevice: Boolean(currentStoreId && id === currentStoreId),
    message: '设备已退出并撤销令牌',
  }, 200);
}

async function purgeExpiredMobilePairCodes(env, nowMs = Date.now()) {
  const res = await env.DB.prepare('SELECT id, payload FROM mobile_pair_codes_v2').all();
  const rows = res?.results || [];
  const dead = [];
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      if (rec.used !== 0 || !rec.expires_at || rec.expires_at <= nowMs) dead.push(row.id);
    } catch {
      dead.push(row.id);
    }
  }
  for (let i = 0; i < dead.length; i += CLEANUP_BATCH_SIZE) {
    await env.DB.batch(
      dead.slice(i, i + CLEANUP_BATCH_SIZE).map((id) => env.DB.prepare('DELETE FROM mobile_pair_codes_v2 WHERE id = ?').bind(id))
    );
  }
}

const MOBILE_PAIR_CREATE_IP_LIMIT = 10; // 每 IP 每 15 分钟最多生成 10 个移动端配对码

/**
 * 网页端生成绑定二维码内容：仅允许已有的 Cookie 会话 + CSRF 调用（路由层已校验）。
 * 配对码只以 keyedIndexId 作为主键、payload 只存 v2 密文，60 秒过期且兑换一次即删除。
 */
async function handleCreateMobilePairCode(request, env, nowMs = Date.now()) {
  const createGate = await enforceLooseIpRateLimit(
    env,
    request,
    'mobile-pair-create',
    MOBILE_PAIR_CREATE_IP_LIMIT,
    RATE_WINDOW_MS,
    nowMs
  );
  if (createGate.blocked) return looseRateLimitResponse(createGate);
  // 不在配对码创建热路径同步全表清理；过期码由粗粒度维护清理，兑换时对单条记录精确判定过期。
  const url = new URL(request.url);
  // M-2：二维码里的 server_url 只取 Worker 实际收到的 URL origin，不再因客户端可伪造的
  // X-Forwarded-Proto 而把 http 改写成 https。
  const serverUrl = url.origin;
  const pairCode = randomTokenBase64Url(24);
  const id = await keyedIndexId(env, 'pair', pairCode);
  const rec = {
    server_url: serverUrl,
    created_at: nowMs,
    expires_at: nowMs + MOBILE_PAIR_TTL_MS,
    used: 0,
  };
  const payload = await encryptRecordV2(id, rec, env.ENCRYPTION_KEY);
  const res = await env.DB.prepare('INSERT INTO mobile_pair_codes_v2 (id, payload) VALUES (?, ?)')
    .bind(id, payload)
    .run();
  if (!res || res.success === false) {
    throw new Error('生成配对码失败');
  }
  return jsonResponse(
    {
      ok: true,
      server_url: serverUrl,
      pair_code: pairCode,
      expires_at: rec.expires_at,
      expires_in: Math.floor(MOBILE_PAIR_TTL_MS / 1000),
    },
    201
  );
}

async function handleExchangeMobilePairCode(request, env, nowMs = Date.now()) {
  const browserBlocked = rejectBrowserOriginForMobileAuth(request);
  if (browserBlocked) return browserBlocked;

  // L-1：配对码兑换为未认证端点，按 IP 宽松限流。
  const exchangeGate = await enforceLooseIpRateLimit(env, request, 'mobile-pair-exchange', MOBILE_PAIR_EXCHANGE_IP_LIMIT, LOOSE_IP_WINDOW_MS, nowMs);
  if (exchangeGate.blocked) return looseRateLimitResponse(exchangeGate);

  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const pairCode = typeof bodyRes.data?.pairCode === 'string' ? bodyRes.data.pairCode.trim() : '';
  const deviceId = typeof bodyRes.data?.deviceId === 'string' ? bodyRes.data.deviceId.trim() : '';
  if (!MOBILE_PAIR_CODE_REGEX.test(pairCode) || !isValidMobileDeviceId(deviceId)) {
    return jsonResponse({ error: '配对码或设备标识格式无效' }, 400);
  }

  const id = await keyedIndexId(env, 'pair', pairCode);
  const row = await env.DB.prepare('SELECT payload FROM mobile_pair_codes_v2 WHERE id = ?').bind(id).first();
  if (!row) {
    return jsonResponse({ error: '配对码无效、已过期或已使用，请在网页端重新生成', code: 'pair_invalid' }, 401);
  }

  let rec;
  try {
    rec = (await decryptRecord(id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD)).data;
  } catch {
    await env.DB.prepare('DELETE FROM mobile_pair_codes_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse({ error: '配对码无效或已损坏，请重新生成', code: 'pair_invalid' }, 401);
  }
  if (!rec || rec.used !== 0 || !rec.expires_at || rec.expires_at <= nowMs) {
    await env.DB.prepare('DELETE FROM mobile_pair_codes_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse({ error: '配对码已过期或已使用，请在网页端重新生成', code: 'pair_invalid' }, 401);
  }

  // 单次使用：先用 CAS 将 used 置 1，只有唯一赢家可以继续兑换；随后立即删除
  const consumed = { ...rec, used: 1, used_at: nowMs };
  const consumedPayload = await encryptRecordV2(id, consumed, env.ENCRYPTION_KEY);
  const consumeRes = await env.DB.prepare(
    'UPDATE mobile_pair_codes_v2 SET payload = ? WHERE id = ? AND payload = ?'
  )
    .bind(consumedPayload, id, row.payload)
    .run();
  await env.DB.prepare('DELETE FROM mobile_pair_codes_v2 WHERE id = ?').bind(id).run().catch(() => {});
  if (!consumeRes || consumeRes.success === false || (consumeRes.meta?.changes ?? 0) !== 1) {
    return jsonResponse({ error: '配对码已被使用，请在网页端重新生成', code: 'pair_invalid' }, 401);
  }

  const issued = await createMobileDeviceSession(
    env,
    deviceId,
    sanitizeMobileDeviceName(bodyRes.data?.deviceName),
    nowMs
  );
  return jsonResponse({ ...issued, paired: true }, 200);
}

/* ==================== 手机扫码登录网页（qr_auth_v2 状态机） ==================== */

const QR_LOGIN_TTL_MS = 90 * 1000; // 二维码 90 秒有效
const QR_LOGIN_POLL_INTERVAL_MS = 2000;
const QR_LOGIN_CREATE_LIMIT = 20; // 每个 IP 15 分钟内最多生成 20 个登录二维码
const QR_LOGIN_TOKEN_REGEX = /^[A-Za-z0-9_-]{32,128}$/;

async function getQrAuthBinding(env) {
  const material = `${env.ENCRYPTION_KEY}\n${env.ADMIN_PASSWORD}`;
  const key = await deriveHmacKey(material, 'muse-vault-qr-auth-salt-v1', 'muse-vault-qr-auth-binding-v1');
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode('qr-login-auth-binding-v1'));
  return bytesToBase64Url(new Uint8Array(sig));
}

async function hashQrPollSecret(env, pollSecret) {
  const material = `${env.ENCRYPTION_KEY}\n${env.ADMIN_PASSWORD}`;
  const key = await deriveHmacKey(material, 'muse-vault-qr-auth-salt-v1', 'muse-vault-qr-auth-poll-hash-v1');
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(String(pollSecret)));
  return bytesToBase64Url(new Uint8Array(sig));
}

/**
 * 登录二维码生成限流：沿用现有加密 login_limits_v2 的原子预占与指数退避，
 * 但使用独立计数命名空间，避免用户正常刷新二维码把主密码登录名额耗尽。
 */
async function reserveQrLoginCreateAttempt(env, request, nowMs = Date.now()) {
  const scopeKey = 'qr-login-create:' + getClientIpScopeKey(request, env);
  const id = await keyedIndexId(env, 'limit', scopeKey);
  const result = { blocked: false, retryAfterSeconds: 0 };
  const mutation = await mutateLimitState(env, id, (cur) => {
    let n = 0;
    let w = nowMs;
    let l = 0;
    let lv = 0;
    if (cur) {
      n = Number(cur.n) || 0;
      w = Number(cur.w) || nowMs;
      l = Number(cur.l) || 0;
      lv = Number(cur.lv) || 0;
      if (l > nowMs) {
        result.blocked = true;
        result.retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
        return null;
      }
      if (l > 0) {
        if (nowMs - l >= RATE_WINDOW_MS) {
          n = 0; w = nowMs; l = 0; lv = 0;
        } else {
          n = 0; w = nowMs; l = 0;
        }
      } else if (nowMs - w >= RATE_WINDOW_MS) {
        n = 0; w = nowMs; l = 0; lv = 0;
      }
    }
    n += 1;
    if (n > QR_LOGIN_CREATE_LIMIT) {
      lv += 1;
      const lockSec = lockSecondsForLevel(lv);
      l = nowMs + lockSec * 1000;
      result.blocked = true;
      result.retryAfterSeconds = lockSec;
    }
    const exp = l > 0 ? Math.max(w + RATE_WINDOW_MS, l + RATE_WINDOW_MS) : w + RATE_WINDOW_MS;
    return { n, w, l, lv, exp };
  });
  if (!mutation.ok) {
    result.blocked = true;
    result.retryAfterSeconds = Math.max(result.retryAfterSeconds, 3);
  }
  return result;
}

async function purgeExpiredQrLoginRecords(env, nowMs = Date.now()) {
  const res = await env.DB.prepare('SELECT id, payload FROM qr_auth_v2').all();
  const rows = res?.results || [];
  const dead = [];
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      if (rec.state === 'consumed' || rec.state === 'expired' || !rec.expires_at || rec.expires_at <= nowMs) {
        dead.push(row.id);
      }
    } catch {
      dead.push(row.id);
    }
  }
  for (let i = 0; i < dead.length; i += CLEANUP_BATCH_SIZE) {
    await env.DB.batch(
      dead.slice(i, i + CLEANUP_BATCH_SIZE).map((id) => env.DB.prepare('DELETE FROM qr_auth_v2 WHERE id = ?').bind(id))
    );
  }
}

async function loadQrLoginRecord(env, qrToken) {
  if (typeof qrToken !== 'string' || !QR_LOGIN_TOKEN_REGEX.test(qrToken)) return null;
  const id = await keyedIndexId(env, 'qrlogin', qrToken);
  const row = await env.DB.prepare('SELECT payload FROM qr_auth_v2 WHERE id = ?').bind(id).first();
  if (!row) return null;
  try {
    const rec = (await decryptRecord(id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD)).data;
    if (!rec) return null;
    return { id, payload: row.payload, rec };
  } catch {
    return null;
  }
}

async function deleteQrLoginRecord(env, id) {
  await env.DB.prepare('DELETE FROM qr_auth_v2 WHERE id = ?').bind(id).run().catch(() => {});
}

/**
 * v3 QR：Web 临时 ECDH P-256 公钥必须是 65 字节未压缩点（0x04||X||Y）。除了长度/前缀，
 * 还交给 WebCrypto 校验其确实位于 P-256 曲线上，避免把任意字节当作公钥存入状态机。
 */
async function isValidZkP256PublicKey(value) {
  const bytes = zkDecodeExactBase64Url(value, 65);
  if (!bytes || bytes[0] !== 0x04) return false;
  try {
    await crypto.subtle.importKey('raw', bytes, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    return true;
  } catch {
    return false;
  }
}

async function parseZkSealedKey(raw) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 4096) return null;
  let sealed;
  try { sealed = JSON.parse(raw); } catch { return null; }
  if (!sealed || typeof sealed !== 'object' || Array.isArray(sealed)) return null;
  if (sealed.v !== 1) return null;
  // HF-EPK-CURVE：epk 必须与 Web 临时公钥走同一 P-256 校验（65 字节 0x04||X||Y 且确实在曲线上），
  // 不能只查长度/前缀后把任意 65 字节当作 Android 临时公钥中转。
  if (!(await isValidZkP256PublicKey(sealed.epk))) return null;
  const iv = zkDecodeExactBase64Url(sealed.iv, 12);
  if (!iv) return null;
  const ct = zkDecodeExactBase64Url(sealed.ciphertext, 48);
  if (!ct) return null;
  return JSON.stringify({ v: 1, epk: sealed.epk, iv: sealed.iv, ciphertext: sealed.ciphertext });
}

/**
 * POST /api/qr-login/create：登录页未认证即可调用，但必须同源（Origin 校验）并受 IP 限流保护。
 * qr_token 写入二维码；poll_secret 只返回给当前网页内存，绝不进入二维码。
 */
async function handleCreateQrLogin(request, env, nowMs = Date.now()) {
  const originCheck = validateOrigin(request);
  if (!originCheck.ok) return jsonResponse({ error: originCheck.error }, 403);

  // B-05/B-06：先做廉价限流预占，失败请求（无效 JSON/公钥、缺公钥等）同样消耗名额；
  // 不能让未认证调用者无限触发 D1 元数据读取、64KB 请求体解析和 P-256 曲线校验。
  const gate = await reserveQrLoginCreateAttempt(env, request, nowMs);
  if (gate.blocked) {
    return jsonResponse(
      { error: `生成二维码过于频繁，请 ${gate.retryAfterSeconds} 秒后再试`, retryAfterSeconds: gate.retryAfterSeconds },
      429,
      { 'Retry-After': String(gate.retryAfterSeconds) }
    );
  }

  const zkState = await readZkVaultState(env);
  if (zkState.state === 'migrating' || zkState.state === 'starting') {
    return jsonResponse({ error: '服务端正在升级到零知识加密 v3，请先在 Web 完成迁移或稍后重试', code: 'migration_in_progress' }, 409);
  }
  let zkPublicKey = null;
  const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
  if (contentType.startsWith('application/json')) {
    const bodyRes = await readJsonBodySafe(request);
    if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
    const candidate = bodyRes.data?.zk_public_key;
    if (candidate !== undefined && candidate !== null && candidate !== '') {
      if (!(await isValidZkP256PublicKey(candidate))) {
        return jsonResponse({ error: 'zk_public_key 不是有效的 P-256 未压缩公钥', code: 'invalid_zk_public_key' }, 400);
      }
      zkPublicKey = candidate;
    }
  }
  if (zkState.enabled && !zkPublicKey) {
    return jsonResponse({ error: '零知识模式扫码登录必须提交临时 P-256 公钥', code: 'zk_public_key_required' }, 400);
  }

  const qrToken = randomTokenBase64Url(32);
  const pollSecret = randomTokenBase64Url(32);
  const id = await keyedIndexId(env, 'qrlogin', qrToken);
  const browser = describeBrowser(request.headers.get('User-Agent') || '');
  const rec = {
    state: 'pending',
    poll_hash: await hashQrPollSecret(env, pollSecret),
    auth_binding: await getQrAuthBinding(env),
    browser: browser.browser,
    os: browser.os,
    ip_masked: maskClientIp(getClientIp(request, env)),
    created_at: nowMs,
    expires_at: nowMs + QR_LOGIN_TTL_MS,
    scanned_at: 0,
    approved_at: 0,
    consumed_at: 0,
    scanned_by: '',
    scanned_device_name: '',
    approved_by: '',
    zk_public_key: zkPublicKey || null,
    zk_sealed_key: null,
  };
  const payload = await encryptRecordV2(id, rec, env.ENCRYPTION_KEY);
  const res = await env.DB.prepare('INSERT INTO qr_auth_v2 (id, payload) VALUES (?, ?)')
    .bind(id, payload)
    .run();
  if (!res || res.success === false) throw new Error('生成登录二维码失败');

  return jsonResponse(
    {
      ok: true,
      qr_token: qrToken,
      poll_secret: pollSecret,
      expires_at: rec.expires_at,
      expires_in: Math.floor(QR_LOGIN_TTL_MS / 1000),
      poll_interval_ms: QR_LOGIN_POLL_INTERVAL_MS,
      zk_required: Boolean(zkPublicKey),
    },
    201
  );
}

/**
 * POST /api/qr-login/inspect：App 扫到二维码后先读取并锁定为 scanned，返回浏览器环境摘要供二次确认。
 * 仅接受 Bearer 移动端会话；同一二维码只允许首个扫描的设备确认。
 */
async function handleInspectQrLogin(request, env, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const qrToken = typeof bodyRes.data?.qr_token === 'string' ? bodyRes.data.qr_token.trim() : '';
  const loaded = await loadQrLoginRecord(env, qrToken);
  if (!loaded) {
    return jsonResponse({ error: '二维码无效或已过期，请在网页端刷新后重新扫码', code: 'qr_invalid' }, 404);
  }
  const { id, payload, rec } = loaded;
  const binding = await getQrAuthBinding(env);
  if (!rec.auth_binding || !(await constantTimeEqual(binding, rec.auth_binding))) {
    await deleteQrLoginRecord(env, id);
    return jsonResponse({ error: '二维码已失效，请刷新后重试', code: 'qr_invalid' }, 401);
  }
  if (!rec.expires_at || rec.expires_at <= nowMs || rec.state === 'expired' || rec.state === 'consumed') {
    await deleteQrLoginRecord(env, id);
    return jsonResponse({ error: '二维码已过期，请在网页端刷新后重新扫码', code: 'qr_expired' }, 410);
  }
  if (rec.state === 'approved') {
    return jsonResponse({ error: '该二维码已确认登录，请回到网页继续', code: 'qr_already_approved' }, 409);
  }

  if (rec.state === 'pending') {
    const next = {
      ...rec,
      state: 'scanned',
      scanned_at: nowMs,
      scanned_by: mobileAuth.storeId,
      scanned_device_name: mobileAuth.deviceName || '账号保险箱（AccountVault） App',
    };
    const nextPayload = await encryptRecordV2(id, next, env.ENCRYPTION_KEY);
    const upd = await env.DB.prepare(
      'UPDATE qr_auth_v2 SET payload = ? WHERE id = ? AND payload = ?'
    )
      .bind(nextPayload, id, payload)
      .run();
    if (!upd || upd.success === false || (upd.meta?.changes ?? 0) !== 1) {
      return jsonResponse({ error: '二维码状态已变化，请重新扫描', code: 'qr_conflict' }, 409);
    }
    return jsonResponse(
      {
        ok: true,
        state: 'scanned',
        browser: next.browser || '未知浏览器',
        os: next.os || '未知系统',
        ip_masked: next.ip_masked || '未知',
        created_at: next.created_at,
        scanned_at: next.scanned_at,
        expires_at: next.expires_at,
        device_name: mobileAuth.deviceName || '本机',
        zk_required: Boolean(next.zk_public_key),
        zk_public_key: next.zk_public_key || null,
      },
      200
    );
  }

  if (rec.state === 'scanned' && rec.scanned_by !== mobileAuth.storeId) {
    return jsonResponse({ error: '该二维码已被其他设备扫描，请重新生成', code: 'qr_already_scanned' }, 409);
  }
  return jsonResponse(
    {
      ok: true,
      state: 'scanned',
      browser: rec.browser || '未知浏览器',
      os: rec.os || '未知系统',
      ip_masked: rec.ip_masked || '未知',
      created_at: rec.created_at,
      scanned_at: rec.scanned_at,
      expires_at: rec.expires_at,
      device_name: mobileAuth.deviceName || '本机',
      zk_required: Boolean(rec.zk_public_key),
      zk_public_key: rec.zk_public_key || null,
    },
    200
  );
}

/**
 * POST /api/qr-login/approve：仅扫描该二维码的同一台 App 设备可以确认；
 * confirm === true 由 App 在用户完成二次确认（可选生物识别）之后提交。
 */
async function handleApproveQrLogin(request, env, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const qrToken = typeof bodyRes.data?.qr_token === 'string' ? bodyRes.data.qr_token.trim() : '';
  if (bodyRes.data?.confirm !== true) {
    return jsonResponse({ error: '缺少明确的确认标记', code: 'confirm_required' }, 400);
  }
  const loaded = await loadQrLoginRecord(env, qrToken);
  if (!loaded) return jsonResponse({ error: '二维码无效或已过期，请重新扫码', code: 'qr_invalid' }, 404);
  const { id, payload, rec } = loaded;
  const binding = await getQrAuthBinding(env);
  if (!rec.auth_binding || !(await constantTimeEqual(binding, rec.auth_binding))) {
    await deleteQrLoginRecord(env, id);
    return jsonResponse({ error: '二维码已失效，请重新扫码', code: 'qr_invalid' }, 401);
  }
  if (!rec.expires_at || rec.expires_at <= nowMs) {
    await deleteQrLoginRecord(env, id);
    return jsonResponse({ error: '二维码已过期，请在网页端刷新后重新扫码', code: 'qr_expired' }, 410);
  }
  if (rec.state === 'approved') {
    return jsonResponse({ error: '该二维码已经确认过，请回到网页继续', code: 'qr_already_approved' }, 409);
  }
  if (rec.state !== 'scanned') {
    return jsonResponse({ error: '请先扫描并核对浏览器信息，再确认登录', code: 'qr_not_scanned' }, 409);
  }
  if (rec.scanned_by !== mobileAuth.storeId) {
    return jsonResponse({ error: '只能由扫描该二维码的设备确认', code: 'qr_wrong_device' }, 403);
  }

  // v3 扫码登录：Android 在确认后提交用 Web 临时公钥封装的 VaultKey。服务端只校验信封形状并中转。
  let zkSealedKey = null;
  if (rec.zk_public_key) {
    const candidate = bodyRes.data?.zk_sealed_key;
    if (candidate === undefined || candidate === null || candidate === '') {
      return jsonResponse(
        {
          error: '该二维码要求零知识扫码登录，请升级到 AccountVault 1.4.0 或更高版本的 Android 客户端',
          code: 'client_upgrade_required',
          min_version: '1.4.0',
        },
        426
      );
    }
    zkSealedKey = await parseZkSealedKey(candidate);
    if (!zkSealedKey) {
      return jsonResponse({ error: 'zk_sealed_key 信封格式无效', code: 'invalid_zk_sealed_key' }, 400);
    }
  } else if ((await readZkVaultState(env)).enabled) {
    return jsonResponse({ error: '服务端已启用零知识加密（v3），请升级 Android 客户端后重新扫码', code: 'client_upgrade_required', min_version: '1.4.0' }, 426);
  }

  const next = {
    ...rec,
    state: 'approved',
    approved_at: nowMs,
    approved_by: mobileAuth.storeId,
    scanned_device_name: mobileAuth.deviceName || rec.scanned_device_name || '账号保险箱（AccountVault） App',
    zk_sealed_key: zkSealedKey,
  };
  const nextPayload = await encryptRecordV2(id, next, env.ENCRYPTION_KEY);
  const upd = await env.DB.prepare(
    'UPDATE qr_auth_v2 SET payload = ? WHERE id = ? AND payload = ?'
  )
    .bind(nextPayload, id, payload)
    .run();
  if (!upd || upd.success === false || (upd.meta?.changes ?? 0) !== 1) {
    return jsonResponse({ error: '二维码状态已变化，请重新扫码', code: 'qr_conflict' }, 409);
  }
  return jsonResponse({ ok: true, status: 'approved', expires_at: next.expires_at }, 200);
}

/**
 * POST /api/qr-login/poll：网页每 2 秒轮询。必须同时持有二维码里的 qr_token 与仅在网页内存中的 poll_secret。
 * 看到 approved 后以 CAS 消费，只有唯一赢家能拿到标准 HttpOnly Cookie 会话。
 */
async function handlePollQrLogin(request, env, nowMs = Date.now()) {
  const originCheck = validateOrigin(request);
  if (!originCheck.ok) return jsonResponse({ error: originCheck.error }, 403);

  // L-1：扫码登录轮询为未认证端点，按 IP 宽松限流（正常每 2 秒一次，上限 120 次/分钟）。
  const pollGate = await enforceLooseIpRateLimit(env, request, 'qr-login-poll', QR_LOGIN_POLL_IP_LIMIT, LOOSE_IP_WINDOW_MS, nowMs);
  if (pollGate.blocked) return looseRateLimitResponse(pollGate);

  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const qrToken = typeof bodyRes.data?.qr_token === 'string' ? bodyRes.data.qr_token.trim() : '';
  const pollSecret = typeof bodyRes.data?.poll_secret === 'string' ? bodyRes.data.poll_secret : '';
  if (!qrToken || !pollSecret) {
    return jsonResponse({ error: '缺少二维码令牌或轮询密钥', code: 'qr_invalid' }, 400);
  }

  const loaded = await loadQrLoginRecord(env, qrToken);
  if (!loaded) return jsonResponse({ error: '二维码无效、已过期或已使用', code: 'qr_invalid' }, 401);
  const { id, payload, rec } = loaded;

  const binding = await getQrAuthBinding(env);
  const pollHash = await hashQrPollSecret(env, pollSecret);
  if (
    !rec.auth_binding ||
    !(await constantTimeEqual(binding, rec.auth_binding)) ||
    !rec.poll_hash ||
    !(await constantTimeEqual(pollHash, rec.poll_hash))
  ) {
    return jsonResponse({ error: '轮询密钥无效', code: 'qr_invalid' }, 401);
  }

  if (!rec.expires_at || rec.expires_at <= nowMs) {
    await deleteQrLoginRecord(env, id);
    return jsonResponse({ ok: true, status: 'expired', expires_at: rec.expires_at || 0, server_now: nowMs }, 200);
  }

  if (rec.state === 'pending' || rec.state === 'scanned') {
    return jsonResponse(
      { ok: true, status: rec.state, expires_at: rec.expires_at, server_now: nowMs },
      200
    );
  }

  if (rec.state !== 'approved') {
    await deleteQrLoginRecord(env, id);
    return jsonResponse({ ok: false, error: '二维码已失效，请刷新二维码', code: 'qr_consumed' }, 409);
  }
  if (rec.zk_public_key && (typeof rec.zk_sealed_key !== 'string' || !rec.zk_sealed_key)) {
    return jsonResponse({ ok: false, error: '零知识登录密钥尚未就绪，请重新扫码', code: 'zk_sealed_key_missing' }, 409);
  }

  // 消费并作废：先 CAS approved -> consumed；只有一个轮询请求可以成功
  const consumed = { ...rec, state: 'consumed', consumed_at: nowMs };
  const consumedPayload = await encryptRecordV2(id, consumed, env.ENCRYPTION_KEY);
  const consumeRes = await env.DB.prepare(
    'UPDATE qr_auth_v2 SET payload = ? WHERE id = ? AND payload = ?'
  )
    .bind(consumedPayload, id, payload)
    .run();
  await deleteQrLoginRecord(env, id);
  if (!consumeRes || consumeRes.success === false || (consumeRes.meta?.changes ?? 0) !== 1) {
    return jsonResponse({ ok: false, error: '二维码已被使用，请刷新二维码', code: 'qr_consumed' }, 409);
  }

  // M-7：换发新的网页 Cookie 会话前，先撤销本次请求携带的旧 Cookie 会话（防扫码登录会话固定/残留）。
  const previousSession = await verifySession(request, env, nowMs);
  if (previousSession?.sid) {
    const prevId = await sessionStoreId(env, previousSession.sid);
    // NEW-L1：旧会话撤销是消费二维码后的最佳努力清理，不能因其失败把已成功登录变成 500。
    await env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(prevId).run().catch(() => {});
  }

  const session = await createServerSession(request, env, nowMs);
  const cookieHeader = buildSessionCookieHeader(env, session.token, SESSION_ABSOLUTE_TTL_SECONDS, request);
  return jsonResponse(
    {
      ok: true,
      status: 'consumed',
      authenticated: true,
      csrfToken: session.csrfToken,
      serverNow: nowMs,
      expiresAt: session.expiresAt,
      idleTimeoutSeconds: SESSION_IDLE_TIMEOUT_SECONDS,
      zk_required: Boolean(rec.zk_public_key),
      zk_sealed_key: rec.zk_public_key ? rec.zk_sealed_key || null : null,
    },
    200,
    { 'Set-Cookie': cookieHeader }
  );
}

/* ==================== 双端已登录会话列表与逐个清退 ==================== */

async function handleListSessions(env, session, mobileAuth, nowMs = Date.now(), ctx = null) {
  const currentWebId = session?.sid ? await sessionStoreId(env, session.sid) : null;
  const currentMobileId = mobileAuth?.storeId || null;
  const out = [];
  const deadWeb = [];

  const webRes = await env.DB.prepare('SELECT id, payload FROM admin_sessions_v2').all();
  for (const row of webRes?.results || []) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      const expired = !rec.expires_at || rec.expires_at <= nowMs;
      const idle = typeof rec.last_active_at === 'number' &&
        nowMs - rec.last_active_at > SESSION_IDLE_TIMEOUT_SECONDS * 1000;
      if (rec.revoked !== 0 || expired || idle) {
        deadWeb.push(row.id);
        continue;
      }
      out.push({
        id: row.id,
        type: 'web',
        deviceName: `${rec.browser || '未知浏览器'} · ${rec.os || '未知系统'}`,
        browser: rec.browser || '未知浏览器',
        os: rec.os || '未知系统',
        ipMasked: rec.ip_masked || '未知',
        createdAt: Number(rec.created_at) || 0,
        lastActiveAt: Number(rec.last_active_at) || 0,
        expiresAt: Number(rec.expires_at) || 0,
        current: Boolean(currentWebId && row.id === currentWebId),
      });
    } catch {
      deadWeb.push(row.id);
    }
  }
  if (deadWeb.length > 0) {
    // M-3：列表热路径只读过滤；过期会话的物理删除延后到响应之外执行。
    const cleanup = (async () => {
      for (let i = 0; i < deadWeb.length; i += CLEANUP_BATCH_SIZE) {
        await env.DB.batch(
          deadWeb.slice(i, i + CLEANUP_BATCH_SIZE).map((id) => env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(id))
        ).catch(() => {});
      }
    })().catch(() => {});
    if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(cleanup);
  }

  const mobileRes = await env.DB.prepare('SELECT id, payload FROM mobile_devices_v2').all();
  for (const row of mobileRes?.results || []) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      if (rec.revoked !== 0 || !rec.expires_at || rec.expires_at <= nowMs) continue;
      out.push({
        id: row.id,
        type: 'mobile',
        deviceName: sanitizeMobileDeviceName(rec.device_name),
        browser: '账号保险箱（AccountVault） App',
        os: 'Android',
        ipMasked: '—',
        createdAt: Number(rec.created_at) || 0,
        lastActiveAt: Number(rec.last_active_at) || 0,
        expiresAt: Number(rec.expires_at) || 0,
        current: Boolean(currentMobileId && row.id === currentMobileId),
      });
    } catch {
      // purgeExpiredMobileDevices 已负责清理损坏记录
    }
  }

  out.sort((a, b) => b.lastActiveAt - a.lastActiveAt);
  return jsonResponse({ ok: true, sessions: out, serverNow: nowMs }, 200);
}

async function handleDeleteSessionById(rawId, env, session, mobileAuth, request) {
  let id = rawId;
  try {
    id = decodeURIComponent(rawId);
  } catch {
    // 保留原值
  }
  if (!/^(session|mdev):[A-Za-z0-9_-]{43}$/.test(id)) {
    return jsonResponse({ error: '无效的会话标识' }, 400);
  }
  const currentWebId = session?.sid ? await sessionStoreId(env, session.sid) : null;
  const currentMobileId = mobileAuth?.storeId || null;

  if (id.startsWith('session:')) {
    let res;
    try {
      res = await env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(id).run();
    } catch {
      res = null;
    }
    if (!res || res.success === false || typeof res.meta?.changes !== 'number') {
      return jsonResponse({ error: '服务端会话撤销失败，请稍后重试', code: 'session_delete_failed' }, 500);
    }
    if (res.meta.changes === 0) return jsonResponse({ error: '该网页会话不存在或已失效' }, 404);
    const isCurrent = Boolean(currentWebId && id === currentWebId);
    const headers = isCurrent ? { 'Set-Cookie': buildSessionCookieHeader(env, '', 0, request) } : {};
    return jsonResponse({ ok: true, id, current: isCurrent, message: '已退出该网页设备' }, 200, headers);
  }

  let res;
  try {
    res = await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run();
  } catch {
    res = null;
  }
  if (!res || res.success === false || typeof res.meta?.changes !== 'number') {
    return jsonResponse({ error: '移动设备会话撤销失败，请稍后重试', code: 'session_delete_failed' }, 500);
  }
  if (res.meta.changes === 0) return jsonResponse({ error: '该移动设备不存在或已失效' }, 404);
  return jsonResponse(
    { ok: true, id, current: Boolean(currentMobileId && id === currentMobileId), message: '已退出该移动设备' },
    200
  );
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
// 仅用于内部筛选的保留标签，绝不应写入账号或自定义标签
const INTERNAL_TAG_SENTINELS = new Set(['__overview__', '__all__', '__untagged__']);
// L-3：批量文本格式以换行分行、以 `----` 分列；这些字符会让导出结构歧义，普通写入接口予以拒绝。
const TEXT_EXPORT_UNSAFE_RE = /----|[\r\n]/;

// 标签名是否属于系统保留（全部分组 / 未分组 / 内部哨兵标签）
function isReservedCustomTagName(name) {
  const trimmed = String(name || '').trim();
  const lower = trimmed.toLowerCase();
  if (trimmed === '未分组' || trimmed === '全部账号') return true;
  return INTERNAL_TAG_SENTINELS.has(lower);
}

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
    if (INTERNAL_TAG_SENTINELS.has(trimmed.toLowerCase())) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
    if (out.length >= MAX_TAGS_PER_ACCOUNT) break;
  }
  return out;
}

async function loadSavedCustomTagsResult(env) {
  const row = await getVaultMeta(env.DB, TAGS_META_KEY);
  if (!row) return { ok: true, tags: [] };
  try {
    const dec = await decryptRecord(TAGS_META_AAD_ID, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
    return { ok: true, tags: normalizeTags(dec.data?.tags || []) };
  } catch {
    return { ok: false, tags: [], error: 'tag_metadata_unreadable' };
  }
}

async function loadSavedCustomTags(env) {
  return (await loadSavedCustomTagsResult(env)).tags;
}

function tagMetadataUnreadableResponse() {
  return jsonResponse(
    { error: '自定义标签元数据无法解密；为保护原有标签，已拒绝任何覆盖写入', code: 'tag_metadata_unreadable' },
    422
  );
}

async function saveCustomTags(env, tags) {
  const clean = normalizeTags(tags);
  const payload = await encryptRecordV2(TAGS_META_AAD_ID, { tags: clean }, env.ENCRYPTION_KEY);
  await setVaultMeta(env.DB, TAGS_META_KEY, payload);
  return clean;
}

async function mergeCustomTags(env, newTags) {
  if (!newTags || newTags.length === 0) return;
  const loaded = await loadSavedCustomTagsResult(env);
  if (!loaded.ok) {
    const err = new Error('tag_metadata_unreadable');
    err.code = 'tag_metadata_unreadable';
    throw err;
  }
  const existing = loaded.tags;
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

function validateAndNormalizeAccount(raw, existingData = null, options = {}) {
  // options.allowTextUnsafe：仅供加密 JSON 备份恢复使用（JSON 不存在分隔符/换行歧义，可完整保留历史数据）。
  const allowTextUnsafe = options?.allowTextUnsafe === true;
  const account = typeof raw?.account === 'string' ? raw.account.trim() : '';
  const email = typeof raw?.email === 'string' ? raw.email.trim() : '';

  if (account.length > MAX_ACCOUNT_LEN) {
    return { error: `账号长度不能超过 ${MAX_ACCOUNT_LEN} 个字符` };
  }
  if (email.length > MAX_EMAIL_LEN) {
    return { error: `邮箱长度不能超过 ${MAX_EMAIL_LEN} 个字符` };
  }
  // 仅在「新填/改动」的值上拦截；历史上已存在的这类字段仍可原样保留或改为安全值，不阻断编辑。
  const existingAccount = typeof existingData?.account === 'string' ? existingData.account.trim() : '';
  const existingEmail = typeof existingData?.email === 'string' ? existingData.email.trim() : '';
  if (!allowTextUnsafe && TEXT_EXPORT_UNSAFE_RE.test(account) && account !== existingAccount) {
    return { error: '账号不能包含 ---- 或换行符（会破坏批量文本导出格式）；请调整内容，或改用加密 JSON 备份保存' };
  }
  if (!allowTextUnsafe && TEXT_EXPORT_UNSAFE_RE.test(email) && email !== existingEmail) {
    return { error: '邮箱不能包含 ---- 或换行符（会破坏批量文本导出格式）；请调整内容，或改用加密 JSON 备份保存' };
  }
  if (email && !EMAIL_REGEX.test(email)) {
    return { error: '邮箱格式不正确' };
  }
  if (!account && !email) {
    return { error: '账号和邮箱至少填写一项' };
  }

  let password = typeof raw?.password === 'string' ? raw.password : '';
  const passwordFromInput = password.length > 0;
  if (!password && existingData) {
    password = existingData.password || '';
  }
  if (!password) {
    return { error: '请输入账号密码' };
  }
  if (password.length > MAX_PASSWORD_LEN) {
    return { error: `密码长度不能超过 ${MAX_PASSWORD_LEN} 个字符` };
  }
  if (
    !allowTextUnsafe &&
    passwordFromInput &&
    password !== (existingData?.password || '') &&
    TEXT_EXPORT_UNSAFE_RE.test(password)
  ) {
    return { error: '密码不能包含 ---- 或换行符（会破坏批量文本导出格式）；请改用加密 JSON 备份保存此类密码' };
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

  let tags;
  if (Array.isArray(raw?.tags)) {
    // L-3：普通创建/更新显式传入系统保留标签时直接 400，不再被 normalizeTags 静默过滤掉。
    // 备份恢复（allowTextUnsafe）为兼容历史数据仍沿用 normalizeTags 过滤。
    if (!allowTextUnsafe && raw.tags.some((t) => typeof t === 'string' && isReservedCustomTagName(t))) {
      return { error: '标签名不能使用系统保留标签（__overview__、__all__、__untagged__、未分组、全部账号）' };
    }
    tags = normalizeTags(raw.tags);
  } else {
    tags = normalizeTags(existingData?.tags || []);
  }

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
    // 时间戳存在密文里；旧数据迁移前仍回退到列值
    created_at: typeof decrypted.created_at === 'number' ? decrypted.created_at : row.created_at,
    updated_at: typeof decrypted.updated_at === 'number' ? decrypted.updated_at : row.updated_at,
    broken: false,
  };
}

// 账号的创建/更新时间存在密文里；写回时统一用这个函数补上（旧数据回退到明文列的时间）
function withAccountTimestamps(data, row, updatedAt) {
  const createdAt =
    typeof data.created_at === 'number' ? data.created_at : row && typeof row.created_at === 'number' && row.created_at > 0 ? row.created_at : updatedAt;
  return { ...data, created_at: createdAt, updated_at: updatedAt };
}

/**
 * 列出账号元数据与自定义标签列表（不返回密码与 2FA 种子明文）
 */
async function handleListAccounts(env, options = {}) {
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

  const tags = Array.from(tagSet.values());
  const nowMs = Date.now();

  // App 无感分页模式：仍对元数据做统一筛选/排序，但只回传当前页与全局汇总；
  // 网页端不带分页参数时继续返回原来的全量结构，保持 100% 兼容。
  if (options.paginated) {
    const group = String(options.group || '').trim();
    const query = String(options.q || '').trim().toLowerCase().slice(0, 128);
    const sort = String(options.sort || 'updated').trim().toLowerCase();
    const limit = Math.min(100, Math.max(1, Math.floor(Number(options.limit)) || 40));
    const offset = Math.max(0, Math.floor(Number(options.offset)) || 0);

    const tagCounts = tags.map((name) => ({
      name,
      count: accounts.filter((item) =>
        item.tags.some((tag) => tag.toLowerCase() === name.toLowerCase())
      ).length,
    }));
    const summary = {
      total: accounts.length,
      withTotp: accounts.filter((item) => item.has_totp && !item.broken).length,
      untagged: accounts.filter((item) => item.tags.length === 0).length,
      tagCounts,
    };

    const filtered = accounts.filter((item) => {
      if (group && group !== '__ALL__' && group !== '全部账号') {
        if (group === '__UNTAGGED__' || group === '未分组') {
          if (item.tags.length !== 0) return false;
        } else if (!item.tags.some((tag) => tag.toLowerCase() === group.toLowerCase())) {
          return false;
        }
      }
      if (!query) return true;
      return (
        (item.account || '').toLowerCase().includes(query) ||
        (item.email || '').toLowerCase().includes(query) ||
        item.tags.some((tag) => tag.toLowerCase().includes(query))
      );
    });

    const accountName = (item) => (item.account || item.email || '').toLowerCase();
    if (sort === 'account_asc' || sort === 'name') {
      filtered.sort((a, b) => accountName(a).localeCompare(accountName(b), 'zh-Hans-CN') || a.id.localeCompare(b.id));
    } else if (sort === 'account_desc') {
      filtered.sort((a, b) => accountName(b).localeCompare(accountName(a), 'zh-Hans-CN') || a.id.localeCompare(b.id));
    } else if (sort === 'created') {
      filtered.sort((a, b) => (b.created_at || 0) - (a.created_at || 0) || a.id.localeCompare(b.id));
    } else {
      filtered.sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0) || a.id.localeCompare(b.id));
    }

    const page = filtered.slice(offset, offset + limit);
    return jsonResponse(
      {
        accounts: page,
        tags,
        decryptFailedCount,
        legacyV1Count,
        serverNow: nowMs,
        total: filtered.length,
        hasMore: offset + page.length < filtered.length,
        nextOffset: offset + page.length,
        summary,
      },
      200
    );
  }

  return jsonResponse(
    {
      accounts,
      tags,
      decryptFailedCount,
      legacyV1Count,
      serverNow: nowMs,
    },
    200
  );
}

/**
 * 服务端基于权威时间批量计算 TOTP 验证码
 * options.ids（可选）只算这些记录；options.windows（1-10）一次预取连续窗口，减少轮询次数
 */
async function handleGetTotpCodes(env, options = {}) {
  const nowMs = Date.now();
  const windows = Number(options.windows) || 2;
  const hasIds = Array.isArray(options.ids);
  const ids = hasIds ? options.ids.filter((id) => isValidRecordId(id)).slice(0, 300) : [];
  let rows;
  if (hasIds) {
    rows = ids.length > 0 ? await listRawAccountsByIds(env.DB, ids) : [];
  } else {
    rows = await listRawAccounts(env.DB);
  }
  const codes = {};

  for (const row of rows) {
    try {
      const res = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      if (res.data?.totp_secret) {
        codes[row.id] = await generateTotpWindowList(
          res.data.totp_secret,
          {
            algorithm: res.data.totp_algorithm || DEFAULT_TOTP_CONFIG.algorithm,
            digits: res.data.totp_digits || DEFAULT_TOTP_CONFIG.digits,
            period: res.data.totp_period || DEFAULT_TOTP_CONFIG.period,
          },
          nowMs,
          windows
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
  if (parsed.data.tags.length > 0) {
    const tagMetaPreflight = await loadSavedCustomTagsResult(env);
    if (!tagMetaPreflight.ok) return tagMetadataUnreadableResponse();
  }

  const id = crypto.randomUUID();
  const now = Date.now();
  // 创建/更新时间一并写进密文，D1 的 created_at / updated_at 列固定写 0
  const recordData = { ...parsed.data, created_at: now, updated_at: now };
  const encryptedPayload = await encryptRecordV2(id, recordData, env.ENCRYPTION_KEY);

  await insertRawAccount(env.DB, { id, payload: encryptedPayload });

  if (parsed.data.tags.length > 0) {
    await mergeCustomTags(env, parsed.data.tags);
  }

  return jsonResponse(
    {
      account: toAccountMetadata(
        { id, version: 1 },
        recordData,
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
  if (parsed.data.tags.length > 0) {
    const tagMetaPreflight = await loadSavedCustomTagsResult(env);
    if (!tagMetaPreflight.ok) return tagMetadataUnreadableResponse();
  }

  const now = Date.now();
  const createdAt = typeof existingDecrypted.data.created_at === 'number' ? existingDecrypted.data.created_at : existing.created_at;
  const recordData = { ...parsed.data, created_at: createdAt, updated_at: now };
  const encryptedPayload = await encryptRecordV2(id, recordData, env.ENCRYPTION_KEY);

  const changes = await updateRawAccountWithVersion(env.DB, {
    id,
    payload: encryptedPayload,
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
        { id, version: expectedVersion + 1 },
        recordData,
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
    const zkNow = await readZkVaultState(env);
    if (zkNow.state !== 'legacy') {
      return jsonResponse(
        {
          error: '服务端已启用零知识加密（v3）或正在迁移，旧客户端删除请求已拒绝',
          code: zkNow.state === 'migrating' ? 'migration_in_progress' : 'client_upgrade_required',
          min_version: '1.4.0',
        },
        426
      );
    }
    return jsonResponse({ error: '账号记录不存在' }, 404);
  }
  return jsonResponse({ ok: true, id }, 200);
}

/* ==================== 自定义标签管理 API ==================== */

async function handleListTags(env) {
  const loaded = await loadSavedCustomTagsResult(env);
  if (!loaded.ok) return tagMetadataUnreadableResponse();
  return jsonResponse({ tags: loaded.tags }, 200);
}

async function handleCreateTag(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const rawName = typeof bodyRes.data?.name === 'string' ? bodyRes.data.name.trim() : '';
  if (!rawName || rawName.length > MAX_TAG_LEN) {
    return jsonResponse({ error: `标签名称不能为空且不能超过 ${MAX_TAG_LEN} 个字符` }, 400);
  }
  if (isReservedCustomTagName(rawName)) {
    return jsonResponse({ error: '不能使用系统保留分组名' }, 400);
  }

  const existingLoaded = await loadSavedCustomTagsResult(env);
  if (!existingLoaded.ok) return tagMetadataUnreadableResponse();
  const existing = existingLoaded.tags;
  if (existing.some((t) => t.toLowerCase() === rawName.toLowerCase())) {
    return jsonResponse({ error: '该标签已存在' }, 409);
  }
  const updated = await saveCustomTags(env, [...existing, rawName]);
  return jsonResponse({ ok: true, tags: updated }, 201);
}

/**
 * M-5：对包含指定标签的账号逐个用乐观锁（version CAS）更新标签。
 * - 每批 ≤100 条，并逐条校验 meta.changes；changes=0 视为并发冲突。
 * - 每轮基于最新快照重算；冲突的账号最多重试 3 轮，仍在冲突则如实返回 conflicts，绝不虚报 updatedAccounts。
 * - 只在全部账号更新成功后，调用方才写入 vault_meta 的自定义标签（见 handleRenameTag / handleDeleteTag）。
 */
async function updateAccountsForTagChange(env, { matchName, transformTags, nowMs = Date.now() }) {
  const targetLower = String(matchName).toLowerCase();
  const doneIds = new Set();
  let updatedAccounts = 0;
  let lastConflicts = [];
  const MAX_ROUNDS = 3;
  for (let round = 0; round < MAX_ROUNDS; round++) {
    const rows = await listRawAccounts(env.DB);
    const ops = [];
    for (const row of rows) {
      if (doneIds.has(row.id)) continue;
      try {
        const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
        const currentTags = normalizeTags(dec.data.tags || []);
        if (!currentTags.some((t) => t.toLowerCase() === targetLower)) continue;
        const nextTags = normalizeTags(transformTags(currentTags));
        const nextData = withAccountTimestamps({ ...dec.data, tags: nextTags }, row, nowMs);
        const newPayload = await encryptRecordV2(row.id, nextData, env.ENCRYPTION_KEY);
        ops.push({
          stmt: updateRawAccountStmt(env.DB, { id: row.id, payload: newPayload, expectedVersion: row.version ?? 1 }),
          meta: { id: row.id },
          expectChanges: 1,
          verify: () => accountPayloadMatches(env.DB, row.id, newPayload),
        });
      } catch {
        // 无法解密的记录保持原样，不覆盖
      }
    }
    if (ops.length === 0) return { updatedAccounts, conflicts: [], failed: null };
    const result = await runCheckedWriteBatch(env.DB, ops.map((op) => [op]));
    for (const item of result.applied) {
      if (!doneIds.has(item.id)) {
        doneIds.add(item.id);
        updatedAccounts++;
      }
    }
    if (result.failed) return { updatedAccounts, conflicts: result.conflicts, failed: result.failed };
    lastConflicts = result.conflicts;
    if (lastConflicts.length === 0) return { updatedAccounts, conflicts: [], failed: null };
  }
  return { updatedAccounts, conflicts: lastConflicts, failed: null };
}

function tagChangeWriteFailureResponse(accountResult, metadataTouched) {
  const partial = accountResult.updatedAccounts > 0;
  return jsonResponse(
    {
      ok: false,
      partial,
      error: `账号标签更新过程中数据库写入失败（已成功 ${accountResult.updatedAccounts} 条${metadataTouched ? '' : '，自定义标签未修改'}）；请刷新后重试`,
      updatedAccounts: accountResult.updatedAccounts,
      conflictCount: accountResult.conflicts.length,
    },
    500
  );
}

function tagChangeConflictResponse(accountResult) {
  return jsonResponse(
    {
      ok: false,
      partial: accountResult.updatedAccounts > 0,
      error: `有 ${accountResult.conflicts.length} 条账号因并发修改未能更新标签；已更新 ${accountResult.updatedAccounts} 条，自定义标签保持不变，请重试`,
      updatedAccounts: accountResult.updatedAccounts,
      conflictCount: accountResult.conflicts.length,
      conflicts: accountResult.conflicts.map((c) => c.id).filter(Boolean).slice(0, 50),
    },
    409
  );
}

async function handleRenameTag(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const oldName = typeof bodyRes.data?.oldName === 'string' ? bodyRes.data.oldName.trim() : '';
  const newName = typeof bodyRes.data?.newName === 'string' ? bodyRes.data.newName.trim() : '';
  if (!oldName || !newName || newName.length > MAX_TAG_LEN) {
    return jsonResponse({ error: `标签名称不能为空且不能超过 ${MAX_TAG_LEN} 个字符` }, 400);
  }
  if (isReservedCustomTagName(newName)) {
    return jsonResponse({ error: '不能使用系统保留分组名' }, 400);
  }

  const oldLower = oldName.toLowerCase();
  const newLower = newName.toLowerCase();
  const existingTagMeta = await loadSavedCustomTagsResult(env);
  if (!existingTagMeta.ok) return tagMetadataUnreadableResponse();
  const existingTags = existingTagMeta.tags;
  // 先在内存中算出目标标签列表，但先不改 vault_meta —— 必须等账号全部更新成功后再写。
  const replaced = [];
  for (const t of existingTags) {
    if (t.toLowerCase() === oldLower) {
      if (!replaced.some((x) => x.toLowerCase() === newLower)) replaced.push(newName);
    } else {
      replaced.push(t);
    }
  }
  if (!replaced.some((t) => t.toLowerCase() === newLower)) {
    replaced.push(newName);
  }

  const accountResult = await updateAccountsForTagChange(env, {
    matchName: oldName,
    transformTags: (currentTags) => currentTags.map((t) => (t.toLowerCase() === oldLower ? newName : t)),
    nowMs: Date.now(),
  });
  if (accountResult.failed) return tagChangeWriteFailureResponse(accountResult, false);
  if (accountResult.conflicts.length > 0) return tagChangeConflictResponse(accountResult);

  let updatedTags;
  try {
    updatedTags = await saveCustomTags(env, replaced);
  } catch {
    return jsonResponse(
      {
        ok: false,
        partial: accountResult.updatedAccounts > 0,
        error: `账号标签已更新 ${accountResult.updatedAccounts} 条，但自定义标签元数据保存失败，请重试`,
        updatedAccounts: accountResult.updatedAccounts,
      },
      500
    );
  }
  return jsonResponse({ ok: true, tags: updatedTags, updatedAccounts: accountResult.updatedAccounts }, 200);
}

async function handleDeleteTag(request, env) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const name = typeof bodyRes.data?.name === 'string' ? bodyRes.data.name.trim() : '';
  if (!name) return jsonResponse({ error: '缺少标签名称' }, 400);

  const nameLower = name.toLowerCase();
  const existingTagMeta = await loadSavedCustomTagsResult(env);
  if (!existingTagMeta.ok) return tagMetadataUnreadableResponse();
  const existingTags = existingTagMeta.tags;
  const remaining = existingTags.filter((t) => t.toLowerCase() !== nameLower);

  const accountResult = await updateAccountsForTagChange(env, {
    matchName: name,
    transformTags: (currentTags) => currentTags.filter((t) => t.toLowerCase() !== nameLower),
    nowMs: Date.now(),
  });
  if (accountResult.failed) return tagChangeWriteFailureResponse(accountResult, false);
  if (accountResult.conflicts.length > 0) return tagChangeConflictResponse(accountResult);

  let updatedTags;
  try {
    updatedTags = await saveCustomTags(env, remaining);
  } catch {
    return jsonResponse(
      {
        ok: false,
        partial: accountResult.updatedAccounts > 0,
        error: `已从 ${accountResult.updatedAccounts} 条账号移除标签，但自定义标签元数据保存失败，请重试`,
        updatedAccounts: accountResult.updatedAccounts,
      },
      500
    );
  }
  return jsonResponse({ ok: true, tags: updatedTags, updatedAccounts: accountResult.updatedAccounts }, 200);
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

/**
 * 导入合并规则（对已有账号再导一行时）：
 * - 密码永远用新行；
 * - 新行是「邮箱----密码」这种拿邮箱当账号的写法时，不覆盖原来单独填的账号名；
 * - 新行没写 2FA 种子（两段式 账号----密码，或种子留空）→ 保留原来的种子及其算法/位数/周期；
 * - 新行没写邮箱 → 保留原来的邮箱。
 * 要清掉种子请在编辑弹窗里点「清除 2FA」。
 */
function mergeImportedAccount(existing, incoming) {
  const hasNewTotp = Boolean(incoming.totp_secret);
  const hasOldTotp = Boolean(existing && existing.totp_secret);
  const useNewTotp = hasNewTotp || !hasOldTotp;
  return {
    ...incoming,
    // 导入行把邮箱填在「账号」位置（account === email）时，别把原有账号名冲掉
    account: existing?.account && (!incoming.account || incoming.account === incoming.email)
      ? existing.account
      : incoming.account,
    email: incoming.email || (existing && existing.email) || '',
    totp_secret: useNewTotp ? incoming.totp_secret || '' : existing.totp_secret,
    totp_algorithm: useNewTotp ? incoming.totp_algorithm : existing.totp_algorithm || incoming.totp_algorithm,
    totp_digits: useNewTotp ? incoming.totp_digits : existing.totp_digits || incoming.totp_digits,
    totp_period: useNewTotp ? incoming.totp_period : existing.totp_period || incoming.totp_period,
  };
}

async function handleBatchTextImport(request, env) {
  const bodyRes = await readJsonBodySafe(request, MAX_BACKUP_BODY_BYTES);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const rawTag = typeof bodyRes.data?.tag === 'string' ? bodyRes.data.tag.trim() : '';
  if (!rawTag || rawTag.toLowerCase() === '__all__' || rawTag === '全部账号') {
    return jsonResponse(
      { error: '文本导入仅支持在具体标签分组内进行，请先进入目标标签分组后再导入' },
      400
    );
  }

  // L-3：拒绝内部保留哨兵标签（__overview__ 等）与超长标签，不再静默截断/写入后又被过滤。
  const targetTag = rawTag === '__UNTAGGED__' ? '__UNTAGGED__' : rawTag;
  const targetTags = targetTag === '__UNTAGGED__' ? [] : normalizeTags([targetTag]);
  if (rawTag !== '__UNTAGGED__' && (rawTag.length > MAX_TAG_LEN || isReservedCustomTagName(rawTag) || targetTags.length === 0)) {
    return jsonResponse(
      { error: `目标标签名无效：不能使用系统保留标签，且长度不能超过 ${MAX_TAG_LEN} 个字符` },
      400
    );
  }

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
  if (targetTags.length > 0) {
    const tagMetaPreflight = await loadSavedCustomTagsResult(env);
    if (!tagMetaPreflight.ok) return tagMetadataUnreadableResponse();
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
      dedupedMap.set(key, mergeImportedAccount(dedupedMap.get(key), parsed.data));
    } else {
      dedupedMap.set(key, parsed.data);
    }
  }

  // 第二阶段：扫描当前标签分组内的已有记录，按「账号/邮箱」维度匹配（多条同键时最新的优先）
  const existingRows = await listRawAccounts(env.DB);
  const existingList = [];

  for (const row of existingRows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const itemTags = normalizeTags(dec.data.tags || []);
      if (!rowBelongsToGroup(itemTags, targetTag)) continue;

      const key = getAccountEmailKey(dec.data.account, dec.data.email);
      if (!key) continue;
      const updatedAt = typeof dec.data.updated_at === 'number' ? dec.data.updated_at : Number(row.updated_at) || 0;
      existingList.push({ row, data: dec.data, tags: itemTags, key, updatedAt });
    } catch {
      // 跳过损坏记录，不覆盖
    }
  }
  existingList.sort((a, b) => b.updatedAt - a.updatedAt);
  const existingGroupMap = new Map();
  for (const item of existingList) {
    const entry = { row: item.row, data: item.data, tags: item.tags };
    if (!existingGroupMap.has(item.key)) existingGroupMap.set(item.key, entry);
    // 顺带用「账号名」也建一个别名索引：这样 账号----新密码 也能匹配到同时填了邮箱的已有账号
    const accountAlias = String(item.data.account || '').trim().toLowerCase();
    if (accountAlias && !existingGroupMap.has(accountAlias)) existingGroupMap.set(accountAlias, entry);
  }

  const now = Date.now();
  const units = [];

  for (const [key, itemData] of dedupedMap.entries()) {
    const match = existingGroupMap.get(key);

    if (match) {
      if (targetTag === '__UNTAGGED__' || match.tags.length <= 1) {
        // 仅属于当前分组 -> 原地更新：新行改了密码，但没写种子/邮箱的字段保留原值
        const mergedData = withAccountTimestamps(
          { ...mergeImportedAccount(match.data, itemData), tags: targetTags },
          match.row,
          now
        );
        const encryptedPayload = await encryptRecordV2(match.row.id, mergedData, env.ENCRYPTION_KEY);
        units.push([{
          stmt: updateRawAccountStmt(env.DB, {
            id: match.row.id,
            payload: encryptedPayload,
            expectedVersion: match.row.version ?? 1,
          }),
          meta: { kind: 'update', id: match.row.id, countAs: 'updated' },
          expectChanges: 1,
          verify: () => accountPayloadMatches(env.DB, match.row.id, encryptedPayload),
        }]);
      } else {
        // 原记录同时属于多个标签分组 -> 从原记录剥离当前标签（保护其他平台），并在当前分组写入新记录
        const remainingTags = match.tags.filter((t) => t.toLowerCase() !== targetTag.toLowerCase());
        const detachedData = withAccountTimestamps({ ...match.data, tags: remainingTags }, match.row, now);
        const detachedPayload = await encryptRecordV2(match.row.id, detachedData, env.ENCRYPTION_KEY);
        const newId = crypto.randomUUID();
        const newData = withAccountTimestamps({ ...mergeImportedAccount(match.data, itemData), tags: targetTags }, null, now);
        const encryptedPayload = await encryptRecordV2(newId, newData, env.ENCRYPTION_KEY);
        const sourceVersion = match.row.version ?? 1;
        const detachOp = {
          stmt: updateRawAccountStmt(env.DB, {
            id: match.row.id,
            payload: detachedPayload,
            expectedVersion: sourceVersion,
          }),
          meta: { kind: 'update', action: 'detach', id: match.row.id, countAs: 'updated' },
          expectChanges: 1,
          verify: () => accountPayloadMatches(env.DB, match.row.id, detachedPayload),
        };
        // NEW-M1：attach 只在前序 detach 已到达 (detachedPayload, sourceVersion+1) 时插入，
        // 两条语句作为同一 unit 永不跨 db.batch；detach 冲突时不会留下重复账号。
        const attachOp = {
          stmt: insertRawAccountAfterDetachStmt(env.DB, {
            id: newId,
            payload: encryptedPayload,
            sourceId: match.row.id,
            sourcePayload: detachedPayload,
            detachedVersion: sourceVersion + 1,
          }),
          meta: { kind: 'insert', action: 'attach', id: newId, countAs: 'attached', sourceId: match.row.id },
          expectChanges: 1,
          verify: () => accountPayloadMatches(env.DB, newId, encryptedPayload),
        };
        units.push([detachOp, attachOp]);
      }
    } else {
      const id = crypto.randomUUID();
      const newData = withAccountTimestamps(itemData, null, now);
      const encryptedPayload = await encryptRecordV2(id, newData, env.ENCRYPTION_KEY);
      units.push([{
        stmt: insertRawAccountStmt(env.DB, { id, payload: encryptedPayload }),
        meta: { kind: 'insert', id, countAs: 'imported' },
        expectChanges: 1,
        verify: () => accountPayloadMatches(env.DB, id, encryptedPayload),
      }]);
    }
  }

  // M-5：分片 ≤100 条执行并逐条校验 meta.changes；冲突/失败不计入成功数，如实返回 partial 与冲突明细。
  const writeResult = await runCheckedWriteBatch(env.DB, units, { stopOnConflict: true });
  let imported = 0;
  let updated = 0;
  let attached = 0;
  for (const item of writeResult.applied) {
    if (item.countAs === 'imported') imported++;
    else if (item.countAs === 'updated') updated++;
    else if (item.countAs === 'attached') attached++;
  }
  // 多标签剥离分支会同时产生一条 detach update（countAs=updated）与一条 attach insert（countAs=attached）；
  // 判断 partial / 是否需要 mergeCustomTags 必须看「实际生效的写入语句数」，不能只看 imported+updated。
  const appliedOps = writeResult.applied.length;
  const conflictCount = writeResult.conflicts.length;
  const countFields = { imported, updated, attached };
  const conflictDetails = writeResult.conflicts
    .map((c) => ({ id: c.id, action: c.action || c.kind || 'write', reason: c.reason }))
    .slice(0, 50);
  let tagMetaError = null;

  if (appliedOps > 0 && targetTags.length > 0) {
    try {
      await mergeCustomTags(env, targetTags);
    } catch (err) {
      // NEW-L2：标签元数据失败不能短路/掩盖已经发生的账号写入结果与冲突明细。
      tagMetaError = err instanceof Error ? err.message : '自定义标签元数据保存失败';
    }
  }

  const withTagMeta = (payload) => (tagMetaError ? { ...payload, tagMetaError } : payload);

  if (writeResult.failed) {
    const isUnitConflict = writeResult.failed.code === 'unit_conflict';
    return jsonResponse(
      withTagMeta({
        ok: false,
        partial: appliedOps > 0,
        error: isUnitConflict
          ? `有 ${conflictCount} 项写入因并发修改未生效；已生效 ${appliedOps} 项，已停止后续写入，请刷新后重试`
          : `批量写入中断：已确认生效 ${appliedOps} 项写入，其余未写入；请刷新后重试`,
        tag: targetTag,
        total: lines.length,
        ...countFields,
        dedupedInBatch,
        failedCount: errors.length,
        errors: errors.slice(0, 20),
        conflictCount,
        conflicts: conflictDetails,
        writeResult: { failed: writeResult.failed, applied: appliedOps, conflicts: conflictDetails },
      }),
      isUnitConflict ? 409 : 500
    );
  }
  if (conflictCount > 0) {
    return jsonResponse(
      withTagMeta({
        ok: false,
        partial: appliedOps > 0,
        error: `有 ${conflictCount} 项写入因并发修改未生效；已生效 ${appliedOps} 项写入，未成功部分未计入成功数，请刷新后重试`,
        tag: targetTag,
        total: lines.length,
        ...countFields,
        dedupedInBatch,
        failedCount: errors.length,
        errors: errors.slice(0, 20),
        conflictCount,
        conflicts: conflictDetails,
      }),
      409
    );
  }

  if (tagMetaError) {
    return jsonResponse(
      withTagMeta({
        ok: false,
        partial: true,
        error: `账号写入已生效 ${appliedOps} 项，但自定义标签元数据保存失败，请重试`,
        tag: targetTag,
        total: lines.length,
        ...countFields,
        dedupedInBatch,
        failedCount: errors.length,
        errors: errors.slice(0, 20),
        conflictCount,
      }),
      500
    );
  }

  return jsonResponse(
    {
      ok: true,
      tag: targetTag,
      total: lines.length,
      imported,
      updated,
      attached,
      dedupedInBatch,
      failedCount: errors.length,
      errors: errors.slice(0, 20),
      conflictCount,
    },
    200
  );
}

async function handleBatchTextExport(request, env, session, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!password) return missingReauthPasswordResponse('导出');
  // H-2：二次验密走独立限流命名空间（会话/设备 + IP），先预占再验密，失败退避，成功清零。
  const reauth = await verifyAdminPasswordForReauth(request, env, session, mobileAuth, password, nowMs);
  if (!reauth.ok) {
    if (reauth.reason === 'rate_limited') return reauthRateLimitedResponse(reauth.retryAfterSeconds);
    return jsonResponse({ error: '管理员密码验证失败，无法导出', code: 'invalid_password' }, 401);
  }

  const filterTag = typeof bodyRes.data?.tag === 'string' ? bodyRes.data.tag.trim() : '';
  if (!filterTag) {
    return jsonResponse(
      { error: '文本格式导出仅支持在具体标签分组内进行；如需整体导出包含标签的全部数据，请使用「备份/恢复」导出加密 JSON', code: 'tag_required' },
      400
    );
  }
  // 允许精确的 __UNTAGGED__ 用于导出未分组账号，拒绝其他保留/内部哨兵名称及大小写变体。
  if (filterTag !== '__UNTAGGED__' && isReservedCustomTagName(filterTag)) {
    return jsonResponse({ error: 'reserved_tag_name', code: 'reserved_tag_name' }, 400);
  }

  // 时间戳在密文里，解出来之后按 updated_at 倒序排，按账号/邮箱去重时最新记录覆盖旧记录
  const rows = await listRawAccounts(env.DB);
  const seenKeys = new Set();
  const lines = [];
  let dedupedCount = 0;
  let brokenCount = 0;
  let unsafeCount = 0;

  const decrypted = [];
  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      decrypted.push({ data: dec.data, updatedAt: typeof dec.data.updated_at === 'number' ? dec.data.updated_at : Number(row.updated_at) || 0 });
    } catch {
      brokenCount++;
    }
  }
  decrypted.sort((a, b) => b.updatedAt - a.updatedAt);

  for (const item of decrypted) {
    const itemTags = normalizeTags(item.data.tags || []);
    if (!rowBelongsToGroup(itemTags, filterTag)) continue;

    const acc = String(item.data.account || item.data.email || '');
    const pwd = String(item.data.password || '');
    const totp = String(item.data.totp_secret || '');
    // L-3：历史数据里已包含 ---- 或换行符的记录无法无损写入文本格式，跳过并计数提示改用 JSON 备份。
    if (TEXT_EXPORT_UNSAFE_RE.test(acc) || TEXT_EXPORT_UNSAFE_RE.test(pwd) || TEXT_EXPORT_UNSAFE_RE.test(totp)) {
      unsafeCount++;
      continue;
    }

    const dedupeKey = getAccountEmailKey(item.data.account, item.data.email);
    if (dedupeKey && seenKeys.has(dedupeKey)) {
      dedupedCount++;
      continue;
    }
    if (dedupeKey) seenKeys.add(dedupeKey);

    lines.push(totp ? `${acc}----${pwd}----${totp}` : `${acc}----${pwd}`);
  }

  return jsonResponse(
    {
      ok: true,
      tag: filterTag,
      count: lines.length,
      dedupedCount,
      brokenCount,
      unsafeCount,
      warning: unsafeCount > 0
        ? `有 ${unsafeCount} 条记录包含 ---- 或换行符，无法安全写入文本格式，已跳过；请改用加密 JSON 备份导出`
        : '',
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

async function handleExportBackup(request, env, session, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!password) return missingReauthPasswordResponse('导出备份');
  // H-2：二次验密独立限流（会话/设备 + IP），成功只清零本命名空间，不影响主登录计数。
  const reauth = await verifyAdminPasswordForReauth(request, env, session, mobileAuth, password, nowMs);
  if (!reauth.ok) {
    if (reauth.reason === 'rate_limited') return reauthRateLimitedResponse(reauth.retryAfterSeconds);
    return jsonResponse({ error: '管理员密码验证失败，无法导出备份', code: 'invalid_password' }, 401);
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
        created_at: typeof dec.data.created_at === 'number' ? dec.data.created_at : row.created_at,
        updated_at: typeof dec.data.updated_at === 'number' ? dec.data.updated_at : row.updated_at,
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
    notice: '此备份文件已使用导出时的 ENCRYPTION_KEY 加密。恢复时可使用相同密钥，或在密钥轮换期间把旧密钥配置为 ENCRYPTION_KEY_OLD、由当前 ENCRYPTION_KEY 验签解密后以新主密钥重新加密入库。请妥善保管密钥与备份文件。',
  };

  return jsonResponse({ backup: backupEnvelope }, 200);
}

async function handleImportBackup(request, env, session, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request, MAX_BACKUP_BODY_BYTES);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!password) return missingReauthPasswordResponse('恢复备份');
  // H-2：二次验密独立限流（会话/设备 + IP），先预占再验密，失败退避，成功清零。
  const reauth = await verifyAdminPasswordForReauth(request, env, session, mobileAuth, password, nowMs);
  if (!reauth.ok) {
    if (reauth.reason === 'rate_limited') return reauthRateLimitedResponse(reauth.retryAfterSeconds);
    return jsonResponse({ error: '管理员密码验证失败，无法执行恢复', code: 'invalid_password' }, 401);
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
  let usedOldKey = false;
  try {
    const ivBytes = base64UrlToBytes(backup.iv);
    if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
      throw new Error('IV 长度无效');
    }
    const ctBytes = base64UrlToBytes(backup.ciphertext);
    const macBytes = base64UrlToBytes(backup.integrity_hmac);

    const macInput = `${BACKUP_FORMAT}|${BACKUP_VERSION}|${backup.exported_at}|${backup.record_count}|${backup.salt}|${backup.iv}|${backup.ciphertext}`;
    // M-4：Encrypt-then-MAC 语义保持不变 —— 对每个候选密钥都必须先验证 HMAC，只有验签通过的密钥才进入 AES-GCM 解密。
    // 主密钥（当前 ENCRYPTION_KEY）验签失败且配置了不同的 ENCRYPTION_KEY_OLD 时，才回退用旧密钥验签+解密；
    // 旧密钥只用于读取这份旧备份，后续写入一律使用当前主密钥重新加密为 v2。
    const keyCandidates = [{ secret: env.ENCRYPTION_KEY, old: false }];
    if (
      typeof env.ENCRYPTION_KEY_OLD === 'string' &&
      env.ENCRYPTION_KEY_OLD.length > 0 &&
      env.ENCRYPTION_KEY_OLD !== env.ENCRYPTION_KEY
    ) {
      keyCandidates.push({ secret: env.ENCRYPTION_KEY_OLD, old: true });
    }
    let backupAesKey = null;
    for (const candidate of keyCandidates) {
      const keys = await deriveBackupKeys(candidate.secret, backup.salt);
      const candidateValid = await crypto.subtle.verify('HMAC', keys.hmacKey, macBytes, textEncoder.encode(macInput));
      if (candidateValid) {
        backupAesKey = keys.aesKey;
        usedOldKey = candidate.old;
        break;
      }
    }
    if (!backupAesKey) {
      throw new Error('备份完整性校验失败（HMAC 不匹配或密钥错误）');
    }

    const aad = buildBackupAad(backup.version, backup.exported_at, backup.record_count);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: ivBytes, additionalData: aad },
      backupAesKey,
      ctBytes
    );
    const parsed = JSON.parse(textDecoder.decode(plainBuf));
    if (!Array.isArray(parsed?.records) || parsed.records.length !== backup.record_count) {
      throw new Error('备份记录数量与声明不一致');
    }

    records = parsed.records.map((rec, idx) => {
      const label = `第 ${idx + 1} 条记录`;
      if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
        throw new Error(`${label}格式无效`);
      }
      // L-4：拒绝非字符串字段（不再 String(object) 成 "[object Object]"），也不做静默截断。
      for (const field of ['account', 'email', 'password', 'totp_secret']) {
        const value = rec[field];
        if (value !== undefined && value !== null && typeof value !== 'string') {
          throw new Error(`${label}的 ${field} 字段必须为字符串`);
        }
      }
      // L-4：tags / TOTP 配置的非法类型同样明确拒绝，不静默丢弃或 String() 强转。
      if (rec.tags !== undefined && rec.tags !== null) {
        if (!Array.isArray(rec.tags)) throw new Error(`${label}的 tags 字段必须为字符串数组`);
        if (rec.tags.some((t) => typeof t !== 'string')) throw new Error(`${label}的 tags 字段含非字符串项`);
      }
      if (rec.totp_algorithm !== undefined && rec.totp_algorithm !== null && typeof rec.totp_algorithm !== 'string') {
        throw new Error(`${label}的 totp_algorithm 字段必须为字符串`);
      }
      for (const field of ['totp_digits', 'totp_period']) {
        const value = rec[field];
        if (value !== undefined && value !== null && typeof value !== 'number') {
          throw new Error(`${label}的 ${field} 字段必须为数字`);
        }
      }
      const parsedAccount = validateAndNormalizeAccount(
        {
          account: rec.account ?? '',
          email: rec.email ?? '',
          password: rec.password ?? '',
          totp_secret: rec.totp_secret ?? '',
          totp_algorithm: rec.totp_algorithm,
          totp_digits: rec.totp_digits,
          totp_period: rec.totp_period,
          tags: rec.tags,
        },
        null,
        // 加密 JSON 备份无分隔符/换行歧义，完整保留历史上含 ---- 或换行符的字段。
        { allowTextUnsafe: true }
      );
      if (parsedAccount.error) {
        throw new Error(`${label}校验失败：${parsedAccount.error}`);
      }
      const createdRaw = Number(rec.created_at);
      const updatedRaw = Number(rec.updated_at);
      const createdAt = Number.isFinite(createdRaw) && createdRaw > 0 ? Math.floor(createdRaw) : nowMs;
      const updatedAt = Number.isFinite(updatedRaw) && updatedRaw > 0 ? Math.floor(updatedRaw) : createdAt;
      return {
        id: typeof rec.id === 'string' && /^[a-zA-Z0-9-]{8,64}$/.test(rec.id) ? rec.id : crypto.randomUUID(),
        data: { ...parsedAccount.data, created_at: createdAt, updated_at: updatedAt },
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

  let skipped = 0;
  const now = nowMs;
  const ops = [];
  const existingRows = await listRawAccounts(env.DB);
  const existingMap = new Map();
  for (const r of existingRows) existingMap.set(r.id, r);

  for (const rec of records) {
    const existing = existingMap.get(rec.id);
    if (!existing) {
      const payload = await encryptRecordV2(rec.id, rec.data, env.ENCRYPTION_KEY);
      ops.push({
        stmt: insertRawAccountStmt(env.DB, { id: rec.id, payload }),
        meta: { kind: 'imported', id: rec.id, countAs: 'imported' },
        expectChanges: 1,
        verify: () => accountPayloadMatches(env.DB, rec.id, payload),
      });
    } else if (conflictMode === 'skip') {
      skipped++;
    } else if (conflictMode === 'merge-new') {
      const newId = crypto.randomUUID();
      const payload = await encryptRecordV2(newId, { ...rec.data, updated_at: now }, env.ENCRYPTION_KEY);
      ops.push({
        stmt: insertRawAccountStmt(env.DB, { id: newId, payload }),
        meta: { kind: 'imported', id: newId, countAs: 'imported' },
        expectChanges: 1,
        verify: () => accountPayloadMatches(env.DB, newId, payload),
      });
    } else if (conflictMode === 'overwrite') {
      const payload = await encryptRecordV2(rec.id, { ...rec.data, updated_at: now }, env.ENCRYPTION_KEY);
      ops.push({
        stmt: updateRawAccountStmt(env.DB, {
          id: rec.id,
          payload,
          expectedVersion: existing.version ?? 1,
        }),
        meta: { kind: 'overwritten', id: rec.id, countAs: 'overwritten' },
        expectChanges: 1,
        verify: () => accountPayloadMatches(env.DB, rec.id, payload),
      });
    }
  }

  // M-5：分片 ≤100 条并逐条校验 meta.changes；版本冲突/写入失败不计入成功数，如实返回 partial 与冲突明细。
  const writeResult = await runCheckedWriteBatch(env.DB, ops.map((op) => [op]));
  let imported = 0;
  let overwritten = 0;
  for (const item of writeResult.applied) {
    if (item.countAs === 'imported') imported++;
    else if (item.countAs === 'overwritten') overwritten++;
  }
  const appliedCount = imported + overwritten;
  const conflictCount = writeResult.conflicts.length;
  const resultBase = {
    totalInBackup: records.length,
    imported,
    skipped,
    overwritten,
    conflictCount,
    usedOldKey,
  };

  if (writeResult.failed) {
    return jsonResponse(
      {
        ok: false,
        partial: appliedCount > 0,
        error: `恢复写入中断：已确认成功 ${appliedCount} 条，其余未写入（当前批次已回滚）；请检查现有数据后用相同策略重试`,
        ...resultBase,
      },
      500
    );
  }
  if (conflictCount > 0) {
    return jsonResponse(
      {
        ok: false,
        partial: appliedCount > 0,
        error: `有 ${conflictCount} 条覆盖写入因并发修改未生效；已成功 ${appliedCount} 条（新增 ${imported}，覆盖 ${overwritten}，跳过 ${skipped}），冲突记录未被改动，请刷新后重试`,
        ...resultBase,
        conflicts: writeResult.conflicts.map((c) => ({ id: c.id, reason: c.reason })).slice(0, 50),
      },
      409
    );
  }

  return jsonResponse(
    {
      ok: true,
      ...resultBase,
    },
    200
  );
}

async function handleUpgradeV1Records(request, env, session, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) {
    return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  }

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!password) return missingReauthPasswordResponse('升级记录');
  // H-2：二次验密独立限流（会话/设备 + IP），先预占再验密，失败退避，成功清零。
  const reauth = await verifyAdminPasswordForReauth(request, env, session, mobileAuth, password, nowMs);
  if (!reauth.ok) {
    if (reauth.reason === 'rate_limited') return reauthRateLimitedResponse(reauth.retryAfterSeconds);
    return jsonResponse({ error: '管理员密码验证失败', code: 'invalid_password' }, 401);
  }

  const dryRun = Boolean(bodyRes.data?.dryRun);
  const rows = await listRawAccounts(env.DB);
  const toUpgrade = [];
  let brokenCount = 0;

  for (const row of rows) {
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      if (dec.version === 'v1' || dec.usedFallbackKey || dec.usedLegacyContext) {
        toUpgrade.push({ row, data: dec.data });
      }
    } catch {
      brokenCount++;
    }
  }

  // 密钥轮换与 AAD 上下文升级同步覆盖自定义标签元数据，避免移除旧密钥后标签读写失败。
  const tagsMetaRow = await getVaultMeta(env.DB, TAGS_META_KEY);
  let tagsMetaUpgrade = null;
  if (tagsMetaRow) {
    try {
      const dec = await decryptRecord(
        TAGS_META_AAD_ID,
        tagsMetaRow.payload,
        env.ENCRYPTION_KEY,
        env.ENCRYPTION_KEY_OLD
      );
      if (dec.version === 'v1' || dec.usedFallbackKey || dec.usedLegacyContext) {
        tagsMetaUpgrade = {
          row: tagsMetaRow,
          tags: normalizeTags(dec.data?.tags || []),
        };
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

  const pendingCount = toUpgrade.length + (tagsMetaUpgrade ? 1 : 0);
  if (dryRun) {
    return jsonResponse(
      { ok: true, dryRun: true, pendingCount, customTagsPending: Boolean(tagsMetaUpgrade) },
      200
    );
  }

  const now = nowMs;
  const ops = [];
  for (const item of toUpgrade) {
    const nextData = withAccountTimestamps(item.data, item.row, now);
    const newPayload = await encryptRecordV2(item.row.id, nextData, env.ENCRYPTION_KEY);
    await decryptRecord(item.row.id, newPayload, env.ENCRYPTION_KEY);
    ops.push({
      stmt: updateRawAccountStmt(env.DB, { id: item.row.id, payload: newPayload, expectedVersion: item.row.version ?? 1 }),
      meta: { id: item.row.id },
      expectChanges: 1,
      verify: () => accountPayloadMatches(env.DB, item.row.id, newPayload),
    });
  }
  if (tagsMetaUpgrade) {
    const newTagsPayload = await encryptRecordV2(
      TAGS_META_AAD_ID,
      { tags: tagsMetaUpgrade.tags },
      env.ENCRYPTION_KEY
    );
    await decryptRecord(TAGS_META_AAD_ID, newTagsPayload, env.ENCRYPTION_KEY);
    ops.push({
      stmt: env.DB.prepare('UPDATE vault_meta SET payload = ?, updated_at = 0 WHERE key = ? AND payload = ?')
        .bind(newTagsPayload, TAGS_META_KEY, tagsMetaUpgrade.row.payload),
      meta: { id: `vault_meta:${TAGS_META_KEY}` },
      expectChanges: 1,
      verify: async () => {
        const cur = await getVaultMeta(env.DB, TAGS_META_KEY);
        return Boolean(cur && cur.payload === newTagsPayload);
      },
    });
  }
  // M-5：逐条校验 meta.changes；版本冲突的账号未被覆盖，不计入 upgraded，如实返回 partial/conflicts。
  const writeResult = await runCheckedWriteBatch(env.DB, ops.map((op) => [op]));
  const upgraded = writeResult.applied.length;
  const conflictCount = writeResult.conflicts.length;
  if (writeResult.failed) {
    return jsonResponse(
      {
        ok: false,
        dryRun: false,
        partial: upgraded > 0,
        upgraded,
        conflictCount,
        error: `升级写入中断：已确认升级 ${upgraded} 条，其余未写入（当前批次已回滚）；可重试`,
      },
      500
    );
  }
  if (conflictCount > 0) {
    return jsonResponse(
      {
        ok: false,
        dryRun: false,
        partial: upgraded > 0,
        upgraded,
        conflictCount,
        conflicts: writeResult.conflicts.map((c) => c.id).filter(Boolean).slice(0, 50),
        error: `有 ${conflictCount} 条记录因并发修改未升级；已升级 ${upgraded} 条，其余保持原样，请刷新后重试`,
      },
      409
    );
  }

  return jsonResponse({ ok: true, dryRun: false, upgraded }, 200);
}

/* ==================== MODULE: src/zk-v3.js ==================== */

/**
 * v3 零知识盲存储与 Web 专属迁移（单文件 Worker 内模块）。
 * 服务端只验证信封形状、保存客户端密文与版本/时间元数据，永不派生用户 KEK、解包 VaultKey
 * 或读取账号字段。协议字节定义见 docs/ZK_PROTOCOL.md。
 */

const ZK_KDF_ITERATIONS = 600000;
const ZK_BUNDLE_SALT_BYTES = 32;
const ZK_BUNDLE_IV_BYTES = 12;
const ZK_BUNDLE_KEY_BYTES = 32;
const ZK_GCM_TAG_BYTES = 16;
const ZK_MAX_RECORD_CIPHERTEXT_BYTES = 24 * 1024;
const ZK_MAX_MIGRATION_CHUNK = 20;
const ZK_DIFF_PAGE_SIZE = 300;
const ZK_START_CLAIM_TTL_MS = 30000;
const ZK_B64URL_RE = /^[A-Za-z0-9_-]+$/;
const ZK_META_KEYS = [
  'zk_enabled',
  'zk_state',
  'zk_key_bundle',
  'zk_migration_manifest',
  'zk_tags',
];

function zkDecodeExactBase64Url(value, expectedBytes) {
  if (typeof value !== 'string' || value.length === 0 || !ZK_B64URL_RE.test(value)) return null;
  try {
    const bytes = base64UrlToBytes(value);
    return bytes.byteLength === expectedBytes ? bytes : null;
  } catch {
    return null;
  }
}

/**
 * 严格解析并规范化客户端提交的密钥包。只允许协议固定参数，防止服务端被当成任意
 * 弱 KDF/超长数据的中转或存储。
 */
function normalizeZkKeyBundle(raw) {
  let bundle = raw;
  if (typeof raw === 'string') {
    try {
      bundle = JSON.parse(raw);
    } catch {
      return { error: 'key_bundle 不是有效的 JSON' };
    }
  }
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    return { error: '缺少有效的 key_bundle' };
  }
  if (bundle.version !== 3) return { error: 'key_bundle.version 必须为 3' };
  const kdf = bundle.kdf;
  const wrap = bundle.keyWrap;
  if (!kdf || typeof kdf !== 'object' || Array.isArray(kdf)) return { error: 'key_bundle.kdf 无效' };
  if (!wrap || typeof wrap !== 'object' || Array.isArray(wrap)) return { error: 'key_bundle.keyWrap 无效' };
  if (kdf.name !== 'PBKDF2-HMAC-SHA256') return { error: '不支持的 KDF' };
  if (kdf.iterations !== ZK_KDF_ITERATIONS) return { error: `PBKDF2 迭代次数必须为 ${ZK_KDF_ITERATIONS}` };
  const salt = zkDecodeExactBase64Url(kdf.salt, ZK_BUNDLE_SALT_BYTES);
  if (!salt) return { error: 'key_bundle.kdf.salt 必须为 32 字节 Base64URL' };
  if (wrap.alg !== 'AES-256-GCM') return { error: '不支持的密钥包装算法' };
  const iv = zkDecodeExactBase64Url(wrap.iv, ZK_BUNDLE_IV_BYTES);
  if (!iv) return { error: 'key_bundle.keyWrap.iv 必须为 12 字节 Base64URL' };
  const ciphertext = zkDecodeExactBase64Url(wrap.ciphertext, ZK_BUNDLE_KEY_BYTES + ZK_GCM_TAG_BYTES);
  if (!ciphertext) return { error: 'key_bundle.keyWrap.ciphertext 长度无效' };
  const verifier = zkDecodeExactBase64Url(bundle.verifier, 32);
  if (!verifier) return { error: 'key_bundle.verifier 必须为 32 字节 Base64URL' };
  const keyCheck = zkDecodeExactBase64Url(bundle.keyCheck, 32);
  if (!keyCheck) return { error: 'key_bundle.keyCheck 必须为 32 字节 Base64URL（VaultKey 承诺值）' };
  return {
    bundle: {
      version: 3,
      kdf: { name: 'PBKDF2-HMAC-SHA256', iterations: ZK_KDF_ITERATIONS, salt: kdf.salt },
      keyWrap: { alg: 'AES-256-GCM', iv: wrap.iv, ciphertext: wrap.ciphertext },
      verifier: bundle.verifier,
      keyCheck: bundle.keyCheck,
    },
  };
}

function isValidZkCiphertext(ciphertext) {
  if (typeof ciphertext !== 'string' || ciphertext.length === 0) return false;
  if (textEncoder.encode(ciphertext).byteLength > ZK_MAX_RECORD_CIPHERTEXT_BYTES) return false;
  const parts = ciphertext.split('.');
  if (parts.length !== 3 || parts[0] !== 'v3') return false;
  if (!zkDecodeExactBase64Url(parts[1], ZK_BUNDLE_IV_BYTES)) return false;
  if (!ZK_B64URL_RE.test(parts[2])) return false;
  try {
    // 最小明文 "{}" 为 2 字节，加上 16 字节认证标签至少 18 字节。
    return base64UrlToBytes(parts[2]).byteLength >= ZK_GCM_TAG_BYTES + 2;
  } catch {
    return false;
  }
}

async function readZkVaultState(env) {
  const placeholders = ZK_META_KEYS.map(() => '?').join(',');
  const res = await env.DB.prepare(
    `SELECT key, payload, updated_at FROM vault_meta WHERE key IN (${placeholders})`
  ).bind(...ZK_META_KEYS).all();
  const meta = new Map();
  const metaUpdatedAt = new Map();
  for (const row of res?.results || []) {
    meta.set(row.key, row.payload);
    metaUpdatedAt.set(row.key, Number(row.updated_at) || 0);
  }
  const enabled = meta.get('zk_enabled') === 'true';
  const rawState = meta.get('zk_state') || 'legacy';
  let state = rawState;
  // 最终化认领 token 只在单个 D1 batch 内可见；即便读到中间形态也按 migrating 处理为未启用。
  if (state.startsWith('migrating:')) state = 'migrating';
  else if (state.startsWith('starting:')) state = 'starting';
  if (enabled) state = 'active';
  let keyBundle = null;
  const rawBundle = meta.get('zk_key_bundle');
  if (rawBundle) {
    try { keyBundle = JSON.parse(rawBundle); } catch { keyBundle = null; }
  }
  let manifest = null;
  try { manifest = meta.get('zk_migration_manifest') ? JSON.parse(meta.get('zk_migration_manifest')) : null; } catch { manifest = null; }
  return {
    enabled,
    state,
    rawState,
    keyBundle,
    rawBundle: rawBundle || null,
    tagsCiphertext: meta.get('zk_tags') || null,
    tagsVersion: metaUpdatedAt.get('zk_tags') || 0,
    manifest,
  };
}

function zkVaultMetaUpsertStmt(db, key, payload) {
  return db.prepare(
    `INSERT INTO vault_meta (key, payload, updated_at) VALUES (?, ?, 0)
     ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = 0`
  ).bind(key, payload);
}

function zkError(status, code, error, extra = {}) {
  return jsonResponse({ error, code, ...extra }, status);
}

function zkStatusPayload(state, nowMs = Date.now()) {
  return {
    ok: true,
    zk_enabled: state.enabled,
    zk_state: state.state,
    keyBundle: state.state === 'active' || state.state === 'migrating' ? state.keyBundle : null,
    serverNow: nowMs,
  };
}

async function manifestDigest(ids) {
  return sha256Base64Url(ids.join('\n'));
}

/**
 * HF-START-PRECHECK：真正发布 bundle/manifest 并把 zk_state 切成 migrating（冻结）之前，仍在当前
 * starting 租约内只读预检旧 muse_accounts / custom_tags 是否全部可正常解密。只返回错误码与记录 ID，
 * 不返回、不记录任何明文；任一不可读由 handleZkMigrationStart 回滚自己的 starting 租约后直接 422。
 */
async function precheckZkMigrationSources(env) {
  const rowsRes = await env.DB.prepare('SELECT id, payload FROM muse_accounts ORDER BY id ASC').all();
  const rows = rowsRes?.results || [];
  let brokenCount = 0;
  for (const row of rows) {
    if (typeof row.payload === 'string' && row.payload.startsWith('v3.')) {
      // 已转换且信封合法的 v3 行不归服务端解密；损坏的 v3 信封同样视为不可读，必须中止初始化。
      if (isValidZkCiphertext(row.payload)) continue;
      brokenCount++;
      return {
        ok: false,
        code: 'migration_record_unreadable',
        error: `记录 ${row.id} 的 v3 密文已损坏，已中止迁移初始化并回滚为 legacy，请先备份/排查 ENCRYPTION_KEY`,
        extra: { recordId: row.id, brokenCount },
      };
    }
    try {
      await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
    } catch {
      brokenCount++;
      return {
        ok: false,
        code: 'migration_record_unreadable',
        error: `记录 ${row.id} 无法解密，已中止迁移初始化并回滚为 legacy，请先备份/排查 ENCRYPTION_KEY`,
        extra: { recordId: row.id, brokenCount },
      };
    }
  }
  const customTagMeta = await loadSavedCustomTagsResult(env);
  if (!customTagMeta.ok) {
    return {
      ok: false,
      code: 'tag_metadata_unreadable',
      error: '旧自定义标签元数据无法解密，已中止迁移初始化并回滚为 legacy；请先备份并确认 ENCRYPTION_KEY',
    };
  }
  return { ok: true };
}

async function handleZkMigrationStart(request, env, session, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  if (!password) return missingReauthPasswordResponse('开始零知识迁移');
  // 与原二次验密接口共用独立限流，不能借新接口绕过管理员密码防爆破。
  const reauth = await verifyAdminPasswordForReauth(request, env, session, null, password, nowMs);
  if (!reauth.ok) {
    if (reauth.reason === 'rate_limited') return reauthRateLimitedResponse(reauth.retryAfterSeconds);
    return jsonResponse({ error: '管理员密码验证失败，无法开始迁移', code: 'invalid_password' }, 401);
  }

  let state = await readZkVaultState(env);
  if (state.enabled || state.state === 'active') {
    return zkError(409, 'zk_already_enabled', '零知识加密已启用，迁移入口永久关闭');
  }
  if (state.state === 'migrating') {
    if (!state.keyBundle) {
      return zkError(409, 'zk_state_corrupt', '迁移状态缺少密钥包，请联系管理员检查数据库');
    }
    return jsonResponse({ ...zkStatusPayload(state, nowMs), resumed: true, manifest: state.manifest }, 200);
  }

  const normalized = normalizeZkKeyBundle(bodyRes.data?.key_bundle);
  if (normalized.error) return zkError(400, 'invalid_key_bundle', normalized.error);
  const bundleJson = JSON.stringify(normalized.bundle);

  // NEW-R1：先原子认领一个非 legacy 的 starting 状态，让存储层触发器立即冻结旧 INSERT/UPDATE/DELETE；
  // 冻结之后才 SELECT 全量 ID 计算 manifest，因此清单与库内容不可能被旧写撕裂。
  // starting 带租约，若初始化进程崩溃，租约到期后下一次 start 可 CAS 接管，不会永久卡死。
  const claimToken = 'starting:' + randomTokenBase64Url(18) + ':' + (nowMs + ZK_START_CLAIM_TTL_MS);
  if (state.state === 'legacy') {
    const claim = await env.DB.prepare(
      `INSERT INTO vault_meta (key, payload, updated_at) VALUES ('zk_state', ?, 0)
       ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = 0
       WHERE vault_meta.payload = 'legacy'`
    ).bind(claimToken).run();
    if (!claim || claim.success === false || Number(claim.meta?.changes) !== 1) {
      state = await readZkVaultState(env);
      if (state.state === 'migrating' && state.keyBundle) {
        return jsonResponse({ ...zkStatusPayload(state, nowMs), resumed: true, manifest: state.manifest }, 200);
      }
      return zkError(409, state.state === 'active' ? 'zk_already_enabled' : 'migration_start_in_progress', '另一个迁移初始化正在进行，请稍后重试', { retryAfterSeconds: 1 });
    }
  } else if (state.state === 'starting' && typeof state.rawState === 'string' && state.rawState.startsWith('starting:')) {
    const parts = state.rawState.split(':');
    const leaseExpiresAt = Number(parts[parts.length - 1]) || 0;
    if (nowMs < leaseExpiresAt) {
      return zkError(409, 'migration_start_in_progress', '另一个迁移初始化正在进行，请稍后重试', {
        retryAfterSeconds: Math.max(1, Math.ceil((leaseExpiresAt - nowMs) / 1000)),
      });
    }
    const takeover = await env.DB.prepare(
      "UPDATE vault_meta SET payload = ?, updated_at = 0 WHERE key = 'zk_state' AND payload = ?"
    ).bind(claimToken, state.rawState).run();
    if (!takeover || takeover.success === false || Number(takeover.meta?.changes) !== 1) {
      state = await readZkVaultState(env);
      if (state.state === 'migrating' && state.keyBundle) {
        return jsonResponse({ ...zkStatusPayload(state, nowMs), resumed: true, manifest: state.manifest }, 200);
      }
      return zkError(409, 'migration_start_in_progress', '迁移初始化状态已变化，请稍后重试', { retryAfterSeconds: 1 });
    }
  } else {
    return zkError(409, 'zk_state_invalid', '当前存储状态不允许开始迁移');
  }

  // HF-START-PRECHECK：此时仍是本请求的 starting owner 租约、尚未真正冻结。先只读预检旧数据可解密性；
  // 任一不可读时仅当 zk_state 仍严格等于本请求 claimToken 才原子清理该租约可能遗留的迁移元数据并回滚 legacy，
  // 随后直接 422。若租约已被接管/状态已被并发请求推进，回滚条件为假，只按现状返回 resumed/冲突，不覆盖赢家。
  const ownerExists = `EXISTS (SELECT 1 FROM vault_meta WHERE key = 'zk_state' AND payload = ?)`;
  const precheck = await precheckZkMigrationSources(env);
  if (!precheck.ok) {
    let rollbackResults = null;
    try {
      rollbackResults = await env.DB.batch([
        env.DB.prepare(
          `DELETE FROM vault_meta WHERE key IN ('zk_key_bundle', 'zk_migration_manifest') AND ${ownerExists}`
        ).bind(claimToken),
        env.DB.prepare(
          "UPDATE vault_meta SET payload = 'legacy', updated_at = 0 WHERE key = 'zk_state' AND payload = ?"
        ).bind(claimToken),
      ]);
    } catch {
      rollbackResults = null;
    }
    const rolledBack =
      Array.isArray(rollbackResults) &&
      rollbackResults.length === 2 &&
      rollbackResults.every((r) => r && r.success !== false) &&
      Number(rollbackResults[1]?.meta?.changes) === 1;
    if (rolledBack) {
      return zkError(422, precheck.code, precheck.error, precheck.extra || {});
    }
    // 回滚未生效：本请求已不再拥有 starting 租约（被接管或已迁移完成）；按当前状态返回，绝不覆盖并发赢家。
    state = await readZkVaultState(env);
    if (state.state === 'migrating' && state.keyBundle) {
      return jsonResponse({ ...zkStatusPayload(state, nowMs), resumed: true, manifest: state.manifest }, 200);
    }
    if (state.enabled || state.state === 'active') {
      return zkError(409, 'zk_already_enabled', '零知识加密已启用，迁移入口永久关闭');
    }
    return zkError(409, 'migration_start_in_progress', '迁移初始化状态已变化，请稍后重试', { retryAfterSeconds: 1 });
  }

  // 此时 zk_state 已是非 legacy 的 starting 租约，旧业务 DML 已被 trigger 拒绝；读取到的是冻结快照。
  const rowsRes = await env.DB.prepare('SELECT id FROM muse_accounts ORDER BY id ASC').all();
  const ids = (rowsRes?.results || []).map((r) => r.id).filter((id) => typeof id === 'string');
  const manifest = { count: ids.length, digest: await manifestDigest(ids) };
  let publishResults;
  try {
    publishResults = await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO vault_meta (key, payload, updated_at)
         SELECT 'zk_key_bundle', ?, 0 WHERE ${ownerExists}
         ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = 0`
      ).bind(bundleJson, claimToken),
      env.DB.prepare(
        `INSERT INTO vault_meta (key, payload, updated_at)
         SELECT 'zk_migration_manifest', ?, 0 WHERE ${ownerExists}
         ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = 0`
      ).bind(JSON.stringify(manifest), claimToken),
      env.DB.prepare(
        "UPDATE vault_meta SET payload = 'migrating', updated_at = 0 WHERE key = 'zk_state' AND payload = ?"
      ).bind(claimToken),
    ]);
  } catch {
    // 发布失败则回滚租约到 legacy（仅当仍是自己的 token）；若进程已崩溃则由 TTL 接管。
    await env.DB.prepare(
      "UPDATE vault_meta SET payload = 'legacy', updated_at = 0 WHERE key = 'zk_state' AND payload = ?"
    ).bind(claimToken).run().catch(() => {});
    return zkError(500, 'migration_start_failed', '迁移初始化写入失败，请重试');
  }
  if (
    !Array.isArray(publishResults) || publishResults.length !== 3 ||
    publishResults.some((r) => !r || r.success === false) ||
    Number(publishResults[2]?.meta?.changes) !== 1
  ) {
    const afterAttempt = await readZkVaultState(env);
    if (afterAttempt.state === 'migrating' && afterAttempt.keyBundle) {
      return jsonResponse({ ...zkStatusPayload(afterAttempt, nowMs), resumed: true, manifest: afterAttempt.manifest }, 200);
    }
    return zkError(409, 'migration_start_conflict', '迁移状态正被其他请求改变，请重新读取状态后重试');
  }
  const afterClaim = await readZkVaultState(env);
  if (afterClaim.state !== 'migrating' || !afterClaim.keyBundle || afterClaim.rawBundle !== bundleJson) {
    return zkError(409, 'migration_start_conflict', '迁移状态正被其他请求改变，请重新读取状态后重试');
  }
  return jsonResponse(
    {
      ok: true,
      resumed: false,
      zk_enabled: false,
      zk_state: 'migrating',
      keyBundle: normalized.bundle,
      manifest,
      serverNow: nowMs,
    },
    201
  );
}

async function handleZkMigrationSource(request, env, nowMs = Date.now()) {
  const state = await readZkVaultState(env);
  if (state.enabled || state.state === 'active') {
    return zkError(409, 'zk_already_enabled', '零知识加密已启用，没有可迁移的旧数据');
  }
  if (state.state !== 'migrating' || !state.keyBundle || !state.manifest) {
    return zkError(409, 'migration_not_started', '当前没有进行中的迁移');
  }
  const rows = await listRawAccounts(env.DB);
  const records = [];
  let convertedCount = 0;
  let brokenCount = 0;
  for (const row of rows) {
    if (typeof row.payload === 'string' && row.payload.startsWith('v3.')) {
      if (!isValidZkCiphertext(row.payload)) {
        return zkError(409, 'zk_state_corrupt', '发现损坏的 v3 密文，已停止迁移且未修改数据', { recordId: row.id });
      }
      convertedCount++;
      continue;
    }
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      records.push({ id: row.id, version: row.version ?? 1, data: dec.data });
    } catch {
      brokenCount++;
      return zkError(422, 'migration_record_unreadable', `记录 ${row.id} 无法解密，已停止迁移且保留原密文，请先备份/排查 ENCRYPTION_KEY`, { recordId: row.id, brokenCount });
    }
  }
  const customTagMeta = await loadSavedCustomTagsResult(env);
  if (!customTagMeta.ok) {
    return zkError(422, 'tag_metadata_unreadable', '旧自定义标签元数据无法解密，已停止迁移且未修改；请先备份并确认 ENCRYPTION_KEY');
  }
  const customTags = customTagMeta.tags;
  return jsonResponse(
    {
      ok: true,
      records,
      convertedCount,
      totalCount: rows.length,
      customTags,
      manifest: state.manifest,
      serverNow: nowMs,
    },
    200
  );
}

async function handleZkMigrationChunk(request, env, nowMs = Date.now()) {
  const state = await readZkVaultState(env);
  if (state.enabled || state.state === 'active') {
    return zkError(409, 'zk_already_enabled', '零知识加密已启用，迁移入口永久关闭');
  }
  if (state.state !== 'migrating') return zkError(409, 'migration_not_started', '当前没有进行中的迁移');
  const bodyRes = await readJsonBodySafe(request, MAX_BACKUP_BODY_BYTES);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const list = bodyRes.data?.records;
  if (!Array.isArray(list) || list.length === 0 || list.length > ZK_MAX_MIGRATION_CHUNK) {
    return zkError(400, 'invalid_migration_chunk', `每批必须包含 1–${ZK_MAX_MIGRATION_CHUNK} 条记录`);
  }
  const seen = new Set();
  const units = [];
  const requested = [];
  for (const item of list) {
    const id = item && item.id;
    const version = item && item.version;
    const ciphertext = item && item.ciphertext;
    if (!isValidRecordId(id) || !Number.isInteger(version) || version < 1 || !isValidZkCiphertext(ciphertext)) {
      return zkError(400, 'invalid_migration_record', '迁移记录包含无效的 ID、版本或 v3 密文');
    }
    if (seen.has(id)) return zkError(400, 'duplicate_migration_record', '同一批次不能重复提交记录 ID');
    seen.add(id);
    const eventStmt = env.DB.prepare(
      `INSERT INTO zk_changes (record_id, kind, changed_at)
       SELECT id, 'upsert', ? FROM muse_accounts WHERE id = ? AND version = ? AND payload NOT LIKE 'v3.%'`
    ).bind(nowMs, id, version);
    const updateStmt = env.DB.prepare(
      `UPDATE muse_accounts SET payload = ?, version = version + 1, updated_at = ?
       WHERE id = ? AND version = ? AND payload NOT LIKE 'v3.%'`
    ).bind(ciphertext, nowMs, id, version);
    units.push([
      { stmt: eventStmt, meta: { id, kind: 'event' }, expectChanges: 1 },
      { stmt: updateStmt, meta: { id, kind: 'update' }, expectChanges: 1 },
    ]);
    requested.push({ id, version });
  }
  const writeResult = await runCheckedWriteBatch(env.DB, units);
  if (writeResult.failed) {
    return zkError(500, 'migration_chunk_failed', '迁移分批写入失败，未确认的记录请重新拉取后重试', {
      failed: writeResult.failed,
      applied: writeResult.applied,
    });
  }
  const updateApplied = new Set(writeResult.applied.filter((m) => m.kind === 'update').map((m) => m.id));
  const conflictIds = new Set(writeResult.conflicts.map((c) => c.id));
  const results = requested.map(({ id, version }) =>
    updateApplied.has(id) && !conflictIds.has(id)
      ? { id, ok: true, version: version + 1 }
      : { id, ok: false, reason: 'version_conflict' }
  );
  return jsonResponse(
    {
      ok: results.every((r) => r.ok),
      results,
      appliedCount: results.filter((r) => r.ok).length,
      conflictCount: results.filter((r) => !r.ok).length,
      serverNow: nowMs,
    },
    200
  );
}

async function handleZkMigrationFinalize(request, env, nowMs = Date.now()) {
  let state = await readZkVaultState(env);
  if (state.enabled || state.state === 'active') {
    return jsonResponse({ ok: true, already: true, zk_enabled: true, zk_state: 'active', serverNow: nowMs }, 200);
  }
  if (state.state !== 'migrating' || !state.keyBundle || !state.manifest) {
    return zkError(409, 'migration_not_started', '当前没有可完成的迁移');
  }
  const bodyRes = await readJsonBodySafe(request, MAX_BACKUP_BODY_BYTES);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const tagsCiphertext = bodyRes.data?.tags_ciphertext;
  // B-04：首次 migrating → active 必须一起落盘客户端加密的标签目录；already-active 的幂等分支在上面。
  if (typeof tagsCiphertext !== 'string' || !isValidZkCiphertext(tagsCiphertext)) {
    return zkError(400, 'invalid_tags_ciphertext', 'finalize 必须提交合法的 tags_ciphertext v3 密文');
  }

  // B-03：请求体读取期间状态可能已被另一个 finalize 改成 active。重新读取，然后用带 owner token
  // 的条件 batch 认领最终化；败者的每个业务写入条件都为假，只能幂等返回 already，不得回滚新标签。
  state = await readZkVaultState(env);
  if (state.enabled || state.state === 'active') {
    return jsonResponse({ ok: true, already: true, zk_enabled: true, zk_state: 'active', serverNow: nowMs }, 200);
  }
  if (state.state !== 'migrating' || !state.manifest) {
    return zkError(409, 'migration_not_started', '当前没有可完成的迁移');
  }

  const rowsRes = await env.DB.prepare('SELECT id, payload FROM muse_accounts ORDER BY id ASC').all();
  const rows = rowsRes?.results || [];
  const v2Remain = rows.filter((r) => typeof r.payload !== 'string' || !isValidZkCiphertext(r.payload));
  const ids = rows.map((r) => r.id);
  const countMatches = rows.length === Number(state.manifest.count);
  const digestMatches = (await manifestDigest(ids)) === state.manifest.digest;
  if (v2Remain.length > 0 || !countMatches || !digestMatches) {
    return zkError(409, 'migration_incomplete', '全量核对未通过：仍存在旧密文、条数或 ID 清单不一致，迁移保持未启用', {
      remainingLegacyCount: v2Remain.length,
      expectedCount: Number(state.manifest.count),
      actualCount: rows.length,
      digestMatches,
    });
  }

  const owner = 'migrating:' + randomTokenBase64Url(16);
  const ownerExists = `EXISTS (SELECT 1 FROM vault_meta WHERE key = 'zk_state' AND payload = ?)`;
  const statements = [
    // 1) 唯一认领者：把 migrating 改成短期 owner token；同一 batch 提交后外部只会看到 active。
    env.DB.prepare("UPDATE vault_meta SET payload = ? WHERE key = 'zk_state' AND payload = 'migrating'").bind(owner),
    // 2) 标签密文只有认领者能写入（首次可能不存在，所以 INSERT ... SELECT 也带条件）。
    env.DB.prepare(
      `INSERT INTO vault_meta (key, payload, updated_at)
       SELECT 'zk_tags', ?, 1 WHERE ${ownerExists}
       ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = 1`
    ).bind(tagsCiphertext, owner),
    // 3) B-02：旧服务端可解的自定义标签元数据与启用标记在同一原子 batch 中删除，正常迁移后不留明文等价标签。
    env.DB.prepare(`DELETE FROM vault_meta WHERE key = 'custom_tags' AND ${ownerExists}`).bind(owner),
    env.DB.prepare(
      `INSERT INTO vault_meta (key, payload, updated_at)
       SELECT 'zk_enabled', 'true', 0 WHERE ${ownerExists}
       ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = 0`
    ).bind(owner),
    // 4) HF-FINALIZE-OWNER：manifest 只能由当前 owner 在切 active 之前删除（切完 active 后 ownerExists 对合法赢家
    //    也为假）。并发败者的认领 UPDATE changes=0，后续每个条件写（含这条 DELETE）都为假，不能误删赢家的 manifest。
    env.DB.prepare(`DELETE FROM vault_meta WHERE key = 'zk_migration_manifest' AND ${ownerExists}`).bind(owner),
    // 5) 最后切 active；若认领失败（changes=0）这里也不会写。整批由 D1 事务原子提交/回滚。
    env.DB.prepare("UPDATE vault_meta SET payload = 'active', updated_at = 0 WHERE key = 'zk_state' AND payload = ?").bind(owner),
  ];
  const results = await env.DB.batch(statements);
  if (!Array.isArray(results) || results.length !== statements.length || results.some((r) => !r || r.success === false)) {
    return zkError(500, 'migration_finalize_failed', '迁移完成标记写入失败，状态未启用，可重试 finalize');
  }
  const claimed = Number(results[0]?.meta?.changes) === 1;
  if (!claimed) {
    state = await readZkVaultState(env);
    if (state.enabled || state.state === 'active') {
      return jsonResponse({ ok: true, already: true, zk_enabled: true, zk_state: 'active', serverNow: nowMs }, 200);
    }
    return zkError(409, 'migration_finalize_conflict', '另一个迁移完成请求正在处理，请重新读取状态');
  }
  if (Number(results[5]?.meta?.changes) !== 1) {
    return zkError(500, 'migration_finalize_unverified', '迁移最终状态更新未生效，请重试');
  }
  state = await readZkVaultState(env);
  if (!state.enabled || state.state !== 'active') return zkError(500, 'migration_finalize_unverified', '迁移完成标记未能确认，请重试');
  return jsonResponse(
    {
      ok: true,
      already: false,
      zk_enabled: true,
      zk_state: 'active',
      keyBundle: state.keyBundle,
      tagsCiphertext: state.tagsCiphertext,
      tagsVersion: state.tagsVersion,
      serverNow: nowMs,
    },
    200
  );
}

function mapZkSqlRow(row) {
  return {
    id: row.id,
    ciphertext: row.payload,
    version: row.version ?? 1,
    createdAt: Number(row.created_at) || 0,
    updatedAt: Number(row.updated_at) || 0,
  };
}

async function handleZkGetRecords(env, url, nowMs = Date.now()) {
  const state = await readZkVaultState(env);
  if (state.state !== 'active' && state.state !== 'migrating') {
    return zkError(409, 'zk_not_enabled', '零知识加密尚未启用');
  }
  const sinceRaw = url.searchParams.get('since');
  const since = sinceRaw === null ? null : Number(sinceRaw);
  if (since !== null && (!Number.isInteger(since) || since < 0)) {
    return zkError(400, 'invalid_since', 'since 必须是非负整数');
  }
  if (state.state === 'migrating') {
    // 迁移核对专用只读视图：只返回已经是合法 v3 的行；v2 明文行永不经此接口下发。
    const rowsRes = await env.DB.prepare(
      'SELECT id, payload, version, created_at, updated_at FROM muse_accounts ORDER BY id ASC'
    ).all();
    const converted = [];
    for (const row of rowsRes?.results || []) {
      if (typeof row.payload === 'string' && row.payload.startsWith('v3.')) {
        if (!isValidZkCiphertext(row.payload)) return zkError(409, 'zk_state_corrupt', '发现损坏的 v3 密文');
        converted.push(mapZkSqlRow(row));
      }
    }
    return jsonResponse(
      {
        ok: true,
        zk_enabled: false,
        migrating: true,
        full: true,
        records: converted,
        deletedIds: [],
        tagsCiphertext: null,
        tagsVersion: 0,
        cursor: 0,
        hasMore: false,
        serverNow: nowMs,
      },
      200
    );
  }
  const full = since === null || since === 0;
  if (full) {
    const batch = await env.DB.batch([
      env.DB.prepare('SELECT id, payload, version, created_at, updated_at FROM muse_accounts ORDER BY updated_at ASC, id ASC'),
      env.DB.prepare('SELECT COALESCE(MAX(seq), 0) AS cursor FROM zk_changes'),
      env.DB.prepare("SELECT payload, updated_at FROM vault_meta WHERE key = 'zk_tags'"),
    ]);
    if (!Array.isArray(batch) || batch.length !== 3) return zkError(500, 'zk_read_failed', '读取密文快照失败');
    const rows = batch[0]?.results || [];
    if (rows.some((r) => !isValidZkCiphertext(r.payload))) {
      return zkError(409, 'zk_state_corrupt', '存储中存在非 v3 密文，拒绝下发混合快照');
    }
    const cursor = Number(batch[1]?.results?.[0]?.cursor) || 0;
    const tagsCiphertext = batch[2]?.results?.[0]?.payload || null;
    const tagsVersion = Number(batch[2]?.results?.[0]?.updated_at) || 0;
    return jsonResponse(
      {
        ok: true,
        zk_enabled: true,
        full: true,
        records: rows.map(mapZkSqlRow),
        deletedIds: [],
        tagsCiphertext,
        tagsVersion,
        cursor,
        hasMore: false,
        serverNow: nowMs,
      },
      200
    );
  }

  const maxRes = await env.DB.prepare('SELECT COALESCE(MAX(seq), 0) AS cursor FROM zk_changes').first();
  const maxCursor = Number(maxRes?.cursor) || 0;
  if (since > maxCursor) {
    // 日志被重置/落后于服务端游标时回退全量，不能假装已同步。
    const fallback = await handleZkGetRecords(env, new URL('https://zk.invalid/api/zk/records'), nowMs);
    return fallback;
  }
  const evRes = await env.DB.prepare(
    'SELECT seq, record_id FROM zk_changes WHERE seq > ? ORDER BY seq ASC LIMIT ?'
  ).bind(since, ZK_DIFF_PAGE_SIZE + 1).all();
  const events = evRes?.results || [];
  const hasMore = events.length > ZK_DIFF_PAGE_SIZE;
  const page = hasMore ? events.slice(0, ZK_DIFF_PAGE_SIZE) : events;
  const cursor = page.length > 0 ? Number(page[page.length - 1].seq) : since;
  const changedIds = Array.from(new Set(page.map((e) => e.record_id)));
  const rows = changedIds.length > 0 ? await listRawAccountsByIds(env.DB, changedIds) : [];
  const present = new Map(rows.map((r) => [r.id, r]));
  const recordsOut = [];
  const deletedIds = [];
  for (const id of changedIds) {
    const row = present.get(id);
    if (row && isValidZkCiphertext(row.payload)) recordsOut.push(mapZkSqlRow(row));
    else if (!row) deletedIds.push(id);
    else return zkError(409, 'zk_state_corrupt', '增量日志指向的当前记录不是合法 v3 密文');
  }
  const tagsRow = await getVaultMeta(env.DB, 'zk_tags');
  return jsonResponse(
    {
      ok: true,
      zk_enabled: true,
      full: false,
      records: recordsOut,
      deletedIds,
      tagsCiphertext: tagsRow?.payload || null,
      tagsVersion: Number(tagsRow?.updated_at) || 0,
      cursor,
      hasMore,
      serverNow: nowMs,
    },
    200
  );
}

async function handleZkCreateRecord(request, env, nowMs = Date.now()) {
  const state = await readZkVaultState(env);
  if (!state.enabled || state.state !== 'active') return zkError(409, 'zk_not_enabled', '零知识加密尚未启用');
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const id = bodyRes.data?.id === undefined ? crypto.randomUUID() : bodyRes.data.id;
  const ciphertext = bodyRes.data?.ciphertext;
  if (!isValidRecordId(id)) return zkError(400, 'invalid_record_id', '记录 ID 无效');
  if (!isValidZkCiphertext(ciphertext)) return zkError(400, 'invalid_ciphertext', '密文不是合法的 v3 信封或超过大小上限');
  const now = Math.floor(nowMs);
  const insert = env.DB.prepare(
    'INSERT INTO muse_accounts (id, payload, created_at, updated_at, version) VALUES (?, ?, ?, ?, 1)'
  ).bind(id, ciphertext, now, now);
  const event = env.DB.prepare(
    `INSERT INTO zk_changes (record_id, kind, changed_at) SELECT id, 'upsert', ? FROM muse_accounts WHERE id = ? AND version = 1`
  ).bind(now, id);
  let results;
  try {
    results = await env.DB.batch([insert, event]);
  } catch {
    const existing = await getRawAccountById(env.DB, id);
    if (existing) return zkError(409, 'record_exists', '该记录 ID 已存在');
    return zkError(500, 'zk_write_failed', '创建记录失败，请重试');
  }
  if (!Array.isArray(results) || results.length !== 2 || results.some((r) => !r || r.success === false)) {
    return zkError(500, 'zk_write_failed', '创建记录失败，请重试');
  }
  return jsonResponse(
    { ok: true, record: { id, version: 1, createdAt: now, updatedAt: now } },
    201
  );
}

async function handleZkUpdateRecord(id, request, env, nowMs = Date.now()) {
  const state = await readZkVaultState(env);
  if (!state.enabled || state.state !== 'active') return zkError(409, 'zk_not_enabled', '零知识加密尚未启用');
  if (!isValidRecordId(id)) return zkError(400, 'invalid_record_id', '记录 ID 无效');
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const ciphertext = bodyRes.data?.ciphertext;
  const version = bodyRes.data?.version;
  if (!isValidZkCiphertext(ciphertext)) return zkError(400, 'invalid_ciphertext', '密文不是合法的 v3 信封或超过大小上限');
  if (!Number.isInteger(version) || version < 1) return zkError(400, 'invalid_version', '缺少有效的记录版本号 (version)');
  const now = Math.floor(nowMs);
  const event = env.DB.prepare(
    `INSERT INTO zk_changes (record_id, kind, changed_at)
     SELECT id, 'upsert', ? FROM muse_accounts WHERE id = ? AND version = ? AND payload LIKE 'v3.%'`
  ).bind(now, id, version);
  const update = env.DB.prepare(
    `UPDATE muse_accounts SET payload = ?, version = version + 1, updated_at = ?
     WHERE id = ? AND version = ? AND payload LIKE 'v3.%'`
  ).bind(ciphertext, now, id, version);
  let results;
  try {
    results = await env.DB.batch([event, update]);
  } catch {
    return zkError(500, 'zk_write_failed', '更新记录失败，请重试');
  }
  const ok = Array.isArray(results) && results.length === 2 &&
    results.every((r) => r && r.success !== false && Number(r.meta?.changes) === 1);
  if (ok) {
    return jsonResponse(
      { ok: true, record: { id, version: version + 1, updatedAt: now } },
      200
    );
  }
  const current = await getRawAccountById(env.DB, id);
  if (!current) return zkError(404, 'record_not_found', '账号记录不存在');
  return zkError(409, 'version_conflict', '该记录已被其他操作修改，请刷新后重试', {
    currentVersion: current.version ?? 1,
  });
}

async function handleZkDeleteRecord(id, url, env, nowMs = Date.now()) {
  const state = await readZkVaultState(env);
  if (!state.enabled || state.state !== 'active') return zkError(409, 'zk_not_enabled', '零知识加密尚未启用');
  if (!isValidRecordId(id)) return zkError(400, 'invalid_record_id', '记录 ID 无效');
  const version = Number(url.searchParams.get('version'));
  if (!Number.isInteger(version) || version < 1) return zkError(400, 'invalid_version', '缺少有效的记录版本号 (version)');
  const now = Math.floor(nowMs);
  const event = env.DB.prepare(
    `INSERT INTO zk_changes (record_id, kind, changed_at)
     SELECT id, 'delete', ? FROM muse_accounts WHERE id = ? AND version = ? AND payload LIKE 'v3.%'`
  ).bind(now, id, version);
  const remove = env.DB.prepare(
    `DELETE FROM muse_accounts WHERE id = ? AND version = ? AND payload LIKE 'v3.%'`
  ).bind(id, version);
  let results;
  try {
    results = await env.DB.batch([event, remove]);
  } catch {
    return zkError(500, 'zk_write_failed', '删除记录失败，请重试');
  }
  const ok = Array.isArray(results) && results.length === 2 &&
    results.every((r) => r && r.success !== false && Number(r.meta?.changes) === 1);
  if (ok) return jsonResponse({ ok: true, id, version: version + 1, deletedAt: now }, 200);
  const current = await getRawAccountById(env.DB, id);
  if (!current) return zkError(404, 'record_not_found', '账号记录不存在');
  return zkError(409, 'version_conflict', '该记录已被其他操作修改，请刷新后重试', {
    currentVersion: current.version ?? 1,
  });
}

async function handleZkPutTags(request, env) {
  const state = await readZkVaultState(env);
  if (!state.enabled || state.state !== 'active') return zkError(409, 'zk_not_enabled', '零知识加密尚未启用');
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);
  const ciphertext = bodyRes.data?.ciphertext;
  const version = bodyRes.data?.version;
  if (!isValidZkCiphertext(ciphertext)) return zkError(400, 'invalid_ciphertext', '标签密文不是合法的 v3 信封或超过大小上限');
  if (!Number.isInteger(version) || version < 0) {
    return zkError(400, 'tags_version_required', '更新标签目录必须携带当前整数 version');
  }
  let res;
  if (version === 0) {
    // 尚无目录：只有确认不存在时才允许以 version=0 创建为版本1，绝不覆盖并发创建。
    res = await env.DB.prepare(
      `INSERT INTO vault_meta (key, payload, updated_at) VALUES ('zk_tags', ?, 1) ON CONFLICT(key) DO NOTHING`
    ).bind(ciphertext).run();
  } else {
    res = await env.DB.prepare(
      `UPDATE vault_meta SET payload = ?, updated_at = updated_at + 1 WHERE key = 'zk_tags' AND updated_at = ?`
    ).bind(ciphertext, version).run();
  }
  if (res && res.success !== false && Number(res.meta?.changes) === 1) {
    return jsonResponse({ ok: true, tagsCiphertext: ciphertext, tagsVersion: version + 1 }, 200);
  }
  const current = await getVaultMeta(env.DB, 'zk_tags');
  if (!current && version === 0) return zkError(500, 'zk_tags_write_failed', '标签密文保存失败');
  return jsonResponse(
    {
      error: '标签目录已被其他设备更新，请刷新后合并重试',
      code: 'tags_version_conflict',
      currentVersion: Number(current?.updated_at) || 0,
      tagsCiphertext: current?.payload || null,
    },
    409
  );
}

async function handleZkRequest(request, env, session, mobileAuth, pathname, method, ctx, nowMs = Date.now()) {
  if (pathname === '/api/zk/status' && method === 'GET') {
    return jsonResponse(zkStatusPayload(await readZkVaultState(env), nowMs), 200);
  }
  const migrationPaths = new Set([
    '/api/zk/migration/start',
    '/api/zk/migration/source',
    '/api/zk/migration/chunk',
    '/api/zk/migration/finalize',
  ]);
  if (migrationPaths.has(pathname)) {
    // 迁移入口只属于 Web 已登录 Cookie 会话，移动端 Bearer 永远无权触发。
    if (!session || mobileAuth) {
      return zkError(403, 'web_session_required', '零知识迁移仅允许已登录的 Web 端执行');
    }
    if (pathname === '/api/zk/migration/start' && method === 'POST') {
      return handleZkMigrationStart(request, env, session, nowMs);
    }
    if (pathname === '/api/zk/migration/source' && method === 'GET') {
      return handleZkMigrationSource(request, env, nowMs);
    }
    if (pathname === '/api/zk/migration/chunk' && method === 'POST') {
      return handleZkMigrationChunk(request, env, nowMs);
    }
    if (pathname === '/api/zk/migration/finalize' && method === 'POST') {
      return handleZkMigrationFinalize(request, env, nowMs);
    }
    return zkError(405, 'method_not_allowed', '请求方法不允许');
  }

  if (pathname === '/api/zk/records' && method === 'GET') {
    return handleZkGetRecords(env, new URL(request.url), nowMs);
  }
  if (pathname === '/api/zk/records' && method === 'POST') {
    return handleZkCreateRecord(request, env, nowMs);
  }
  if (pathname === '/api/zk/tags' && method === 'PUT') {
    return handleZkPutTags(request, env);
  }
  const recordMatch = pathname.match(/^\/api\/zk\/records\/([^/]+)$/);
  if (recordMatch) {
    let id;
    try { id = decodeURIComponent(recordMatch[1]); } catch { return zkError(400, 'invalid_record_id', '记录 ID 无效'); }
    if (method === 'PUT') return handleZkUpdateRecord(id, request, env, nowMs);
    if (method === 'DELETE') return handleZkDeleteRecord(id, new URL(request.url), env, nowMs);
    return zkError(405, 'method_not_allowed', '请求方法不允许');
  }
  return zkError(404, 'zk_endpoint_not_found', '零知识接口不存在');
}

/* ==================== MODULE: src/frontend.js ==================== */

/**
 * 通用账号密码与 2FA 管理后台前端模块
 * - 侧栏分组导航 + 单一账号列表，搜索、排序、列表/卡片视图
 * - 多标签管理：自定义平台标签、行内重命名与删除、多标签归属
 * - 按需取明文：点「查看」才向服务端要密码或 2FA 种子，用完即从内存清掉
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
      background: #f6f5f3;
      color: #1a1917;
    }
    .card {
      width: 100%;
      max-width: 560px;
      background: #ffffff;
      border: 1px solid #e5e2dc;
      border-radius: 14px;
      padding: 28px 26px 26px;
      box-shadow: 0 8px 24px rgba(26, 25, 23, 0.10);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      padding: 5px 11px;
      border: 1px solid #fecdca;
      border-radius: 6px;
      background: #fef3f2;
      color: #b42318;
      font-size: 12.5px;
      font-weight: 600;
      margin-bottom: 16px;
    }
    h1 { font-size: 19px; font-weight: 650; letter-spacing: -0.01em; margin-bottom: 8px; color: #1a1917; }
    p { font-size: 13.5px; color: #57534e; line-height: 1.65; margin-bottom: 14px; }
    ul {
      background: #fffaeb;
      border: 1px solid #fedf89;
      border-radius: 8px;
      padding: 12px 14px 12px 30px;
      color: #8f5500;
      font-size: 13px;
      line-height: 1.75;
    }
    .hint { margin-top: 18px; font-size: 12.5px; color: #6f6a62; }
    code {
      background: #f0eeea;
      padding: 2px 6px;
      border-radius: 5px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      color: #0d5f58;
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
  const loginHidden = isAuthenticated ? 'hidden' : '';
  const vaultHidden = isAuthenticated ? '' : 'hidden';
  const authLiteral = isAuthenticated ? 'true' : 'false';
  return `<!DOCTYPE html>
<html lang="zh-CN" data-theme="system">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="color-scheme" content="light dark" />
  <title>账号保险箱 · AccountVault</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="shortcut icon" href="/favicon.ico" />
  <style nonce="${nonceAttr}">
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;height:100%}
button,input,select,textarea{font:inherit;color:inherit}
h1,h2,h3,p{margin:0}

:root{
  --bg:#f6f5f3;
  --surface:#ffffff;
  --surface-2:#fbfaf8;
  --surface-3:#f0eeea;
  --border:#e5e2dc;
  --border-strong:#d1cdc5;
  --text:#1a1917;
  --text-2:#57534e;
  --text-3:#6f6a62;
  --accent:#0f766e;
  --accent-hover:#115e59;
  --accent-soft:#effbf8;
  --accent-border:#b9ebe3;
  --accent-ink:#0d5f58;
  --on-accent:#ffffff;
  --danger:#b42318;
  --danger-soft:#fef3f2;
  --danger-border:#fecdca;
  --warn:#8f5500;
  --warn-soft:#fffaeb;
  --warn-border:#fedf89;
  --ok:#17703b;
  --radius:10px;
  --radius-sm:7px;
  --radius-lg:14px;
  --shadow-1:0 1px 2px rgba(26,25,23,.05);
  --shadow-2:0 8px 24px rgba(26,25,23,.10);
  --shadow-3:0 24px 64px rgba(26,25,23,.18);
  --scroll-thumb:#c9c3b8;
  --scroll-thumb-hover:#a29b8f;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
  --side-w:248px;
}

[data-theme="dark"]{
  --bg:#0e0f10;
  --surface:#15171a;
  --surface-2:#191c1f;
  --surface-3:#22262a;
  --border:#272b30;
  --border-strong:#383e45;
  --text:#eae8e4;
  --text-2:#b3afa8;
  --text-3:#9a958d;
  --accent:#35c9b7;
  --accent-hover:#57d6c6;
  --accent-soft:rgba(53,201,183,.12);
  --accent-border:rgba(53,201,183,.32);
  --accent-ink:#7fe3d5;
  --on-accent:#06231f;
  --danger:#f97066;
  --danger-soft:rgba(249,112,102,.12);
  --danger-border:rgba(249,112,102,.34);
  --warn:#f5b544;
  --warn-soft:rgba(245,181,68,.12);
  --warn-border:rgba(245,181,68,.30);
  --ok:#4ac97b;
  --shadow-1:0 1px 2px rgba(0,0,0,.40);
  --shadow-2:0 10px 28px rgba(0,0,0,.50);
  --shadow-3:0 28px 70px rgba(0,0,0,.65);
  --scroll-thumb:#343a41;
  --scroll-thumb-hover:#4f5862;
}

body{
  height:100%;
  overflow:hidden;
  background:var(--bg);
  color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
  font-size:14px;
  line-height:1.5;
  -webkit-font-smoothing:antialiased;
}

.hidden{display:none !important}
.mono{font-family:var(--mono)}

/* ---------- 滚动条：统一成细圆条，不显示箭头 ---------- */
::-webkit-scrollbar{width:11px;height:11px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{
  background:var(--scroll-thumb);
  border:3px solid transparent;border-radius:999px;background-clip:content-box;
}
::-webkit-scrollbar-thumb:hover{background:var(--scroll-thumb-hover);background-clip:content-box}
::-webkit-scrollbar-corner{background:transparent}
@supports not selector(::-webkit-scrollbar){
  *{scrollbar-width:thin;scrollbar-color:var(--scroll-thumb) transparent}
}

/* ---------- 通用控件 ---------- */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  height:34px;padding:0 13px;
  border:1px solid var(--border);border-radius:var(--radius-sm);
  background:var(--surface);color:var(--text);
  font-size:13px;font-weight:550;white-space:nowrap;cursor:pointer;
  transition:background .14s,border-color .14s,color .14s;
}
.btn:hover{background:var(--surface-3);border-color:var(--border-strong)}
.btn:active{transform:translateY(.5px)}
.btn.sm{height:30px;padding:0 10px;font-size:12.5px}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.btn.primary:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
.btn.danger{background:var(--danger);border-color:var(--danger);color:#fff}
.btn.danger:hover{filter:brightness(1.08)}
.btn.ghost{background:transparent;border-color:transparent;color:var(--text-2)}
.btn.ghost:hover{background:var(--surface-3);border-color:transparent;color:var(--text)}
.btn.block{width:100%;height:38px}
.btn[disabled]{opacity:.55;cursor:not-allowed}
.btn:focus-visible,.icon-btn:focus-visible,.nav-item:focus-visible,.seg-btn:focus-visible,.tag:focus-visible,.otp-code:focus-visible,.link-btn:focus-visible,.foot-btn:focus-visible,.tag-chip:focus-visible,.cselect-btn:focus-visible,.cselect-opt:focus-visible{
  outline:2px solid var(--accent);outline-offset:2px;
}

.icon-btn{
  display:inline-flex;align-items:center;justify-content:center;
  width:30px;height:30px;flex-shrink:0;
  border:1px solid transparent;border-radius:var(--radius-sm);
  background:transparent;color:var(--text-3);cursor:pointer;
  transition:background .14s,color .14s,border-color .14s;
}
.icon-btn:hover{background:var(--surface-3);color:var(--text)}
.icon-btn.danger:hover{background:var(--danger-soft);color:var(--danger)}
.icon-btn.is-done{color:var(--ok)}
.icon-btn.in-input{position:absolute;right:5px;top:50%;transform:translateY(-50%)}

.input,.select,.textarea{
  width:100%;
  border:1px solid var(--border);border-radius:var(--radius-sm);
  background:var(--surface);color:var(--text);
  font-size:13.5px;outline:none;
  transition:border-color .14s,box-shadow .14s;
}
.input,.select{height:36px;padding:0 11px}
.textarea{min-height:150px;padding:10px 11px;resize:vertical;line-height:1.6}
.input:focus,.select:focus,.textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.input::placeholder,.textarea::placeholder{color:var(--text-3)}
.input.mono,.textarea.mono{font-family:var(--mono);font-size:12.5px}
.input-wrap{position:relative;display:flex;align-items:center}
.input-wrap .input{padding-right:36px}

.label{display:block;font-size:12.5px;font-weight:600;color:var(--text-2);margin-bottom:6px}
.label-opt{font-weight:400;color:var(--text-3);margin-left:4px}
.hint{font-size:12px;color:var(--text-3);margin-top:6px;line-height:1.55}
.block{margin-bottom:14px}
.block:last-child{margin-bottom:0}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.grid-3{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.divider{height:1px;background:var(--border);margin:16px 0}

.seg{display:inline-flex;padding:2px;gap:2px;background:var(--surface-3);border:1px solid var(--border);border-radius:var(--radius-sm);flex:0 0 auto}
.seg-btn{
  display:inline-flex;align-items:center;gap:5px;
  height:28px;padding:0 9px;border:0;border-radius:5px;
  background:transparent;color:var(--text-2);font-size:12.5px;cursor:pointer;
}
.seg-btn:hover{color:var(--text)}
.seg-btn[aria-pressed="true"]{background:var(--surface);color:var(--text);box-shadow:var(--shadow-1)}

.notice{
  display:flex;align-items:flex-start;gap:10px;
  padding:10px 12px;margin-bottom:12px;
  border:1px solid var(--border);border-radius:var(--radius);
  background:var(--surface-2);color:var(--text-2);font-size:13px;line-height:1.55;
}
.notice.danger{background:var(--danger-soft);border-color:var(--danger-border);color:var(--danger)}
.notice.warn{background:var(--warn-soft);border-color:var(--warn-border);color:var(--warn)}
.notice .btn{margin-left:auto;flex-shrink:0}

/* ---------- 自绘下拉（替代浏览器原生 select 弹层） ---------- */
.cselect{position:relative;display:block;width:100%;min-width:0}
.cselect > select{position:absolute;left:0;top:0;width:1px;height:1px;opacity:0;pointer-events:none;clip-path:inset(50%)}
.cselect-btn{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  width:100%;height:36px;padding:0 9px 0 11px;
  border:1px solid var(--border);border-radius:var(--radius-sm);
  background:var(--surface);color:var(--text);
  font-size:13.5px;text-align:left;cursor:pointer;
  transition:border-color .14s,box-shadow .14s,background .14s;
}
.cselect-btn:hover{border-color:var(--border-strong)}
.cselect-btn[aria-expanded="true"]{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.cselect-btn svg{flex:0 0 auto;color:var(--text-3);transition:transform .15s}
.cselect-btn[aria-expanded="true"] svg{transform:rotate(180deg)}
.cselect-label{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cselect-menu{
  position:fixed;z-index:90;
  max-height:min(300px,62vh);overflow-y:auto;overscroll-behavior:contain;
  padding:4px;
  background:var(--surface);border:1px solid var(--border-strong);border-radius:10px;
  box-shadow:var(--shadow-2);
  animation:cselect-in .12s ease-out;
}
.cselect-opt{
  display:flex;align-items:center;gap:8px;
  width:100%;min-height:32px;padding:5px 9px;
  border:0;border-radius:6px;background:transparent;color:var(--text);
  font-size:13px;line-height:1.4;text-align:left;cursor:pointer;
}
.cselect-opt.is-active{background:var(--surface-3)}
.cselect-opt[aria-selected="true"]{background:var(--accent-soft);color:var(--accent-ink);font-weight:600}
.cselect-opt.is-active[aria-selected="true"]{background:var(--accent-soft)}
.cselect-opt-label{flex:1 1 auto;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cselect-opt svg{flex:0 0 auto;color:var(--accent)}
@keyframes cselect-in{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}

/* ---------- 登录 ---------- */
.login{height:100%;overflow-y:auto;display:flex;padding:24px;background:var(--bg)}
.login-card{
  margin:auto;
  width:100%;max-width:372px;padding:28px 26px 26px;
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);box-shadow:var(--shadow-2);
}
.login-mark{
  width:38px;height:38px;margin-bottom:16px;
  display:grid;place-items:center;
  border:1px solid var(--accent-border);border-radius:10px;
  background:var(--accent-soft);color:var(--accent);
}
.login-title{font-size:19px;font-weight:650;letter-spacing:-.01em;margin-bottom:18px}
.login-card .block{margin-bottom:16px}

/* ---------- 主体布局：侧栏和列表各自滚动，互不牵连 ---------- */
.vault{display:grid;grid-template-columns:var(--side-w) minmax(0,1fr);height:100%;overflow:hidden}
.sidebar{
  height:100%;min-height:0;
  display:flex;flex-direction:column;gap:14px;
  padding:18px 12px 14px;
  background:var(--surface-2);border-right:1px solid var(--border);
  overflow:hidden;
}
.brand{display:flex;align-items:center;gap:9px;padding:0 6px}
.brand-mark{
  width:28px;height:28px;display:grid;place-items:center;flex-shrink:0;
  border:1px solid var(--accent-border);border-radius:8px;
  background:var(--accent-soft);color:var(--accent);
}
.brand-name{font-size:14.5px;font-weight:650;letter-spacing:-.01em}

/* ---------- 品牌统一：严格左对齐的两行 lockup（第一行 账号保险箱，第二行 AccountVault），任何宽度都不折成三行 ---------- */
.brand-lockup{display:flex;flex-direction:column;align-items:flex-start;justify-content:flex-start;gap:1px;min-width:0;text-align:left;white-space:nowrap}
.brand-cn,.brand-en{display:block;white-space:nowrap}
.brand-cn{font-weight:650;letter-spacing:-.01em;line-height:1.25;color:var(--text)}
.brand-en{font-weight:550;letter-spacing:.02em;line-height:1.35;color:var(--text-3)}
.login-title.brand-lockup{font-size:20px;letter-spacing:0;margin-bottom:18px}
.login-title .brand-en{font-size:12.5px;color:var(--text-2)}
.brand-name.brand-lockup{font-size:14.5px;font-weight:400;letter-spacing:0}
.brand-name .brand-en{font-size:10.5px;color:var(--text-3)}

.nav{display:flex;flex-direction:column;gap:2px;min-height:0;flex:1;overflow-y:auto;overscroll-behavior:contain;padding-right:2px}
.nav::-webkit-scrollbar{width:8px}
.nav-item{
  display:flex;align-items:center;gap:8px;
  width:100%;padding:7px 10px;flex:0 0 auto;
  border:0;border-radius:var(--radius-sm);
  background:transparent;color:var(--text-2);
  font-size:13.5px;text-align:left;cursor:pointer;
}
.nav-item:hover{background:var(--surface-3);color:var(--text)}
.nav-item.active{background:var(--accent-soft);color:var(--accent-ink);font-weight:600}
.nav-label{flex:1;min-width:0}
.nav-count{font-size:11.5px;color:var(--text-3);font-variant-numeric:tabular-nums;flex:0 0 auto}
.nav-item.active .nav-count{color:var(--accent-ink)}
.nav-head{
  display:flex;align-items:center;justify-content:space-between;
  padding:12px 10px 4px;
  font-size:11.5px;font-weight:600;color:var(--text-3);letter-spacing:.02em;
}
.link-btn{display:inline-flex;align-items:center;min-height:24px;border:0;background:transparent;color:var(--accent);font-size:12px;cursor:pointer;padding:2px 6px;border-radius:4px}
.link-btn:hover{background:var(--accent-soft)}
.nav-tags{display:flex;flex-direction:column;gap:2px}
.nav-empty{padding:6px 10px;font-size:12px;color:var(--text-3)}

.side-foot{display:flex;flex-direction:column;gap:1px;border-top:1px solid var(--border);padding-top:10px;flex:0 0 auto}
.foot-btn{
  display:flex;align-items:center;gap:8px;
  padding:6px 10px;border:0;border-radius:var(--radius-sm);
  background:transparent;color:var(--text-2);font-size:13px;text-align:left;cursor:pointer;
}
.foot-btn:hover{background:var(--surface-3);color:var(--text)}
.side-status{display:flex;align-items:center;gap:6px;padding:8px 10px 0;font-size:11.5px;color:var(--text-3);flex:0 0 auto}
.dot{width:6px;height:6px;border-radius:50%;background:var(--ok);flex-shrink:0}
.dot.warn{background:var(--warn)}

.main{min-width:0;height:100%;overflow-y:auto;overscroll-behavior:contain;padding:0 26px 56px}
.main::-webkit-scrollbar{width:12px}
.content{max-width:1120px;margin:0 auto;width:100%}

/* ---------- 固定顶栏：标题/数量、搜索/排序/视图、操作按钮同排 ---------- */
.topbar{
  position:sticky;top:0;z-index:20;
  display:flex;align-items:center;gap:10px;flex-wrap:wrap;
  padding:14px 0 12px;
  background:var(--bg);
  transition:box-shadow .16s;
}
.topbar.is-stuck{box-shadow:0 1px 0 var(--border),0 10px 14px -14px rgba(20,19,18,.45)}
.head-title{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;min-width:0;flex:0 0 auto}
.head-title h1{font-size:20px;font-weight:650;letter-spacing:-.01em;white-space:nowrap}
.head-sub{font-size:12.5px;color:var(--text-3);font-variant-numeric:tabular-nums;white-space:nowrap}
.topbar-actions{display:flex;align-items:center;gap:8px;flex:0 0 auto}
.topbar-tools{display:flex;align-items:center;justify-content:flex-end;gap:8px;flex:1 1 320px;min-width:0}
.search{position:relative;flex:1 1 140px;min-width:110px;max-width:300px}
.search .input{height:34px;padding-left:32px;padding-right:30px}
.search-icon{position:absolute;left:10px;top:50%;transform:translateY(-50%);color:var(--text-3);display:flex;pointer-events:none}
.kbd{
  position:absolute;right:8px;top:50%;transform:translateY(-50%);
  padding:1px 6px;border:1px solid var(--border);border-radius:4px;
  background:var(--surface-2);color:var(--text-3);font-size:11px;font-family:var(--mono);
}
.search.has-value .kbd{display:none}
.topbar-tools > .cselect{width:auto;flex:0 0 auto}
.topbar-tools .cselect-btn{height:34px;padding:0 7px 0 10px;font-size:12.5px;gap:6px}

/* ---------- 文本溢出：不用省略号，悬停时滚动显示全文 ---------- */
.tx{display:block;overflow:hidden;white-space:nowrap;text-overflow:clip}
@media (hover:none){
  .tx{overflow-x:auto;overflow-y:hidden;scrollbar-width:none}
  .tx::-webkit-scrollbar{display:none}
}

/* ---------- 列表与卡片 ---------- */
.list{display:flex;flex-direction:column;gap:8px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:12px}

.row{
  display:grid;grid-template-columns:minmax(180px,1.5fr) minmax(170px,1fr) 190px auto;
  align-items:center;column-gap:14px;row-gap:10px;
  padding:11px 12px;
  background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);
  transition:border-color .15s,box-shadow .15s;
}
.row:hover{border-color:var(--border-strong);box-shadow:var(--shadow-1)}
.row.is-broken,.card.is-broken{border-color:var(--danger-border)}
.row.is-open{border-color:var(--accent-border)}

.row-id{display:flex;align-items:center;gap:11px;min-width:0}
.avatar{
  width:34px;height:34px;flex-shrink:0;
  display:grid;place-items:center;
  border-radius:9px;background:var(--surface-3);color:var(--text-2);
  font-size:14px;font-weight:600;
}
.row-text{min-width:0;flex:1}
.row-name{font-size:14px;font-weight:600}
.row-sub{font-size:12.5px;color:var(--text-3);margin-top:1px}
.tags{display:flex;flex-wrap:wrap;gap:5px;margin-top:5px}
.tag{
  display:inline-flex;align-items:center;
  min-height:22px;padding:1px 8px;border:1px solid var(--border);border-radius:5px;
  background:var(--surface-2);color:var(--text-2);
  font-size:11.5px;cursor:pointer;
}
.tag:hover{border-color:var(--accent-border);background:var(--accent-soft);color:var(--accent-ink)}

.cell{display:flex;align-items:center;gap:8px;min-width:0}
.cell-label{font-size:11.5px;color:var(--text-3);flex-shrink:0}
.cell-val{flex:1;min-width:0;font-size:13px;color:var(--text)}
.cell-val.mono{font-family:var(--mono);font-size:12.5px}
.cell-val.masked{color:var(--text-3);letter-spacing:.14em}
.cell-btns{display:flex;align-items:center;gap:2px;flex-shrink:0}

.otp-cell{
  display:flex;align-items:center;gap:8px;
  padding:5px 6px 5px 10px;
  border:1px solid var(--accent-border);border-radius:var(--radius-sm);
  background:var(--accent-soft);
}
.otp-code{
  min-height:24px;border:0;background:transparent;padding:0 2px;cursor:pointer;
  font-family:var(--mono);font-size:17px;font-weight:650;letter-spacing:.06em;
  color:var(--accent-ink);font-variant-numeric:tabular-nums;
}
.otp-code.is-8{font-size:15px;letter-spacing:.03em}
.otp-code.expiring{color:var(--danger)}
.ring{position:relative;width:24px;height:24px;display:grid;place-items:center;flex-shrink:0}
.ring svg{width:24px;height:24px;transform:rotate(-90deg)}
.ring-bg{fill:none;stroke:var(--accent-border);stroke-width:3.4}
.ring-fg{fill:none;stroke:var(--accent);stroke-width:3.4;stroke-linecap:round;transition:stroke-dashoffset .25s linear,stroke .2s}
.ring-fg.expiring{stroke:var(--danger)}
.ring-text{position:absolute;font-family:var(--mono);font-size:9.5px;font-weight:600;color:var(--text-2);font-variant-numeric:tabular-nums}

.row-actions{display:flex;align-items:center;gap:2px;flex-shrink:0;justify-self:end}

/* 展开详情：整行铺满，桌面下一排 4 个字段 */
.drawer{grid-column:1/-1;border-top:1px solid var(--border);background:var(--surface-2);padding:12px;border-radius:0 0 8px 8px}
.fields{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
.field{
  display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:10px;
  padding:8px 10px;
  background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);
}
.field-name{font-size:11.5px;color:var(--text-3);margin-bottom:2px}
.field-val{font-size:13px;color:var(--text)}
.field-val.mono{font-family:var(--mono);font-size:12.5px}
.field-val.masked{color:var(--text-3);letter-spacing:.14em}
.field-val.muted{color:var(--text-3)}
.field-text{min-width:0}
.drawer-meta{
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
  margin-top:10px;font-size:12px;color:var(--text-3);
}

.card{display:flex;flex-direction:column;gap:12px;padding:14px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius)}
.card:hover{border-color:var(--border-strong);box-shadow:var(--shadow-1)}
.card-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.card .fields{grid-template-columns:minmax(0,1fr)}
.card-meta{font-size:12px;color:var(--text-3)}

.skel{height:56px;border-radius:var(--radius);border:1px solid var(--border);background:linear-gradient(90deg,var(--surface-2) 25%,var(--surface-3) 37%,var(--surface-2) 63%);background-size:400% 100%;animation:shimmer 1.3s ease infinite}
@keyframes shimmer{0%{background-position:100% 0}100%{background-position:0 0}}

.empty{padding:56px 24px;text-align:center;border:1px dashed var(--border-strong);border-radius:var(--radius);background:var(--surface-2)}
.empty-icon{width:40px;height:40px;margin:0 auto 12px;display:grid;place-items:center;border-radius:10px;background:var(--surface-3);color:var(--text-3)}
.empty h2{font-size:15px;font-weight:600}
.empty p{font-size:13px;color:var(--text-3);margin:6px 0 16px}
.empty-actions{display:flex;justify-content:center;gap:8px;flex-wrap:wrap}

.pager{display:flex;align-items:center;justify-content:space-between;gap:10px 14px;flex-wrap:wrap;margin-top:18px;font-size:12.5px;color:var(--text-3);font-variant-numeric:tabular-nums}
.pager-size{display:flex;align-items:center;gap:6px}
.pager-nav{display:flex;align-items:center;gap:8px}
.pager-pos{display:inline-flex;align-items:center;gap:6px}
.pager-label{font-size:12.5px;color:var(--text-3)}
.pager-total{font-size:12.5px;color:var(--text-3)}
.pager-input{width:46px;height:30px;padding:0 4px;text-align:center;font-size:12.5px;font-variant-numeric:tabular-nums;border-radius:6px}
.pager-input:disabled{opacity:.55}
.pager-info{font-size:12.5px;color:var(--text-3)}
.pager .cselect{width:auto;flex:0 0 auto}
.pager .cselect-btn{height:30px;padding:0 6px 0 9px;font-size:12.5px;gap:6px}

/* ---------- 弹窗 ---------- */
.modal-backdrop{
  position:fixed;inset:0;z-index:60;
  display:grid;place-items:center;padding:16px;
  background:rgba(20,19,18,.46);
  overflow-y:auto;overscroll-behavior:contain;
}
.modal{
  width:100%;max-width:480px;max-height:min(88vh,760px);
  display:flex;flex-direction:column;
  background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);box-shadow:var(--shadow-3);
}
.modal.modal-sm{max-width:400px}
.modal.modal-lg{max-width:600px}
.modal-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px 12px}
.modal-title{font-size:15.5px;font-weight:650}
.modal-body{padding:0 18px 4px;overflow-y:auto;overscroll-behavior:contain;flex:1;min-height:0}
.modal-foot{display:flex;justify-content:flex-end;gap:8px;padding:14px 18px 16px;flex:0 0 auto}
.modal-text{font-size:13.5px;color:var(--text-2);line-height:1.6}
.scope-pill{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 9px;margin-bottom:14px;
  border:1px solid var(--accent-border);border-radius:5px;
  background:var(--accent-soft);color:var(--accent-ink);font-size:12px;
}

/* 绑定手机：扫码二维码始终使用浅色底，避免深色主题下相机识别率下降 */
.pair-phone-state{padding:28px 0 32px;text-align:center;font-size:13px;color:var(--text-2)}
.pair-phone-content{display:flex;flex-direction:column;align-items:center;gap:10px;padding:2px 0 8px;text-align:center}
.pair-qr-frame{
  width:236px;height:236px;display:grid;place-items:center;padding:8px;
  border:1px solid var(--border);border-radius:12px;background:#ffffff;
}
.pair-qr-img{display:block;width:220px;height:220px;border-radius:4px;image-rendering:pixelated}
.pair-phone-copy{max-width:300px;font-size:13.5px;line-height:1.65;color:var(--text-2)}
.pair-phone-countdown{font-size:12.5px;font-weight:650;color:var(--accent-ink);font-variant-numeric:tabular-nums}
.pair-phone-countdown.is-expired{color:var(--danger)}
.pair-phone-content.is-expired .pair-qr-img{opacity:.22;filter:grayscale(1)}

/* 导入 / 导出弹窗：顶部居中的胶囊切换，导入与导出各占一个工作区 */
.modal-head.io-head{display:grid;grid-template-columns:1fr auto 1fr;align-items:center;gap:12px}
.io-head .icon-btn{justify-self:end}
.io-tabs{
  position:relative;display:inline-flex;align-items:center;
  padding:3px;border:1px solid var(--border);border-radius:999px;
  background:var(--surface-3);
}
.io-thumb{
  position:absolute;top:3px;left:3px;z-index:0;
  width:calc(50% - 3px);height:calc(100% - 6px);
  border-radius:999px;background:var(--accent);box-shadow:var(--shadow-1);
  transform:translateX(0);
  transition:transform .46s cubic-bezier(.3,1.45,.5,1);
  will-change:transform;pointer-events:none;
}
.io-tabs[data-tab="export"] .io-thumb{transform:translateX(100%)}
.io-tab{
  position:relative;z-index:1;
  min-width:92px;height:30px;padding:0 22px;
  border:0;border-radius:999px;background:transparent;
  color:var(--text-2);font-size:13px;font-weight:600;cursor:pointer;
  transition:color .22s ease;
}
.io-tab:hover{color:var(--text)}
.io-tab[aria-selected="true"]{color:var(--on-accent)}
.io-tab[aria-selected="true"]:hover{color:var(--on-accent)}
.io-tab:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
/* 两个工作区叠在同一格：弹窗高度取较高的一侧，切 tab 时尺寸不跳动 */
#textIoPanels{display:grid}
#textIoPanels > .io-panel{grid-area:1/1;min-width:0;margin-bottom:0}
.io-panel{transition:opacity .18s ease}
.io-panel[aria-hidden="true"]{visibility:hidden;opacity:0;pointer-events:none}
.sr-only{
  position:absolute;width:1px;height:1px;padding:0;margin:-1px;
  overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap;border:0;
}
.inline-row{display:flex;gap:8px}
.inline-row .input{flex:1}

.tag-picker{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px}
.tag-chip{
  padding:3px 10px;border:1px solid var(--border);border-radius:999px;
  background:var(--surface-2);color:var(--text-2);font-size:12px;cursor:pointer;
}
.tag-chip:hover{border-color:var(--border-strong);color:var(--text)}
.tag-chip.selected{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.tag-list{display:flex;flex-direction:column;gap:6px}
.tag-row{
  display:flex;align-items:center;gap:8px;
  padding:7px 8px 7px 12px;
  border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--surface-2);
}
.tag-row .tx{flex:1;min-width:0;font-size:13.5px}
.tag-row-name{font-size:13.5px;flex:1;min-width:0}
.tag-row-count{font-size:11.5px;color:var(--text-3);font-variant-numeric:tabular-nums;flex:0 0 auto}
.tag-row .input{height:30px;font-size:13px;flex:1;min-width:0}

.seed-preview{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  margin-top:8px;padding:7px 10px;
  border:1px solid var(--accent-border);border-radius:var(--radius-sm);
  background:var(--accent-soft);color:var(--accent-ink);font-size:12px;
}
.seed-manage{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:8px}
.seed-manage .hint{margin-top:0}
.hint.warn-text{color:var(--danger)}
.seed-preview code{font-family:var(--mono);font-size:15px;font-weight:650;letter-spacing:.08em}

details.advanced{border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--surface-2);padding:0 12px}
details.advanced summary{cursor:pointer;padding:9px 0;font-size:12.5px;color:var(--text-2);list-style:none;display:flex;align-items:center;gap:8px}
details.advanced summary::-webkit-details-marker{display:none}
details.advanced summary::before{
  content:"";flex:0 0 auto;width:6px;height:6px;margin:0 2px;
  border-right:1.6px solid var(--text-3);border-bottom:1.6px solid var(--text-3);
  transform:rotate(-45deg);transition:transform .15s;
}
details.advanced[open] summary::before{transform:rotate(45deg)}
details.advanced .grid-3{padding-bottom:10px}

.file-row{display:flex;align-items:center;gap:8px;margin-top:8px}
.file-row input[type="file"]{font-size:12.5px;color:var(--text-2);max-width:100%}
.file-row input[type="file"]::file-selector-button{
  height:30px;margin-right:10px;padding:0 11px;
  border:1px solid var(--border);border-radius:var(--radius-sm);
  background:var(--surface);color:var(--text);font:inherit;font-size:12.5px;cursor:pointer;
}
.file-row input[type="file"]::file-selector-button:hover{background:var(--surface-3);border-color:var(--border-strong)}

/* ---------- Toast ---------- */
.toasts{position:fixed;right:16px;bottom:16px;z-index:80;display:flex;flex-direction:column;gap:8px;max-width:min(360px,calc(100vw - 32px))}
.toast{
  padding:10px 13px;border-radius:var(--radius);
  background:var(--text);color:var(--bg);
  font-size:13px;line-height:1.5;box-shadow:var(--shadow-2);
  animation:toast-in .16s ease-out;
}
.toast.error{background:var(--danger);color:#fff}
@keyframes toast-in{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}

/* ---------- 服务不可用（配置校验 503）：停在原地给出原因，不再自动刷新 ---------- */
.fatal{position:fixed;inset:0;z-index:100;display:grid;place-items:center;padding:20px;background:var(--bg);overflow-y:auto}
.fatal-card{width:100%;max-width:520px;padding:28px 26px 26px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);box-shadow:var(--shadow-2)}
.fatal-mark{width:38px;height:38px;margin-bottom:14px;display:grid;place-items:center;border:1px solid var(--danger-border);border-radius:10px;background:var(--danger-soft);color:var(--danger);font-size:18px;font-weight:700}
.fatal-title{font-size:19px;font-weight:650;letter-spacing:-.01em}
.fatal-msg{margin-top:6px;font-size:13.5px;color:var(--text-2);line-height:1.6}
.fatal-list{margin:14px 0 0;padding:10px 12px 10px 28px;border:1px solid var(--warn-border);border-radius:var(--radius-sm);background:var(--warn-soft);color:var(--warn);font-size:12.5px;line-height:1.7;overflow-wrap:anywhere}
.fatal-list li{margin:2px 0}
.fatal .btn{margin-top:16px}

/* ---------- 响应式 ---------- */
@media (max-width:1180px){
  .fields{grid-template-columns:repeat(2,minmax(0,1fr))}
  .head-title{flex-direction:column;align-items:flex-start;gap:0}
}
@media (max-width:1000px){
  .row{grid-template-columns:minmax(150px,1.4fr) minmax(140px,1fr) 178px auto}
  .topbar-tools{flex-basis:100%}
}
@media (max-width:900px){
  .vault{grid-template-columns:minmax(0,1fr);grid-template-rows:auto minmax(0,1fr)}
  .sidebar{height:auto;min-width:0;border-right:0;border-bottom:1px solid var(--border);padding:10px 12px;gap:8px}
  .brand{display:none}
  .nav{flex:1 1 auto;flex-direction:row;overflow-x:auto;overflow-y:hidden;gap:6px;padding-bottom:2px}
  .nav-item{width:auto;flex:0 0 auto;padding:6px 10px}
  .nav-head{display:none}
  .nav-tags{flex-direction:row;gap:6px;flex:0 0 auto}
  .nav-empty{display:none}
  .side-foot{flex-direction:row;flex-wrap:wrap;border-top:0;padding-top:0;gap:4px}
  .side-status{width:100%;padding:4px 10px 0}
  .main{padding:0 12px 44px;height:auto;min-height:0}
  .topbar{padding:10px 0 10px}
}
@media (max-width:640px){
  .row{grid-template-columns:minmax(0,1fr);gap:10px}
  .row-actions{justify-content:flex-end}
  .fields{grid-template-columns:minmax(0,1fr)}
  .grid-2,.grid-3{grid-template-columns:minmax(0,1fr)}
  .topbar-tools{flex:1 1 100%;flex-wrap:wrap;justify-content:flex-start}
  .search{max-width:none;flex:1 1 calc(100% - 130px)}
  .topbar-tools > .cselect{flex:1 1 110px}
  .topbar-tools .cselect-btn{width:100%}
  .topbar-actions{flex:1 1 100%;flex-wrap:wrap}
  .topbar-actions .btn{flex:1 1 auto}
  .head-title{flex:1 1 100%}
  .tag{min-height:28px;padding:2px 10px}
  .otp-code{min-height:30px}
  .io-tab{min-width:78px;padding:0 14px}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none !important;transition:none !important}
}

/* ---------- 补充类 ---------- */
.offscreen{position:fixed;top:0;left:0;opacity:0;pointer-events:none}
.icon-btn.is-flipped svg{transform:rotate(180deg)}
.otp-cell.is-empty{background:transparent;border-color:var(--border);padding:6px 10px}
.otp-cell.is-empty .cell-label{color:var(--text-3)}
.pb-10{padding-bottom:10px}
.mt-0{margin-top:0 !important}
.mt-10{margin-top:10px}
.mt-12{margin-top:12px}
.mb-12{margin-bottom:12px}
.inline-hint{margin:0;align-self:center}

/* ---------- 登录方式切换 / 扫码登录 ---------- */
.login-tabs{
  display:grid;grid-template-columns:1fr 1fr;gap:4px;padding:3px;margin:0 0 18px;
  border:1px solid var(--border);border-radius:11px;background:var(--surface-3);
}
.login-tab{
  height:32px;border:0;border-radius:8px;background:transparent;
  color:var(--text-2);font-size:12.5px;font-weight:600;cursor:pointer;
}
.login-tab[aria-selected="true"]{background:var(--surface);color:var(--accent);box-shadow:var(--shadow-1)}
.login-tab:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.login-qr-frame{
  width:236px;height:236px;margin:2px auto 12px;display:grid;place-items:center;padding:8px;
  border:1px solid var(--border);border-radius:12px;background:#ffffff;
}
.login-qr-img{width:220px;height:220px;display:block;border-radius:4px;image-rendering:pixelated}
.login-qr-placeholder{
  width:220px;height:220px;display:grid;place-items:center;
  color:var(--accent);background:var(--surface-2);border-radius:10px;
}
.login-qr-placeholder svg{opacity:.78}
.login-qr-frame.is-expired .login-qr-img{opacity:.22;filter:grayscale(1)}
.login-qr-status{font-size:13px;color:var(--text-2);text-align:center;line-height:1.55;margin-bottom:4px}
.login-qr-countdown{
  font-size:12.5px;font-weight:650;color:var(--accent-ink);text-align:center;
  font-variant-numeric:tabular-nums;margin-bottom:8px;min-height:18px;
}

/* ---------- 已登录设备列表 ---------- */
.sessions-head{display:flex;align-items:center;justify-content:space-between;gap:8px}
.sessions-list{display:flex;flex-direction:column;gap:8px;margin-top:10px}
.sessions-empty{font-size:12px;color:var(--text-3);padding:8px 0}
.session-row{
  display:flex;align-items:center;gap:10px;padding:10px 11px;
  border:1px solid var(--border);border-radius:10px;background:var(--surface-2);
}
.session-main{flex:1;min-width:0}
.session-name{
  display:flex;align-items:center;gap:6px;font-size:13px;font-weight:600;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
.session-meta{font-size:11.5px;color:var(--text-3);margin-top:2px;line-height:1.5}
.session-badge{
  flex:0 0 auto;font-size:10.5px;padding:2px 6px;border-radius:999px;
  border:1px solid var(--accent-border);background:var(--accent-soft);color:var(--accent-ink);
}
.session-badge.is-current{border-color:var(--accent);color:var(--accent)}
.session-revoke{flex:0 0 auto}

/* ---------- 账号总览 ---------- */
.overview{display:flex;flex-direction:column;gap:14px;padding-bottom:24px}
.ov-card{
  padding:18px;background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius-lg);box-shadow:var(--shadow-1);
}
.ov-hero{
  display:flex;flex-direction:column;gap:18px;
  background:linear-gradient(135deg,var(--accent-soft),var(--surface) 72%);
  border-color:var(--accent-border);
}
.ov-hero-top{display:flex;align-items:center;gap:16px;min-width:0}
.ov-gauge{
  position:relative;width:76px;height:76px;flex:0 0 auto;display:grid;place-items:center;
  border-radius:50%;background:conic-gradient(var(--accent) 0 100%,var(--surface-3) 0);
}
.ov-gauge::before{content:"";position:absolute;inset:6px;border-radius:50%;background:var(--surface)}
.ov-gauge.is-empty{background:conic-gradient(var(--surface-3) 0 100%,var(--surface-3) 0)}
.ov-gauge span{position:relative;font-size:16px;font-weight:750;color:var(--accent-ink);font-variant-numeric:tabular-nums}
.ov-live{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--text-3)}
.ov-live i{width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 4px var(--accent-soft)}
.ov-hero-title{font-size:18px;font-weight:700;letter-spacing:-.01em;margin-top:4px;overflow-wrap:anywhere}
.ov-hero-sub{font-size:12px;color:var(--text-3);margin-top:4px}
.ov-hero-actions{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.ov-action{height:44px;font-size:14px}
.ov-stats{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.ov-stat{
  position:relative;display:flex;flex-direction:column;align-items:flex-start;gap:10px;
  min-height:118px;padding:15px 16px;text-align:left;color:var(--text);cursor:pointer;
  background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);
}
.ov-stat:hover{border-color:var(--border-strong);box-shadow:var(--shadow-1)}
.ov-stat:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.ov-stat-label{font-size:12.5px;color:var(--text-2)}
.ov-stat-value{
  font-size:32px;line-height:1;font-weight:650;letter-spacing:-.03em;
  color:var(--accent);font-variant-numeric:tabular-nums;
}
.ov-stat.is-green .ov-stat-value{color:var(--ok)}
.ov-stat.is-warn .ov-stat-value{color:var(--warn)}
.ov-stat-icon{
  position:absolute;top:14px;right:14px;width:32px;height:32px;display:grid;place-items:center;
  border-radius:9px;background:var(--accent-soft);color:var(--accent);
}
.ov-card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}
.ov-card-title{font-size:14px;font-weight:650}
.ov-card-meta{font-size:12px;color:var(--text-3);white-space:nowrap}
.ov-dist{display:flex;flex-direction:column;gap:12px}
.ov-dist-row{
  display:grid;grid-template-columns:10px minmax(70px,140px) minmax(60px,1fr) auto;
  align-items:center;gap:10px;border:0;background:transparent;padding:2px 0;
  cursor:pointer;color:inherit;text-align:left;
}
.ov-dist-row:hover .ov-dist-label{color:var(--text)}
.ov-dist-dot{width:8px;height:8px;border-radius:50%;background:var(--accent)}
.ov-dist-row.is-green .ov-dist-dot,.ov-dist-row.is-green .ov-dist-bar i{background:var(--ok)}
.ov-dist-row.is-warn .ov-dist-dot,.ov-dist-row.is-warn .ov-dist-bar i{background:var(--warn)}
.ov-dist-label{font-size:12.5px;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ov-dist-bar{height:5px;border-radius:999px;background:var(--surface-3);overflow:hidden}
.ov-dist-bar i{display:block;height:100%;border-radius:999px;background:var(--accent)}
.ov-dist-count{font-size:12.5px;color:var(--text-3);font-variant-numeric:tabular-nums;min-width:22px;text-align:right}
.ov-quick-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.ov-quick{min-width:0}
.ov-quick-card{
  display:flex;flex-direction:column;gap:7px;min-width:0;padding:13px;text-align:left;
  color:var(--text);cursor:pointer;background:var(--surface-2);
  border:1px solid var(--border);border-radius:var(--radius);
}
.ov-quick-card:hover{border-color:var(--border-strong);box-shadow:var(--shadow-1)}
.ov-quick-card:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.ov-quick-top{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap}
.ov-quick-name{font-size:13.5px;font-weight:650;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ov-quick-email{font-size:11.5px;color:var(--text-3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ov-quick-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:2px}
.ov-quick-type{font-size:11px;color:var(--text-3)}
.ov-quick-arrow{color:var(--accent);font-weight:700;font-size:15px}
.ov-pill{
  display:inline-flex;align-items:center;gap:4px;padding:3px 7px;border-radius:999px;
  border:1px solid var(--border);background:var(--surface);font-size:11px;color:var(--text-3);
  white-space:nowrap;
}
.ov-pill.ok{border-color:var(--ok);color:var(--ok)}
.ov-pill .dot{width:6px;height:6px;border-radius:50%;background:currentColor}
.ov-empty{font-size:12.5px;color:var(--text-3);padding:8px 0 2px;line-height:1.6}
.ov-quick-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px}
.ov-link{
  border:0;background:transparent;padding:2px 0;color:var(--accent);font-size:12.5px;
  font-weight:600;cursor:pointer;
}
@media (max-width:640px){
  .ov-quick-grid{grid-template-columns:minmax(0,1fr)}
  .ov-hero-actions{grid-template-columns:1fr}
  .ov-gauge{width:68px;height:68px}
  .ov-gauge span{font-size:14px}
  .ov-stat-value{font-size:28px}
}

/* ---------- 零知识加密：解锁页 / 迁移弹窗（沿用现有视觉语言） ---------- */
.zk-unlock-card{max-width:392px}
.zk-pill{
  display:inline-flex;align-items:center;gap:6px;
  margin:-4px 0 12px;padding:4px 9px;
  border:1px solid var(--accent-border);border-radius:999px;
  background:var(--accent-soft);color:var(--accent-ink);
  font-size:11.5px;font-weight:600;
}
.zk-lead{font-size:13px;color:var(--text-2);line-height:1.65;margin-bottom:14px}
.zk-unlock-foot{margin-top:14px}
.modal.modal-md{max-width:540px}
.zk-warn{display:block}
.zk-warn strong{display:block;margin-bottom:3px;font-size:13px}
.zk-ack{display:flex;align-items:flex-start;gap:8px;font-size:12.5px;color:var(--text-2);line-height:1.55;cursor:pointer}
.zk-ack input{flex:0 0 auto;margin:3px 0 0;accent-color:var(--accent)}
.zk-progress-box{margin:4px 0 12px;padding:10px 12px;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--surface-2)}
.zk-progress{height:8px;border-radius:999px;background:var(--surface-3);overflow:hidden}
.zk-progress i{display:block;height:100%;width:0%;border-radius:999px;background:var(--accent);transition:width .2s ease}
.zk-progress-box .hint{margin-top:8px}
@media (max-width:640px){
  .login-title.brand-lockup{font-size:19px}
  .zk-unlock-card{padding-left:22px;padding-right:22px}
}
  </style>
</head>
<body>
  <!-- 登录 -->
  <section id="loginView" class="login ${loginHidden}">
    <form id="loginForm" class="login-card" autocomplete="off">
      <div class="login-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
          <rect x="4" y="11" width="16" height="9" rx="2"></rect>
          <path d="M8 11V8a4 4 0 0 1 8 0v3"></path>
        </svg>
      </div>
      <h1 class="login-title brand-lockup"><span class="brand-cn">账号保险箱</span><span class="brand-en">AccountVault</span></h1>

      <div class="login-tabs" role="tablist" aria-label="登录方式">
        <button id="loginTabPassword" class="login-tab" type="button" role="tab" aria-selected="true" aria-controls="loginPasswordPane">主密码登录</button>
        <button id="loginTabQr" class="login-tab" type="button" role="tab" aria-selected="false" aria-controls="loginQrPane">手机扫码登录</button>
      </div>

      <div id="loginPasswordPane" role="tabpanel" aria-labelledby="loginTabPassword">
        <div id="loginError" class="notice danger hidden" role="alert"></div>

        <input type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />
        <div class="block">
          <label class="label" for="adminPassword">管理员密码</label>
          <div class="input-wrap">
            <input id="adminPassword" name="password" class="input" type="password" autocomplete="current-password" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="请输入管理员密码" required />
            <button type="button" class="icon-btn in-input" id="toggleLoginPwd" aria-label="显示或隐藏密码" title="显示或隐藏密码"></button>
          </div>
        </div>
        <button id="loginSubmitBtn" class="btn primary block" type="submit">解锁</button>
      </div>

      <div id="loginQrPane" class="hidden" role="tabpanel" aria-labelledby="loginTabQr">
        <div id="loginQrError" class="notice danger hidden" role="alert"></div>
        <div id="loginQrFrame" class="login-qr-frame">
          <div id="loginQrPlaceholder" class="login-qr-placeholder" aria-hidden="true">
            <svg viewBox="0 0 96 96" width="92" height="92" fill="none" xmlns="http://www.w3.org/2000/svg">
              <rect x="10" y="10" width="29" height="29" rx="5" stroke="currentColor" stroke-width="6"/>
              <rect x="20" y="20" width="9" height="9" rx="2" fill="currentColor"/>
              <rect x="57" y="10" width="29" height="29" rx="5" stroke="currentColor" stroke-width="6"/>
              <rect x="67" y="20" width="9" height="9" rx="2" fill="currentColor"/>
              <rect x="10" y="57" width="29" height="29" rx="5" stroke="currentColor" stroke-width="6"/>
              <rect x="20" y="67" width="9" height="9" rx="2" fill="currentColor"/>
              <rect x="51" y="51" width="10" height="10" rx="2.5" fill="currentColor"/>
              <rect x="70" y="54" width="12" height="7" rx="3" fill="currentColor"/>
              <rect x="56" y="70" width="8" height="12" rx="3" fill="currentColor"/>
              <rect x="73" y="73" width="10" height="4" rx="2" fill="currentColor"/>
            </svg>
          </div>
          <img id="loginQrImg" class="login-qr-img hidden" alt="手机扫码登录二维码" width="220" height="220" />
        </div>
        <p id="loginQrStatus" class="login-qr-status" aria-live="polite">登录已退出，请重新扫码</p>
        <p id="loginQrCountdown" class="login-qr-countdown" aria-live="polite"></p>
        <p class="hint">打开已登录的 AccountVault App → 扫一扫登录网页。二维码 90 秒内有效且只能使用一次，确认前请核对手机上显示的浏览器信息。</p>
        <p class="hint warn-text">扫码确认前请勿切换或最小化当前页面</p>
        <button id="loginQrRefreshBtn" class="btn block mt-10" type="button">刷新二维码</button>
      </div>
    </form>
  </section>

  <!-- 零知识解锁：v3 active 时管理员密码只建立会话，必须输入用户密钥在浏览器内解封 VaultKey 才显示保险箱 -->
  <section id="zkUnlockView" class="login hidden">
    <form id="zkUnlockForm" class="login-card zk-unlock-card" autocomplete="off">
      <div class="login-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
          <rect x="4" y="11" width="16" height="9" rx="2"></rect>
          <path d="M8 11V8a4 4 0 0 1 8 0v3"></path>
        </svg>
      </div>
      <h1 class="login-title brand-lockup"><span class="brand-cn">账号保险箱</span><span class="brand-en">AccountVault</span></h1>
      <div class="zk-pill">零知识加密已启用</div>
      <p class="zk-lead">请输入用户密钥，在本机解封加密账号数据的 VaultKey。用户密钥只在本页内存中参与密钥派生，不会上传到服务器。</p>
      <div id="zkUnlockError" class="notice danger hidden" role="alert"></div>
      <div class="block">
        <label class="label" for="zkUnlockInput">用户密钥</label>
        <div class="input-wrap">
          <input id="zkUnlockInput" class="input" type="password" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="输入解锁保险箱的用户密钥" required />
          <button type="button" class="icon-btn in-input" id="toggleZkUnlockPwd" aria-label="显示或隐藏用户密钥" title="显示或隐藏用户密钥"></button>
        </div>
      </div>
      <button id="zkUnlockBtn" class="btn primary block" type="submit">解锁保险箱</button>
      <button id="zkUnlockLogoutBtn" class="btn ghost block mt-10" type="button">退出登录</button>
      <p class="hint zk-unlock-foot">VaultKey 只存在于当前页面内存；锁定、退出、切到后台或离开页面都会清除。</p>
    </form>
  </section>

  <!-- 主界面 -->
  <div id="vaultView" class="vault ${vaultHidden}">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="4" y="11" width="16" height="9" rx="2"></rect>
            <path d="M8 11V8a4 4 0 0 1 8 0v3"></path>
          </svg>
        </div>
        <div class="brand-name brand-lockup"><span class="brand-cn">账号保险箱</span><span class="brand-en">AccountVault</span></div>
      </div>

      <nav class="nav" id="sideNav" aria-label="分组导航"></nav>

      <div class="side-foot">
        <button class="foot-btn" id="tagManageBtn" type="button">标签管理</button>
        <button class="foot-btn" id="themeToggleBtn" type="button">外观：跟随系统</button>
        <button class="foot-btn" id="settingsModalBtn" type="button">安全设置</button>
        <button class="foot-btn" id="backupModalBtn" type="button">备份与恢复</button>
        <button class="foot-btn hidden" id="zkMigrateBtn" type="button"></button>
        <button class="foot-btn" id="lockNowBtn" type="button">立即锁定</button>
        <button class="foot-btn" id="logoutBtn" type="button">退出登录</button>
      </div>
      <div class="side-status"><span class="dot" id="clockDot"></span><span id="clockSyncBadge">正在校准时钟…</span></div>
    </aside>

    <main class="main" id="appMain">
      <div class="content">
        <div id="topBar" class="topbar">
          <div class="head-title">
            <h1 id="listTitle">全部账号</h1>
            <div class="head-sub" id="listSub"></div>
          </div>
          <div class="topbar-actions">
            <button id="addAccountBtn" class="btn primary" type="button">新增账号</button>
            <button id="groupTextIoBtn" class="btn" type="button">导入 / 导出</button>
            <button id="toggleAllSecretsBtn" class="btn" type="button">全部显示明文</button>
            <button id="refreshBtn" class="btn" type="button">刷新</button>
          </div>
          <div class="topbar-tools">
            <div class="search" id="searchBox">
              <span class="search-icon" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"></circle><path d="M20 20l-3.5-3.5"></path></svg>
              </span>
              <input id="searchInput" class="input" type="search" placeholder="搜索账号、邮箱或标签" aria-label="搜索账号" />
              <span class="kbd">/</span>
            </div>
            <div id="sortWrap">
              <select id="sortSelect" class="select" aria-label="排序方式">
                <option value="updated">最近更新</option>
                <option value="name">按名称</option>
                <option value="created">创建时间</option>
              </select>
            </div>
            <div id="viewSeg" class="seg" role="group" aria-label="视图">
              <button id="viewListBtn" class="seg-btn" type="button" aria-pressed="true">列表</button>
              <button id="viewCardsBtn" class="seg-btn" type="button" aria-pressed="false">卡片</button>
            </div>
          </div>
        </div>

        <div id="decryptWarnBanner" class="notice danger hidden" role="alert"></div>
        <div id="legacyV1Banner" class="notice warn hidden">
          <span id="legacyV1Text"></span>
          <button id="upgradeV1Btn" class="btn sm" type="button">升级密文</button>
        </div>
        <div id="zkMigratingBanner" class="notice warn hidden">
          <span id="zkMigratingBannerText"></span>
          <button id="zkBannerContinueBtn" class="btn sm" type="button">继续迁移</button>
        </div>
        <div id="loadingBanner" class="list hidden" aria-live="polite">
          <div class="skel"></div><div class="skel"></div><div class="skel"></div>
        </div>

        <div id="accountsContainer" class="list"></div>
        <div id="paginationBar" class="pager hidden">
          <div class="pager-size">
            <label class="pager-label" for="pageSizeSelect">每页</label>
            <select id="pageSizeSelect" class="select" aria-label="每页显示多少条">
              <option value="15">15 条</option>
              <option value="50">50 条</option>
              <option value="100">100 条</option>
            </select>
          </div>
          <div class="pager-nav">
            <button id="prevPageBtn" class="btn sm" type="button">上一页</button>
            <span class="pager-pos">
              <span class="pager-label">第</span>
              <input id="pageJumpInput" class="input pager-input" type="text" inputmode="numeric" pattern="[0-9]*" autocomplete="off" aria-label="跳转到第几页" title="输入页码后回车跳转" />
              <span class="pager-total">/ <span id="pageTotalText">1</span> 页</span>
            </span>
            <button id="nextPageBtn" class="btn sm" type="button">下一页</button>
          </div>
          <div class="pager-info" id="pageInfoText"></div>
        </div>

        <div id="emptyState" class="empty hidden">
          <div class="empty-icon" aria-hidden="true">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h10"></path></svg>
          </div>
          <h2 id="emptyTitle">这里还没有账号</h2>
          <p id="emptyDesc"></p>
          <div class="empty-actions">
            <button id="emptyAddBtn" class="btn primary" type="button">新增账号</button>
            <button id="emptyImportBtn" class="btn" type="button">批量导入</button>
            <button id="emptyWidenBtn" class="btn hidden" type="button">在全部账号中搜索</button>
          </div>
        </div>
      </div>
    </main>
  </div>

  <!-- 新增 / 编辑账号 -->
  <div id="accountModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
    <div class="modal">
      <div class="modal-head">
        <h2 id="modalTitle" class="modal-title">新增账号</h2>
        <button type="button" class="icon-btn" id="closeModalBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <div id="modalError" class="notice danger hidden" role="alert"></div>
        <form id="accountForm" autocomplete="off">
          <input type="hidden" id="editAccountId" />
          <input type="hidden" id="editAccountVersion" />
          <input type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />

          <div class="block">
            <label class="label" for="fieldAccount">账号<span class="label-opt">和邮箱至少填一项</span></label>
            <input id="fieldAccount" name="vault-account" class="input" type="text" maxlength="128" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="用户名 / 手机号 / 平台账号" />
          </div>

          <div class="block">
            <label class="label" for="fieldEmail">邮箱</label>
            <input id="fieldEmail" name="vault-email" class="input" type="email" maxlength="254" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="name@example.com" />
          </div>

          <div class="block">
            <label class="label" for="fieldPassword">密码<span class="label-opt" id="pwdOptionalHint">必填</span></label>
            <div class="input-wrap">
              <input id="fieldPassword" name="vault-password" class="input mono" type="password" maxlength="512" autocomplete="new-password" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="账号密码" />
              <button type="button" class="icon-btn in-input" id="toggleModalPwd" aria-label="显示或隐藏密码" title="显示或隐藏密码"></button>
            </div>
            <p id="editPwdHint" class="hint hidden">留空表示不修改原密码。</p>
          </div>

          <div class="block">
            <label class="label" for="fieldTotpSecret">2FA 种子<span class="label-opt">可选</span></label>
            <input id="fieldTotpSecret" name="vault-totp" class="input mono" type="text" maxlength="1024" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="Base32 种子，或直接粘贴 otpauth:// 链接" />
            <p id="editSeedHint" class="hint hidden">留空表示保持原有种子不变。</p>
            <div id="seedManageRow" class="seed-manage hidden">
              <span id="seedStateText" class="hint inline-hint"></span>
              <button type="button" class="btn sm" id="clearTotpBtn">清除 2FA</button>
            </div>
            <div id="seedPreview" class="seed-preview hidden">
              <span id="seedPreviewLabel">验证码预览</span>
              <code id="seedPreviewCode">------</code>
            </div>
          </div>

          <div class="block">
            <span class="label">标签<span class="label-opt">可多选</span></span>
            <div id="modalTagPicker" class="tag-picker"></div>
            <input id="fieldCustomTags" name="vault-tags" class="input" type="text" aria-label="新标签，多个用逗号分隔" placeholder="没有合适的？直接输入新标签，多个用逗号分隔" />
          </div>

          <details class="advanced" id="totpAdvanced">
            <summary>2FA 参数（一般不用改）</summary>
            <div class="grid-3 pb-10">
              <div>
                <label class="label" for="fieldTotpAlgorithm">算法</label>
                <select id="fieldTotpAlgorithm" class="select">
                  <option value="SHA1">SHA1</option>
                  <option value="SHA256">SHA256</option>
                  <option value="SHA512">SHA512</option>
                </select>
              </div>
              <div>
                <label class="label" for="fieldTotpDigits">位数</label>
                <select id="fieldTotpDigits" class="select">
                  <option value="6">6 位</option>
                  <option value="8">8 位</option>
                </select>
              </div>
              <div>
                <label class="label" for="fieldTotpPeriod">周期（秒）</label>
                <input id="fieldTotpPeriod" class="input" type="number" min="15" max="300" value="30" />
              </div>
            </div>
          </details>
        </form>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" id="cancelModalBtn">取消</button>
        <button type="submit" form="accountForm" class="btn primary" id="saveAccountBtn">保存</button>
      </div>
    </div>
  </div>

  <!-- 标签管理 -->
  <div id="tagManageModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="tagManageTitle">
    <div class="modal">
      <div class="modal-head">
        <h2 id="tagManageTitle" class="modal-title">标签管理</h2>
        <button type="button" class="icon-btn" id="closeTagManageBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <div id="tagManageError" class="notice danger hidden" role="alert"></div>
        <div class="block">
          <label class="label" for="newTagNameInput">新建标签</label>
          <div class="inline-row">
            <input id="newTagNameInput" class="input" type="text" maxlength="32" placeholder="例如：Google、GitHub、公司号" />
            <button id="createTagBtn" type="button" class="btn primary">添加</button>
          </div>
          <div id="presetTagChips" class="tag-picker mt-10"></div>
        </div>
        <div class="divider"></div>
        <div id="tagManageList" class="tag-list"></div>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" id="doneTagManageBtn">完成</button>
      </div>
    </div>
  </div>

  <!-- 分组内导入 / 导出 -->
  <div id="textIoModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="textIoTitle">
    <div class="modal modal-lg">
      <div class="modal-head io-head">
        <h2 id="textIoTitle" class="sr-only">导入 / 导出</h2>
        <span aria-hidden="true"></span>
        <div id="textIoTabs" class="io-tabs" role="tablist" aria-label="导入 / 导出" data-tab="import">
          <span class="io-thumb" aria-hidden="true"></span>
          <button type="button" class="io-tab" id="textIoTabImport" role="tab" aria-selected="true" aria-controls="textIoImportPanel" tabindex="0">导入</button>
          <button type="button" class="io-tab" id="textIoTabExport" role="tab" aria-selected="false" aria-controls="textIoExportPanel" tabindex="-1">导出</button>
        </div>
        <button type="button" class="icon-btn" id="closeTextIoBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <div id="textIoError" class="notice danger hidden" role="alert"></div>
        <div id="textIoGroupBadge" class="scope-pill"></div>

        <div id="textIoPanels">
          <div id="textIoImportPanel" class="block io-panel" role="tabpanel" aria-labelledby="textIoTabImport">
            <label class="label" for="batchImportText">导入</label>
            <textarea id="batchImportText" class="textarea mono" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="user1@example.com----MyPass123!----JBSWY3DPEHPK3PXP&#10;user2@example.com----NoTotpPass#2----&#10;user3@example.com----PlainPass#3"></textarea>
            <div class="file-row">
              <input id="batchImportFile" type="file" accept=".txt,text/plain" aria-label="选择 TXT 文件导入" />
            </div>
            <p class="hint">每行一条：<span class="mono">账号----密码----2FA种子</span>，没有 2FA 就写 <span class="mono">账号----密码</span>。同一个账号或邮箱再次导入只会替换密码；没写种子或邮箱的行，原来的 2FA 种子和邮箱会保留。要删除 2FA，请到编辑里点「清除 2FA」。</p>
            <button id="doBatchImportBtn" type="button" class="btn primary block mt-10">导入到当前分组</button>
          </div>

          <div id="textIoExportPanel" class="block io-panel" role="tabpanel" aria-labelledby="textIoTabExport" aria-hidden="true" inert>
            <form id="textExportForm" autocomplete="off">
              <input type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />
              <div id="textExportPwdBlock">
                <label class="label" for="textExportPwd">导出</label>
                <input id="textExportPwd" name="admin-password" class="input" type="password" autocomplete="current-password" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="输入管理员密码确认身份" />
              </div>
              <p id="textExportHint" class="hint">导出的是明文文本，请自己保管好。要连标签一起备份全部数据，用「备份与恢复」。</p>
              <p id="textExportV3Note" class="hint hidden">零知识模式下，文本由本页已解锁的数据在本地生成，不会上传服务器，也不再要求管理员密码。</p>
              <div class="grid-2 mt-10">
                <button id="doTextCopyExportBtn" type="button" class="btn">复制到剪贴板</button>
                <button id="doTextExportBtn" type="submit" class="btn">下载 .txt</button>
              </div>
            </form>
          </div>
        </div>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" id="cancelTextIoBtn">关闭</button>
      </div>
    </div>
  </div>

  <!-- 删除确认 -->
  <div id="deleteModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="deleteModalTitle">
    <div class="modal modal-sm">
      <div class="modal-head">
        <h2 id="deleteModalTitle" class="modal-title">删除账号</h2>
        <button type="button" class="icon-btn" id="closeDeleteBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <p id="deleteConfirmText" class="modal-text"></p>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" id="cancelDeleteBtn">取消</button>
        <button type="button" class="btn danger" id="confirmDeleteBtn">删除</button>
      </div>
    </div>
  </div>

  <!-- 密码确认 -->
  <div id="pwdModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="pwdModalTitle">
    <div class="modal modal-sm">
      <div class="modal-head">
        <h2 id="pwdModalTitle" class="modal-title">确认身份</h2>
        <button type="button" class="icon-btn" id="closePwdBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <form id="pwdModalForm" autocomplete="off">
          <input type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />
          <p id="pwdModalText" class="modal-text mb-12"></p>
          <div id="pwdModalError" class="notice danger hidden" role="alert"></div>
          <input id="pwdModalInput" name="admin-password" class="input" type="password" autocomplete="current-password" spellcheck="false" autocapitalize="off" autocorrect="off" aria-label="管理员密码" placeholder="管理员密码" />
        </form>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" id="cancelPwdBtn">取消</button>
        <button type="submit" form="pwdModalForm" class="btn primary" id="confirmPwdBtn">继续</button>
      </div>
    </div>
  </div>

  <!-- 安全设置 -->
  <div id="settingsModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="settingsModalTitle">
    <div class="modal">
      <div class="modal-head">
        <h2 id="settingsModalTitle" class="modal-title">安全设置</h2>
        <button type="button" class="icon-btn" id="closeSettingsBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <div class="block">
          <label class="label" for="settingIdleMinutes">多久没操作就自动锁定</label>
          <select id="settingIdleMinutes" class="select">
            <option value="1">1 分钟</option>
            <option value="5">5 分钟</option>
            <option value="15">15 分钟</option>
            <option value="30">30 分钟</option>
            <option value="0">不自动锁定（服务端仍有 30 分钟空闲超时）</option>
          </select>
        </div>
        <div class="block">
          <label class="label" for="settingHiddenLock">切到别的窗口时</label>
          <select id="settingHiddenLock" class="select">
            <option value="immediate">立即锁定</option>
            <option value="60">离开 60 秒后锁定</option>
            <option value="off">不处理</option>
          </select>
          <p class="hint">零知识加密启用后，切到后台、锁屏或离开页面会立即丢弃内存中的 VaultKey 与明文并锁定，不受此项影响。</p>
        </div>
        <div class="block">
          <label class="label" for="settingClipboardSeconds">复制账号数据后尝试清除剪贴板（尽力而为）</label>
          <select id="settingClipboardSeconds" class="select">
            <option value="15">15 秒后尝试</option>
            <option value="30">30 秒后尝试</option>
            <option value="60">60 秒后尝试</option>
            <option value="0">不清除</option>
          </select>
          <p class="hint">只是尽力而为，并不保证 100% 清除：部分浏览器会限制后台读写的剪贴板，用完后仍建议自行清理剪贴板。选择「不清除」时不会尝试清除，也不会弹出清除提示。</p>
        </div>
        <div class="block">
          <span class="label">绑定手机</span>
          <p class="hint mt-0">生成 60 秒有效的一次性二维码，用 Android App 扫码即可绑定，不必在手机上输入管理员密码。</p>
          <button id="pairPhoneBtn" type="button" class="btn mt-10">绑定手机</button>
        </div>
        <div id="zkSettingsBlock" class="block hidden">
          <span class="label">零知识加密</span>
          <p id="zkSettingsDesc" class="hint mt-0"></p>
          <button id="zkSettingsMigrateBtn" type="button" class="btn mt-10"></button>
        </div>
        <div class="divider"></div>
        <div class="block">
          <div class="sessions-head">
            <span class="label">已登录设备</span>
            <button id="refreshSessionsBtn" type="button" class="btn sm">刷新</button>
          </div>
          <p class="hint mt-0">网页端与 App 端都可以查看并逐个清退已登录的浏览器和手机；清退当前设备会立即退出登录。</p>
          <div id="sessionsList" class="sessions-list" aria-live="polite"></div>
        </div>
        <div class="divider"></div>
        <div class="block">
          <span class="label">其他设备</span>
          <p class="hint mt-0">撤销所有已登录的会话，所有设备都要重新输入密码。</p>
          <button id="revokeAllSessionsBtn" type="button" class="btn danger mt-10">撤销全部会话</button>
        </div>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn primary" id="saveSettingsBtn">保存</button>
      </div>
    </div>
  </div>

  <!-- 绑定手机：网页端生成一次性二维码，App 扫码兑换双令牌 -->
  <div id="pairPhoneModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="pairPhoneTitle">
    <div class="modal modal-sm">
      <div class="modal-head">
        <h2 id="pairPhoneTitle" class="modal-title">绑定手机</h2>
        <button type="button" class="icon-btn" id="closePairPhoneBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <div id="pairPhoneError" class="notice danger hidden" role="alert"></div>
        <div id="pairPhoneLoading" class="pair-phone-state">正在生成一次性配对码…</div>
        <div id="pairPhoneContent" class="pair-phone-content hidden">
          <div class="pair-qr-frame">
            <img id="pairPhoneQr" class="pair-qr-img" alt="手机扫码绑定二维码" width="220" height="220" />
          </div>
          <p class="pair-phone-copy">打开 Android App，在登录页点右上角「扫码登录」扫描此二维码。</p>
          <p class="pair-phone-countdown" id="pairPhoneCountdown" aria-live="polite"></p>
          <p class="hint">二维码 60 秒内有效且只能使用一次。请仅在自己的手机上扫描，不要截图或转发给他人。</p>
        </div>
      </div>
      <div class="modal-foot">
        <button id="regeneratePairBtn" class="btn" type="button">重新生成</button>
        <button id="donePairBtn" class="btn primary" type="button">完成</button>
      </div>
    </div>
  </div>

  <!-- 备份与恢复 -->
  <div id="backupModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="backupModalTitle">
    <div class="modal">
      <div class="modal-head">
        <h2 id="backupModalTitle" class="modal-title">备份与恢复</h2>
        <button type="button" class="icon-btn" id="closeBackupBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <div id="backupError" class="notice danger hidden" role="alert"></div>
        <form id="backupExportForm" class="block" autocomplete="off">
          <input id="backupExportUsername" type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />
          <span class="label">导出</span>
          <p id="backupExportHint" class="hint mt-0">备份文件是加密的（AES-256-GCM，带完整性签名），包含全部账号和标签。恢复时优先使用当前 ENCRYPTION_KEY；若备份由旧密钥加密，且服务端在密钥轮换期间仍配置对应的 ENCRYPTION_KEY_OLD，可恢复并自动改用当前主密钥重新保存。导入完成前须保留匹配的旧密钥。</p>
          <p id="backupExportV3Hint" class="hint mt-0 hidden">v3 备份使用你在此单独输入的「备份口令」在浏览器本地加密（PBKDF2 600000 次 + HKDF + AES-256-GCM），包含全部账号与标签。备份口令不上传，也不是管理员密码或用户密钥，请单独妥善保管。</p>
          <input id="backupAdminPassword" name="admin-password" class="input mt-10" type="password" autocomplete="current-password" spellcheck="false" autocapitalize="off" autocorrect="off" aria-label="管理员密码" placeholder="输入管理员密码确认身份" />
          <button id="doExportBackupBtn" type="submit" class="btn primary block mt-10">下载加密备份</button>
        </form>
        <div class="divider"></div>
        <form id="backupRestoreForm" class="block" autocomplete="off">
          <input id="backupRestoreUsername" type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />
          <span class="label">恢复</span>
          <div class="file-row">
            <input id="backupFileInput" type="file" accept="application/json,.json" aria-label="选择备份文件" />
          </div>
          <p id="backupRestoreV3Hint" class="hint hidden">在 v3 模式下恢复：输入该备份文件对应的「备份口令」。文件只在浏览器内存中解密，记录会重新加密为新的 v3 密文；恢复不会调用旧服务端备份接口。</p>
          <label class="label mt-12" for="backupConflictMode">遇到已存在的记录时</label>
          <select id="backupConflictMode" class="select">
            <option value="skip">跳过，保留现有记录</option>
            <option value="merge-new">保留现有记录，备份里的另存为新记录</option>
            <option value="overwrite">用备份覆盖现有记录</option>
          </select>
          <button id="doImportBackupBtn" type="submit" class="btn block mt-10">校验并恢复</button>
        </form>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" id="cancelBackupBtn">关闭</button>
      </div>
    </div>
  </div>

  <!-- Web 专属：零知识加密迁移（仅 zk_enabled !== true 时由 JS 显示；active 时永久隐藏且清空文案） -->
  <div id="zkMigrateModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="zkMigrateTitle">
    <div class="modal modal-md">
      <div class="modal-head">
        <h2 id="zkMigrateTitle" class="modal-title">启用零知识加密</h2>
        <button type="button" class="icon-btn" id="closeZkMigrateBtn" aria-label="关闭"></button>
      </div>
      <div class="modal-body">
        <div id="zkMigrateError" class="notice danger hidden" role="alert"></div>
        <div class="notice warn zk-warn" role="note">
          <strong>用户密钥永不上传，丢失无法找回，请先备份。</strong>
          忘记用户密钥后，服务器管理员密码、旧服务端密钥或任何找回流程都无法恢复账号数据；请立即把用户密钥保存在可信的离线位置。
        </div>
        <div id="zkMigrateResumeNotice" class="notice hidden" role="status"></div>
        <form id="zkMigrateForm" autocomplete="off">
          <div class="block">
            <label class="label" for="zkMigrateAdminPassword">管理员密码<span class="label-opt">再次验证身份，不用于加密</span></label>
            <input id="zkMigrateAdminPassword" name="migrate-admin-password" class="input" type="password" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="输入当前管理员密码" />
          </div>
          <div class="block">
            <label class="label" id="zkMigrateUserKeyLabel" for="zkMigrateUserKey">设置用户密钥</label>
            <input id="zkMigrateUserKey" name="vault-user-key" class="input" type="password" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="输入用户密钥（只在本机参与密钥派生）" />
            <p id="zkMigrateUserKeyHint" class="hint"></p>
          </div>
          <div id="zkMigrateUserKey2Block" class="block">
            <label class="label" for="zkMigrateUserKey2">再次输入用户密钥</label>
            <input id="zkMigrateUserKey2" name="vault-user-key-confirm" class="input" type="password" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="再输入一次，确认没有输错" />
          </div>
          <div id="zkMigrateAckBlock" class="block">
            <label class="zk-ack" for="zkMigrateAck">
              <input id="zkMigrateAck" type="checkbox" />
              <span>我已了解：用户密钥永不上传，丢失无法找回；我已把用户密钥妥善备份。</span>
            </label>
          </div>
          <div id="zkMigrateProgress" class="zk-progress-box hidden" aria-live="polite">
            <div id="zkMigrateProgressBar" class="zk-progress" role="progressbar" aria-label="迁移进度" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><i id="zkMigrateProgressFill"></i></div>
            <p id="zkMigrateProgressText" class="hint mt-0"></p>
          </div>
          <p class="hint">迁移会把全部旧记录在浏览器内逐条加密为 v3 密文，再全量解密核对条数、ID 与字段；全部通过后才启用。中途刷新或断网不会丢失进度，可重新输入管理员密码与同一用户密钥续传。</p>
        </form>
      </div>
      <div class="modal-foot">
        <button type="button" class="btn" id="cancelZkMigrateBtn">取消</button>
        <button type="submit" form="zkMigrateForm" class="btn primary" id="zkMigrateSubmitBtn">生成密钥并开始迁移</button>
      </div>
    </div>
  </div>

  <!-- 服务不可用（运行时配置校验 503）：留在原地说明原因，不再自动刷新 -->
  <div id="serviceDown" class="fatal hidden" role="alertdialog" aria-modal="true" aria-labelledby="serviceDownTitle" aria-describedby="serviceDownMsg">
    <div class="fatal-card">
      <div class="fatal-mark" aria-hidden="true">!</div>
      <h1 id="serviceDownTitle" class="fatal-title">服务暂时不可用</h1>
      <p id="serviceDownMsg" class="fatal-msg"></p>
      <ul id="serviceDownDetails" class="fatal-list hidden"></ul>
      <button id="serviceDownRetry" class="btn primary" type="button">重试</button>
    </div>
  </div>

  <div id="toastContainer" class="toasts" aria-live="polite"></div>

  <script nonce="${nonceAttr}">
//---------------------------------------------------------------------
//
// QR Code Generator for JavaScript
//
// Copyright (c) 2009 Kazuhiko Arase
//
// URL: http://www.d-project.com/
//
// Licensed under the MIT license:
//  http://www.opensource.org/licenses/mit-license.php
//
// The word 'QR Code' is registered trademark of
// DENSO WAVE INCORPORATED
//  http://www.denso-wave.com/qrcode/faqpatent-e.html
//
//---------------------------------------------------------------------

var qrcode = function() {

  //---------------------------------------------------------------------
  // qrcode
  //---------------------------------------------------------------------

  /**
   * qrcode
   * @param typeNumber 1 to 40
   * @param errorCorrectionLevel 'L','M','Q','H'
   */
  var qrcode = function(typeNumber, errorCorrectionLevel) {

    var PAD0 = 0xEC;
    var PAD1 = 0x11;

    var _typeNumber = typeNumber;
    var _errorCorrectionLevel = QRErrorCorrectionLevel[errorCorrectionLevel];
    var _modules = null;
    var _moduleCount = 0;
    var _dataCache = null;
    var _dataList = [];

    var _this = {};

    var makeImpl = function(test, maskPattern) {

      _moduleCount = _typeNumber * 4 + 17;
      _modules = function(moduleCount) {
        var modules = new Array(moduleCount);
        for (var row = 0; row < moduleCount; row += 1) {
          modules[row] = new Array(moduleCount);
          for (var col = 0; col < moduleCount; col += 1) {
            modules[row][col] = null;
          }
        }
        return modules;
      }(_moduleCount);

      setupPositionProbePattern(0, 0);
      setupPositionProbePattern(_moduleCount - 7, 0);
      setupPositionProbePattern(0, _moduleCount - 7);
      setupPositionAdjustPattern();
      setupTimingPattern();
      setupTypeInfo(test, maskPattern);

      if (_typeNumber >= 7) {
        setupTypeNumber(test);
      }

      if (_dataCache == null) {
        _dataCache = createData(_typeNumber, _errorCorrectionLevel, _dataList);
      }

      mapData(_dataCache, maskPattern);
    };

    var setupPositionProbePattern = function(row, col) {

      for (var r = -1; r <= 7; r += 1) {

        if (row + r <= -1 || _moduleCount <= row + r) continue;

        for (var c = -1; c <= 7; c += 1) {

          if (col + c <= -1 || _moduleCount <= col + c) continue;

          if ( (0 <= r && r <= 6 && (c == 0 || c == 6) )
              || (0 <= c && c <= 6 && (r == 0 || r == 6) )
              || (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {
            _modules[row + r][col + c] = true;
          } else {
            _modules[row + r][col + c] = false;
          }
        }
      }
    };

    var getBestMaskPattern = function() {

      var minLostPoint = 0;
      var pattern = 0;

      for (var i = 0; i < 8; i += 1) {

        makeImpl(true, i);

        var lostPoint = QRUtil.getLostPoint(_this);

        if (i == 0 || minLostPoint > lostPoint) {
          minLostPoint = lostPoint;
          pattern = i;
        }
      }

      return pattern;
    };

    var setupTimingPattern = function() {

      for (var r = 8; r < _moduleCount - 8; r += 1) {
        if (_modules[r][6] != null) {
          continue;
        }
        _modules[r][6] = (r % 2 == 0);
      }

      for (var c = 8; c < _moduleCount - 8; c += 1) {
        if (_modules[6][c] != null) {
          continue;
        }
        _modules[6][c] = (c % 2 == 0);
      }
    };

    var setupPositionAdjustPattern = function() {

      var pos = QRUtil.getPatternPosition(_typeNumber);

      for (var i = 0; i < pos.length; i += 1) {

        for (var j = 0; j < pos.length; j += 1) {

          var row = pos[i];
          var col = pos[j];

          if (_modules[row][col] != null) {
            continue;
          }

          for (var r = -2; r <= 2; r += 1) {

            for (var c = -2; c <= 2; c += 1) {

              if (r == -2 || r == 2 || c == -2 || c == 2
                  || (r == 0 && c == 0) ) {
                _modules[row + r][col + c] = true;
              } else {
                _modules[row + r][col + c] = false;
              }
            }
          }
        }
      }
    };

    var setupTypeNumber = function(test) {

      var bits = QRUtil.getBCHTypeNumber(_typeNumber);

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[Math.floor(i / 3)][i % 3 + _moduleCount - 8 - 3] = mod;
      }

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[i % 3 + _moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
      }
    };

    var setupTypeInfo = function(test, maskPattern) {

      var data = (_errorCorrectionLevel << 3) | maskPattern;
      var bits = QRUtil.getBCHTypeInfo(data);

      // vertical
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 6) {
          _modules[i][8] = mod;
        } else if (i < 8) {
          _modules[i + 1][8] = mod;
        } else {
          _modules[_moduleCount - 15 + i][8] = mod;
        }
      }

      // horizontal
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 8) {
          _modules[8][_moduleCount - i - 1] = mod;
        } else if (i < 9) {
          _modules[8][15 - i - 1 + 1] = mod;
        } else {
          _modules[8][15 - i - 1] = mod;
        }
      }

      // fixed module
      _modules[_moduleCount - 8][8] = (!test);
    };

    var mapData = function(data, maskPattern) {

      var inc = -1;
      var row = _moduleCount - 1;
      var bitIndex = 7;
      var byteIndex = 0;
      var maskFunc = QRUtil.getMaskFunction(maskPattern);

      for (var col = _moduleCount - 1; col > 0; col -= 2) {

        if (col == 6) col -= 1;

        while (true) {

          for (var c = 0; c < 2; c += 1) {

            if (_modules[row][col - c] == null) {

              var dark = false;

              if (byteIndex < data.length) {
                dark = ( ( (data[byteIndex] >>> bitIndex) & 1) == 1);
              }

              var mask = maskFunc(row, col - c);

              if (mask) {
                dark = !dark;
              }

              _modules[row][col - c] = dark;
              bitIndex -= 1;

              if (bitIndex == -1) {
                byteIndex += 1;
                bitIndex = 7;
              }
            }
          }

          row += inc;

          if (row < 0 || _moduleCount <= row) {
            row -= inc;
            inc = -inc;
            break;
          }
        }
      }
    };

    var createBytes = function(buffer, rsBlocks) {

      var offset = 0;

      var maxDcCount = 0;
      var maxEcCount = 0;

      var dcdata = new Array(rsBlocks.length);
      var ecdata = new Array(rsBlocks.length);

      for (var r = 0; r < rsBlocks.length; r += 1) {

        var dcCount = rsBlocks[r].dataCount;
        var ecCount = rsBlocks[r].totalCount - dcCount;

        maxDcCount = Math.max(maxDcCount, dcCount);
        maxEcCount = Math.max(maxEcCount, ecCount);

        dcdata[r] = new Array(dcCount);

        for (var i = 0; i < dcdata[r].length; i += 1) {
          dcdata[r][i] = 0xff & buffer.getBuffer()[i + offset];
        }
        offset += dcCount;

        var rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
        var rawPoly = qrPolynomial(dcdata[r], rsPoly.getLength() - 1);

        var modPoly = rawPoly.mod(rsPoly);
        ecdata[r] = new Array(rsPoly.getLength() - 1);
        for (var i = 0; i < ecdata[r].length; i += 1) {
          var modIndex = i + modPoly.getLength() - ecdata[r].length;
          ecdata[r][i] = (modIndex >= 0)? modPoly.getAt(modIndex) : 0;
        }
      }

      var totalCodeCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalCodeCount += rsBlocks[i].totalCount;
      }

      var data = new Array(totalCodeCount);
      var index = 0;

      for (var i = 0; i < maxDcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < dcdata[r].length) {
            data[index] = dcdata[r][i];
            index += 1;
          }
        }
      }

      for (var i = 0; i < maxEcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < ecdata[r].length) {
            data[index] = ecdata[r][i];
            index += 1;
          }
        }
      }

      return data;
    };

    var createData = function(typeNumber, errorCorrectionLevel, dataList) {

      var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectionLevel);

      var buffer = qrBitBuffer();

      for (var i = 0; i < dataList.length; i += 1) {
        var data = dataList[i];
        buffer.put(data.getMode(), 4);
        buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
        data.write(buffer);
      }

      // calc num max data.
      var totalDataCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalDataCount += rsBlocks[i].dataCount;
      }

      if (buffer.getLengthInBits() > totalDataCount * 8) {
        throw 'code length overflow. ('
          + buffer.getLengthInBits()
          + '>'
          + totalDataCount * 8
          + ')';
      }

      // end code
      if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
        buffer.put(0, 4);
      }

      // padding
      while (buffer.getLengthInBits() % 8 != 0) {
        buffer.putBit(false);
      }

      // padding
      while (true) {

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD0, 8);

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD1, 8);
      }

      return createBytes(buffer, rsBlocks);
    };

    _this.addData = function(data, mode) {

      mode = mode || 'Byte';

      var newData = null;

      switch(mode) {
      case 'Numeric' :
        newData = qrNumber(data);
        break;
      case 'Alphanumeric' :
        newData = qrAlphaNum(data);
        break;
      case 'Byte' :
        newData = qr8BitByte(data);
        break;
      case 'Kanji' :
        newData = qrKanji(data);
        break;
      default :
        throw 'mode:' + mode;
      }

      _dataList.push(newData);
      _dataCache = null;
    };

    _this.isDark = function(row, col) {
      if (row < 0 || _moduleCount <= row || col < 0 || _moduleCount <= col) {
        throw row + ',' + col;
      }
      return _modules[row][col];
    };

    _this.getModuleCount = function() {
      return _moduleCount;
    };

    _this.make = function() {
      if (_typeNumber < 1) {
        var typeNumber = 1;

        for (; typeNumber < 40; typeNumber++) {
          var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, _errorCorrectionLevel);
          var buffer = qrBitBuffer();

          for (var i = 0; i < _dataList.length; i++) {
            var data = _dataList[i];
            buffer.put(data.getMode(), 4);
            buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
            data.write(buffer);
          }

          var totalDataCount = 0;
          for (var i = 0; i < rsBlocks.length; i++) {
            totalDataCount += rsBlocks[i].dataCount;
          }

          if (buffer.getLengthInBits() <= totalDataCount * 8) {
            break;
          }
        }

        _typeNumber = typeNumber;
      }

      makeImpl(false, getBestMaskPattern() );
    };

    _this.createTableTag = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var qrHtml = '';

      qrHtml += '<table style="';
      qrHtml += ' border-width: 0px; border-style: none;';
      qrHtml += ' border-collapse: collapse;';
      qrHtml += ' padding: 0px; margin: ' + margin + 'px;';
      qrHtml += '">';
      qrHtml += '<tbody>';

      for (var r = 0; r < _this.getModuleCount(); r += 1) {

        qrHtml += '<tr>';

        for (var c = 0; c < _this.getModuleCount(); c += 1) {
          qrHtml += '<td style="';
          qrHtml += ' border-width: 0px; border-style: none;';
          qrHtml += ' border-collapse: collapse;';
          qrHtml += ' padding: 0px; margin: 0px;';
          qrHtml += ' width: ' + cellSize + 'px;';
          qrHtml += ' height: ' + cellSize + 'px;';
          qrHtml += ' background-color: ';
          qrHtml += _this.isDark(r, c)? '#000000' : '#ffffff';
          qrHtml += ';';
          qrHtml += '"/>';
        }

        qrHtml += '</tr>';
      }

      qrHtml += '</tbody>';
      qrHtml += '</table>';

      return qrHtml;
    };

    _this.createSvgTag = function(cellSize, margin, alt, title) {

      var opts = {};
      if (typeof arguments[0] == 'object') {
        // Called by options.
        opts = arguments[0];
        // overwrite cellSize and margin.
        cellSize = opts.cellSize;
        margin = opts.margin;
        alt = opts.alt;
        title = opts.title;
      }

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      // Compose alt property surrogate
      alt = (typeof alt === 'string') ? {text: alt} : alt || {};
      alt.text = alt.text || null;
      alt.id = (alt.text) ? alt.id || 'qrcode-description' : null;

      // Compose title property surrogate
      title = (typeof title === 'string') ? {text: title} : title || {};
      title.text = title.text || null;
      title.id = (title.text) ? title.id || 'qrcode-title' : null;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var c, mc, r, mr, qrSvg='', rect;

      rect = 'l' + cellSize + ',0 0,' + cellSize +
        ' -' + cellSize + ',0 0,-' + cellSize + 'z ';

      qrSvg += '<svg version="1.1" xmlns="http://www.w3.org/2000/svg"';
      qrSvg += !opts.scalable ? ' width="' + size + 'px" height="' + size + 'px"' : '';
      qrSvg += ' viewBox="0 0 ' + size + ' ' + size + '" ';
      qrSvg += ' preserveAspectRatio="xMinYMin meet"';
      qrSvg += (title.text || alt.text) ? ' role="img" aria-labelledby="' +
          escapeXml([title.id, alt.id].join(' ').trim() ) + '"' : '';
      qrSvg += '>';
      qrSvg += (title.text) ? '<title id="' + escapeXml(title.id) + '">' +
          escapeXml(title.text) + '</title>' : '';
      qrSvg += (alt.text) ? '<description id="' + escapeXml(alt.id) + '">' +
          escapeXml(alt.text) + '</description>' : '';
      qrSvg += '<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>';
      qrSvg += '<path d="';

      for (r = 0; r < _this.getModuleCount(); r += 1) {
        mr = r * cellSize + margin;
        for (c = 0; c < _this.getModuleCount(); c += 1) {
          if (_this.isDark(r, c) ) {
            mc = c*cellSize+margin;
            qrSvg += 'M' + mc + ',' + mr + rect;
          }
        }
      }

      qrSvg += '" stroke="transparent" fill="black"/>';
      qrSvg += '</svg>';

      return qrSvg;
    };

    _this.createDataURL = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      return createDataURL(size, size, function(x, y) {
        if (min <= x && x < max && min <= y && y < max) {
          var c = Math.floor( (x - min) / cellSize);
          var r = Math.floor( (y - min) / cellSize);
          return _this.isDark(r, c)? 0 : 1;
        } else {
          return 1;
        }
      } );
    };

    _this.createImgTag = function(cellSize, margin, alt) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;

      var img = '';
      img += '<img';
      img += '\\u0020src="';
      img += _this.createDataURL(cellSize, margin);
      img += '"';
      img += '\\u0020width="';
      img += size;
      img += '"';
      img += '\\u0020height="';
      img += size;
      img += '"';
      if (alt) {
        img += '\\u0020alt="';
        img += escapeXml(alt);
        img += '"';
      }
      img += '/>';

      return img;
    };

    var escapeXml = function(s) {
      var escaped = '';
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charAt(i);
        switch(c) {
        case '<': escaped += '&lt;'; break;
        case '>': escaped += '&gt;'; break;
        case '&': escaped += '&amp;'; break;
        case '"': escaped += '&quot;'; break;
        default : escaped += c; break;
        }
      }
      return escaped;
    };

    var _createHalfASCII = function(margin) {
      var cellSize = 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r1, r2, p;

      var blocks = {
        '██': '█',
        '█ ': '▀',
        ' █': '▄',
        '  ': ' '
      };

      var blocksLastLineNoMargin = {
        '██': '▀',
        '█ ': '▀',
        ' █': ' ',
        '  ': ' '
      };

      var ascii = '';
      for (y = 0; y < size; y += 2) {
        r1 = Math.floor((y - min) / cellSize);
        r2 = Math.floor((y + 1 - min) / cellSize);
        for (x = 0; x < size; x += 1) {
          p = '█';

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r1, Math.floor((x - min) / cellSize))) {
            p = ' ';
          }

          if (min <= x && x < max && min <= y+1 && y+1 < max && _this.isDark(r2, Math.floor((x - min) / cellSize))) {
            p += ' ';
          }
          else {
            p += '█';
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          ascii += (margin < 1 && y+1 >= max) ? blocksLastLineNoMargin[p] : blocks[p];
        }

        ascii += '\\n';
      }

      if (size % 2 && margin > 0) {
        return ascii.substring(0, ascii.length - size - 1) + Array(size+1).join('▀');
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.createASCII = function(cellSize, margin) {
      cellSize = cellSize || 1;

      if (cellSize < 2) {
        return _createHalfASCII(margin);
      }

      cellSize -= 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r, p;

      var white = Array(cellSize+1).join('██');
      var black = Array(cellSize+1).join('  ');

      var ascii = '';
      var line = '';
      for (y = 0; y < size; y += 1) {
        r = Math.floor( (y - min) / cellSize);
        line = '';
        for (x = 0; x < size; x += 1) {
          p = 1;

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r, Math.floor((x - min) / cellSize))) {
            p = 0;
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          line += p ? white : black;
        }

        for (r = 0; r < cellSize; r += 1) {
          ascii += line + '\\n';
        }
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.renderTo2dContext = function(context, cellSize) {
      cellSize = cellSize || 2;
      var length = _this.getModuleCount();
      for (var row = 0; row < length; row++) {
        for (var col = 0; col < length; col++) {
          context.fillStyle = _this.isDark(row, col) ? 'black' : 'white';
          context.fillRect(row * cellSize, col * cellSize, cellSize, cellSize);
        }
      }
    }

    return _this;
  };

  //---------------------------------------------------------------------
  // qrcode.stringToBytes
  //---------------------------------------------------------------------

  qrcode.stringToBytesFuncs = {
    'default' : function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        bytes.push(c & 0xff);
      }
      return bytes;
    }
  };

  qrcode.stringToBytes = qrcode.stringToBytesFuncs['default'];

  //---------------------------------------------------------------------
  // qrcode.createStringToBytes
  //---------------------------------------------------------------------

  /**
   * @param unicodeData base64 string of byte array.
   * [16bit Unicode],[16bit Bytes], ...
   * @param numChars
   */
  qrcode.createStringToBytes = function(unicodeData, numChars) {

    // create conversion map.

    var unicodeMap = function() {

      var bin = base64DecodeInputStream(unicodeData);
      var read = function() {
        var b = bin.read();
        if (b == -1) throw 'eof';
        return b;
      };

      var count = 0;
      var unicodeMap = {};
      while (true) {
        var b0 = bin.read();
        if (b0 == -1) break;
        var b1 = read();
        var b2 = read();
        var b3 = read();
        var k = String.fromCharCode( (b0 << 8) | b1);
        var v = (b2 << 8) | b3;
        unicodeMap[k] = v;
        count += 1;
      }
      if (count != numChars) {
        throw count + ' != ' + numChars;
      }

      return unicodeMap;
    }();

    var unknownChar = '?'.charCodeAt(0);

    return function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        if (c < 128) {
          bytes.push(c);
        } else {
          var b = unicodeMap[s.charAt(i)];
          if (typeof b == 'number') {
            if ( (b & 0xff) == b) {
              // 1byte
              bytes.push(b);
            } else {
              // 2bytes
              bytes.push(b >>> 8);
              bytes.push(b & 0xff);
            }
          } else {
            bytes.push(unknownChar);
          }
        }
      }
      return bytes;
    };
  };

  //---------------------------------------------------------------------
  // QRMode
  //---------------------------------------------------------------------

  var QRMode = {
    MODE_NUMBER :    1 << 0,
    MODE_ALPHA_NUM : 1 << 1,
    MODE_8BIT_BYTE : 1 << 2,
    MODE_KANJI :     1 << 3
  };

  //---------------------------------------------------------------------
  // QRErrorCorrectionLevel
  //---------------------------------------------------------------------

  var QRErrorCorrectionLevel = {
    L : 1,
    M : 0,
    Q : 3,
    H : 2
  };

  //---------------------------------------------------------------------
  // QRMaskPattern
  //---------------------------------------------------------------------

  var QRMaskPattern = {
    PATTERN000 : 0,
    PATTERN001 : 1,
    PATTERN010 : 2,
    PATTERN011 : 3,
    PATTERN100 : 4,
    PATTERN101 : 5,
    PATTERN110 : 6,
    PATTERN111 : 7
  };

  //---------------------------------------------------------------------
  // QRUtil
  //---------------------------------------------------------------------

  var QRUtil = function() {

    var PATTERN_POSITION_TABLE = [
      [],
      [6, 18],
      [6, 22],
      [6, 26],
      [6, 30],
      [6, 34],
      [6, 22, 38],
      [6, 24, 42],
      [6, 26, 46],
      [6, 28, 50],
      [6, 30, 54],
      [6, 32, 58],
      [6, 34, 62],
      [6, 26, 46, 66],
      [6, 26, 48, 70],
      [6, 26, 50, 74],
      [6, 30, 54, 78],
      [6, 30, 56, 82],
      [6, 30, 58, 86],
      [6, 34, 62, 90],
      [6, 28, 50, 72, 94],
      [6, 26, 50, 74, 98],
      [6, 30, 54, 78, 102],
      [6, 28, 54, 80, 106],
      [6, 32, 58, 84, 110],
      [6, 30, 58, 86, 114],
      [6, 34, 62, 90, 118],
      [6, 26, 50, 74, 98, 122],
      [6, 30, 54, 78, 102, 126],
      [6, 26, 52, 78, 104, 130],
      [6, 30, 56, 82, 108, 134],
      [6, 34, 60, 86, 112, 138],
      [6, 30, 58, 86, 114, 142],
      [6, 34, 62, 90, 118, 146],
      [6, 30, 54, 78, 102, 126, 150],
      [6, 24, 50, 76, 102, 128, 154],
      [6, 28, 54, 80, 106, 132, 158],
      [6, 32, 58, 84, 110, 136, 162],
      [6, 26, 54, 82, 110, 138, 166],
      [6, 30, 58, 86, 114, 142, 170]
    ];
    var G15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0);
    var G18 = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0);
    var G15_MASK = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1);

    var _this = {};

    var getBCHDigit = function(data) {
      var digit = 0;
      while (data != 0) {
        digit += 1;
        data >>>= 1;
      }
      return digit;
    };

    _this.getBCHTypeInfo = function(data) {
      var d = data << 10;
      while (getBCHDigit(d) - getBCHDigit(G15) >= 0) {
        d ^= (G15 << (getBCHDigit(d) - getBCHDigit(G15) ) );
      }
      return ( (data << 10) | d) ^ G15_MASK;
    };

    _this.getBCHTypeNumber = function(data) {
      var d = data << 12;
      while (getBCHDigit(d) - getBCHDigit(G18) >= 0) {
        d ^= (G18 << (getBCHDigit(d) - getBCHDigit(G18) ) );
      }
      return (data << 12) | d;
    };

    _this.getPatternPosition = function(typeNumber) {
      return PATTERN_POSITION_TABLE[typeNumber - 1];
    };

    _this.getMaskFunction = function(maskPattern) {

      switch (maskPattern) {

      case QRMaskPattern.PATTERN000 :
        return function(i, j) { return (i + j) % 2 == 0; };
      case QRMaskPattern.PATTERN001 :
        return function(i, j) { return i % 2 == 0; };
      case QRMaskPattern.PATTERN010 :
        return function(i, j) { return j % 3 == 0; };
      case QRMaskPattern.PATTERN011 :
        return function(i, j) { return (i + j) % 3 == 0; };
      case QRMaskPattern.PATTERN100 :
        return function(i, j) { return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 == 0; };
      case QRMaskPattern.PATTERN101 :
        return function(i, j) { return (i * j) % 2 + (i * j) % 3 == 0; };
      case QRMaskPattern.PATTERN110 :
        return function(i, j) { return ( (i * j) % 2 + (i * j) % 3) % 2 == 0; };
      case QRMaskPattern.PATTERN111 :
        return function(i, j) { return ( (i * j) % 3 + (i + j) % 2) % 2 == 0; };

      default :
        throw 'bad maskPattern:' + maskPattern;
      }
    };

    _this.getErrorCorrectPolynomial = function(errorCorrectLength) {
      var a = qrPolynomial([1], 0);
      for (var i = 0; i < errorCorrectLength; i += 1) {
        a = a.multiply(qrPolynomial([1, QRMath.gexp(i)], 0) );
      }
      return a;
    };

    _this.getLengthInBits = function(mode, type) {

      if (1 <= type && type < 10) {

        // 1 - 9

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 10;
        case QRMode.MODE_ALPHA_NUM : return 9;
        case QRMode.MODE_8BIT_BYTE : return 8;
        case QRMode.MODE_KANJI     : return 8;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 27) {

        // 10 - 26

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 12;
        case QRMode.MODE_ALPHA_NUM : return 11;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 10;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 41) {

        // 27 - 40

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 14;
        case QRMode.MODE_ALPHA_NUM : return 13;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 12;
        default :
          throw 'mode:' + mode;
        }

      } else {
        throw 'type:' + type;
      }
    };

    _this.getLostPoint = function(qrcode) {

      var moduleCount = qrcode.getModuleCount();

      var lostPoint = 0;

      // LEVEL1

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount; col += 1) {

          var sameCount = 0;
          var dark = qrcode.isDark(row, col);

          for (var r = -1; r <= 1; r += 1) {

            if (row + r < 0 || moduleCount <= row + r) {
              continue;
            }

            for (var c = -1; c <= 1; c += 1) {

              if (col + c < 0 || moduleCount <= col + c) {
                continue;
              }

              if (r == 0 && c == 0) {
                continue;
              }

              if (dark == qrcode.isDark(row + r, col + c) ) {
                sameCount += 1;
              }
            }
          }

          if (sameCount > 5) {
            lostPoint += (3 + sameCount - 5);
          }
        }
      };

      // LEVEL2

      for (var row = 0; row < moduleCount - 1; row += 1) {
        for (var col = 0; col < moduleCount - 1; col += 1) {
          var count = 0;
          if (qrcode.isDark(row, col) ) count += 1;
          if (qrcode.isDark(row + 1, col) ) count += 1;
          if (qrcode.isDark(row, col + 1) ) count += 1;
          if (qrcode.isDark(row + 1, col + 1) ) count += 1;
          if (count == 0 || count == 4) {
            lostPoint += 3;
          }
        }
      }

      // LEVEL3

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount - 6; col += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row, col + 1)
              &&  qrcode.isDark(row, col + 2)
              &&  qrcode.isDark(row, col + 3)
              &&  qrcode.isDark(row, col + 4)
              && !qrcode.isDark(row, col + 5)
              &&  qrcode.isDark(row, col + 6) ) {
            lostPoint += 40;
          }
        }
      }

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount - 6; row += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row + 1, col)
              &&  qrcode.isDark(row + 2, col)
              &&  qrcode.isDark(row + 3, col)
              &&  qrcode.isDark(row + 4, col)
              && !qrcode.isDark(row + 5, col)
              &&  qrcode.isDark(row + 6, col) ) {
            lostPoint += 40;
          }
        }
      }

      // LEVEL4

      var darkCount = 0;

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount; row += 1) {
          if (qrcode.isDark(row, col) ) {
            darkCount += 1;
          }
        }
      }

      var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
      lostPoint += ratio * 10;

      return lostPoint;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // QRMath
  //---------------------------------------------------------------------

  var QRMath = function() {

    var EXP_TABLE = new Array(256);
    var LOG_TABLE = new Array(256);

    // initialize tables
    for (var i = 0; i < 8; i += 1) {
      EXP_TABLE[i] = 1 << i;
    }
    for (var i = 8; i < 256; i += 1) {
      EXP_TABLE[i] = EXP_TABLE[i - 4]
        ^ EXP_TABLE[i - 5]
        ^ EXP_TABLE[i - 6]
        ^ EXP_TABLE[i - 8];
    }
    for (var i = 0; i < 255; i += 1) {
      LOG_TABLE[EXP_TABLE[i] ] = i;
    }

    var _this = {};

    _this.glog = function(n) {

      if (n < 1) {
        throw 'glog(' + n + ')';
      }

      return LOG_TABLE[n];
    };

    _this.gexp = function(n) {

      while (n < 0) {
        n += 255;
      }

      while (n >= 256) {
        n -= 255;
      }

      return EXP_TABLE[n];
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrPolynomial
  //---------------------------------------------------------------------

  function qrPolynomial(num, shift) {

    if (typeof num.length == 'undefined') {
      throw num.length + '/' + shift;
    }

    var _num = function() {
      var offset = 0;
      while (offset < num.length && num[offset] == 0) {
        offset += 1;
      }
      var _num = new Array(num.length - offset + shift);
      for (var i = 0; i < num.length - offset; i += 1) {
        _num[i] = num[i + offset];
      }
      return _num;
    }();

    var _this = {};

    _this.getAt = function(index) {
      return _num[index];
    };

    _this.getLength = function() {
      return _num.length;
    };

    _this.multiply = function(e) {

      var num = new Array(_this.getLength() + e.getLength() - 1);

      for (var i = 0; i < _this.getLength(); i += 1) {
        for (var j = 0; j < e.getLength(); j += 1) {
          num[i + j] ^= QRMath.gexp(QRMath.glog(_this.getAt(i) ) + QRMath.glog(e.getAt(j) ) );
        }
      }

      return qrPolynomial(num, 0);
    };

    _this.mod = function(e) {

      if (_this.getLength() - e.getLength() < 0) {
        return _this;
      }

      var ratio = QRMath.glog(_this.getAt(0) ) - QRMath.glog(e.getAt(0) );

      var num = new Array(_this.getLength() );
      for (var i = 0; i < _this.getLength(); i += 1) {
        num[i] = _this.getAt(i);
      }

      for (var i = 0; i < e.getLength(); i += 1) {
        num[i] ^= QRMath.gexp(QRMath.glog(e.getAt(i) ) + ratio);
      }

      // recursive call
      return qrPolynomial(num, 0).mod(e);
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // QRRSBlock
  //---------------------------------------------------------------------

  var QRRSBlock = function() {

    var RS_BLOCK_TABLE = [

      // L
      // M
      // Q
      // H

      // 1
      [1, 26, 19],
      [1, 26, 16],
      [1, 26, 13],
      [1, 26, 9],

      // 2
      [1, 44, 34],
      [1, 44, 28],
      [1, 44, 22],
      [1, 44, 16],

      // 3
      [1, 70, 55],
      [1, 70, 44],
      [2, 35, 17],
      [2, 35, 13],

      // 4
      [1, 100, 80],
      [2, 50, 32],
      [2, 50, 24],
      [4, 25, 9],

      // 5
      [1, 134, 108],
      [2, 67, 43],
      [2, 33, 15, 2, 34, 16],
      [2, 33, 11, 2, 34, 12],

      // 6
      [2, 86, 68],
      [4, 43, 27],
      [4, 43, 19],
      [4, 43, 15],

      // 7
      [2, 98, 78],
      [4, 49, 31],
      [2, 32, 14, 4, 33, 15],
      [4, 39, 13, 1, 40, 14],

      // 8
      [2, 121, 97],
      [2, 60, 38, 2, 61, 39],
      [4, 40, 18, 2, 41, 19],
      [4, 40, 14, 2, 41, 15],

      // 9
      [2, 146, 116],
      [3, 58, 36, 2, 59, 37],
      [4, 36, 16, 4, 37, 17],
      [4, 36, 12, 4, 37, 13],

      // 10
      [2, 86, 68, 2, 87, 69],
      [4, 69, 43, 1, 70, 44],
      [6, 43, 19, 2, 44, 20],
      [6, 43, 15, 2, 44, 16],

      // 11
      [4, 101, 81],
      [1, 80, 50, 4, 81, 51],
      [4, 50, 22, 4, 51, 23],
      [3, 36, 12, 8, 37, 13],

      // 12
      [2, 116, 92, 2, 117, 93],
      [6, 58, 36, 2, 59, 37],
      [4, 46, 20, 6, 47, 21],
      [7, 42, 14, 4, 43, 15],

      // 13
      [4, 133, 107],
      [8, 59, 37, 1, 60, 38],
      [8, 44, 20, 4, 45, 21],
      [12, 33, 11, 4, 34, 12],

      // 14
      [3, 145, 115, 1, 146, 116],
      [4, 64, 40, 5, 65, 41],
      [11, 36, 16, 5, 37, 17],
      [11, 36, 12, 5, 37, 13],

      // 15
      [5, 109, 87, 1, 110, 88],
      [5, 65, 41, 5, 66, 42],
      [5, 54, 24, 7, 55, 25],
      [11, 36, 12, 7, 37, 13],

      // 16
      [5, 122, 98, 1, 123, 99],
      [7, 73, 45, 3, 74, 46],
      [15, 43, 19, 2, 44, 20],
      [3, 45, 15, 13, 46, 16],

      // 17
      [1, 135, 107, 5, 136, 108],
      [10, 74, 46, 1, 75, 47],
      [1, 50, 22, 15, 51, 23],
      [2, 42, 14, 17, 43, 15],

      // 18
      [5, 150, 120, 1, 151, 121],
      [9, 69, 43, 4, 70, 44],
      [17, 50, 22, 1, 51, 23],
      [2, 42, 14, 19, 43, 15],

      // 19
      [3, 141, 113, 4, 142, 114],
      [3, 70, 44, 11, 71, 45],
      [17, 47, 21, 4, 48, 22],
      [9, 39, 13, 16, 40, 14],

      // 20
      [3, 135, 107, 5, 136, 108],
      [3, 67, 41, 13, 68, 42],
      [15, 54, 24, 5, 55, 25],
      [15, 43, 15, 10, 44, 16],

      // 21
      [4, 144, 116, 4, 145, 117],
      [17, 68, 42],
      [17, 50, 22, 6, 51, 23],
      [19, 46, 16, 6, 47, 17],

      // 22
      [2, 139, 111, 7, 140, 112],
      [17, 74, 46],
      [7, 54, 24, 16, 55, 25],
      [34, 37, 13],

      // 23
      [4, 151, 121, 5, 152, 122],
      [4, 75, 47, 14, 76, 48],
      [11, 54, 24, 14, 55, 25],
      [16, 45, 15, 14, 46, 16],

      // 24
      [6, 147, 117, 4, 148, 118],
      [6, 73, 45, 14, 74, 46],
      [11, 54, 24, 16, 55, 25],
      [30, 46, 16, 2, 47, 17],

      // 25
      [8, 132, 106, 4, 133, 107],
      [8, 75, 47, 13, 76, 48],
      [7, 54, 24, 22, 55, 25],
      [22, 45, 15, 13, 46, 16],

      // 26
      [10, 142, 114, 2, 143, 115],
      [19, 74, 46, 4, 75, 47],
      [28, 50, 22, 6, 51, 23],
      [33, 46, 16, 4, 47, 17],

      // 27
      [8, 152, 122, 4, 153, 123],
      [22, 73, 45, 3, 74, 46],
      [8, 53, 23, 26, 54, 24],
      [12, 45, 15, 28, 46, 16],

      // 28
      [3, 147, 117, 10, 148, 118],
      [3, 73, 45, 23, 74, 46],
      [4, 54, 24, 31, 55, 25],
      [11, 45, 15, 31, 46, 16],

      // 29
      [7, 146, 116, 7, 147, 117],
      [21, 73, 45, 7, 74, 46],
      [1, 53, 23, 37, 54, 24],
      [19, 45, 15, 26, 46, 16],

      // 30
      [5, 145, 115, 10, 146, 116],
      [19, 75, 47, 10, 76, 48],
      [15, 54, 24, 25, 55, 25],
      [23, 45, 15, 25, 46, 16],

      // 31
      [13, 145, 115, 3, 146, 116],
      [2, 74, 46, 29, 75, 47],
      [42, 54, 24, 1, 55, 25],
      [23, 45, 15, 28, 46, 16],

      // 32
      [17, 145, 115],
      [10, 74, 46, 23, 75, 47],
      [10, 54, 24, 35, 55, 25],
      [19, 45, 15, 35, 46, 16],

      // 33
      [17, 145, 115, 1, 146, 116],
      [14, 74, 46, 21, 75, 47],
      [29, 54, 24, 19, 55, 25],
      [11, 45, 15, 46, 46, 16],

      // 34
      [13, 145, 115, 6, 146, 116],
      [14, 74, 46, 23, 75, 47],
      [44, 54, 24, 7, 55, 25],
      [59, 46, 16, 1, 47, 17],

      // 35
      [12, 151, 121, 7, 152, 122],
      [12, 75, 47, 26, 76, 48],
      [39, 54, 24, 14, 55, 25],
      [22, 45, 15, 41, 46, 16],

      // 36
      [6, 151, 121, 14, 152, 122],
      [6, 75, 47, 34, 76, 48],
      [46, 54, 24, 10, 55, 25],
      [2, 45, 15, 64, 46, 16],

      // 37
      [17, 152, 122, 4, 153, 123],
      [29, 74, 46, 14, 75, 47],
      [49, 54, 24, 10, 55, 25],
      [24, 45, 15, 46, 46, 16],

      // 38
      [4, 152, 122, 18, 153, 123],
      [13, 74, 46, 32, 75, 47],
      [48, 54, 24, 14, 55, 25],
      [42, 45, 15, 32, 46, 16],

      // 39
      [20, 147, 117, 4, 148, 118],
      [40, 75, 47, 7, 76, 48],
      [43, 54, 24, 22, 55, 25],
      [10, 45, 15, 67, 46, 16],

      // 40
      [19, 148, 118, 6, 149, 119],
      [18, 75, 47, 31, 76, 48],
      [34, 54, 24, 34, 55, 25],
      [20, 45, 15, 61, 46, 16]
    ];

    var qrRSBlock = function(totalCount, dataCount) {
      var _this = {};
      _this.totalCount = totalCount;
      _this.dataCount = dataCount;
      return _this;
    };

    var _this = {};

    var getRsBlockTable = function(typeNumber, errorCorrectionLevel) {

      switch(errorCorrectionLevel) {
      case QRErrorCorrectionLevel.L :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectionLevel.M :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectionLevel.Q :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectionLevel.H :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default :
        return undefined;
      }
    };

    _this.getRSBlocks = function(typeNumber, errorCorrectionLevel) {

      var rsBlock = getRsBlockTable(typeNumber, errorCorrectionLevel);

      if (typeof rsBlock == 'undefined') {
        throw 'bad rs block @ typeNumber:' + typeNumber +
            '/errorCorrectionLevel:' + errorCorrectionLevel;
      }

      var length = rsBlock.length / 3;

      var list = [];

      for (var i = 0; i < length; i += 1) {

        var count = rsBlock[i * 3 + 0];
        var totalCount = rsBlock[i * 3 + 1];
        var dataCount = rsBlock[i * 3 + 2];

        for (var j = 0; j < count; j += 1) {
          list.push(qrRSBlock(totalCount, dataCount) );
        }
      }

      return list;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrBitBuffer
  //---------------------------------------------------------------------

  var qrBitBuffer = function() {

    var _buffer = [];
    var _length = 0;

    var _this = {};

    _this.getBuffer = function() {
      return _buffer;
    };

    _this.getAt = function(index) {
      var bufIndex = Math.floor(index / 8);
      return ( (_buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;
    };

    _this.put = function(num, length) {
      for (var i = 0; i < length; i += 1) {
        _this.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);
      }
    };

    _this.getLengthInBits = function() {
      return _length;
    };

    _this.putBit = function(bit) {

      var bufIndex = Math.floor(_length / 8);
      if (_buffer.length <= bufIndex) {
        _buffer.push(0);
      }

      if (bit) {
        _buffer[bufIndex] |= (0x80 >>> (_length % 8) );
      }

      _length += 1;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrNumber
  //---------------------------------------------------------------------

  var qrNumber = function(data) {

    var _mode = QRMode.MODE_NUMBER;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var data = _data;

      var i = 0;

      while (i + 2 < data.length) {
        buffer.put(strToNum(data.substring(i, i + 3) ), 10);
        i += 3;
      }

      if (i < data.length) {
        if (data.length - i == 1) {
          buffer.put(strToNum(data.substring(i, i + 1) ), 4);
        } else if (data.length - i == 2) {
          buffer.put(strToNum(data.substring(i, i + 2) ), 7);
        }
      }
    };

    var strToNum = function(s) {
      var num = 0;
      for (var i = 0; i < s.length; i += 1) {
        num = num * 10 + chatToNum(s.charAt(i) );
      }
      return num;
    };

    var chatToNum = function(c) {
      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      }
      throw 'illegal char :' + c;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrAlphaNum
  //---------------------------------------------------------------------

  var qrAlphaNum = function(data) {

    var _mode = QRMode.MODE_ALPHA_NUM;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var s = _data;

      var i = 0;

      while (i + 1 < s.length) {
        buffer.put(
          getCode(s.charAt(i) ) * 45 +
          getCode(s.charAt(i + 1) ), 11);
        i += 2;
      }

      if (i < s.length) {
        buffer.put(getCode(s.charAt(i) ), 6);
      }
    };

    var getCode = function(c) {

      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      } else if ('A' <= c && c <= 'Z') {
        return c.charCodeAt(0) - 'A'.charCodeAt(0) + 10;
      } else {
        switch (c) {
        case ' ' : return 36;
        case '$' : return 37;
        case '%' : return 38;
        case '*' : return 39;
        case '+' : return 40;
        case '-' : return 41;
        case '.' : return 42;
        case '/' : return 43;
        case ':' : return 44;
        default :
          throw 'illegal char :' + c;
        }
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qr8BitByte
  //---------------------------------------------------------------------

  var qr8BitByte = function(data) {

    var _mode = QRMode.MODE_8BIT_BYTE;
    var _data = data;
    var _bytes = qrcode.stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _bytes.length;
    };

    _this.write = function(buffer) {
      for (var i = 0; i < _bytes.length; i += 1) {
        buffer.put(_bytes[i], 8);
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrKanji
  //---------------------------------------------------------------------

  var qrKanji = function(data) {

    var _mode = QRMode.MODE_KANJI;
    var _data = data;

    var stringToBytes = qrcode.stringToBytesFuncs['SJIS'];
    if (!stringToBytes) {
      throw 'sjis not supported.';
    }
    !function(c, code) {
      // self test for sjis support.
      var test = stringToBytes(c);
      if (test.length != 2 || ( (test[0] << 8) | test[1]) != code) {
        throw 'sjis not supported.';
      }
    }('\\u53cb', 0x9746);

    var _bytes = stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return ~~(_bytes.length / 2);
    };

    _this.write = function(buffer) {

      var data = _bytes;

      var i = 0;

      while (i + 1 < data.length) {

        var c = ( (0xff & data[i]) << 8) | (0xff & data[i + 1]);

        if (0x8140 <= c && c <= 0x9FFC) {
          c -= 0x8140;
        } else if (0xE040 <= c && c <= 0xEBBF) {
          c -= 0xC140;
        } else {
          throw 'illegal char at ' + (i + 1) + '/' + c;
        }

        c = ( (c >>> 8) & 0xff) * 0xC0 + (c & 0xff);

        buffer.put(c, 13);

        i += 2;
      }

      if (i < data.length) {
        throw 'illegal char at ' + (i + 1);
      }
    };

    return _this;
  };

  //=====================================================================
  // GIF Support etc.
  //

  //---------------------------------------------------------------------
  // byteArrayOutputStream
  //---------------------------------------------------------------------

  var byteArrayOutputStream = function() {

    var _bytes = [];

    var _this = {};

    _this.writeByte = function(b) {
      _bytes.push(b & 0xff);
    };

    _this.writeShort = function(i) {
      _this.writeByte(i);
      _this.writeByte(i >>> 8);
    };

    _this.writeBytes = function(b, off, len) {
      off = off || 0;
      len = len || b.length;
      for (var i = 0; i < len; i += 1) {
        _this.writeByte(b[i + off]);
      }
    };

    _this.writeString = function(s) {
      for (var i = 0; i < s.length; i += 1) {
        _this.writeByte(s.charCodeAt(i) );
      }
    };

    _this.toByteArray = function() {
      return _bytes;
    };

    _this.toString = function() {
      var s = '';
      s += '[';
      for (var i = 0; i < _bytes.length; i += 1) {
        if (i > 0) {
          s += ',';
        }
        s += _bytes[i];
      }
      s += ']';
      return s;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64EncodeOutputStream
  //---------------------------------------------------------------------

  var base64EncodeOutputStream = function() {

    var _buffer = 0;
    var _buflen = 0;
    var _length = 0;
    var _base64 = '';

    var _this = {};

    var writeEncoded = function(b) {
      _base64 += String.fromCharCode(encode(b & 0x3f) );
    };

    var encode = function(n) {
      if (n < 0) {
        // error.
      } else if (n < 26) {
        return 0x41 + n;
      } else if (n < 52) {
        return 0x61 + (n - 26);
      } else if (n < 62) {
        return 0x30 + (n - 52);
      } else if (n == 62) {
        return 0x2b;
      } else if (n == 63) {
        return 0x2f;
      }
      throw 'n:' + n;
    };

    _this.writeByte = function(n) {

      _buffer = (_buffer << 8) | (n & 0xff);
      _buflen += 8;
      _length += 1;

      while (_buflen >= 6) {
        writeEncoded(_buffer >>> (_buflen - 6) );
        _buflen -= 6;
      }
    };

    _this.flush = function() {

      if (_buflen > 0) {
        writeEncoded(_buffer << (6 - _buflen) );
        _buffer = 0;
        _buflen = 0;
      }

      if (_length % 3 != 0) {
        // padding
        var padlen = 3 - _length % 3;
        for (var i = 0; i < padlen; i += 1) {
          _base64 += '=';
        }
      }
    };

    _this.toString = function() {
      return _base64;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64DecodeInputStream
  //---------------------------------------------------------------------

  var base64DecodeInputStream = function(str) {

    var _str = str;
    var _pos = 0;
    var _buffer = 0;
    var _buflen = 0;

    var _this = {};

    _this.read = function() {

      while (_buflen < 8) {

        if (_pos >= _str.length) {
          if (_buflen == 0) {
            return -1;
          }
          throw 'unexpected end of file./' + _buflen;
        }

        var c = _str.charAt(_pos);
        _pos += 1;

        if (c == '=') {
          _buflen = 0;
          return -1;
        } else if (c.match(/^\\s$/) ) {
          // ignore if whitespace.
          continue;
        }

        _buffer = (_buffer << 6) | decode(c.charCodeAt(0) );
        _buflen += 6;
      }

      var n = (_buffer >>> (_buflen - 8) ) & 0xff;
      _buflen -= 8;
      return n;
    };

    var decode = function(c) {
      if (0x41 <= c && c <= 0x5a) {
        return c - 0x41;
      } else if (0x61 <= c && c <= 0x7a) {
        return c - 0x61 + 26;
      } else if (0x30 <= c && c <= 0x39) {
        return c - 0x30 + 52;
      } else if (c == 0x2b) {
        return 62;
      } else if (c == 0x2f) {
        return 63;
      } else {
        throw 'c:' + c;
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // gifImage (B/W)
  //---------------------------------------------------------------------

  var gifImage = function(width, height) {

    var _width = width;
    var _height = height;
    var _data = new Array(width * height);

    var _this = {};

    _this.setPixel = function(x, y, pixel) {
      _data[y * _width + x] = pixel;
    };

    _this.write = function(out) {

      //---------------------------------
      // GIF Signature

      out.writeString('GIF87a');

      //---------------------------------
      // Screen Descriptor

      out.writeShort(_width);
      out.writeShort(_height);

      out.writeByte(0x80); // 2bit
      out.writeByte(0);
      out.writeByte(0);

      //---------------------------------
      // Global Color Map

      // black
      out.writeByte(0x00);
      out.writeByte(0x00);
      out.writeByte(0x00);

      // white
      out.writeByte(0xff);
      out.writeByte(0xff);
      out.writeByte(0xff);

      //---------------------------------
      // Image Descriptor

      out.writeString(',');
      out.writeShort(0);
      out.writeShort(0);
      out.writeShort(_width);
      out.writeShort(_height);
      out.writeByte(0);

      //---------------------------------
      // Local Color Map

      //---------------------------------
      // Raster Data

      var lzwMinCodeSize = 2;
      var raster = getLZWRaster(lzwMinCodeSize);

      out.writeByte(lzwMinCodeSize);

      var offset = 0;

      while (raster.length - offset > 255) {
        out.writeByte(255);
        out.writeBytes(raster, offset, 255);
        offset += 255;
      }

      out.writeByte(raster.length - offset);
      out.writeBytes(raster, offset, raster.length - offset);
      out.writeByte(0x00);

      //---------------------------------
      // GIF Terminator
      out.writeString(';');
    };

    var bitOutputStream = function(out) {

      var _out = out;
      var _bitLength = 0;
      var _bitBuffer = 0;

      var _this = {};

      _this.write = function(data, length) {

        if ( (data >>> length) != 0) {
          throw 'length over';
        }

        while (_bitLength + length >= 8) {
          _out.writeByte(0xff & ( (data << _bitLength) | _bitBuffer) );
          length -= (8 - _bitLength);
          data >>>= (8 - _bitLength);
          _bitBuffer = 0;
          _bitLength = 0;
        }

        _bitBuffer = (data << _bitLength) | _bitBuffer;
        _bitLength = _bitLength + length;
      };

      _this.flush = function() {
        if (_bitLength > 0) {
          _out.writeByte(_bitBuffer);
        }
      };

      return _this;
    };

    var getLZWRaster = function(lzwMinCodeSize) {

      var clearCode = 1 << lzwMinCodeSize;
      var endCode = (1 << lzwMinCodeSize) + 1;
      var bitLength = lzwMinCodeSize + 1;

      // Setup LZWTable
      var table = lzwTable();

      for (var i = 0; i < clearCode; i += 1) {
        table.add(String.fromCharCode(i) );
      }
      table.add(String.fromCharCode(clearCode) );
      table.add(String.fromCharCode(endCode) );

      var byteOut = byteArrayOutputStream();
      var bitOut = bitOutputStream(byteOut);

      // clear code
      bitOut.write(clearCode, bitLength);

      var dataIndex = 0;

      var s = String.fromCharCode(_data[dataIndex]);
      dataIndex += 1;

      while (dataIndex < _data.length) {

        var c = String.fromCharCode(_data[dataIndex]);
        dataIndex += 1;

        if (table.contains(s + c) ) {

          s = s + c;

        } else {

          bitOut.write(table.indexOf(s), bitLength);

          if (table.size() < 0xfff) {

            if (table.size() == (1 << bitLength) ) {
              bitLength += 1;
            }

            table.add(s + c);
          }

          s = c;
        }
      }

      bitOut.write(table.indexOf(s), bitLength);

      // end code
      bitOut.write(endCode, bitLength);

      bitOut.flush();

      return byteOut.toByteArray();
    };

    var lzwTable = function() {

      var _map = {};
      var _size = 0;

      var _this = {};

      _this.add = function(key) {
        if (_this.contains(key) ) {
          throw 'dup key:' + key;
        }
        _map[key] = _size;
        _size += 1;
      };

      _this.size = function() {
        return _size;
      };

      _this.indexOf = function(key) {
        return _map[key];
      };

      _this.contains = function(key) {
        return typeof _map[key] != 'undefined';
      };

      return _this;
    };

    return _this;
  };

  var createDataURL = function(width, height, getPixel) {
    var gif = gifImage(width, height);
    for (var y = 0; y < height; y += 1) {
      for (var x = 0; x < width; x += 1) {
        gif.setPixel(x, y, getPixel(x, y) );
      }
    }

    var b = byteArrayOutputStream();
    gif.write(b);

    var base64 = base64EncodeOutputStream();
    var bytes = b.toByteArray();
    for (var i = 0; i < bytes.length; i += 1) {
      base64.writeByte(bytes[i]);
    }
    base64.flush();

    return 'data:image/gif;base64,' + base64;
  };

  //---------------------------------------------------------------------
  // returns qrcode function.

  return qrcode;
}();

// multibyte support
!function() {

  qrcode.stringToBytesFuncs['UTF-8'] = function(s) {
    // http://stackoverflow.com/questions/18729405/how-to-convert-utf8-string-to-byte-array
    function toUTF8Array(str) {
      var utf8 = [];
      for (var i=0; i < str.length; i++) {
        var charcode = str.charCodeAt(i);
        if (charcode < 0x80) utf8.push(charcode);
        else if (charcode < 0x800) {
          utf8.push(0xc0 | (charcode >> 6),
              0x80 | (charcode & 0x3f));
        }
        else if (charcode < 0xd800 || charcode >= 0xe000) {
          utf8.push(0xe0 | (charcode >> 12),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
        // surrogate pair
        else {
          i++;
          // UTF-16 encodes 0x10000-0x10FFFF by
          // subtracting 0x10000 and splitting the
          // 20 bits of 0x0-0xFFFFF into two halves
          charcode = 0x10000 + (((charcode & 0x3ff)<<10)
            | (str.charCodeAt(i) & 0x3ff));
          utf8.push(0xf0 | (charcode >>18),
              0x80 | ((charcode>>12) & 0x3f),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
      }
      return utf8;
    }
    return toUTF8Array(s);
  };

}();

(function (factory) {
  if (typeof define === 'function' && define.amd) {
      define([], factory);
  } else if (typeof exports === 'object') {
      module.exports = factory();
  }
}(function () {
    return qrcode;
}));

/* AccountVault v3 零知识客户端纯函数（仅 Web Crypto API，无外部依赖）。
 * 协议字节定义见 docs/ZK_PROTOCOL.md；本文件同时被浏览器（window 全局 AVZK）与 Node 测试（CommonJS require）使用。
 * 约定：任何用户密钥、口令、VaultKey 原始字节都只在本文件的瞬时局部变量/调用方 JS 内存中出现，不写存储、不写 URL、不打印日志。
 */
const AVZK = (() => {
  'use strict';

  const VERSION = 3;
  const ITERATIONS = 600000;
  const KDF_NAME = 'PBKDF2-HMAC-SHA256';
  const AES_GCM = 'AES-256-GCM';
  const INFO_KEK = 'accountvault-v3:kek';
  const INFO_AUTH = 'accountvault-v3:auth';
  const KEY_CHECK_PREFIX = 'accountvault-v3:vault-key-check|';
  const INFO_BACKUP_KEY = 'accountvault-v3:backup-key';
  const AAD_BUNDLE_PREFIX = 'accountvault-v3:key-bundle|';
  const AAD_RECORD_PREFIX = 'accountvault:v3|muse_accounts:account|';
  const AAD_TAGS = 'accountvault:v3|vault_meta:tags|zk_tags';
  const QR_SALT = 'accountvault-v3-qr-salt';
  const QR_INFO = 'accountvault-v3-qr-wrap';
  const QR_AAD_PREFIX = 'accountvault-v3:qr-wrap|';
  const BACKUP_FORMAT = 'accountvault-v3-backup';
  const BACKUP_PAYLOAD_FORMAT = 'accountvault-v3-backup-payload';
  const BACKUP_VERSION = 1;
  const BACKUP_AAD = 'accountvault-v3:backup|1';
  const RECORD_PREFIX = 'v3.';
  const RECORD_ID_RE = /^[a-zA-Z0-9-]{8,64}$/;
  const EMAIL_RE = /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/;
  const TEXT_UNSAFE_RE = /----|[\\r\\n]/;
  const INTERNAL_TAG_SENTINELS = new Set(['__overview__', '__all__', '__untagged__']);
  const LIMITS = Object.freeze({
    account: 128,
    email: 254,
    password: 512,
    tag: 32,
    tagsPerAccount: 20,
    batchLines: 500,
    totpInput: 1024,
    totpSecret: 256,
    ciphertext: 24 * 1024,
  });
  const TOTP_MIN_PERIOD = 15;
  const TOTP_MAX_PERIOD = 300;

  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', { fatal: true });

  class ZkError extends Error {
    constructor(code, message) {
      super(message || code);
      this.name = 'ZkError';
      this.code = code;
    }
  }

  function getCrypto() {
    const c = typeof globalThis !== 'undefined' ? globalThis.crypto : null;
    if (!c || !c.subtle) throw new ZkError('NO_WEBCRYPTO', '当前环境不支持 Web Crypto，无法使用零知识加密');
    return c;
  }

  function toUint8Array(value) {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    throw new ZkError('INVALID_BYTES', '期望二进制数据');
  }

  function randomBytes(length) {
    const out = new Uint8Array(length);
    getCrypto().getRandomValues(out);
    return out;
  }

  function randomUuid() {
    const c = getCrypto();
    if (typeof c.randomUUID === 'function') return c.randomUUID();
    const b = randomBytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const hex = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20);
  }

  // 尽力而为：把可写的密钥字节缓冲区清零（CryptoKey 句柄与 JS 字符串无法清零，只能丢弃引用）
  function wipe(...buffers) {
    for (const buf of buffers) {
      try {
        if (buf instanceof Uint8Array) buf.fill(0);
        else if (buf instanceof ArrayBuffer) new Uint8Array(buf).fill(0);
        else if (ArrayBuffer.isView(buf)) new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).fill(0);
      } catch {
        /* 忽略只读视图 */
      }
    }
  }

  function concatBytes(...parts) {
    const arrays = parts.map(toUint8Array);
    const total = arrays.reduce((n, a) => n + a.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) { out.set(a, offset); offset += a.length; }
    return out;
  }

  function utf8Encode(text) {
    return encoder.encode(String(text));
  }

  function utf8Decode(bytes) {
    return decoder.decode(toUint8Array(bytes));
  }

  const B64URL_RE = /^[A-Za-z0-9_-]*$/;

  function bytesToBase64Url(bytes) {
    const arr = toUint8Array(bytes);
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < arr.length; i += chunk) {
      binary += String.fromCharCode.apply(null, arr.subarray(i, Math.min(i + chunk, arr.length)));
    }
    return btoa(binary).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToBytes(text) {
    if (typeof text !== 'string' || !B64URL_RE.test(text) || text.length % 4 === 1) {
      throw new ZkError('INVALID_BASE64URL', 'Base64URL 编码无效');
    }
    let s = text.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    let binary;
    try {
      binary = atob(s);
    } catch {
      throw new ZkError('INVALID_BASE64URL', 'Base64URL 编码无效');
    }
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  // 与会话/令牌等敏感值无关的通用常量时间比较：长度不同也走完全部循环
  function constantTimeEqual(a, b) {
    const x = toUint8Array(a);
    const y = toUint8Array(b);
    let diff = x.length ^ y.length;
    const n = Math.max(x.length, y.length);
    for (let i = 0; i < n; i++) {
      const xv = i < x.length ? x[i] : 0;
      const yv = i < y.length ? y[i] : 0;
      diff |= xv ^ yv;
    }
    return diff === 0;
  }

  function normalizeUserKey(userKey) {
    if (typeof userKey !== 'string') throw new ZkError('INVALID_USER_KEY', '请输入用户密钥');
    const normalized = userKey.normalize('NFKC');
    if (!normalized) throw new ZkError('INVALID_USER_KEY', '请输入用户密钥');
    return normalized;
  }

  async function pbkdf2Sha256(passwordBytes, saltBytes, iterations, lengthBits = 256) {
    const subtle = getCrypto().subtle;
    const base = await subtle.importKey('raw', toUint8Array(passwordBytes), 'PBKDF2', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: toUint8Array(saltBytes), iterations },
      base,
      lengthBits
    );
    return new Uint8Array(bits);
  }

  async function hkdfSha256(ikmBytes, saltBytes, infoBytes, lengthBytes = 32) {
    const subtle = getCrypto().subtle;
    const base = await subtle.importKey('raw', toUint8Array(ikmBytes), 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: toUint8Array(saltBytes), info: toUint8Array(infoBytes) },
      base,
      lengthBytes * 8
    );
    return new Uint8Array(bits);
  }

  async function deriveMasterRaw(userKey, saltBytes, iterations = ITERATIONS) {
    const salt = toUint8Array(saltBytes);
    if (salt.length !== 32) throw new ZkError('INVALID_BUNDLE', '密钥包 salt 长度无效');
    if (iterations !== ITERATIONS) throw new ZkError('INVALID_BUNDLE', '密钥包 KDF 参数不受支持');
    let pw = encoder.encode(normalizeUserKey(userKey));
    try {
      return new Uint8Array(await pbkdf2Sha256(pw, salt, iterations, 256));
    } finally {
      wipe(pw);
      pw = null;
    }
  }

  async function importAesGcmKey(rawBytes, usages) {
    return getCrypto().subtle.importKey('raw', toUint8Array(rawBytes), { name: 'AES-GCM' }, false, usages);
  }

  async function importVaultKey(rawBytes) {
    const raw = toUint8Array(rawBytes);
    if (raw.length !== 32) throw new ZkError('INVALID_VAULT_KEY', 'VaultKey 长度必须为 32 字节');
    return importAesGcmKey(raw, ['encrypt', 'decrypt']);
  }

  function bundleAad(iterations, saltB64) {
    return utf8Encode(AAD_BUNDLE_PREFIX + String(iterations) + '|' + saltB64);
  }

  // keyCheck：随机 256-bit VaultKey 的承诺值，与用户口令无关。空库/无密文时也靠它拒绝任意 32 字节密钥注入。
  async function keyCheckDigest(rawVaultKey) {
    const raw = toUint8Array(rawVaultKey);
    if (raw.length !== 32) throw new ZkError('INVALID_VAULT_KEY', 'VaultKey 长度必须为 32 字节');
    return new Uint8Array(await getCrypto().subtle.digest('SHA-256', concatBytes(utf8Encode(KEY_CHECK_PREFIX), raw)));
  }

  async function computeKeyCheck(rawVaultKey) {
    const digest = await keyCheckDigest(rawVaultKey);
    return bytesToBase64Url(digest);
  }

  function decodeExpectedKeyCheck(expected) {
    let encoded = expected;
    if (expected && typeof expected === 'object' && !(expected instanceof Uint8Array) && !(expected instanceof ArrayBuffer) && !ArrayBuffer.isView(expected)) {
      encoded = expected.keyCheck;
    }
    if (encoded === undefined || encoded === null) {
      throw new ZkError('INVALID_BUNDLE', '密钥包缺少 keyCheck，已拒绝对 VaultKey 的校验');
    }
    let bytes;
    if (typeof encoded === 'string') {
      if (!encoded) throw new ZkError('INVALID_BUNDLE', '密钥包缺少 keyCheck，已拒绝对 VaultKey 的校验');
      try {
        bytes = base64UrlToBytes(encoded);
      } catch {
        throw new ZkError('INVALID_BUNDLE', '密钥包 keyCheck 编码无效');
      }
    } else {
      bytes = toUint8Array(encoded);
    }
    if (bytes.length !== 32) throw new ZkError('INVALID_BUNDLE', '密钥包 keyCheck 长度无效');
    return bytes;
  }

  /** 重算并常量时间比对 VaultKey 的 keyCheck（普通解锁、扫码解封、任何其他来源的 VaultKey 都必须调用）。 */
  async function verifyKeyCheck(rawVaultKey, expected) {
    const expectedBytes = decodeExpectedKeyCheck(expected);
    const actual = await keyCheckDigest(rawVaultKey);
    const ok = constantTimeEqual(actual, expectedBytes);
    wipe(actual, expectedBytes);
    return ok;
  }

  function validateKeyBundle(bundle) {
    if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
      throw new ZkError('INVALID_BUNDLE', '密钥包缺失或格式无效');
    }
    if (bundle.version !== VERSION) throw new ZkError('INVALID_BUNDLE', '密钥包版本不受支持');
    const kdf = bundle.kdf;
    const wrap = bundle.keyWrap;
    if (!kdf || typeof kdf !== 'object' || kdf.name !== KDF_NAME || kdf.iterations !== ITERATIONS || typeof kdf.salt !== 'string') {
      throw new ZkError('INVALID_BUNDLE', '密钥包 KDF 参数无效');
    }
    if (!wrap || typeof wrap !== 'object' || wrap.alg !== AES_GCM || typeof wrap.iv !== 'string' || typeof wrap.ciphertext !== 'string') {
      throw new ZkError('INVALID_BUNDLE', '密钥包 keyWrap 格式无效');
    }
    if (typeof bundle.verifier !== 'string') throw new ZkError('INVALID_BUNDLE', '密钥包 verifier 缺失');
    if (typeof bundle.keyCheck !== 'string' || !bundle.keyCheck) throw new ZkError('INVALID_BUNDLE', '密钥包缺少 keyCheck（旧版密钥包不受支持）');
    const salt = base64UrlToBytes(kdf.salt);
    const iv = base64UrlToBytes(wrap.iv);
    const wrapped = base64UrlToBytes(wrap.ciphertext);
    const verifier = base64UrlToBytes(bundle.verifier);
    let keyCheck;
    try {
      keyCheck = base64UrlToBytes(bundle.keyCheck);
    } catch {
      throw new ZkError('INVALID_BUNDLE', '密钥包 keyCheck 编码无效');
    }
    if (salt.length !== 32 || iv.length !== 12 || wrapped.length !== 48 || verifier.length !== 32 || keyCheck.length !== 32) {
      throw new ZkError('INVALID_BUNDLE', '密钥包字段长度无效');
    }
    return { salt, iv, wrapped, verifier, keyCheck };
  }

  /**
   * L-1：完整比较两个密钥包（含 verifier 与 keyCheck，及 KDF/keyWrap 全部规范化字段）。
   * 任何一方无效（缺 keyCheck/长度错/base64 非法）都会抛 INVALID_BUNDLE，而不是当作“可接受的新包”。
   */
  function keyBundlesEqual(a, b) {
    validateKeyBundle(a);
    validateKeyBundle(b);
    return a.version === b.version
      && a.kdf.name === b.kdf.name
      && a.kdf.iterations === b.kdf.iterations
      && a.kdf.salt === b.kdf.salt
      && a.keyWrap.alg === b.keyWrap.alg
      && a.keyWrap.iv === b.keyWrap.iv
      && a.keyWrap.ciphertext === b.keyWrap.ciphertext
      && a.verifier === b.verifier
      && a.keyCheck === b.keyCheck;
  }

  async function deriveKek(masterBytes, saltBytes) {
    const kekRaw = await hkdfSha256(masterBytes, saltBytes, utf8Encode(INFO_KEK), 32);
    try {
      return await importAesGcmKey(kekRaw, ['encrypt', 'decrypt']);
    } finally {
      wipe(kekRaw);
    }
  }

  async function deriveAuth(masterBytes, saltBytes) {
    return hkdfSha256(masterBytes, saltBytes, utf8Encode(INFO_AUTH), 32);
  }

  async function checkVerifier(authDerived, verifierBytes) {
    const a = toUint8Array(authDerived);
    const b = toUint8Array(verifierBytes);
    const ok = constantTimeEqual(a, b);
    wipe(a, b);
    return ok;
  }

  /**
   * 生成新的密钥包与 VaultKey。options 仅测试向量使用：salt(32B)、iv(12B)、vaultKeyRaw(32B)。
   * 返回的 vaultKeyRaw 由调用方导入 CryptoKey 后立即 AVZK.wipe()。
   */
  async function createKeyBundle(userKey, options = {}) {
    const normalized = normalizeUserKey(userKey);
    const salt = options.salt ? toUint8Array(options.salt) : randomBytes(32);
    const iv = options.iv ? toUint8Array(options.iv) : randomBytes(12);
    const vaultKeyRaw = options.vaultKeyRaw ? toUint8Array(options.vaultKeyRaw) : randomBytes(32);
    if (salt.length !== 32) throw new ZkError('INVALID_BUNDLE', 'salt 必须为 32 字节');
    if (iv.length !== 12) throw new ZkError('INVALID_BUNDLE', 'IV 必须为 12 字节');
    if (vaultKeyRaw.length !== 32) throw new ZkError('INVALID_VAULT_KEY', 'VaultKey 长度必须为 32 字节');
    const master = await deriveMasterRaw(normalized, salt, ITERATIONS);
    try {
      const kek = await deriveKek(master, salt);
      const authDerived = await deriveAuth(master, salt);
      try {
        const saltB64 = bytesToBase64Url(salt);
        const aad = bundleAad(ITERATIONS, saltB64);
        const wrapped = new Uint8Array(await getCrypto().subtle.encrypt(
          { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
          kek,
          vaultKeyRaw
        ));
        if (wrapped.length !== 48) throw new ZkError('INTERNAL', 'VaultKey 包装长度异常');
        const keyCheck = await computeKeyCheck(vaultKeyRaw);
        const bundle = {
          version: VERSION,
          kdf: { name: KDF_NAME, iterations: ITERATIONS, salt: saltB64 },
          keyWrap: { alg: AES_GCM, iv: bytesToBase64Url(iv), ciphertext: bytesToBase64Url(wrapped) },
          verifier: bytesToBase64Url(authDerived),
          keyCheck,
        };
        return { bundle, vaultKeyRaw };
      } finally {
        wipe(authDerived);
      }
    } finally {
      wipe(master);
    }
  }

  async function unwrapVaultKeyRaw(bundle, userKey) {
    const parsed = validateKeyBundle(bundle);
    const master = await deriveMasterRaw(userKey, parsed.salt, ITERATIONS);
    let authDerived = null;
    let kek = null;
    try {
      authDerived = await deriveAuth(master, parsed.salt);
      const ok = await checkVerifier(authDerived, parsed.verifier);
      if (!ok) throw new ZkError('BAD_USER_KEY', '用户密钥不正确');
      kek = await deriveKek(master, parsed.salt);
      const aad = bundleAad(ITERATIONS, bundle.kdf.salt);
      let raw;
      try {
        raw = new Uint8Array(await getCrypto().subtle.decrypt(
          { name: 'AES-GCM', iv: parsed.iv, additionalData: aad, tagLength: 128 },
          kek,
          parsed.wrapped
        ));
      } catch {
        throw new ZkError('INVALID_BUNDLE', '密钥包解包失败：密文损坏或参数不一致');
      }
      if (raw.length !== 32) {
        wipe(raw);
        throw new ZkError('INVALID_BUNDLE', '密钥包解出的 VaultKey 长度无效');
      }
      // 关键：即使保险箱为空、没有任何密文可做密钥确认，也必须重算并常量时间比对 keyCheck，拒绝任意 32 字节。
      const actualCheck = await keyCheckDigest(raw);
      const checkOk = constantTimeEqual(actualCheck, parsed.keyCheck);
      wipe(actualCheck);
      if (!checkOk) {
        wipe(raw);
        throw new ZkError('BAD_KEY_CHECK', '解出的 VaultKey 与密钥包 keyCheck 不匹配，已拒绝该密钥');
      }
      return raw;
    } finally {
      wipe(master);
      if (authDerived) wipe(authDerived);
      kek = null;
    }
  }

  /** 校验 verifier 后解包 VaultKey；只返回不可导出的 AES-GCM CryptoKey。 */
  async function unlockKeyBundle(bundle, userKey) {
    const raw = await unwrapVaultKeyRaw(bundle, userKey);
    try {
      return { vaultKey: await importVaultKey(raw) };
    } finally {
      wipe(raw);
    }
  }

  async function encryptAesGcm(key, iv, aad, plaintext) {
    const ct = await getCrypto().subtle.encrypt(
      { name: 'AES-GCM', iv: toUint8Array(iv), additionalData: toUint8Array(aad), tagLength: 128 },
      key,
      toUint8Array(plaintext)
    );
    return new Uint8Array(ct);
  }

  async function decryptAesGcm(key, iv, aad, ciphertext) {
    return new Uint8Array(await getCrypto().subtle.decrypt(
      { name: 'AES-GCM', iv: toUint8Array(iv), additionalData: toUint8Array(aad), tagLength: 128 },
      key,
      toUint8Array(ciphertext)
    ));
  }

  function recordAad(recordId) {
    return utf8Encode(AAD_RECORD_PREFIX + String(recordId));
  }

  /** 账号记录加密：返回 "v3." + b64url(iv) + "." + b64url(ciphertext||tag)。options.iv 仅测试用。 */
  async function encryptRecord(vaultKey, recordId, plaintext, options = {}) {
    if (typeof recordId !== 'string' || !recordId) throw new ZkError('INVALID_RECORD_ID', '记录 ID 无效');
    const pt = typeof plaintext === 'string' ? utf8Encode(plaintext) : toUint8Array(plaintext);
    const iv = options.iv ? toUint8Array(options.iv) : randomBytes(12);
    if (iv.length !== 12) throw new ZkError('INVALID_IV', 'IV 必须为 12 字节');
    const ct = await encryptAesGcm(vaultKey, iv, recordAad(recordId), pt);
    return RECORD_PREFIX + bytesToBase64Url(iv) + '.' + bytesToBase64Url(ct);
  }

  function parseEnvelope(envelope, aadBytes, label) {
    if (typeof envelope !== 'string' || !envelope.startsWith(RECORD_PREFIX)) {
      throw new ZkError('INVALID_CIPHERTEXT', label + '密文前缀无效');
    }
    const parts = envelope.split('.');
    if (parts.length !== 3 || parts[0] !== 'v3') throw new ZkError('INVALID_CIPHERTEXT', label + '密文格式无效');
    let iv;
    let ct;
    try {
      iv = base64UrlToBytes(parts[1]);
      ct = base64UrlToBytes(parts[2]);
    } catch {
      throw new ZkError('INVALID_CIPHERTEXT', label + '密文编码无效');
    }
    if (iv.length !== 12 || ct.length < 16) throw new ZkError('INVALID_CIPHERTEXT', label + '密文长度无效');
    if (ct.length > LIMITS.ciphertext) throw new ZkError('INVALID_CIPHERTEXT', label + '密文超过大小限制');
    return { iv, ct };
  }

  async function decryptRecordBytes(vaultKey, recordId, envelope) {
    if (typeof recordId !== 'string' || !recordId) throw new ZkError('INVALID_RECORD_ID', '记录 ID 无效');
    const { iv, ct } = parseEnvelope(envelope, null, '记录');
    try {
      return await decryptAesGcm(vaultKey, iv, recordAad(recordId), ct);
    } catch {
      throw new ZkError('DECRYPT_FAILED', '记录解密失败：VaultKey 不匹配或密文被损坏');
    }
  }

  async function decryptRecord(vaultKey, recordId, envelope) {
    const bytes = await decryptRecordBytes(vaultKey, recordId, envelope);
    try {
      return utf8Decode(bytes);
    } catch {
      throw new ZkError('INVALID_RECORD', '记录明文不是有效的 UTF-8');
    } finally {
      // 明文字节缓冲只在本次调用内使用：解码成功或失败都清零；返回的字符串是独立副本。
      wipe(bytes);
    }
  }

  async function encryptTagsRaw(vaultKey, plaintext, options = {}) {
    const pt = typeof plaintext === 'string' ? utf8Encode(plaintext) : toUint8Array(plaintext);
    const iv = options.iv ? toUint8Array(options.iv) : randomBytes(12);
    if (iv.length !== 12) throw new ZkError('INVALID_IV', 'IV 必须为 12 字节');
    const ct = await encryptAesGcm(vaultKey, iv, utf8Encode(AAD_TAGS), pt);
    return RECORD_PREFIX + bytesToBase64Url(iv) + '.' + bytesToBase64Url(ct);
  }

  async function decryptTagsRaw(vaultKey, envelope) {
    const { iv, ct } = parseEnvelope(envelope, null, '标签');
    let out;
    try {
      out = await decryptAesGcm(vaultKey, iv, utf8Encode(AAD_TAGS), ct);
    } catch {
      throw new ZkError('DECRYPT_FAILED', '标签密文解密失败：VaultKey 不匹配或密文被损坏');
    }
    try {
      return utf8Decode(out);
    } catch {
      throw new ZkError('INVALID_TAGS', '标签明文不是有效的 UTF-8');
    } finally {
      wipe(out);
    }
  }

  async function encryptTags(vaultKey, tags, options = {}) {
    if (!Array.isArray(tags)) throw new ZkError('INVALID_TAGS', '标签列表必须为数组');
    return encryptTagsRaw(vaultKey, JSON.stringify({ tags }), options);
  }

  async function decryptTags(vaultKey, envelope) {
    const text = await decryptTagsRaw(vaultKey, envelope);
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new ZkError('INVALID_TAGS', '标签明文不是有效的 JSON');
    }
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.tags)) {
      throw new ZkError('INVALID_TAGS', '标签明文结构无效');
    }
    return parsed.tags;
  }

  /* ---------- ECDH P-256 / 扫码登录密钥封装 ---------- */

  async function generateEcdhKeyPair() {
    const subtle = getCrypto().subtle;
    // WebCrypto 无法只让私钥不可导出：生成后立即导出公钥，私钥句柄只留在内存，永不导出。
    const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const raw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
    if (raw.length !== 65 || raw[0] !== 0x04) throw new ZkError('ECDH_FAILED', '无法导出 P-256 未压缩公钥');
    return { privateKey: pair.privateKey, publicKeyRaw: raw, publicKey: bytesToBase64Url(raw) };
  }

  async function importEcdhPublicKey(peerRawOrB64) {
    const raw = typeof peerRawOrB64 === 'string' ? base64UrlToBytes(peerRawOrB64) : toUint8Array(peerRawOrB64);
    if (raw.length !== 65 || raw[0] !== 0x04) throw new ZkError('INVALID_PUBLIC_KEY', 'P-256 公钥必须为 65 字节未压缩点');
    try {
      return await getCrypto().subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    } catch {
      throw new ZkError('INVALID_PUBLIC_KEY', 'P-256 公钥无效');
    }
  }

  async function deriveEcdhSharedSecret(privateKey, peerRawOrB64) {
    if (!privateKey) throw new ZkError('MISSING_PRIVATE_KEY', '临时私钥已清除');
    const peer = await importEcdhPublicKey(peerRawOrB64);
    try {
      return new Uint8Array(await getCrypto().subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256));
    } catch {
      throw new ZkError('ECDH_FAILED', 'ECDH 共享秘密派生失败');
    }
  }

  async function deriveQrWrapKey(privateKey, peerRawOrB64) {
    const shared = await deriveEcdhSharedSecret(privateKey, peerRawOrB64);
    try {
      if (shared.length !== 32) throw new ZkError('ECDH_FAILED', 'ECDH 共享秘密长度无效');
      const raw = await hkdfSha256(shared, utf8Encode(QR_SALT), utf8Encode(QR_INFO), 32);
      try {
        return await importAesGcmKey(raw, ['encrypt', 'decrypt']);
      } finally {
        wipe(raw);
      }
    } finally {
      wipe(shared);
    }
  }

  function qrAad(token) {
    if (typeof token !== 'string' || !token) throw new ZkError('INVALID_QR_TOKEN', '缺少二维码令牌');
    return utf8Encode(QR_AAD_PREFIX + token);
  }

  /**
   * Web 端解封 Android 提交的 zk_sealed_key，返回 32 字节 VaultKey（调用方导入后立即 wipe）。
   * expectedKeyCheck 必填：密钥包对象、keyCheck Base64URL 字符串或 32 字节值；不匹配一律丢弃并拒绝（空库同样校验）。
   */
  async function unsealQrVaultKey(privateKey, sealed, qrToken, expectedKeyCheck) {
    const expectedCheck = decodeExpectedKeyCheck(expectedKeyCheck);
    let sealedObj = sealed;
    if (typeof sealed === 'string') {
      try {
        sealedObj = JSON.parse(sealed);
      } catch {
        throw new ZkError('INVALID_SEALED_KEY', '扫码返回的密钥封装不是有效 JSON');
      }
    }
    if (!sealedObj || typeof sealedObj !== 'object' || Array.isArray(sealedObj) || sealedObj.v !== 1) {
      throw new ZkError('INVALID_SEALED_KEY', '扫码返回的密钥封装版本无效');
    }
    if (typeof sealedObj.epk !== 'string' || typeof sealedObj.iv !== 'string' || typeof sealedObj.ciphertext !== 'string') {
      throw new ZkError('INVALID_SEALED_KEY', '扫码返回的密钥封装字段不完整');
    }
    let epk;
    let iv;
    let ct;
    try {
      epk = base64UrlToBytes(sealedObj.epk);
      iv = base64UrlToBytes(sealedObj.iv);
      ct = base64UrlToBytes(sealedObj.ciphertext);
    } catch {
      throw new ZkError('INVALID_SEALED_KEY', '扫码返回的密钥封装编码无效');
    }
    if (epk.length !== 65 || epk[0] !== 0x04 || iv.length !== 12 || ct.length !== 48) {
      throw new ZkError('INVALID_SEALED_KEY', '扫码返回的密钥封装长度无效');
    }
    const wrapKey = await deriveQrWrapKey(privateKey, epk);
    let raw;
    try {
      raw = await decryptAesGcm(wrapKey, iv, qrAad(qrToken), ct);
    } catch {
      throw new ZkError('INVALID_SEALED_KEY', '扫码密钥解封失败：临时密钥不匹配或密文被篡改');
    }
    if (raw.length !== 32) {
      wipe(raw);
      throw new ZkError('INVALID_SEALED_KEY', '扫码密钥解封长度无效');
    }
    const actualCheck = await keyCheckDigest(raw);
    const checkOk = constantTimeEqual(actualCheck, expectedCheck);
    wipe(actualCheck, expectedCheck);
    if (!checkOk) {
      wipe(raw);
      throw new ZkError('BAD_KEY_CHECK', '扫码解出的 VaultKey 与密钥包 keyCheck 不匹配，已拒绝该密钥');
    }
    return raw;
  }

  /** 供测试/模拟 Android 审批端使用：用接收方公钥封装 VaultKey，返回 JSON 字符串。 */
  async function sealQrVaultKey(peerPublicKey, vaultKeyRaw, qrToken, options = {}) {
    const vk = toUint8Array(vaultKeyRaw);
    if (vk.length !== 32) throw new ZkError('INVALID_VAULT_KEY', 'VaultKey 长度必须为 32 字节');
    const eph = await generateEcdhKeyPair();
    const wrapKey = await deriveQrWrapKey(eph.privateKey, peerPublicKey);
    const iv = options.iv ? toUint8Array(options.iv) : randomBytes(12);
    if (iv.length !== 12) throw new ZkError('INVALID_IV', 'IV 必须为 12 字节');
    const ct = await encryptAesGcm(wrapKey, iv, qrAad(qrToken), vk);
    return JSON.stringify({
      v: 1,
      epk: eph.publicKey,
      iv: bytesToBase64Url(iv),
      ciphertext: bytesToBase64Url(ct),
    });
  }

  /* ---------- 迁移清单摘要（协议：base64url(SHA-256(UTF8(ids.join("\\n"))))） ---------- */

  async function computeManifestDigest(ids) {
    if (!Array.isArray(ids)) throw new ZkError('INVALID_MANIFEST', 'ID 列表必须为数组');
    const sorted = ids.map((x) => String(x)).sort();
    const bytes = utf8Encode(sorted.join('\\n'));
    const digest = new Uint8Array(await getCrypto().subtle.digest('SHA-256', bytes));
    return bytesToBase64Url(digest);
  }

  /* ---------- v3 加密 JSON 备份（协议 §5：独立备份口令，PBKDF2→HKDF→AES-GCM） ---------- */

  async function deriveBackupKey(passphrase, salt) {
    const s = toUint8Array(salt);
    if (s.length !== 32) throw new ZkError('INVALID_BACKUP', '备份 KDF salt 长度无效');
    let pw = encoder.encode(normalizeUserKey(passphrase));
    let master = null;
    try {
      master = await pbkdf2Sha256(pw, s, ITERATIONS, 256);
      const raw = await hkdfSha256(master, s, utf8Encode(INFO_BACKUP_KEY), 32);
      try {
        return await importAesGcmKey(raw, ['encrypt', 'decrypt']);
      } finally {
        wipe(raw);
      }
    } finally {
      wipe(pw, master || new Uint8Array(0));
      pw = null;
      master = null;
    }
  }

  /**
   * 用独立备份口令加密 {records, tags}。options 仅测试向量用：salt(32B)、iv(12B)、createdAt、exportedAt。
   * 返回自包含信封；所有账号/标签内容只在 ciphertext 内，信封不含任何明文字段。
   */
  async function createEncryptedBackup(passphrase, payload, options = {}) {
    if (typeof passphrase !== 'string' || !passphrase) throw new ZkError('INVALID_BACKUP_PASSPHRASE', '请输入备份口令');
    if (!payload || typeof payload !== 'object' || !Array.isArray(payload.records) || !Array.isArray(payload.tags)) {
      throw new ZkError('INVALID_BACKUP', '备份内容必须包含 records 与 tags 数组');
    }
    const createdAt = typeof options.createdAt === 'number' ? options.createdAt : Date.now();
    const exportedAt = typeof options.exportedAt === 'number' ? options.exportedAt : createdAt;
    const salt = options.salt ? toUint8Array(options.salt) : randomBytes(32);
    const iv = options.iv ? toUint8Array(options.iv) : randomBytes(12);
    if (salt.length !== 32) throw new ZkError('INVALID_BACKUP', '备份 salt 必须为 32 字节');
    if (iv.length !== 12) throw new ZkError('INVALID_BACKUP', '备份 IV 必须为 12 字节');
    const key = await deriveBackupKey(passphrase, salt);
    const body = {
      format: BACKUP_PAYLOAD_FORMAT,
      version: BACKUP_VERSION,
      exportedAt,
      tags: payload.tags,
      records: payload.records,
    };
    const ct = await encryptAesGcm(key, iv, utf8Encode(BACKUP_AAD), utf8Encode(JSON.stringify(body)));
    return {
      format: BACKUP_FORMAT,
      version: BACKUP_VERSION,
      kdf: { name: KDF_NAME, iterations: ITERATIONS, salt: bytesToBase64Url(salt) },
      cipher: { alg: AES_GCM, iv: bytesToBase64Url(iv), ciphertext: bytesToBase64Url(ct) },
      createdAt,
    };
  }

  function validateBackupEnvelope(backup) {
    if (!backup || typeof backup !== 'object' || Array.isArray(backup)) throw new ZkError('INVALID_BACKUP', '缺少有效的备份文件对象');
    if (backup.format !== BACKUP_FORMAT || backup.version !== BACKUP_VERSION) {
      throw new ZkError('INVALID_BACKUP', '备份文件格式或版本不受支持（需要 v3 加密备份）');
    }
    const kdf = backup.kdf;
    const cipher = backup.cipher;
    if (!kdf || typeof kdf !== 'object' || kdf.name !== KDF_NAME || kdf.iterations !== ITERATIONS || typeof kdf.salt !== 'string') {
      throw new ZkError('INVALID_BACKUP', '备份 KDF 参数无效');
    }
    if (!cipher || typeof cipher !== 'object' || cipher.alg !== AES_GCM || typeof cipher.iv !== 'string' || typeof cipher.ciphertext !== 'string') {
      throw new ZkError('INVALID_BACKUP', '备份加密参数无效');
    }
    if (typeof backup.createdAt !== 'number' || !Number.isFinite(backup.createdAt)) {
      throw new ZkError('INVALID_BACKUP', '备份 createdAt 无效');
    }
    let salt;
    let iv;
    let ct;
    try {
      salt = base64UrlToBytes(kdf.salt);
      iv = base64UrlToBytes(cipher.iv);
      ct = base64UrlToBytes(cipher.ciphertext);
    } catch {
      throw new ZkError('INVALID_BACKUP', '备份编码无效');
    }
    if (salt.length !== 32 || iv.length !== 12 || ct.length < 16) throw new ZkError('INVALID_BACKUP', '备份字段长度无效');
    return { salt, iv, ct };
  }

  /** 用备份口令解密并校验信封；返回已校验格式的 payload（records/tags 仍需调用 normalizeBackupPayload 校验）。 */
  async function decryptEncryptedBackup(passphrase, backup) {
    if (typeof passphrase !== 'string' || !passphrase) throw new ZkError('INVALID_BACKUP_PASSPHRASE', '请输入备份口令');
    const { salt, iv, ct } = validateBackupEnvelope(backup);
    const key = await deriveBackupKey(passphrase, salt);
    let plain;
    try {
      plain = await decryptAesGcm(key, iv, utf8Encode(BACKUP_AAD), ct);
    } catch {
      throw new ZkError('BAD_BACKUP_PASSPHRASE', '备份口令不正确，或备份文件已损坏');
    }
    try {
      let parsed;
      try {
        parsed = JSON.parse(utf8Decode(plain));
      } catch {
        throw new ZkError('INVALID_BACKUP', '备份解密后的内容不是有效的 JSON');
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)
        || parsed.format !== BACKUP_PAYLOAD_FORMAT || parsed.version !== BACKUP_VERSION
        || typeof parsed.exportedAt !== 'number' || !Number.isFinite(parsed.exportedAt)
        || !Array.isArray(parsed.records) || !Array.isArray(parsed.tags)) {
        throw new ZkError('INVALID_BACKUP', '备份内容结构无效');
      }
      return parsed;
    } finally {
      // 校验失败也会走到这里：整个备份明文缓冲在返回/抛错前清零。
      wipe(plain);
    }
  }

  function getAccountEmailKey(account, email) {
    const e = typeof email === 'string' ? email.trim().toLowerCase() : '';
    const a = typeof account === 'string' ? account.trim().toLowerCase() : '';
    return e || a;
  }

  function normalizeAlgorithm(raw) {
    if (!raw) return 'SHA1';
    const upper = String(raw).trim().toUpperCase().replace('-', '');
    if (upper === 'SHA1' || upper === 'SHA256' || upper === 'SHA512') return upper;
    return null;
  }

  /** 2FA 种子/otpauth 链接解析（与 Worker parseTotpInput 校验规则一致）。 */
  function parseTotpInput(rawInput, explicitConfig = {}) {
    const input = typeof rawInput === 'string' ? rawInput.trim() : '';
    if (!input) return { error: '请输入 2FA 种子或 otpauth:// 链接' };
    if (input.length > LIMITS.totpInput) return { error: '2FA 种子或链接长度超出限制' };
    let secret = input;
    let algorithm = explicitConfig.algorithm ?? 'SHA1';
    let digits = explicitConfig.digits ?? 6;
    let period = explicitConfig.period ?? 30;
    if (/^otpauth:\\/\\//i.test(input)) {
      let u;
      try {
        u = new URL(input);
      } catch {
        return { error: 'otpauth:// 链接格式无效' };
      }
      if (u.hostname.toLowerCase() !== 'totp') return { error: '仅支持 otpauth://totp/ 类型的动态令牌' };
      const uriSecret = u.searchParams.get('secret');
      if (uriSecret === null || uriSecret.trim() === '') return { error: 'otpauth:// 链接中缺少 secret 参数' };
      secret = uriSecret.trim();
      const uriAlgo = u.searchParams.get('algorithm');
      if (uriAlgo) algorithm = uriAlgo;
      const uriDigits = u.searchParams.get('digits');
      if (uriDigits !== null && uriDigits !== '') digits = Number(uriDigits);
      const uriPeriod = u.searchParams.get('period');
      if (uriPeriod !== null && uriPeriod !== '') period = Number(uriPeriod);
    }
    const normalizedAlgo = normalizeAlgorithm(algorithm);
    if (!normalizedAlgo) return { error: 'TOTP 算法仅支持 SHA1、SHA256 或 SHA512' };
    const numericDigits = Number(digits);
    if (!Number.isInteger(numericDigits) || (numericDigits !== 6 && numericDigits !== 8)) {
      return { error: 'TOTP 验证码位数仅支持 6 位或 8 位' };
    }
    const numericPeriod = Number(period);
    if (!Number.isInteger(numericPeriod) || numericPeriod < TOTP_MIN_PERIOD || numericPeriod > TOTP_MAX_PERIOD) {
      return { error: 'TOTP 刷新周期须为 ' + TOTP_MIN_PERIOD + ' 至 ' + TOTP_MAX_PERIOD + ' 秒之间的整数' };
    }
    const cleaned = secret.replace(/[\\s-]/g, '').replace(/=+$/g, '').toUpperCase();
    if (cleaned.length < 8 || cleaned.length > LIMITS.totpSecret || !/^[A-Z2-7]+$/.test(cleaned)) {
      return { error: '2FA 种子格式不正确：须为至少 8 位合法 Base32 字符（A-Z、2-7）' };
    }
    return { secret: cleaned, algorithm: normalizedAlgo, digits: numericDigits, period: numericPeriod };
  }

  function isReservedCustomTagName(name) {
    const trimmed = String(name ?? '').trim();
    if (trimmed === '未分组' || trimmed === '全部账号') return true;
    return INTERNAL_TAG_SENTINELS.has(trimmed.toLowerCase());
  }

  /** 清洗并去重标签名，但**不**按目录容量截断；调用方必须自行决定保留/取舍并如实报告被丢弃的标签。 */
  function sanitizeTagNames(rawTags) {
    if (!Array.isArray(rawTags)) return [];
    const seen = new Set();
    const out = [];
    for (const item of rawTags) {
      if (typeof item !== 'string') continue;
      const trimmed = item.trim().slice(0, LIMITS.tag);
      if (!trimmed) continue;
      if (trimmed === '未分组' || trimmed === '全部账号') continue;
      if (INTERNAL_TAG_SENTINELS.has(trimmed.toLowerCase())) continue;
      const key = trimmed.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(trimmed);
    }
    return out;
  }

  function normalizeTags(rawTags) {
    return sanitizeTagNames(rawTags).slice(0, LIMITS.tagsPerAccount);
  }

  function rowBelongsToGroup(itemTags, targetTag) {
    const tags = Array.isArray(itemTags) ? itemTags : [];
    if (targetTag === '__UNTAGGED__') return tags.length === 0;
    return tags.some((t) => String(t).toLowerCase() === String(targetTag).toLowerCase());
  }

  /**
   * 账号输入归一化/校验（镜像 Worker validateAndNormalizeAccount 的现行规则）。
   * options.allowTextUnsafe=true 仅供加密 JSON 备份恢复（可保留含 ---- / 换行的历史字段）。
   * 返回 { data } 或 { error }。
   */
  function normalizeAccountInput(raw, existingData = null, options = {}) {
    const allowTextUnsafe = options?.allowTextUnsafe === true;
    const r = raw && typeof raw === 'object' ? raw : {};
    const ex = existingData && typeof existingData === 'object' ? existingData : null;
    const account = typeof r.account === 'string' ? r.account.trim() : '';
    const email = typeof r.email === 'string' ? r.email.trim() : '';
    if (account.length > LIMITS.account) return { error: '账号长度不能超过 ' + LIMITS.account + ' 个字符' };
    if (email.length > LIMITS.email) return { error: '邮箱长度不能超过 ' + LIMITS.email + ' 个字符' };
    const existingAccount = typeof ex?.account === 'string' ? ex.account.trim() : '';
    const existingEmail = typeof ex?.email === 'string' ? ex.email.trim() : '';
    if (!allowTextUnsafe && TEXT_UNSAFE_RE.test(account) && account !== existingAccount) {
      return { error: '账号不能包含 ---- 或换行符（会破坏批量文本导出格式）；请调整内容，或改用加密 JSON 备份保存' };
    }
    if (!allowTextUnsafe && TEXT_UNSAFE_RE.test(email) && email !== existingEmail) {
      return { error: '邮箱不能包含 ---- 或换行符（会破坏批量文本导出格式）；请调整内容，或改用加密 JSON 备份保存' };
    }
    if (email && !EMAIL_RE.test(email)) return { error: '邮箱格式不正确' };
    if (!account && !email) return { error: '账号和邮箱至少填写一项' };

    let password = typeof r.password === 'string' ? r.password : '';
    const passwordFromInput = password.length > 0;
    if (!password && ex) password = ex.password || '';
    if (!password) return { error: '请输入账号密码' };
    if (password.length > LIMITS.password) return { error: '密码长度不能超过 ' + LIMITS.password + ' 个字符' };
    if (!allowTextUnsafe && passwordFromInput && password !== (ex?.password || '') && TEXT_UNSAFE_RE.test(password)) {
      return { error: '密码不能包含 ---- 或换行符（会破坏批量文本导出格式）；请改用加密 JSON 备份保存此类密码' };
    }

    let totpSecret = '';
    let totpAlgorithm = ex?.totp_algorithm || 'SHA1';
    let totpDigits = ex?.totp_digits || 6;
    let totpPeriod = ex?.totp_period || 30;
    const rawTotpInput = typeof r.totp_secret === 'string' ? r.totp_secret.trim() : '';
    if (r.clear_totp === true) {
      totpSecret = '';
      totpAlgorithm = 'SHA1';
      totpDigits = 6;
      totpPeriod = 30;
    } else if (rawTotpInput) {
      const parsedTotp = parseTotpInput(rawTotpInput, {
        algorithm: r.totp_algorithm,
        digits: r.totp_digits,
        period: r.totp_period,
      });
      if (parsedTotp.error) return { error: parsedTotp.error };
      totpSecret = parsedTotp.secret;
      totpAlgorithm = parsedTotp.algorithm;
      totpDigits = parsedTotp.digits;
      totpPeriod = parsedTotp.period;
    } else if (ex?.totp_secret) {
      const rechecked = parseTotpInput(ex.totp_secret, {
        algorithm: r.totp_algorithm ?? totpAlgorithm,
        digits: r.totp_digits ?? totpDigits,
        period: r.totp_period ?? totpPeriod,
      });
      if (rechecked.error) return { error: rechecked.error };
      totpSecret = rechecked.secret;
      totpAlgorithm = rechecked.algorithm;
      totpDigits = rechecked.digits;
      totpPeriod = rechecked.period;
    } else {
      totpSecret = '';
      totpAlgorithm = 'SHA1';
      totpDigits = 6;
      totpPeriod = 30;
    }

    let tags;
    if (Array.isArray(r.tags)) {
      if (!allowTextUnsafe && r.tags.some((t) => typeof t === 'string' && isReservedCustomTagName(t))) {
        return { error: '标签名不能使用系统保留标签（__overview__、__all__、__untagged__、未分组、全部账号）' };
      }
      tags = normalizeTags(r.tags);
    } else {
      tags = normalizeTags(ex?.tags || []);
    }
    return {
      data: {
        account, email, password,
        totp_secret: totpSecret,
        totp_algorithm: totpAlgorithm,
        totp_digits: totpDigits,
        totp_period: totpPeriod,
        tags,
      },
    };
  }

  /** 固定字段顺序的存储明文 JSON（协议逻辑字段 + 时间戳）。 */
  function serializeStoredAccount(data) {
    const src = data && typeof data === 'object' ? data : {};
    return JSON.stringify({
      account: typeof src.account === 'string' ? src.account : '',
      email: typeof src.email === 'string' ? src.email : '',
      password: typeof src.password === 'string' ? src.password : '',
      totp_secret: typeof src.totp_secret === 'string' ? src.totp_secret : '',
      totp_algorithm: normalizeAlgorithm(src.totp_algorithm) || 'SHA1',
      totp_digits: Number(src.totp_digits) === 8 ? 8 : 6,
      totp_period: Number.isInteger(Number(src.totp_period)) && Number(src.totp_period) >= TOTP_MIN_PERIOD && Number(src.totp_period) <= TOTP_MAX_PERIOD
        ? Number(src.totp_period) : 30,
      tags: normalizeTags(src.tags || []),
      created_at: Number.isFinite(Number(src.created_at)) ? Number(src.created_at) : 0,
      updated_at: Number.isFinite(Number(src.updated_at)) ? Number(src.updated_at) : 0,
    });
  }

  function withAccountTimestamps(data, row, updatedAt) {
    const createdAt = typeof data?.created_at === 'number'
      ? data.created_at
      : (row && typeof row.created_at === 'number' && row.created_at > 0 ? row.created_at : updatedAt);
    return { ...data, created_at: createdAt, updated_at: updatedAt };
  }

  /** 读取 v3 账号明文：宽松补默认值，但类型/枚举明显非法时抛错（该记录按损坏处理）。 */
  function normalizeStoredAccount(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new ZkError('INVALID_RECORD', '账号明文不是对象');
    const obj = raw;
    const out = {};
    for (const field of ['account', 'email', 'password', 'totp_secret']) {
      if (obj[field] === undefined || obj[field] === null) out[field] = '';
      else if (typeof obj[field] === 'string') out[field] = obj[field];
      else throw new ZkError('INVALID_RECORD', '账号明文字段 ' + field + ' 类型无效');
    }
    const algorithm = normalizeAlgorithm(obj.totp_algorithm || 'SHA1');
    if (!algorithm) throw new ZkError('INVALID_RECORD', 'TOTP 算法无效');
    const digits = obj.totp_digits === undefined || obj.totp_digits === null ? 6 : Number(obj.totp_digits);
    if (digits !== 6 && digits !== 8) throw new ZkError('INVALID_RECORD', 'TOTP 位数无效');
    const period = obj.totp_period === undefined || obj.totp_period === null ? 30 : Number(obj.totp_period);
    if (!Number.isInteger(period) || period < TOTP_MIN_PERIOD || period > TOTP_MAX_PERIOD) throw new ZkError('INVALID_RECORD', 'TOTP 周期无效');
    if (out.totp_secret) {
      const parsed = parseTotpInput(out.totp_secret, { algorithm, digits, period });
      if (parsed.error) throw new ZkError('INVALID_RECORD', 'TOTP 种子无效');
      out.totp_secret = parsed.secret;
    }
    if (obj.tags !== undefined && obj.tags !== null && !Array.isArray(obj.tags)) throw new ZkError('INVALID_RECORD', '标签字段类型无效');
    if (Array.isArray(obj.tags) && obj.tags.some((t) => typeof t !== 'string')) throw new ZkError('INVALID_RECORD', '标签字段含非字符串');
    out.totp_algorithm = algorithm;
    out.totp_digits = digits;
    out.totp_period = period;
    out.tags = normalizeTags(obj.tags || []);
    const created = Number(obj.created_at);
    const updated = Number(obj.updated_at);
    out.created_at = Number.isFinite(created) && created > 0 ? created : 0;
    out.updated_at = Number.isFinite(updated) && updated > 0 ? updated : out.created_at;
    return {
      account: out.account, email: out.email, password: out.password, totp_secret: out.totp_secret,
      totp_algorithm: out.totp_algorithm, totp_digits: out.totp_digits, totp_period: out.totp_period,
      tags: out.tags, created_at: out.created_at, updated_at: out.updated_at,
    };
  }

  function mergeImportedAccount(existing, incoming) {
    const hasNewTotp = Boolean(incoming.totp_secret);
    const hasOldTotp = Boolean(existing && existing.totp_secret);
    const useNewTotp = hasNewTotp || !hasOldTotp;
    return {
      ...incoming,
      account: existing?.account && (!incoming.account || incoming.account === incoming.email)
        ? existing.account
        : incoming.account,
      email: incoming.email || (existing && existing.email) || '',
      totp_secret: useNewTotp ? incoming.totp_secret || '' : existing.totp_secret,
      totp_algorithm: useNewTotp ? incoming.totp_algorithm : existing.totp_algorithm || incoming.totp_algorithm,
      totp_digits: useNewTotp ? incoming.totp_digits : existing.totp_digits || incoming.totp_digits,
      totp_period: useNewTotp ? incoming.totp_period : existing.totp_period || incoming.totp_period,
    };
  }

  /**
   * 解析 \`----\` 批量文本（纯逻辑，不联网）。返回 { ok, total, items:[{key,data}], dedupedInBatch, errors } 或 { error }。
   * 合并规则与 Worker 现行 handleBatchTextImport 一致：后行覆盖前行、缺省字段保留旧值。
   */
  function parseTextImport(text, rawTagInput) {
    const rawTag = typeof rawTagInput === 'string' ? rawTagInput.trim() : '';
    if (!rawTag || rawTag.toLowerCase() === '__all__' || rawTag === '全部账号') {
      return { error: '文本导入仅支持在具体标签分组内进行，请先进入目标标签分组后再导入' };
    }
    const targetTag = rawTag === '__UNTAGGED__' ? '__UNTAGGED__' : rawTag;
    const targetTags = targetTag === '__UNTAGGED__' ? [] : normalizeTags([targetTag]);
    if (rawTag !== '__UNTAGGED__' && (rawTag.length > LIMITS.tag || isReservedCustomTagName(rawTag) || targetTags.length === 0)) {
      return { error: '目标标签名无效：不能使用系统保留标签，且长度不能超过 ' + LIMITS.tag + ' 个字符' };
    }
    if (typeof text !== 'string' || !text.trim()) {
      return { error: '请输入要导入的内容（每行格式：账号----密码----2fa 或 账号----密码）' };
    }
    const lines = text.split(/\\r?\\n/).map((l) => l.trim()).filter((l) => l.length > 0);
    if (lines.length === 0) return { error: '未检测到有效数据行' };
    if (lines.length > LIMITS.batchLines) return { error: '单次最多导入 ' + LIMITS.batchLines + ' 条记录' };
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
        rawAccount = parts[0].trim();
        rawEmail = EMAIL_RE.test(rawAccount) ? rawAccount : '';
        rawPassword = parts[1];
      } else if (parts.length === 3) {
        rawAccount = parts[0].trim();
        rawEmail = EMAIL_RE.test(rawAccount) ? rawAccount : '';
        rawPassword = parts[1];
        rawTotp = parts[2].trim();
      } else if (parts.length === 4) {
        rawAccount = parts[0].trim();
        rawEmail = parts[1].trim();
        rawPassword = parts[2];
        rawTotp = parts[3].trim();
      } else {
        errors.push('第 ' + lineNo + ' 行格式不正确，支持「账号----密码----2fa」、「账号----密码----」或「账号----密码」');
        continue;
      }
      const parsed = normalizeAccountInput({
        account: rawAccount, email: rawEmail, password: rawPassword, totp_secret: rawTotp, tags: targetTags,
      }, null);
      if (parsed.error) {
        errors.push('第 ' + lineNo + ' 行校验失败：' + parsed.error);
        continue;
      }
      const key = getAccountEmailKey(parsed.data.account, parsed.data.email);
      if (dedupedMap.has(key)) {
        dedupedInBatch++;
        // M-3：合批后把条目移到「最后出现」的位置，保证后续按现有记录合批时后行仍覆盖前行。
        const merged = mergeImportedAccount(dedupedMap.get(key), parsed.data);
        dedupedMap.delete(key);
        dedupedMap.set(key, merged);
      } else {
        dedupedMap.set(key, parsed.data);
      }
    }
    return {
      ok: true,
      total: lines.length,
      targetTag,
      targetTags,
      dedupedInBatch,
      errors,
      items: Array.from(dedupedMap.entries()).map(([key, data]) => ({ key, data })),
    };
  }

  /**
   * M-3：把 parseTextImport 的结果按「现有记录」解析为写入计划（纯逻辑，不联网）。
   * - 同一现有记录 ID 只生成一个 matched 计划：例如现有 account=Alice,email=alice@example.com 时，
   *   同批 \`Alice----p1\` 与 \`alice@example.com----p2\` 经由 account 别名/email key 命中同一源，必须合批去重，
   *   后行覆盖密码/显式字段，缺失的邮箱/TOTP 由前行与现有记录保留（mergeImportedAccount 语义）。
   * - fresh 只包含没有命中任何现有记录的条目；aliasDeduped 为被合并的重复命中行数。
   * 返回 { targetTag, matched:[{id,key,incoming,duplicateLines}], fresh:[{key,data}], aliasDeduped, dedupedInBatch, incomingTotal }。
   */
  function planTextImport(parsed, existingAccounts, fallbackTargetTag) {
    if (!parsed || parsed.error || !Array.isArray(parsed.items)) throw new ZkError('INVALID_IMPORT', '文本导入解析结果无效');
    const targetTag = parsed.targetTag || fallbackTargetTag;
    const list = Array.isArray(existingAccounts) ? existingAccounts : [];
    const existingList = [];
    for (const acc of list) {
      if (!acc || acc.broken || typeof acc.id !== 'string' || !acc.id) continue;
      const tags = normalizeTags(acc.tags || []);
      if (!rowBelongsToGroup(tags, targetTag)) continue;
      const key = getAccountEmailKey(acc.account, acc.email);
      if (!key) continue;
      existingList.push({ acc, key, updatedAt: Number(acc.updated_at) || 0 });
    }
    existingList.sort((a, b) => b.updatedAt - a.updatedAt);
    const groupMap = new Map();
    for (const e of existingList) {
      if (!groupMap.has(e.key)) groupMap.set(e.key, e);
      const alias = String(e.acc.account || '').trim().toLowerCase();
      if (alias && !groupMap.has(alias)) groupMap.set(alias, e);
    }
    const matchedMap = new Map();
    const fresh = [];
    let aliasDeduped = 0;
    for (const item of parsed.items) {
      if (!item || typeof item.key !== 'string' || !item.data) continue;
      const match = groupMap.get(item.key);
      if (!match) {
        fresh.push({ key: item.key, data: item.data });
        continue;
      }
      const prior = matchedMap.get(match.acc.id);
      if (prior) {
        prior.incoming = mergeImportedAccount(prior.incoming, item.data);
        prior.duplicateLines += 1;
        aliasDeduped += 1;
      } else {
        matchedMap.set(match.acc.id, { id: match.acc.id, key: item.key, incoming: item.data, duplicateLines: 0 });
      }
    }
    return {
      targetTag,
      matched: Array.from(matchedMap.values()),
      fresh,
      aliasDeduped,
      dedupedInBatch: (Number(parsed.dedupedInBatch) || 0) + aliasDeduped,
      incomingTotal: parsed.items.length,
    };
  }

  /**
   * 生成指定分组的 \`----\` 文本（纯逻辑，不联网）。accounts 为已解密账号数组（broken 标记的计入 brokenCount）。
   * 返回 { ok, tag, count, dedupedCount, brokenCount, unsafeCount, warning, text } 或 { error }。
   */
  function buildTextExport(accounts, rawTagInput) {
    const filterTag = typeof rawTagInput === 'string' ? rawTagInput.trim() : '';
    if (!filterTag) return { error: '文本格式导出仅支持在具体标签分组内进行；如需整体导出包含标签的全部数据，请使用「备份/恢复」导出加密 JSON' };
    if (filterTag.toLowerCase() === '__all__' || filterTag === '全部账号' || isReservedCustomTagName(filterTag)) {
      return { error: '文本格式导出仅支持在具体标签分组内进行；如需整体导出包含标签的全部数据，请使用「备份/恢复」导出加密 JSON' };
    }
    const list = Array.isArray(accounts) ? accounts : [];
    let brokenCount = 0;
    const decrypted = [];
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      if (item.broken) { brokenCount++; continue; }
      decrypted.push({ data: item, updatedAt: typeof item.updated_at === 'number' ? item.updated_at : 0 });
    }
    decrypted.sort((a, b) => b.updatedAt - a.updatedAt);
    const seenKeys = new Set();
    const lines = [];
    let dedupedCount = 0;
    let unsafeCount = 0;
    for (const entry of decrypted) {
      const d = entry.data;
      const itemTags = normalizeTags(d.tags || []);
      if (!rowBelongsToGroup(itemTags, filterTag)) continue;
      const acc = String(d.account || d.email || '');
      const pwd = String(d.password || '');
      const totp = String(d.totp_secret || '');
      if (TEXT_UNSAFE_RE.test(acc) || TEXT_UNSAFE_RE.test(pwd) || TEXT_UNSAFE_RE.test(totp)) {
        unsafeCount++;
        continue;
      }
      const dedupeKey = getAccountEmailKey(d.account, d.email);
      if (dedupeKey && seenKeys.has(dedupeKey)) { dedupedCount++; continue; }
      if (dedupeKey) seenKeys.add(dedupeKey);
      lines.push(totp ? acc + '----' + pwd + '----' + totp : acc + '----' + pwd);
    }
    return {
      ok: true,
      tag: filterTag,
      count: lines.length,
      dedupedCount,
      brokenCount,
      unsafeCount,
      warning: unsafeCount > 0 ? '有 ' + unsafeCount + ' 条记录包含 ---- 或换行符，无法安全写入文本格式，已跳过；请改用加密 JSON 备份导出' : '',
      text: lines.join('\\n'),
    };
  }

  /**
   * 校验并归一化解密后的 v3 备份 payload（严格类型，规则与 Worker 备份恢复一致，但允许文本不安全字符）。
   * 返回 { exportedAt, tags:[...], records:[{sourceId|null, data:{...完整逻辑字段, created_at, updated_at}}] }。
   */
  function normalizeBackupPayload(payload, nowMs = Date.now()) {
    if (!payload || typeof payload !== 'object' || !Array.isArray(payload.records) || !Array.isArray(payload.tags)) {
      throw new ZkError('INVALID_BACKUP', '备份内容缺少 records / tags 数组');
    }
    if (payload.tags.some((t) => typeof t !== 'string')) throw new ZkError('INVALID_BACKUP', '备份标签列表含非字符串项');
    const now = Number.isFinite(nowMs) ? nowMs : Date.now();
    // M-5 残留（备份恢复容量）：顶层 tags 过去在归一化时被静默截到 20 个，调用方看不到被丢掉的标签，也就无法告警。
    // 这里保留归一化前的完整清单与被容量截掉的标签作为告警证据；tags 字段保持旧语义（最多 20 个）。
    const tagsAll = sanitizeTagNames(payload.tags);
    const droppedTags = tagsAll.slice(LIMITS.tagsPerAccount);
    const recordDroppedTags = [];
    const records = payload.records.map((rec, idx) => {
      const label = '第 ' + (idx + 1) + ' 条记录';
      if (!rec || typeof rec !== 'object' || Array.isArray(rec)) throw new ZkError('INVALID_BACKUP', label + '格式无效');
      for (const field of ['account', 'email', 'password', 'totp_secret']) {
        const value = rec[field];
        if (value !== undefined && value !== null && typeof value !== 'string') {
          throw new ZkError('INVALID_BACKUP', label + '的 ' + field + ' 字段必须为字符串');
        }
      }
      if (rec.tags !== undefined && rec.tags !== null) {
        if (!Array.isArray(rec.tags)) throw new ZkError('INVALID_BACKUP', label + '的 tags 字段必须为字符串数组');
        if (rec.tags.some((t) => typeof t !== 'string')) throw new ZkError('INVALID_BACKUP', label + '的 tags 字段含非字符串项');
      }
      if (rec.totp_algorithm !== undefined && rec.totp_algorithm !== null && typeof rec.totp_algorithm !== 'string') {
        throw new ZkError('INVALID_BACKUP', label + '的 totp_algorithm 字段必须为字符串');
      }
      for (const field of ['totp_digits', 'totp_period']) {
        const value = rec[field];
        if (value !== undefined && value !== null && typeof value !== 'number') {
          throw new ZkError('INVALID_BACKUP', label + '的 ' + field + ' 字段必须为数字');
        }
      }
      // 单条记录最多存 20 个标签：超出部分不会写进记录，但同样保留为告警证据（不能静默丢失）。
      if (Array.isArray(rec.tags)) {
        for (const dropped of sanitizeTagNames(rec.tags).slice(LIMITS.tagsPerAccount)) {
          if (!recordDroppedTags.some((t) => t.toLowerCase() === dropped.toLowerCase())) recordDroppedTags.push(dropped);
        }
      }
      const parsed = normalizeAccountInput({
        account: rec.account ?? '',
        email: rec.email ?? '',
        password: rec.password ?? '',
        totp_secret: rec.totp_secret ?? '',
        totp_algorithm: rec.totp_algorithm,
        totp_digits: rec.totp_digits,
        totp_period: rec.totp_period,
        tags: rec.tags,
      }, null, { allowTextUnsafe: true });
      if (parsed.error) throw new ZkError('INVALID_BACKUP', label + '校验失败：' + parsed.error);
      const createdRaw = Number(rec.created_at);
      const updatedRaw = Number(rec.updated_at);
      const createdAt = Number.isFinite(createdRaw) && createdRaw > 0 ? Math.floor(createdRaw) : now;
      const updatedAt = Number.isFinite(updatedRaw) && updatedRaw > 0 ? Math.floor(updatedRaw) : createdAt;
      const sourceId = typeof rec.id === 'string' && RECORD_ID_RE.test(rec.id) ? rec.id : null;
      return { sourceId, data: { ...parsed.data, created_at: createdAt, updated_at: updatedAt } };
    });
    return { exportedAt: payload.exportedAt, tags: tagsAll.slice(0, LIMITS.tagsPerAccount), tagsAll, droppedTags, recordDroppedTags, records };
  }

  return Object.freeze({
    VERSION, ITERATIONS, KDF_NAME, AES_GCM, BACKUP_FORMAT, BACKUP_VERSION, BACKUP_PAYLOAD_FORMAT,
    LIMITS, TOTP_MIN_PERIOD, TOTP_MAX_PERIOD, ZkError,
    toUint8Array, randomBytes, randomUuid, wipe, concatBytes, utf8Encode, utf8Decode,
    bytesToBase64Url, base64UrlToBytes, constantTimeEqual, normalizeUserKey,
    pbkdf2Sha256, hkdfSha256, deriveMasterRaw, importVaultKey, validateKeyBundle, keyBundlesEqual,
    createKeyBundle, unlockKeyBundle, unwrapVaultKeyRaw,
    encryptAesGcm, decryptAesGcm, encryptRecord, decryptRecord, decryptRecordBytes,
    encryptTags, decryptTags, encryptTagsRaw, decryptTagsRaw,
    generateEcdhKeyPair, importEcdhPublicKey, deriveEcdhSharedSecret, deriveQrWrapKey,
    sealQrVaultKey, unsealQrVaultKey, computeManifestDigest, computeKeyCheck, verifyKeyCheck,
    createEncryptedBackup, decryptEncryptedBackup, validateBackupEnvelope, normalizeBackupPayload,
    getAccountEmailKey, normalizeAlgorithm, parseTotpInput, isReservedCustomTagName, normalizeTags,
    rowBelongsToGroup, normalizeAccountInput, serializeStoredAccount, withAccountTimestamps,
    normalizeStoredAccount, mergeImportedAccount, parseTextImport, planTextImport, buildTextExport,
  });
})();

// 浏览器：const AVZK 在全局词法环境可见；Node/CommonJS：供测试 require 使用。
if (typeof module !== 'undefined' && module.exports) module.exports = AVZK;

/* 账号保险箱 AccountVault 前端逻辑：全部走 DOM API，不拼 innerHTML */
const PAGE_SIZES = [15, 50, 100];
const DEFAULT_PAGE_SIZE = 15;
const SNAPSHOT_KEY = 'vault_snapshot_v1';
const SNAPSHOT_TTL_MS = 5 * 60 * 1000;
const LOGIN_METHOD_KEY = 'vault_login_method_v1';
const TOTP_WINDOWS = 4;
const PREF_KEY = 'vault_ui_prefs_v4';
const PRESET_PLATFORMS = ['Google', 'GitHub', 'X', 'Discord', 'TikTok', 'PayPal', 'OpenAI', 'Apple', 'Microsoft', 'Telegram'];
const MASK = '••••••••••';
const RING_R = 10;
const RING_C = 2 * Math.PI * RING_R;
const MODAL_IDS = ['accountModal', 'deleteModal', 'pwdModal', 'settingsModal', 'pairPhoneModal', 'backupModal', 'tagManageModal', 'textIoModal', 'zkMigrateModal'];
const TOTP_MIN_PERIOD = 15;
const TOTP_MAX_PERIOD = 300;
const MAX_TEXT_IMPORT_FILE_BYTES = 2 * 1024 * 1024;
const MAX_BACKUP_FILE_BYTES = 2 * 1024 * 1024;
const OBJECT_URL_REVOKE_DELAY_MS = 1000;

const state = {
  authenticated: ${authLiteral},
  csrfToken: '',
  accounts: [],
  tags: [],
  totpMap: {},
  totpSeq: 0,              // 每次 resetTotpRequests（锁定/回源刷新）递增；旧计算/旧接口迟到回包不得写回 totpMap
  secretCache: new Map(),
  revealed: new Set(),
  expanded: new Set(),
  allRevealed: false,
  sessionEpoch: 0,            // 独立于 zk.epoch：任何锁定/退出/清空都会递增；旧版 reveal / 配对码等迟到回包必须复核
  seedPreviewSeq: 0,          // TOTP 种子预览异步计算的请求序号（旧结果不得覆盖新输入）
  textImportReadSeq: 0,       // TXT 读取代际：重新选文件/关闭弹窗/切换导出/锁定同步递增，迟到 File.text 结果不得回填
  scope: '__OVERVIEW__',
  query: '',
  page: 1,
  totalPages: 1,
  decryptFailedCount: 0,
  legacyV1Count: 0,
  modalTags: new Set(),
  serverOffsetMs: 0,
  deletingId: null,
  pwdModalSubmit: null,
  clearTotp: false,
  totpTimer: null,
  serviceDown: false,
  lastActivityAt: Date.now(),
  idleTimer: null,
  hiddenTimer: null,
  clipboardTimer: null,
  lastCopiedValue: null,
  clipboardClearSeq: 0,       // 新复制或显式遗忘时递增，使旧定时器和已移交清理失效；锁定不清
  clipboardLockEpoch: 0,      // 每次清空页面状态时递增，用于识别跨越锁屏的在途复制
  clipboardAttemptSeq: 0,     // 每次复制尝试的唯一编号
  clipboardLastWriteSeq: 0,   // 最近一次成功写入剪贴板的复制尝试编号
  pairPhoneTimer: null,
  pairPhoneExpiresAt: 0,
  pairPhoneSeq: 0,            // 绑定手机二维码请求序号；关闭/锁定/重新生成即失效在途响应
  loginMethod: '',
  qrLogin: {
    active: false,
    qrToken: '',
    pollSecret: '',
    expiresAt: 0,
    pollTimer: null,
    countdownTimer: null,
    polling: false,
    seq: 0,
    zkPrivateKey: null,     // v3 扫码登录：仅本页内存的临时 ECDH 私钥，消费/过期/失败即丢弃
    zkPublicKey: '',
    zkUnsealKey: null,
  },
  zk: {
    enabled: false,         // 服务器 zk_enabled
    state: 'legacy',        // legacy | migrating | active
    bundle: null,           // 服务器下发的公开密钥包（不含 VaultKey 明文）
    statusLoaded: false,
    loginZkEnabled: false,  // 登录页生成二维码前由 /api/session 得知的 zk_enabled
    vaultKey: null,         // CryptoKey：只存在于 JS 内存，锁定/退出/切后台即丢弃
    unlocked: false,
    epoch: 0,               // 每次 wipeSensitiveState 自增，异步派生/解密返回后必须复核
    cursor: 0,
    tagsVersion: 0,         // zk_tags 的 CAS 版本（GET /api/zk/records 返回；PUT /api/zk/tags 必须携带）
    tagsBroken: false,      // 标签密文无法解密：备份等操作不得静默按完整成功处理
    migrateTokenSeq: 0,
    migrating: null,        // 进行中的迁移会话（含临时 VaultKey），不得写入任何存储
    pendingCreates: [],     // 结果待确认的创建尝试（仅内存：固定 id + 密文，不含明文）；回源核对到同 id+密文后清除
  },
  prefs: {
    theme: 'system',
    viewMode: 'list',
    sort: 'updated',
    pageSize: DEFAULT_PAGE_SIZE,
    idleMinutes: 5,
    hiddenLock: '60',
    clipboardSeconds: 30,
  },
};

try {
  state.loginMethod = sessionStorage.getItem(LOGIN_METHOD_KEY) || '';
} catch {
  state.loginMethod = '';
}

const $ = (id) => document.getElementById(id);

function setLoginMethod(method) {
  state.loginMethod = method;
  try {
    if (method) sessionStorage.setItem(LOGIN_METHOD_KEY, method);
    else sessionStorage.removeItem(LOGIN_METHOD_KEY);
  } catch {
    // sessionStorage 不可用时仅保留在内存
  }
}

/* ---------- 图标 ---------- */
const ICONS = {
  eye: ['M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7z', 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z'],
  eyeOff: ['M3 3l18 18', 'M10.6 10.6a2 2 0 0 0 2.8 2.8', 'M9.5 5.3A9.9 9.9 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-3.3 4.2', 'M6.4 6.5A17.4 17.4 0 0 0 2 12s3.6 7 10 7a9.7 9.7 0 0 0 4.2-.9'],
  copy: ['M9 9h10v10H9z', 'M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1'],
  check: ['M4 12.5l5 5L20 6.5'],
  edit: ['M4 20h4L19 9l-4-4L4 16v4z', 'M13.5 6.5l4 4'],
  trash: ['M4 7h16', 'M9 7V5h6v2', 'M6 7l1 12h10l1-12'],
  chevron: ['M6 9l6 6 6-6'],
  x: ['M6 6l12 12', 'M18 6L6 18'],
  plus: ['M12 5v14', 'M5 12h14'],
  folder: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  inbox: ['M3 13h5l2 3h4l2-3h5', 'M5 5h14l2 8v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5z'],
  overview: ['M4 4h7v7H4z', 'M13 4h7v4h-7z', 'M13 10h7v10h-7z', 'M4 13h7v7H4z'],
};

function icon(name, size = 16) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of ICONS[name] || []) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
  }
  return svg;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function iconButton(name, title, action, dataset) {
  const b = el('button', 'icon-btn');
  b.type = 'button';
  b.title = title;
  b.setAttribute('aria-label', title);
  b.dataset.icon = name;
  if (action) b.dataset.action = action;
  Object.assign(b.dataset, dataset || {});
  b.appendChild(icon(name, 16));
  return b;
}

/* ---------- 自绘下拉：原生 select 换成按钮 + 浮层，样式跟着界面走 ---------- */
const csState = { ctrl: null, index: -1 };
let csMenu = null;

function ensureCsMenu() {
  if (csMenu) return csMenu;
  csMenu = el('div', 'cselect-menu hidden');
  csMenu.id = 'cselectMenu';
  csMenu.setAttribute('role', 'listbox');
  csMenu.addEventListener('mousedown', (e) => e.preventDefault());
  document.body.appendChild(csMenu);
  return csMenu;
}

function syncCsLabel(ctrl) {
  const opt = ctrl.sel.options[ctrl.sel.selectedIndex];
  ctrl.label.textContent = opt ? opt.textContent : '';
}

function positionCsMenu(ctrl) {
  const r = ctrl.btn.getBoundingClientRect();
  const menu = ensureCsMenu();
  const mh = menu.offsetHeight;
  const spaceBelow = window.innerHeight - r.bottom - 8;
  const openUp = spaceBelow < mh && r.top - 8 > spaceBelow;
  const left = Math.max(8, Math.min(r.left, window.innerWidth - menu.offsetWidth - 8));
  menu.style.left = Math.round(left) + 'px';
  menu.style.top = Math.round(openUp ? Math.max(8, r.top - mh - 4) : r.bottom + 4) + 'px';
}

function setCsIndex(ctrl, index) {
  csState.index = index;
  if (!csMenu) return;
  const opts = csMenu.children;
  for (let i = 0; i < opts.length; i++) opts[i].classList.toggle('is-active', i === index);
  if (opts[index]) {
    opts[index].scrollIntoView({ block: 'nearest' });
    ctrl.btn.setAttribute('aria-activedescendant', opts[index].id);
  }
}

function closeCsMenu(refocus) {
  const ctrl = csState.ctrl;
  if (!ctrl) return;
  csState.ctrl = null;
  ctrl.btn.setAttribute('aria-expanded', 'false');
  ctrl.btn.removeAttribute('aria-activedescendant');
  if (csMenu) csMenu.classList.add('hidden');
  if (refocus) ctrl.btn.focus();
}

function chooseCsOption(ctrl, index) {
  const changed = ctrl.sel.selectedIndex !== index;
  ctrl.sel.selectedIndex = index;
  syncCsLabel(ctrl);
  closeCsMenu(true);
  if (changed) ctrl.sel.dispatchEvent(new Event('change', { bubbles: true }));
}

function openCsMenu(ctrl) {
  if (csState.ctrl === ctrl) return closeCsMenu(true);
  closeCsMenu();
  const menu = ensureCsMenu();
  menu.replaceChildren();
  for (let i = 0; i < ctrl.sel.options.length; i++) {
    const opt = ctrl.sel.options[i];
    const item = el('button', 'cselect-opt');
    item.type = 'button';
    item.setAttribute('role', 'option');
    item.setAttribute('aria-selected', String(i === ctrl.sel.selectedIndex));
    item.id = ctrl.sel.id + '-opt-' + i;
    item.dataset.index = String(i);
    item.appendChild(el('span', 'cselect-opt-label', opt.textContent));
    if (i === ctrl.sel.selectedIndex) item.appendChild(icon('check', 14));
    item.addEventListener('click', () => chooseCsOption(ctrl, i));
    item.addEventListener('mousemove', () => setCsIndex(ctrl, i));
    menu.appendChild(item);
  }
  csState.ctrl = ctrl;
  ctrl.btn.setAttribute('aria-expanded', 'true');
  menu.style.minWidth = Math.max(96, Math.round(ctrl.btn.getBoundingClientRect().width)) + 'px';
  menu.classList.remove('hidden');
  positionCsMenu(ctrl);
  setCsIndex(ctrl, Math.max(0, ctrl.sel.selectedIndex));
}

function enhanceSelect(sel) {
  if (sel.dataset.cs === '1') return;
  sel.dataset.cs = '1';
  const wrap = el('div', 'cselect');
  sel.parentNode.insertBefore(wrap, sel);
  wrap.appendChild(sel);

  const btn = el('button', 'cselect-btn');
  btn.type = 'button';
  btn.setAttribute('aria-haspopup', 'listbox');
  btn.setAttribute('aria-expanded', 'false');
  const label = el('span', 'cselect-label');
  btn.append(label, icon('chevron', 14));
  wrap.appendChild(btn);

  const ctrl = { sel, btn, label };
  const lab = sel.id ? document.querySelector('label[for="' + sel.id + '"]') : null;
  if (lab) {
    if (!lab.id) lab.id = sel.id + '-label';
    btn.setAttribute('aria-labelledby', lab.id);
    lab.addEventListener('click', (e) => {
      e.preventDefault();
      btn.focus();
    });
  } else if (sel.getAttribute('aria-label')) {
    btn.setAttribute('aria-label', sel.getAttribute('aria-label'));
  }

  // 代码里直接改 sel.value 时，同步按钮上的文字
  const valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
  Object.defineProperty(sel, 'value', {
    configurable: true,
    get() { return valueDesc.get.call(sel); },
    set(v) { valueDesc.set.call(sel, v); syncCsLabel(ctrl); },
  });

  sel.tabIndex = -1;
  sel.setAttribute('aria-hidden', 'true');
  syncCsLabel(ctrl);
  btn.addEventListener('click', (e) => { e.stopPropagation(); openCsMenu(ctrl); });
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      openCsMenu(ctrl);
    }
  });
}

document.addEventListener('mousedown', (e) => {
  if (!csState.ctrl) return;
  const t = e.target;
  if (t && t.closest && (t.closest('.cselect-btn') || t.closest('.cselect-menu'))) return;
  closeCsMenu();
});

document.addEventListener('keydown', (e) => {
  const ctrl = csState.ctrl;
  if (!ctrl) return;
  const n = ctrl.sel.options.length;
  if (e.key === 'Escape') {
    e.preventDefault();
    e.stopPropagation();
    closeCsMenu(true);
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    setCsIndex(ctrl, (csState.index + 1) % n);
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    setCsIndex(ctrl, (csState.index - 1 + n) % n);
  } else if (e.key === 'Home') {
    e.preventDefault();
    setCsIndex(ctrl, 0);
  } else if (e.key === 'End') {
    e.preventDefault();
    setCsIndex(ctrl, n - 1);
  } else if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    chooseCsOption(ctrl, csState.index);
  } else if (e.key === 'Tab') {
    closeCsMenu();
  }
}, true);

window.addEventListener('resize', () => closeCsMenu());

/* ---------- 文本溢出：悬停时来回滚动显示全文，而不是打省略号 ---------- */
function stopTextScroll(node) {
  node.dataset.scrolling = '0';
  if (node._raf) cancelAnimationFrame(node._raf);
  node._raf = null;
  node.scrollLeft = 0;
}

function startTextScroll(node) {
  if (node.dataset.scrolling === '1') return;
  if (node.scrollWidth <= node.clientWidth + 1) return;
  node.dataset.scrolling = '1';
  const max = node.scrollWidth - node.clientWidth;
  const speed = 36;
  let pos = 0;
  let dir = 1;
  let wait = 420;
  let last = performance.now();
  const tick = (now) => {
    if (node.dataset.scrolling !== '1') return;
    const dt = Math.min(64, now - last);
    last = now;
    if (wait > 0) {
      wait -= dt;
    } else {
      pos += (speed * dt) / 1000 * dir;
      if (pos >= max) { pos = max; dir = -1; wait = 800; }
      else if (pos <= 0) { pos = 0; dir = 1; wait = 600; }
      node.scrollLeft = pos;
    }
    node._raf = requestAnimationFrame(tick);
  };
  node._raf = requestAnimationFrame(tick);
}

document.addEventListener('mouseover', (e) => {
  const t = e.target;
  const node = t && t.closest ? t.closest('.tx') : null;
  if (node) startTextScroll(node);
});
document.addEventListener('mouseout', (e) => {
  const t = e.target;
  const node = t && t.closest ? t.closest('.tx') : null;
  if (node && !node.contains(e.relatedTarget)) stopTextScroll(node);
});

/* ---------- 偏好 ---------- */
function loadPrefs() {
  try {
    const raw = localStorage.getItem(PREF_KEY);
    if (raw) {
      const p = JSON.parse(raw);
      if (['system', 'light', 'dark'].includes(p.theme)) state.prefs.theme = p.theme;
      if (['list', 'cards'].includes(p.viewMode)) state.prefs.viewMode = p.viewMode;
      if (['updated', 'name', 'created'].includes(p.sort)) state.prefs.sort = p.sort;
      if (PAGE_SIZES.includes(Number(p.pageSize))) state.prefs.pageSize = Number(p.pageSize);
      if ([0, 1, 5, 15, 30].includes(Number(p.idleMinutes))) state.prefs.idleMinutes = Number(p.idleMinutes);
      if (['immediate', '60', 'off'].includes(p.hiddenLock)) state.prefs.hiddenLock = p.hiddenLock;
      if ([0, 15, 30, 60].includes(Number(p.clipboardSeconds))) state.prefs.clipboardSeconds = Number(p.clipboardSeconds);
    }
  } catch {
    /* 读不到就用默认值 */
  }
  applyTheme();
}

function savePrefs() {
  try {
    localStorage.setItem(PREF_KEY, JSON.stringify(state.prefs));
  } catch {
    /* 隐私模式下可能写不进去，忽略 */
  }
}

const THEME_LABEL = { system: '外观：跟随系统', light: '外观：浅色', dark: '外观：深色' };
const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

function resolvedTheme() {
  if (state.prefs.theme !== 'system') return state.prefs.theme;
  return darkQuery && darkQuery.matches ? 'dark' : 'light';
}

function applyTheme() {
  document.documentElement.setAttribute('data-theme', resolvedTheme());
  const btn = $('themeToggleBtn');
  if (btn) btn.textContent = THEME_LABEL[state.prefs.theme] || THEME_LABEL.system;
}

if (darkQuery && typeof darkQuery.addEventListener === 'function') {
  darkQuery.addEventListener('change', () => {
    if (state.prefs.theme === 'system') applyTheme();
  });
}

/* ---------- Toast ---------- */
let lastToast = { text: '', at: 0 };

function toast(message, type = '') {
  const text = String(message || '');
  const now = Date.now();
  if (text === lastToast.text && now - lastToast.at < 1200) return;
  lastToast = { text, at: now };
  const node = el('div', 'toast' + (type ? ' ' + type : ''), text);
  node.setAttribute('role', type === 'error' ? 'alert' : 'status');
  $('toastContainer').appendChild(node);
  setTimeout(() => node.remove(), type === 'error' ? 4200 : 2400);
}

/* ---------- 剪贴板 ---------- */
function flashCopied(btn) {
  if (!btn) return;
  btn.replaceChildren(icon('check', 15));
  btn.classList.add('is-done');
  setTimeout(() => {
    if (!btn.isConnected) return;
    btn.classList.remove('is-done');
    btn.replaceChildren(icon(btn.dataset.icon || 'copy', 15));
  }, 1300);
}

// 成功复制按偏好定时尝试清除；sensitive 标记密码、种子、验证码和导出明文。锁定/退出会立即尝试清除所有 pending 复制；跨越锁屏才完成的写入不登记，改为尝试直接清掉。
async function copyText(text, label, sensitive = false, btn = null) {
  const copyEpoch = state.clipboardLockEpoch;
  const copyAttempt = ++state.clipboardAttemptSeq;
  let ok = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok && copyEpoch === state.clipboardLockEpoch) {
    try {
      const ta = el('textarea', 'offscreen');
      ta.value = text;
      ta.setAttribute('readonly', 'true');
      document.body.appendChild(ta);
      ta.select();
      ok = document.execCommand('copy');
      ta.remove();
    } catch {
      ok = false;
    }
  }
  if (!ok) {
    if (copyEpoch === state.clipboardLockEpoch) toast('复制失败，浏览器可能没给剪贴板权限', 'error');
    return;
  }
  state.clipboardLastWriteSeq = copyAttempt;
  if (copyEpoch !== state.clipboardLockEpoch) {
    // 这次写入在锁屏之后才落进剪贴板：不再登记定时器，只尝试清除它自己的值。
    // 晚到的写入已经覆盖了剪贴板，其他 pending 登记（例如重新登录后的新复制）也不再成立。
    forgetClipboardClear();
    await clearCopiedClipboard(text, null, copyAttempt).catch(() => {});
    return;
  }
  flashCopied(btn);
  const sec = state.prefs.clipboardSeconds;
  if (sec > 0) {
    toast((label || '内容') + '已复制，将在 ' + sec + ' 秒后尝试清除剪贴板（尽力而为）');
    scheduleClipboardClear(text, sec, sensitive, copyAttempt);
  } else {
    forgetClipboardClear();
    toast((label || '内容') + '已复制');
  }
}

// 显式遗忘当前 pending，并使旧定时器和已经移交的清理失效；清空页面状态时不能调用它。
function forgetClipboardClear() {
  if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
  state.clipboardTimer = null;
  state.lastCopiedValue = null;
  state.clipboardClearSeq += 1;
}

function isClipboardOwner(seq, writeSeq) {
  return (seq === null || state.clipboardClearSeq === seq)
    && (writeSeq === null || state.clipboardLastWriteSeq === writeSeq);
}

// 尽力清空剪贴板：能读取时仅在仍是本次写入值时写空；读取被拒时沿用定时清除的降级策略，继续尝试写空。
// 每次异步返回后先核对归属，已被新复制或显式遗忘取代就放弃。
async function clearCopiedClipboard(expected, seq = state.clipboardClearSeq, writeSeq = state.clipboardLastWriteSeq) {
  if (navigator.clipboard && navigator.clipboard.readText) {
    try {
      const current = await navigator.clipboard.readText();
      if (!isClipboardOwner(seq, writeSeq)) return 'stale';
      if (current !== expected) return current ? 'changed' : 'cleared';
    } catch {
      // 页面不可见、无焦点或未授权读取时无法核对；仍继续尽力尝试写入空内容。
    }
  }
  if (!isClipboardOwner(seq, writeSeq)) return 'stale';
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText('');
    } else {
      const ta = el('textarea', 'offscreen');
      ta.value = '';
      ta.setAttribute('readonly', 'true');
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    return 'cleared';
  } catch {
    return 'failed';
  }
}

function scheduleClipboardClear(expected, seconds, sensitive = false, writeSeq = state.clipboardLastWriteSeq) {
  forgetClipboardClear();
  const seq = state.clipboardClearSeq;
  state.lastCopiedValue = expected;
  let timerId = null;
  timerId = setTimeout(async () => {
    if (state.clipboardTimer !== timerId) return;
    if (!isClipboardOwner(seq, writeSeq)) {
      state.clipboardTimer = null;
      state.lastCopiedValue = null;
      return;
    }
    state.clipboardTimer = null;
    const target = state.lastCopiedValue;
    state.lastCopiedValue = null;
    if (!target || state.prefs.clipboardSeconds <= 0) return;
    const result = await clearCopiedClipboard(target, seq, writeSeq);
    if (result === 'stale') return;
    if (result === 'changed') {
      toast('剪切板内容已变化，未覆盖新内容');
      return;
    }
    if (result === 'cleared' || result === 'failed') toast('已对剪切板内复制的账号数据执行清除');
  }, seconds * 1000);
  state.clipboardTimer = timerId;
}

/* ---------- 锁定与清理 ---------- */
function closeAllModals() {
  for (const id of MODAL_IDS) $(id).classList.add('hidden');
  state.deletingId = null;
  state.pwdModalSubmit = null;
}

// 明文展示缓存整体归还：锁定/退出/新登录都必须调用；参考 W2 的 sessionEpoch 守卫独立于 v3 的 zk.epoch。
function clearRevealedSecrets() {
  state.secretCache.clear();
  state.revealed.clear();
  state.allRevealed = false;
  const btn = $('toggleAllSecretsBtn');
  if (btn) { btn.textContent = '全部显示明文'; btn.disabled = false; }
}

function wipeSensitiveState() {
  const pendingClipboard = state.lastCopiedValue;
  const pendingClearSeq = state.clipboardClearSeq;
  const pendingWriteSeq = state.clipboardLastWriteSeq;
  // 取消当前 pending 的定时器但不递增 clipboardClearSeq：已经移交的清理仍应完成。
  if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
  state.clipboardTimer = null;
  state.lastCopiedValue = null;
  state.clipboardLockEpoch += 1;
  state.sessionEpoch += 1;
  state.seedPreviewSeq += 1;
  state.textImportReadSeq += 1;
  // v3：先丢弃内存 VaultKey 与迁移中的临时 VaultKey，再清理明文缓存/DOM；epoch 使在途异步结果失效。
  state.zk.epoch += 1;
  state.zk.vaultKey = null;
  state.zk.unlocked = false;
  state.zk.migrating = null;
  state.zk.cursor = 0;
  state.zk.tagsVersion = 0;
  state.zk.tagsBroken = false;
  state.zk.pendingCreates = [];
  stopQrLoginFlow(true);
  stopPairPhoneTimer();
  state.pairPhoneExpiresAt = 0;
  $('pairPhoneQr').removeAttribute('src');
  state.accounts = [];
  state.tags = [];
  state.totpMap = {};
  clearRevealedSecrets();
  state.expanded.clear();
  state.scope = '__OVERVIEW__';
  state.query = '';
  state.page = 1;
  state.totalPages = 1;
  state.decryptFailedCount = 0;
  state.legacyV1Count = 0;
  state.clearTotp = false;
  state.modalTags = new Set();
  $('searchInput').value = '';
  $('searchBox').classList.remove('has-value');
  $('accountsContainer').replaceChildren();
  $('sideNav').replaceChildren();
  $('toggleAllSecretsBtn').textContent = '全部显示明文';
  closeAllModals();
  for (const id of ['fieldAccount', 'fieldEmail', 'fieldPassword', 'fieldTotpSecret', 'fieldCustomTags', 'backupAdminPassword', 'textExportPwd', 'batchImportText', 'batchImportFile', 'backupFileInput', 'pwdModalInput', 'adminPassword', 'zkUnlockInput', 'zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2', 'newTagNameInput']) {
    const node = $(id);
    if (!node) continue;
    try { node.value = ''; } catch { /* 忽略只读输入 */ }
  }
  // 清所有可能残留账号明文/种子/删除目标/文件名的关键 DOM；文件输入置空同时清空 .files。
  $('deleteConfirmText').textContent = '';
  $('seedPreviewCode').textContent = '';
  for (const id of ['modalError', 'tagManageError', 'pwdModalError', 'backupError', 'textIoError', 'pairPhoneError', 'zkUnlockError', 'zkMigrateError', 'pairPhoneLoading', 'pairPhoneContent', 'seedPreview']) {
    const node = $(id);
    if (!node) continue;
    if (node.classList.contains('notice')) node.textContent = '';
    node.classList.add('hidden');
  }
  $('seedPreviewLabel').textContent = '验证码预览';
  for (const id of ['modalTagPicker', 'tagManageList', 'presetTagChips', 'sessionsList', 'toastContainer']) {
    const node = $(id);
    if (node) node.replaceChildren();
  }
  resetZkMigrationDom();
  stopTotpLoop();
  resetTotpRequests();
  clearSnapshot();
  if (pendingClipboard) {
    clearCopiedClipboard(pendingClipboard, pendingClearSeq, pendingWriteSeq).catch(() => {});
  }
}

/**
 * 锁定并清除页面明文。options.logoutMode：
 * - 'best-effort'（默认）：先完成本地锁定，再尽力通知服务端撤销；
 * - 'await'：主动退出时等待服务端确认撤销，失败则保留当前登录状态供重试；
 * - 'skip'：会话已失效或服务端已撤销，不再重复请求。
 * 返回是否已完成本地锁定。
 */
async function lockVault(message, options = {}) {
  const mode = options.logoutMode || 'best-effort';
  const hadCsrf = state.csrfToken;
  const requestLogout = () => fetch('/api/logout', {
    method: 'POST',
    headers: { 'X-CSRF-Token': hadCsrf },
  });
  if (mode === 'await') {
    if (!hadCsrf) {
      toast('退出失败：本页登录校验信息已丢失，请刷新页面后重试', 'error');
      return false;
    }
    try {
      const res = await requestLogout();
      if (!res.ok && res.status !== 401) {
        const hint = res.status === 403 ? '安全校验未通过，请刷新页面后重试' : '请稍后重试';
        toast('退出失败：服务端未确认撤销登录状态（HTTP ' + res.status + '），' + hint, 'error');
        return false;
      }
    } catch {
      toast('退出失败：无法连接服务器，登录状态尚未确认撤销，请重试', 'error');
      return false;
    }
  }
  const wasQrLogin = state.loginMethod === 'qr';
  const sessionExpired = typeof message === 'string' && message.includes('登录状态已失效');
  state.authenticated = false;
  state.csrfToken = '';
  wipeSensitiveState();
  $('vaultView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  stopAutoLockWatchers();
  if (hadCsrf && mode === 'best-effort') requestLogout().catch(() => {});
  if (message) toast(message);
  showLogin(sessionExpired && wasQrLogin);
  if (!(sessionExpired && wasQrLogin)) $('adminPassword').focus();
  return true;
}

function touchActivity() {
  state.lastActivityAt = Date.now();
}

function startAutoLockWatchers() {
  stopAutoLockWatchers();
  state.lastActivityAt = Date.now();
  state.idleTimer = setInterval(() => {
    if (!state.authenticated) return;
    const mins = state.prefs.idleMinutes;
    if (mins > 0 && Date.now() - state.lastActivityAt >= mins * 60 * 1000) {
      lockVault('太久没操作，已自动锁定');
    }
  }, 5000);
}

function stopAutoLockWatchers() {
  if (state.idleTimer) { clearInterval(state.idleTimer); state.idleTimer = null; }
  if (state.hiddenTimer) { clearTimeout(state.hiddenTimer); state.hiddenTimer = null; }
}

for (const evt of ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll']) {
  window.addEventListener(evt, touchActivity, { passive: true });
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden' && state.qrLogin.active && state.qrLogin.zkPrivateKey) {
    // 未登录的登录页同样不留临时 ECDH 私钥在后台：作废当前二维码，回到前台需点击刷新重新生成。
    stopQrLoginFlow(false);
    $('loginQrFrame').classList.add('is-expired');
    $('loginQrStatus').textContent = '已切到后台，登录二维码的临时密钥已清除，请点击「刷新二维码」重新生成';
    $('loginQrCountdown').textContent = '';
    $('loginQrRefreshBtn').disabled = false;
  }
  if (!state.authenticated || state.serviceDown) return;
  if (document.visibilityState === 'hidden') {
    stopTotpLoop();
    // 零知识模式：切到后台/锁屏立即丢弃 VaultKey 与全部明文缓存，不受「离开 60 秒后锁定 / 不处理」偏好影响。
    if (zkHasSensitiveMaterial()) {
      lockVault('已离开页面，零知识保险箱已锁定并清除内存密钥');
      return;
    }
    if (state.prefs.hiddenLock === 'immediate') {
      lockVault('已离开页面，保险箱已锁定');
    } else if (state.prefs.hiddenLock === '60') {
      if (state.hiddenTimer) clearTimeout(state.hiddenTimer);
      state.hiddenTimer = setTimeout(() => {
        if (document.visibilityState === 'hidden' && state.authenticated) {
          lockVault('离开超过 1 分钟，已自动锁定');
        }
      }, 60 * 1000);
    }
  } else {
    if (state.hiddenTimer) { clearTimeout(state.hiddenTimer); state.hiddenTimer = null; }
    touchActivity();
    startTotpLoop();
  }
});

// 零知识模式：页面被卸载/进入往返缓存（pagehide）时同步清空 VaultKey、明文缓存与关键 DOM。
window.addEventListener('pagehide', () => {
  if (state.qrLogin.zkPrivateKey) stopQrLoginFlow(true);
  if (state.authenticated && zkHasSensitiveMaterial()) lockVault('', { logoutMode: 'skip' });
});

/* ---------- 弹窗里的 2FA 预览 ---------- */
function parseTotpInputClient(raw) {
  const input = String(raw || '').trim();
  if (!input) return { empty: true };
  let secret = input;
  let algorithm = $('fieldTotpAlgorithm').value || 'SHA1';
  let digits = Number($('fieldTotpDigits').value);
  let period = Number($('fieldTotpPeriod').value);
  let fromUri = false;

  if (/^otpauth:\\/\\//i.test(input)) {
    try {
      const u = new URL(input);
      if (u.hostname.toLowerCase() !== 'totp') return { error: '只认 otpauth://totp/ 链接' };
      secret = (u.searchParams.get('secret') || '').trim();
      if (!secret) return { error: '链接里没有 secret 参数' };
      const a = u.searchParams.get('algorithm');
      if (a) algorithm = a;
      const d = u.searchParams.get('digits');
      if (d) digits = Number(d);
      const p = u.searchParams.get('period');
      if (p) period = Number(p);
      fromUri = true;
    } catch {
      return { error: 'otpauth:// 链接格式不对' };
    }
  }

  algorithm = String(algorithm || '').trim().toUpperCase().replace('-', '');
  if (!['SHA1', 'SHA256', 'SHA512'].includes(algorithm)) {
    return { error: 'TOTP 算法仅支持 SHA1、SHA256 或 SHA512' };
  }
  if (!Number.isInteger(digits) || (digits !== 6 && digits !== 8)) {
    return { error: 'TOTP 验证码位数仅支持 6 位或 8 位' };
  }
  if (!Number.isInteger(period) || period < TOTP_MIN_PERIOD || period > TOTP_MAX_PERIOD) {
    return { error: 'TOTP 刷新周期须为 ' + TOTP_MIN_PERIOD + ' 至 ' + TOTP_MAX_PERIOD + ' 秒之间的整数' };
  }

  const clean = secret.replace(/[\\s-]/g, '').replace(/=+$/g, '').toUpperCase();
  if (clean.length > 256) {
    return { error: '种子不能超过 256 位' };
  }
  if (clean.length < 8 || !/^[A-Z2-7]+$/.test(clean)) {
    return { error: '种子至少 8 位，只能包含 A-Z 和 2-7' };
  }
  return { secret: clean, algorithm, digits, period, fromUri };
}

function base32ToBytes(clean) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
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

async function computeClientTotp(parsed) {
  if (!parsed || typeof parsed !== 'object' || typeof parsed.secret !== 'string') return null;
  const hashMap = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
  const algorithm = String(parsed.algorithm || '').trim().toUpperCase().replace('-', '');
  const digits = Number(parsed.digits);
  const period = Number(parsed.period);
  if (!Object.prototype.hasOwnProperty.call(hashMap, algorithm)) return null;
  if (!Number.isInteger(digits) || (digits !== 6 && digits !== 8)) return null;
  if (!Number.isInteger(period) || period < TOTP_MIN_PERIOD || period > TOTP_MAX_PERIOD) return null;
  const clean = parsed.secret.replace(/[\\s-]/g, '').replace(/=+$/g, '').toUpperCase();
  if (clean.length < 8 || clean.length > 256) return null;
  const keyBytes = base32ToBytes(clean);
  if (!keyBytes || keyBytes.length < 5) return null;
  const nowMs = Date.now() + state.serverOffsetMs;
  if (!Number.isFinite(nowMs) || nowMs < 0) return null;
  const counter = Math.floor(nowMs / 1000 / period);
  if (!Number.isSafeInteger(counter) || counter < 0) return null;
  const buf = new Uint8Array(8);
  let temp = counter;
  for (let i = 7; i >= 0; i--) { buf[i] = temp & 0xff; temp = Math.floor(temp / 256); }
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: hashMap[algorithm] }, false, ['sign']);
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(bin % Math.pow(10, digits)).padStart(digits, '0');
}

function formatCode(code) {
  if (!code || code.length < 6) return '--- ---';
  const mid = Math.floor(code.length / 2);
  return code.slice(0, mid) + ' ' + code.slice(mid);
}

/* ---------- 服务端配置校验 503：停在原地给出原因 ---------- */
function showServiceDown(message, details) {
  if (state.serviceDown) return;
  state.serviceDown = true;
  stopTotpLoop();
  closeAllModals();
  $('serviceDownMsg').textContent = message || '服务配置未通过校验，服务已暂停使用。';
  const list = $('serviceDownDetails');
  list.replaceChildren();
  if (Array.isArray(details) && details.length > 0) {
    for (const line of details) list.appendChild(el('li', '', line));
    list.classList.remove('hidden');
  } else {
    list.classList.add('hidden');
  }
  $('serviceDown').classList.remove('hidden');
  $('serviceDownRetry').focus();
}

/* ---------- API ---------- */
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
    const message = (data && data.error) || '服务暂时不可用（HTTP 503），请稍后再试。';
    showServiceDown(message, data && data.details);
    // 503 是明确的 HTTP 状态但结果不确定（服务端/网关可能在提交后才返回 503）：附上 status 供写失败分类器识别。
    throw Object.assign(new Error(message), { status: 503, code: 'service_unavailable' });
  }
  if (res.status === 401 && url !== '/api/login' && !options.skipAuthRedirect) {
    await lockVault('登录状态已失效，请重新解锁', { logoutMode: 'skip' });
    throw Object.assign(new Error(data.error || '未登录'), { status: 401 });
  }
  // NEW-L7：403 分支与 401 对齐——skipAuthRedirect 的请求（如导出/迁移二次验密）不触发重登录或清态。
  if (res.status === 403 && !options.skipAuthRedirect && state.authenticated && url !== '/api/login' && url !== '/api/session') {
    // 403 可能是 CSRF/Origin 等请求校验失败，也可能会话已失效：绕过 apiFetch 直接核验，避免递归。
    let session = null;
    try {
      const probe = await fetch('/api/session', { cache: 'no-store', headers: { Accept: 'application/json' } });
      if (probe.ok) session = await probe.json().catch(() => null);
    } catch {
      session = null;
    }
    if (session && session.authenticated === false) {
      const msg = '登录状态已失效，请重新解锁';
      await lockVault(msg, { logoutMode: 'skip' });
      throw Object.assign(new Error(msg), { status: 403 });
    }
    const detail = data && data.error ? '（' + data.error + '）' : '';
    if (session && session.authenticated === true) {
      const refreshed = typeof session.csrfToken === 'string' && session.csrfToken && session.csrfToken !== state.csrfToken;
      if (typeof session.csrfToken === 'string' && session.csrfToken) state.csrfToken = session.csrfToken;
      syncClock(session.serverNow);
      const msg = refreshed
        ? '操作被拒绝（HTTP 403）' + detail + '：登录状态仍有效，已刷新校验令牌，请重试。'
        : '操作被拒绝（HTTP 403）' + detail + '：登录状态仍有效，请刷新页面或稍后重试。';
      toast(msg, 'error');
      throw Object.assign(new Error(msg), { status: 403 });
    }
    const msg = '操作被拒绝（HTTP 403）' + detail + '：暂时无法核验登录状态，请稍后重试或刷新页面。';
    toast(msg, 'error');
    throw Object.assign(new Error(msg), { status: 403 });
  }
  if (!res.ok) {
    const error = new Error(data.error || '请求失败（' + res.status + '）');
    error.status = res.status;
    error.code = (data && data.code) || '';
    error.data = data || {};
    throw error;
  }
  return data;
}

function syncClock(serverNow) {
  if (typeof serverNow !== 'number' || !Number.isFinite(serverNow)) return;
  state.serverOffsetMs = serverNow - Date.now();
  const diff = Math.round(state.serverOffsetMs / 1000);
  const badge = $('clockSyncBadge');
  const dot = $('clockDot');
  if (Math.abs(diff) <= 2) {
    badge.textContent = '时钟已同步';
    dot.classList.remove('warn');
  } else {
    badge.textContent = '本机时钟偏差 ' + (diff > 0 ? '+' : '') + diff + ' 秒，已修正';
    dot.classList.add('warn');
  }
}

/* ---------- 首屏快照：只存账号名/邮箱/标签等元数据，不存密码、种子和验证码 ---------- */
function readSnapshot() {
  try {
    const raw = sessionStorage.getItem(SNAPSHOT_KEY);
    if (!raw) return null;
    const snap = JSON.parse(raw);
    if (!snap || !Array.isArray(snap.accounts) || typeof snap.at !== 'number') return null;
    return snap;
  } catch {
    return null;
  }
}

function saveSnapshot() {
  // 零知识模式下绝不把任何账号元数据写入 sessionStorage/localStorage；旧快照一并移除。
  if (zkIsActive() || state.zk.vaultKey) {
    clearSnapshot();
    return;
  }
  try {
    sessionStorage.setItem(SNAPSHOT_KEY, JSON.stringify({
      at: Date.now(),
      accounts: state.accounts,
      tags: state.tags,
      decryptFailedCount: state.decryptFailedCount,
      legacyV1Count: state.legacyV1Count,
    }));
  } catch {
    /* 写不进去（隐私模式 / 配额满）就每次重新拉，不影响功能 */
  }
}

function clearSnapshot() {
  try { sessionStorage.removeItem(SNAPSHOT_KEY); } catch { /* 忽略 */ }
}

function updateBanners() {
  const warn = $('decryptWarnBanner');
  if (state.decryptFailedCount > 0) {
    warn.textContent = zkIsActive()
      ? '有 ' + state.decryptFailedCount + ' 条记录无法用当前 VaultKey 解开，或解密后的明文格式无效。原始密文没有被改动，请核对保险箱数据完整性，或从加密备份恢复。'
      : '有 ' + state.decryptFailedCount + ' 条记录用当前密钥解不开。原始密文没被动过，请确认 ENCRYPTION_KEY 是否改过。';
    warn.classList.remove('hidden');
  } else {
    warn.classList.add('hidden');
  }
  const v1 = $('legacyV1Banner');
  if (state.legacyV1Count > 0) {
    $('legacyV1Text').textContent = '有 ' + state.legacyV1Count + ' 条记录还是旧版密文格式，能正常读取，建议升级到新版。';
    v1.classList.remove('hidden');
  } else {
    v1.classList.add('hidden');
  }
}

function applyAccountsPayload(data) {
  syncClock(data.serverNow);
  state.accounts = data.accounts || [];
  state.tags = data.tags || [];
  state.decryptFailedCount = data.decryptFailedCount || 0;
  state.legacyV1Count = data.legacyV1Count || 0;

  if (state.scope !== '__OVERVIEW__' && state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__') {
    const exists = state.tags.some((t) => t.toLowerCase() === String(state.scope).toLowerCase());
    if (!exists) state.scope = '__OVERVIEW__';
  }
  updateBanners();
  saveSnapshot();
}

function showLogin(preferQrExpired = false) {
  if (preferQrExpired) showQrSessionExpired();
  else switchLoginTab('password');
  $('vaultView').classList.add('hidden');
  $('zkUnlockView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  if (!preferQrExpired) $('adminPassword').focus();
}

function showVault() {
  state.authenticated = true;
  // H-1/W2：新登录会话从零开始，不继承上一会话任何已显示/已缓存的明文。
  clearRevealedSecrets();
  $('loginView').classList.add('hidden');
  $('zkUnlockView').classList.add('hidden');
  $('vaultView').classList.remove('hidden');
  startAutoLockWatchers();
}

// 零知识已启用：管理员密码只证明会话；在用户密钥解包 VaultKey 之前不显示保险箱，也不加载任何账号数据。
function showZkUnlock() {
  stopQrLoginFlow(true);
  state.zk.unlocked = false;
  state.zk.vaultKey = null;
  $('loginView').classList.add('hidden');
  $('vaultView').classList.add('hidden');
  $('zkUnlockView').classList.remove('hidden');
  const err = $('zkUnlockError');
  err.textContent = '';
  err.classList.add('hidden');
  $('zkUnlockInput').value = '';
  startAutoLockWatchers();
  $('zkUnlockInput').focus();
}

function enterVault() {
  stopQrLoginFlow(true);
  if (zkIsActive()) {
    showZkUnlock();
    return;
  }
  if (state.zk.state === 'migrating') {
    // 迁移中服务端已用 426 拦截全部旧业务接口：不调用 /api/accounts，只显示空保险箱与迁移横幅/入口，保证可续传。
    state.scope = '__OVERVIEW__';
    clearSnapshot();
    showVault();
    render();
    toast('零知识加密迁移尚未完成，请在顶部横幅或安全设置里继续迁移');
    return;
  }
  state.scope = '__OVERVIEW__';
  clearSnapshot();
  showVault();
  loadAccounts();
}

// 零知识解锁成功（或迁移完成）后进入 v3 保险箱：先清空旧 v2 明文缓存，再全量拉取并解密 v3 密文。
async function enterZkVault(preloadedSnapshot = null) {
  if (!zkIsActive() || !state.zk.vaultKey) {
    showZkUnlock();
    return null;
  }
  stopQrLoginFlow(true);
  state.scope = '__OVERVIEW__';
  clearSnapshot();
  state.accounts = [];
  state.tags = [];
  state.totpMap = {};
  resetTotpRequests();
  clearRevealedSecrets();
  state.expanded.clear();
  state.decryptFailedCount = 0;
  state.legacyV1Count = 0;
  state.zk.tagsVersion = 0;
  state.zk.tagsBroken = false;
  state.query = '';
  state.page = 1;
  state.totalPages = 1;
  $('searchInput').value = '';
  $('searchBox').classList.remove('has-value');
  state.authenticated = true;
  state.zk.unlocked = true;
  state.zk.epoch += 1;
  showVault();
  if (preloadedSnapshot) {
    zkApplySnapshot(preloadedSnapshot);
    render();
    startTotpLoop();
    return preloadedSnapshot;
  }
  return loadZkAccounts();
}

// 管理员密码 / 会话校验通过后的统一入口：先查 /api/zk/status，再决定进入 v3 解锁页还是沿用 v2 保险箱。
async function completeLogin(res) {
  state.csrfToken = (res && res.csrfToken) || state.csrfToken;
  syncClock(res && res.serverNow);
  state.authenticated = true;
  let status;
  try {
    status = await apiFetch('/api/zk/status');
  } catch (err) {
    if (!state.serviceDown && state.authenticated) {
      await lockVault('无法确认保险箱加密状态：' + (err.message || '请稍后重试'));
    }
    return false;
  }
  if (!state.authenticated) return false;
  applyZkStatus(status);
  if (zkIsActive()) {
    state.zk.vaultKey = null;
    state.zk.unlocked = false;
    clearSnapshot();
    showZkUnlock();
    toast('已登录，请输入用户密钥解锁零知识保险箱');
    return true;
  }
  state.zk.vaultKey = null;
  state.zk.unlocked = false;
  enterVault();
  return true;
}

async function bootstrapSession() {
  // 服务端渲染时已带登录态：直接进保险箱，把「会话 + 账号列表」并行发出去，一次往返拿数据
  if (state.authenticated) {
    await bootVault();
    return;
  }
  try {
    const res = await apiFetch('/api/session');
    syncClock(res.serverNow);
    applyZkSessionHint(res);
    if (res.authenticated && res.csrfToken) {
      state.csrfToken = res.csrfToken;
      await completeLogin(res);
    } else {
      state.authenticated = false;
      showLogin();
    }
  } catch {
    if (state.serviceDown) return;
    $('clockSyncBadge').textContent = '连不上服务器，验证码按本机时间算';
    $('clockDot').classList.add('warn');
    showLogin();
  }
}

async function bootVault() {
  // 服务端渲染时带了登录态：先查零知识状态；active 时在拿到用户密钥前绝不加载 /api/accounts 或快照明文。
  let zkStatus = null;
  try {
    zkStatus = await apiFetch('/api/zk/status');
  } catch (err) {
    if (state.serviceDown) return;
    if (!state.authenticated) return;
    await lockVault('无法确认保险箱加密状态：' + (err.message || '请稍后重试'), { logoutMode: 'skip' });
    return;
  }
  if (!state.authenticated) return;
  applyZkStatus(zkStatus);
  if (zkIsActive()) {
    try {
      const sessionRes = await apiFetch('/api/session');
      if (state.serviceDown) return;
      if (!sessionRes.authenticated || !sessionRes.csrfToken) {
        await lockVault('登录状态已失效，请重新解锁', { logoutMode: 'skip' });
        return;
      }
      state.csrfToken = sessionRes.csrfToken;
      syncClock(sessionRes.serverNow);
    } catch (err) {
      if (!state.serviceDown && state.authenticated) {
        await lockVault('无法确认登录状态：' + (err.message || '请稍后重试'), { logoutMode: 'skip' });
      }
      return;
    }
    state.authenticated = true;
    state.zk.vaultKey = null;
    state.zk.unlocked = false;
    clearSnapshot();
    showZkUnlock();
    return;
  }
  if (state.zk.state === 'migrating') {
    // 新标签页/关闭后重开（没有 sessionStorage 快照）：迁移中旧 /api/accounts 会被 426 拒绝。
    // 必须先单独取 /api/session 拿到 CSRF，再显示迁移横幅/入口；不调用任何旧业务接口，确保能直接续传。
    try {
      const sessionRes = await apiFetch('/api/session');
      if (state.serviceDown) return;
      if (!sessionRes.authenticated || !sessionRes.csrfToken) {
        await lockVault('登录状态已失效，请重新解锁', { logoutMode: 'skip' });
        return;
      }
      state.csrfToken = sessionRes.csrfToken;
      syncClock(sessionRes.serverNow);
    } catch (err) {
      if (!state.serviceDown && state.authenticated) {
        await lockVault('无法确认登录状态：' + (err.message || '请稍后重试'), { logoutMode: 'skip' });
      }
      return;
    }
    const legacySnap = readSnapshot();
    if (legacySnap) {
      state.accounts = legacySnap.accounts || [];
      state.tags = legacySnap.tags || [];
      state.decryptFailedCount = legacySnap.decryptFailedCount || 0;
      state.legacyV1Count = legacySnap.legacyV1Count || 0;
      updateBanners();
    }
    state.scope = '__OVERVIEW__';
    showVault();
    render();
    startTotpLoop();
    return;
  }
  const snap = readSnapshot();
  const fresh = Boolean(snap) && Date.now() - snap.at <= SNAPSHOT_TTL_MS;
  if (snap) {
    // 先用本标签页上次的快照立刻铺出界面，再决定要不要回源
    state.accounts = snap.accounts || [];
    state.tags = snap.tags || [];
    state.decryptFailedCount = snap.decryptFailedCount || 0;
    state.legacyV1Count = snap.legacyV1Count || 0;
    updateBanners();
    showVault();
    render();
    startTotpLoop();
  }

  try {
    if (fresh) {
      // 快照还新鲜：只确认会话（1 行 D1），账号列表不重拉
      const sessionRes = await apiFetch('/api/session');
      if (state.serviceDown) return;
      if (!sessionRes.authenticated || !sessionRes.csrfToken) {
        wipeSensitiveState();
        state.authenticated = false;
        showLogin();
        return;
      }
      syncClock(sessionRes.serverNow);
      state.csrfToken = sessionRes.csrfToken;
      state.scope = '__OVERVIEW__';
      return;
    }

    const [sessionRes, accRes] = await Promise.all([
      apiFetch('/api/session'),
      apiFetch('/api/accounts'),
    ]);
    if (state.serviceDown) return;
    if (!sessionRes.authenticated || !sessionRes.csrfToken) {
      wipeSensitiveState();
      state.authenticated = false;
      showLogin();
      return;
    }
    state.csrfToken = sessionRes.csrfToken;
    state.scope = '__OVERVIEW__';
    showVault();
    applyAccountsPayload(accRes);
    render();
    startTotpLoop();
  } catch (err) {
    if (state.serviceDown || !state.authenticated) return;
    $('clockSyncBadge').textContent = '连不上服务器，验证码按本机时间算';
    $('clockDot').classList.add('warn');
    if (snap) {
      toast('连不上服务器，先显示上次的缓存', 'error');
    } else {
      showVault();
      loadAccounts();
    }
  }
}

/* ---------- 数据 ---------- */
async function loadAccounts() {
  if (state.serviceDown) return;
  if (zkIsActive()) {
    await loadZkAccounts();
    return;
  }
  if (state.zk.state === 'migrating') {
    toast('零知识加密迁移尚未完成，请在顶部横幅或安全设置里继续迁移');
    return;
  }
  $('loadingBanner').classList.remove('hidden');
  try {
    const data = await apiFetch('/api/accounts');
    if (!state.authenticated) return;
    applyAccountsPayload(data);
    render();
    startTotpLoop();
  } catch (err) {
    if (!state.serviceDown) toast(err.message || '加载失败', 'error');
  } finally {
    $('loadingBanner').classList.add('hidden');
  }
}

/* ---------- TOTP 验证码：只取当前页需要的账号，一次预取几个窗口 ---------- */
const totpPending = new Set();
const totpInflight = new Set();
let totpFlushTimer = null;
let totpBackoffUntil = 0;

function resetTotpRequests() {
  totpPending.clear();
  totpInflight.clear();
  totpBackoffUntil = 0;
  state.totpSeq += 1;
  if (totpFlushTimer) { clearTimeout(totpFlushTimer); totpFlushTimer = null; }
}

function requestTotp(ids) {
  if (!zkIsActive() && Date.now() < totpBackoffUntil) return;
  let added = false;
  for (const id of ids) {
    if (!totpPending.has(id) && !totpInflight.has(id)) { totpPending.add(id); added = true; }
  }
  if (!added || totpFlushTimer) return;
  totpFlushTimer = setTimeout(flushTotpRequests, 120);
}

async function flushTotpRequests() {
  totpFlushTimer = null;
  const ids = [...totpPending].filter((id) => !totpInflight.has(id));
  totpPending.clear();
  if (ids.length === 0 || !state.authenticated || state.serviceDown) return;
  const totpCtx = { seq: state.totpSeq, sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch };
  const totpStillCurrent = () => totpCtx.seq === state.totpSeq
    && totpCtx.sessionEpoch === state.sessionEpoch
    && totpCtx.zkEpoch === state.zk.epoch
    && state.authenticated === true;
  ids.forEach((id) => totpInflight.add(id));
  try {
    if (zkIsActive()) {
      // v3：服务端不再计算 TOTP。用本机时间 + 服务器校准偏移，在当前页面纯 JS 计算当前窗口验证码。
      const epoch = state.zk.epoch;
      const nowSec = (Date.now() + state.serverOffsetMs) / 1000;
      if (!Number.isFinite(nowSec) || nowSec < 0) throw new Error('时钟不可用');
      for (const id of ids) {
        const item = state.accounts.find((a) => a.id === id && !a.broken && a.has_totp);
        if (!item || !item.totp_secret) {
          state.totpMap[id] = { error: true };
          continue;
        }
        const period = item.totp_period || 30;
        const slot = Math.floor(nowSec / period);
        let code = null;
        try {
          code = await computeClientTotp({
            secret: item.totp_secret,
            algorithm: item.totp_algorithm || 'SHA1',
            digits: item.totp_digits || 6,
            period,
          });
        } catch {
          code = null;
        }
        if (epoch !== state.zk.epoch || !state.authenticated || !zkIsActive() || !totpStillCurrent()) return;
        // L-2 残留：保存/删除/回源会 resetTotpRequests 换代；这里再核对当前账号仍是同一把种子，
        // 避免任何遗漏的本地替换让旧种子在途结果写进新种子的缓存。
        const stillSameSeed = state.accounts.some((a) => a.id === id && !a.broken && a.has_totp
          && a.totp_secret === item.totp_secret
          && (a.totp_algorithm || 'SHA1') === (item.totp_algorithm || 'SHA1')
          && (a.totp_digits || 6) === (item.totp_digits || 6)
          && (a.totp_period || 30) === (item.totp_period || 30));
        if (!stillSameSeed) continue;
        state.totpMap[id] = code
          ? { codes: [code], window: slot, period, algorithm: item.totp_algorithm || 'SHA1', digits: item.totp_digits || 6 }
          : { error: true };
      }
      updateTotpDom();
      return;
    }
    const data = await apiFetch('/api/totp?windows=' + TOTP_WINDOWS + '&ids=' + encodeURIComponent(ids.join(',')));
    if (!state.authenticated || !totpStillCurrent()) return;
    syncClock(data.serverNow);
    Object.assign(state.totpMap, data.codes || {});
    updateTotpDom();
  } catch (err) {
    if (!totpStillCurrent()) return;
    if (zkIsActive()) {
      if (!state.serviceDown) {
        $('clockSyncBadge').textContent = '验证码计算出错，稍后重试';
        $('clockDot').classList.add('warn');
      }
      return;
    }
    totpBackoffUntil = Date.now() + 5000;
    if (!state.serviceDown) {
      $('clockSyncBadge').textContent = '验证码同步失败，稍后重试';
      $('clockDot').classList.add('warn');
    }
  } finally {
    if (totpCtx.seq === state.totpSeq) ids.forEach((id) => totpInflight.delete(id));
  }
}

function updateTotpDom() {
  const nowSec = (Date.now() + state.serverOffsetMs) / 1000;
  const needIds = [];

  for (const box of document.querySelectorAll('[data-totp-id]')) {
    const id = box.getAttribute('data-totp-id');
    const entry = state.totpMap[id];
    const codeEl = box.querySelector('.otp-code');
    const textEl = box.querySelector('.ring-text');
    const ringEl = box.querySelector('.ring-fg');

    if (!entry) {
      if (codeEl) { codeEl.textContent = '同步中…'; codeEl.dataset.rawCode = ''; }
      needIds.push(id);
      continue;
    }
    if (entry.error) {
      if (codeEl) { codeEl.textContent = '不可用'; codeEl.dataset.rawCode = ''; }
      continue;
    }

    const period = entry.period || 30;
    const slot = Math.floor(nowSec / period);
    const remaining = period - (Math.floor(nowSec) % period);
    const expiring = remaining <= 5;
    const codes = Array.isArray(entry.codes) ? entry.codes : (entry.code ? [entry.code, entry.nextCode] : []);
    const idx = slot - (entry.window || 0);
    const code = idx >= 0 && idx < codes.length ? codes[idx] : null;

    // 没有可用验证码，或者最后一个预取窗口快用完时，提前再要一批
    if (code === null || (idx === codes.length - 1 && remaining <= 3)) needIds.push(id);

    if (codeEl) {
      codeEl.textContent = code ? formatCode(code) : '同步中…';
      codeEl.dataset.rawCode = code || '';
      codeEl.classList.toggle('expiring', expiring && Boolean(code));
    }
    if (textEl) textEl.textContent = String(remaining);
    if (ringEl) {
      ringEl.setAttribute('stroke-dasharray', RING_C.toFixed(2));
      ringEl.setAttribute('stroke-dashoffset', (RING_C * (1 - remaining / period)).toFixed(2));
      ringEl.classList.toggle('expiring', expiring);
    }
  }

  if (needIds.length > 0) requestTotp(needIds);
  if (!$('accountModal').classList.contains('hidden')) updateSeedPreview();
}

function startTotpLoop() {
  stopTotpLoop();
  if (state.serviceDown) return;
  updateTotpDom();
  state.totpTimer = setInterval(updateTotpDom, 1000);
}

function stopTotpLoop() {
  if (state.totpTimer) { clearInterval(state.totpTimer); state.totpTimer = null; }
}

/* ---------- 筛选与排序 ---------- */
function inScope(item, scope) {
  if (scope === '__ALL__') return true;
  const tags = Array.isArray(item.tags) ? item.tags : [];
  if (scope === '__UNTAGGED__') return tags.length === 0;
  return tags.some((t) => t.toLowerCase() === String(scope).toLowerCase());
}

function matchesQuery(item, q) {
  if (!q) return true;
  const needle = q.trim().toLowerCase();
  if (!needle) return true;
  if ((item.account || '').toLowerCase().includes(needle)) return true;
  if ((item.email || '').toLowerCase().includes(needle)) return true;
  if (Array.isArray(item.tags) && item.tags.some((t) => t.toLowerCase().includes(needle))) return true;
  return false;
}

function displayName(item) {
  if (item.broken) return '解不开的记录';
  return item.account || item.email || '未命名账号';
}

function sortItems(items) {
  const copy = items.slice();
  if (state.prefs.sort === 'name') {
    copy.sort((a, b) => displayName(a).localeCompare(displayName(b), 'zh-Hans-CN'));
  } else if (state.prefs.sort === 'created') {
    copy.sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
  } else {
    copy.sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
  }
  return copy;
}

function scopeTitle(scope) {
  if (scope === '__OVERVIEW__') return '账号总览';
  if (scope === '__ALL__') return '全部账号';
  if (scope === '__UNTAGGED__') return '未分组';
  return scope;
}

function setScope(scope) {
  state.scope = scope;
  state.query = '';
  state.page = 1;
  $('searchInput').value = '';
  $('searchBox').classList.remove('has-value');
  render();
  scrollMainTop();
}

function scrollMainTop() {
  const main = $('appMain');
  if (main) main.scrollTop = 0;
}

/* ---------- 渲染 ---------- */
function render() {
  renderSidebar();
  renderList();
  updateTotpDom();
}

function renderSidebar() {
  const nav = $('sideNav');
  nav.replaceChildren();
  const frag = document.createDocumentFragment();

  const counts = new Map();
  for (const tag of state.tags) counts.set(tag.toLowerCase(), 0);
  let untagged = 0;
  for (const item of state.accounts) {
    const tags = Array.isArray(item.tags) ? item.tags : [];
    if (tags.length === 0) untagged++;
    for (const t of tags) {
      const key = t.toLowerCase();
      if (counts.has(key)) counts.set(key, counts.get(key) + 1);
    }
  }

  frag.appendChild(buildNavItem('__OVERVIEW__', '账号总览', state.accounts.length, 'overview'));
  frag.appendChild(buildNavItem('__ALL__', '全部账号', state.accounts.length, 'folder'));
  if (untagged > 0) frag.appendChild(buildNavItem('__UNTAGGED__', '未分组', untagged, 'inbox'));

  const head = el('div', 'nav-head');
  head.appendChild(el('span', '', '标签'));
  const manage = el('button', 'link-btn', '管理');
  manage.type = 'button';
  manage.addEventListener('click', openTagManageModal);
  head.appendChild(manage);
  frag.appendChild(head);

  const tagWrap = el('div', 'nav-tags');
  if (state.tags.length === 0) {
    tagWrap.appendChild(el('div', 'nav-empty', '还没有标签，点「管理」建一个'));
  } else {
    for (const tag of state.tags) {
      tagWrap.appendChild(buildNavItem(tag, tag, counts.get(tag.toLowerCase()) || 0, null));
    }
  }
  frag.appendChild(tagWrap);
  nav.appendChild(frag);
}

function buildNavItem(scope, label, count, iconName) {
  const active = state.scope === scope;
  const btn = el('button', 'nav-item' + (active ? ' active' : ''));
  btn.type = 'button';
  btn.dataset.scope = scope;
  if (active) btn.setAttribute('aria-current', 'page');
  if (iconName) btn.appendChild(icon(iconName, 15));
  btn.appendChild(el('span', 'nav-label tx', label));
  btn.appendChild(el('span', 'nav-count', String(count)));
  btn.addEventListener('click', () => setScope(scope));
  return btn;
}

function overviewStat(label, value, iconName, tone, onClick) {
  const btn = el('button', 'ov-stat' + (tone ? ' ' + tone : ''));
  btn.type = 'button';
  const ico = el('span', 'ov-stat-icon');
  ico.appendChild(icon(iconName, 16));
  btn.append(ico, el('span', 'ov-stat-label', label), el('span', 'ov-stat-value', String(value)));
  btn.addEventListener('click', onClick);
  return btn;
}

function renderOverview() {
  const all = state.accounts;
  const total = all.length;
  const withTotp = all.filter((a) => a.has_totp && !a.broken).length;
  const untagged = all.filter((a) => !Array.isArray(a.tags) || a.tags.length === 0).length;
  const tagCount = state.tags.length;

  $('listTitle').textContent = '账号总览';
  $('listSub').textContent = total + ' 个账号 · ' + withTotp + ' 个已设 2FA · ' + tagCount + ' 个标签分组';
  $('groupTextIoBtn').classList.add('hidden');
  $('toggleAllSecretsBtn').classList.add('hidden');
  $('sortWrap').classList.add('hidden');
  $('viewSeg').classList.add('hidden');
  $('paginationBar').classList.add('hidden');
  $('emptyState').classList.add('hidden');

  const container = $('accountsContainer');
  container.className = 'overview';
  container.replaceChildren();

  // 运行状态主卡
  const hero = el('section', 'ov-card ov-hero');
  const heroTop = el('div', 'ov-hero-top');
  const totpPercent = total > 0 ? Math.round((withTotp / total) * 100) : 0;
  const gauge = el('div', 'ov-gauge' + (total === 0 ? ' is-empty' : ''));
  gauge.appendChild(el('span', '', total === 0 ? '—' : totpPercent + '%'));
  if (total > 0) {
    gauge.style.background = 'conic-gradient(var(--accent) 0 ' + totpPercent + '%, var(--surface-3) ' + totpPercent + '% 100%)';
  }
  const heroBody = el('div');
  const live = el('div', 'ov-live');
  live.append(el('i'), el('span', '', '运行状态'));
  heroBody.appendChild(live);
  heroBody.appendChild(el(
    'div',
    'ov-hero-title',
    total === 0 ? '还没有账号，先添加第一条记录' : (withTotp === total ? '全部账号已开启 2FA' : \`\${Math.max(0, total - withTotp)} 个账号未开启 2FA\`)
  ));
  heroBody.appendChild(el(
    'div',
    'ov-hero-sub',
    total === 0 ? '新增账号时可顺手创建标签，所有数据只加密保存在你的 Worker'
      : withTotp + ' / ' + total + ' 个账号已启用实时 2FA'
  ));
  heroTop.append(gauge, heroBody);
  const heroActions = el('div', 'ov-hero-actions');
  const addBtn = el('button', 'btn primary ov-action', '＋ 新增账号');
  addBtn.type = 'button';
  addBtn.addEventListener('click', () => openAccountModal(null));
  const manageTagsBtn = el('button', 'btn ov-action', '标签管理');
  manageTagsBtn.type = 'button';
  manageTagsBtn.addEventListener('click', openTagManageModal);
  heroActions.append(addBtn, manageTagsBtn);
  hero.append(heroTop, heroActions);
  container.appendChild(hero);

  // 四个统计卡片
  const stats = el('div', 'ov-stats');
  stats.appendChild(overviewStat('全部账号', total, 'folder', '', () => setScope('__ALL__')));
  stats.appendChild(overviewStat('标签分组', tagCount, 'overview', '', openTagManageModal));
  stats.appendChild(overviewStat('已启用 2FA', withTotp, 'check', 'is-green', () => setScope('__ALL__')));
  stats.appendChild(overviewStat('未分组', untagged, 'inbox', untagged > 0 ? 'is-warn' : '', () => setScope('__UNTAGGED__')));
  container.appendChild(stats);

  // 分组账号分布
  const distCard = el('section', 'ov-card');
  const distHead = el('div', 'ov-card-head');
  distHead.append(el('div', 'ov-card-title', '分组账号分布'), el('div', 'ov-card-meta', '未分组 ' + untagged));
  distCard.appendChild(distHead);
  const dist = el('div', 'ov-dist');
  const distItems = state.tags.map((tag) => ({
    label: tag,
    count: all.filter((a) => Array.isArray(a.tags) && a.tags.some((t) => t.toLowerCase() === tag.toLowerCase())).length,
    scope: tag,
    tone: 'is-green',
  }));
  if (untagged > 0) distItems.push({ label: '未分组', count: untagged, scope: '__UNTAGGED__', tone: 'is-warn' });
  if (distItems.length === 0) {
    dist.appendChild(el('div', 'ov-empty', '还没有标签分组。点右上角「标签管理」，或在新增账号时直接输入新标签。'));
  } else {
    const maxCount = Math.max(1, ...distItems.map((item) => item.count));
    for (const item of distItems) {
      const row = el('button', 'ov-dist-row' + (item.tone ? ' ' + item.tone : ''));
      row.type = 'button';
      row.title = '查看「' + item.label + '」';
      const dot = el('span', 'ov-dist-dot');
      const bar = el('span', 'ov-dist-bar');
      const fill = el('i');
      fill.style.width = Math.max(4, Math.round((item.count / maxCount) * 100)) + '%';
      bar.appendChild(fill);
      row.append(dot, el('span', 'ov-dist-label', item.label), bar, el('span', 'ov-dist-count', String(item.count)));
      row.addEventListener('click', () => setScope(item.scope));
      dist.appendChild(row);
    }
  }
  distCard.appendChild(dist);
  container.appendChild(distCard);

  // 快速进入账号
  const quickWrap = el('section', 'ov-quick');
  const quickHead = el('div', 'ov-quick-head');
  quickHead.appendChild(el('div', 'ov-card-title', '快速进入账号'));
  const allLink = el('button', 'ov-link', '查看全部');
  allLink.type = 'button';
  allLink.addEventListener('click', () => setScope('__ALL__'));
  quickHead.appendChild(allLink);
  quickWrap.appendChild(quickHead);
  const quickItems = all
    .filter((item) => !item.broken)
    .slice()
    .sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0))
    .slice(0, 4);
  if (quickItems.length === 0) {
    quickWrap.appendChild(el('div', 'ov-empty', '添加账号后，这里会展示最近更新的记录，方便快速进入。'));
  } else {
    const grid = el('div', 'ov-quick-grid');
    for (const item of quickItems) {
      const card = el('button', 'ov-quick-card');
      card.type = 'button';
      const top = el('div', 'ov-quick-top');
      top.appendChild(el('span', 'ov-pill', (item.tags && item.tags[0]) || '未分组'));
      const status = el('span', 'ov-pill' + (item.has_totp ? ' ok' : ''));
      if (item.has_totp) status.appendChild(el('span', 'dot'));
      status.appendChild(document.createTextNode(item.has_totp ? '2FA 正常' : '未启用 2FA'));
      top.appendChild(status);
      const name = displayName(item);
      const nameEl = el('div', 'ov-quick-name', name);
      nameEl.title = name;
      const emailEl = el('div', 'ov-quick-email', item.email || '未填写邮箱');
      const foot = el('div', 'ov-quick-foot');
      foot.append(
        el('span', 'ov-quick-type', item.email ? '邮箱账号' : '平台账号'),
        el('span', 'ov-quick-arrow', '→')
      );
      card.append(top, nameEl, emailEl, foot);
      card.addEventListener('click', () => openAccountModal(item));
      grid.appendChild(card);
    }
    quickWrap.appendChild(grid);
  }
  container.appendChild(quickWrap);
}

function renderList() {
  const scope = state.scope;
  if (scope === '__OVERVIEW__') {
    renderOverview();
    return;
  }
  const all = state.accounts.filter((item) => inScope(item, scope));
  const q = state.query.trim();
  const filtered = sortItems(all.filter((item) => matchesQuery(item, q)));

  $('listTitle').textContent = scopeTitle(scope);
  $('listSub').textContent = q
    ? '“' + q + '” 命中 ' + filtered.length + ' / ' + all.length + ' 个账号'
    : all.length + ' 个账号 · ' + all.filter((a) => a.has_totp && !a.broken).length + ' 个已设 2FA';
  $('groupTextIoBtn').classList.toggle('hidden', scope === '__ALL__');
  $('toggleAllSecretsBtn').classList.remove('hidden');
  $('sortWrap').classList.remove('hidden');
  $('viewSeg').classList.remove('hidden');
  $('sortSelect').value = state.prefs.sort;
  $('pageSizeSelect').value = String(state.prefs.pageSize || DEFAULT_PAGE_SIZE);
  applyViewModeUi();

  const container = $('accountsContainer');
  const empty = $('emptyState');
  const pager = $('paginationBar');
  container.replaceChildren();
  container.className = state.prefs.viewMode === 'list' ? 'list' : 'cards';

  if (filtered.length === 0) {
    state.totalPages = 1;
    pager.classList.add('hidden');
    empty.classList.remove('hidden');
    renderEmptyState(all.length, q);
    return;
  }
  empty.classList.add('hidden');

  const perPage = state.prefs.pageSize || DEFAULT_PAGE_SIZE;
  const totalPages = Math.max(1, Math.ceil(filtered.length / perPage));
  if (state.page > totalPages) state.page = totalPages;
  if (state.page < 1) state.page = 1;
  state.totalPages = totalPages;
  const start = (state.page - 1) * perPage;
  const end = Math.min(start + perPage, filtered.length);

  const frag = document.createDocumentFragment();
  for (const item of filtered.slice(start, end)) {
    frag.appendChild(state.prefs.viewMode === 'list' ? buildRow(item) : buildCard(item));
  }
  container.appendChild(frag);

  // 分页条常驻：即使只有 1 页，也能在这里改每页条数
  pager.classList.remove('hidden');
  $('pageInfoText').textContent = '第 ' + (start + 1) + '–' + end + ' 条 · 共 ' + filtered.length + ' 条';
  $('pageTotalText').textContent = String(totalPages);
  const pageInput = $('pageJumpInput');
  pageInput.value = String(state.page);
  pageInput.max = String(totalPages);
  pageInput.disabled = totalPages <= 1;
  $('prevPageBtn').disabled = state.page <= 1;
  $('nextPageBtn').disabled = state.page >= totalPages;
}

/* ---------- 分页：每页条数 + 跳页 ---------- */
function setPageSize(size) {
  const next = Number(size);
  if (!PAGE_SIZES.includes(next) || next === state.prefs.pageSize) return;
  const firstIndex = (state.page - 1) * (state.prefs.pageSize || DEFAULT_PAGE_SIZE);
  state.prefs.pageSize = next;
  state.page = Math.floor(firstIndex / next) + 1;
  savePrefs();
  render();
  scrollMainTop();
}

function jumpToPage(raw) {
  const n = parseInt(String(raw).trim(), 10);
  if (!Number.isFinite(n)) {
    $('pageJumpInput').value = String(state.page);
    return;
  }
  const target = Math.min(Math.max(1, n), state.totalPages || 1);
  if (target !== state.page) {
    state.page = target;
    render();
    scrollMainTop();
  } else {
    $('pageJumpInput').value = String(state.page);
  }
}

function renderEmptyState(totalInScope, q) {
  const scope = state.scope;
  const addBtn = $('emptyAddBtn');
  const importBtn = $('emptyImportBtn');
  const widen = $('emptyWidenBtn');
  addBtn.classList.remove('hidden');
  importBtn.classList.toggle('hidden', scope === '__ALL__');
  widen.classList.add('hidden');

  if (q) {
    $('emptyTitle').textContent = '没有匹配“' + q + '”的账号';
    if (scope === '__ALL__') {
      $('emptyDesc').textContent = '换个关键词试试，搜索会同时匹配账号、邮箱和标签。';
      addBtn.classList.add('hidden');
    } else {
      $('emptyDesc').textContent = '这里只搜了「' + scopeTitle(scope) + '」，可以到全部账号里再找一次。';
      addBtn.classList.add('hidden');
      importBtn.classList.add('hidden');
      widen.classList.remove('hidden');
    }
    return;
  }

  if (totalInScope === 0) {
    if (scope === '__ALL__') {
      $('emptyTitle').textContent = '还没有账号';
      $('emptyDesc').textContent = '点「新增账号」加第一条；手上有现成的文本，也可以先建标签再批量导入。';
    } else if (scope === '__UNTAGGED__') {
      $('emptyTitle').textContent = '没有未分组的账号';
      $('emptyDesc').textContent = '所有账号都已经归到标签下了。';
      addBtn.classList.add('hidden');
    } else {
      $('emptyTitle').textContent = '「' + scope + '」下还没有账号';
      $('emptyDesc').textContent = '可以逐个新增，也可以把现成的文本一次导入进来。';
    }
  }
}

function applyViewModeUi() {
  const isList = state.prefs.viewMode === 'list';
  $('viewListBtn').setAttribute('aria-pressed', String(isList));
  $('viewCardsBtn').setAttribute('aria-pressed', String(!isList));
}

/* ---------- 明文状态 ---------- */
function isRevealed(id, field) {
  return state.allRevealed || state.revealed.has(id + ':' + field);
}

function cachedSecret(id, field) {
  const cached = state.secretCache.get(id);
  return cached && typeof cached[field] === 'string' ? cached[field] : null;
}

async function ensureSecret(id, field) {
  const existing = cachedSecret(id, field);
  if (existing !== null) return existing;
  // H-1/W2：独立 sessionEpoch + v3 的 zk.epoch；所有 await 之后必须复核，锁后的迟到回包不得回填缓存或展示状态。
  const ctx = { sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch };
  if (zkIsActive()) {
    // v3：密码/种子本来就在内存里，查看与复制不再调用任何旧服务端 reveal 接口。
    if (!revealContextAlive(ctx)) return null;
    const item = state.accounts.find((a) => a.id === id && !a.broken);
    if (!item) throw new Error('这条记录无法用当前 VaultKey 解密');
    const value = typeof item[field] === 'string' ? item[field] : '';
    const merged = { ...(state.secretCache.get(id) || {}), [field]: value };
    state.secretCache.set(id, merged);
    return value;
  }
  let res;
  try {
    res = await apiFetch('/api/accounts/' + encodeURIComponent(id) + '/reveal', {
      method: 'POST',
      body: JSON.stringify({ fields: [field] }),
    });
  } catch (err) {
    if (!revealContextAlive(ctx)) return null;
    throw err;
  }
  if (!revealContextAlive(ctx)) return null;
  const merged = { ...(state.secretCache.get(id) || {}), ...res };
  state.secretCache.set(id, merged);
  return merged[field] || '';
}

function revealContextSnapshot() {
  return { sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch };
}

function revealContextAlive(ctx) {
  if (!ctx) return false;
  if (ctx.sessionEpoch !== state.sessionEpoch || ctx.zkEpoch !== state.zk.epoch) return false;
  if (state.authenticated !== true || state.serviceDown) return false;
  if (zkIsActive() && (!state.zk.unlocked || !state.zk.vaultKey)) return false;
  return true;
}

function dropCachedSecret(id, field) {
  const cached = state.secretCache.get(id);
  if (!cached) return;
  delete cached[field];
  if (typeof cached.password !== 'string' && typeof cached.totp_secret !== 'string') {
    state.secretCache.delete(id);
  }
}

/* ---------- 行 / 卡片 ---------- */
function buildRing() {
  const ns = 'http://www.w3.org/2000/svg';
  const wrap = el('div', 'ring');
  wrap.title = '这条验证码还能用几秒';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  const bg = document.createElementNS(ns, 'circle');
  bg.setAttribute('class', 'ring-bg');
  bg.setAttribute('cx', '12');
  bg.setAttribute('cy', '12');
  bg.setAttribute('r', String(RING_R));
  const fg = document.createElementNS(ns, 'circle');
  fg.setAttribute('class', 'ring-fg');
  fg.setAttribute('cx', '12');
  fg.setAttribute('cy', '12');
  fg.setAttribute('r', String(RING_R));
  svg.append(bg, fg);
  wrap.appendChild(svg);
  wrap.appendChild(el('span', 'ring-text', ''));
  return wrap;
}

function buildOtpCell(item) {
  const cell = el('div', 'otp-cell');
  if (!item.has_totp) {
    cell.classList.add('is-empty');
    cell.appendChild(el('span', 'cell-label', '未设 2FA'));
    return cell;
  }
  const code = el('button', 'otp-code' + (item.totp_digits === 8 ? ' is-8' : ''), '--- ---');
  code.type = 'button';
  code.dataset.action = 'copy-totp';
  code.dataset.id = item.id;
  code.dataset.rawCode = '';
  code.title = '点击复制验证码';
  const copy = iconButton('copy', '复制验证码', 'copy-totp', { id: item.id });
  cell.append(code, buildRing(), copy);
  return cell;
}

function buildTagBadges(tags) {
  const wrap = el('div', 'tags');
  if (!tags || tags.length === 0) {
    const b = el('button', 'tag', '未分组');
    b.type = 'button';
    b.dataset.action = 'jump-scope';
    b.dataset.scope = '__UNTAGGED__';
    wrap.appendChild(b);
    return wrap;
  }
  for (const t of tags) {
    const b = el('button', 'tag', t);
    b.type = 'button';
    b.dataset.action = 'jump-scope';
    b.dataset.scope = t;
    wrap.appendChild(b);
  }
  return wrap;
}

function buildIdentity(item) {
  const wrap = el('div', 'row-id');
  const name = displayName(item);
  wrap.appendChild(el('div', 'avatar', item.broken ? '!' : name.slice(0, 1).toUpperCase()));
  const text = el('div', 'row-text');
  const nameEl = el('div', 'row-name tx', name);
  nameEl.title = name;
  text.appendChild(nameEl);
  const sub = el('div', 'row-sub tx');
  if (item.broken) {
    sub.textContent = 'ID ' + item.id + ' · 原始密文完好';
  } else {
    sub.textContent = item.email || (item.account ? '未填邮箱' : '');
    if (item.encryption_version === 'v1') sub.textContent += ' · 旧版密文';
  }
  text.appendChild(sub);
  if (!item.broken && item.tags && item.tags.length > 0) text.appendChild(buildTagBadges(item.tags));
  wrap.appendChild(text);
  return wrap;
}

function buildSecretCell(item, field, label) {
  const cell = el('div', 'cell');
  cell.appendChild(el('span', 'cell-label', label));
  const value = cachedSecret(item.id, field);
  const shown = isRevealed(item.id, field) && value !== null;
  const val = el('span', 'cell-val mono tx' + (shown ? '' : ' masked'), shown ? value : MASK);
  cell.appendChild(val);
  const btns = el('div', 'cell-btns');
  btns.append(
    iconButton(shown ? 'eyeOff' : 'eye', shown ? '隐藏' : '查看', 'toggle', { id: item.id, field }),
    iconButton('copy', '复制' + label, 'copy', { id: item.id, field }),
  );
  cell.appendChild(btns);
  return cell;
}

function buildRow(item) {
  const row = el('article', 'row');
  const open = state.expanded.has(item.id);
  if (item.broken) row.classList.add('is-broken');
  if (open) row.classList.add('is-open');
  if (!item.broken && item.has_totp) row.setAttribute('data-totp-id', item.id);

  row.appendChild(buildIdentity(item));

  if (item.broken) {
    row.appendChild(el('div', 'cell-label', '用当前密钥解不开'));
    const actions = el('div', 'row-actions');
    const del = iconButton('trash', '删除这条记录', 'delete', { id: item.id });
    del.classList.add('danger');
    actions.appendChild(del);
    row.appendChild(actions);
    return row;
  }

  row.appendChild(buildSecretCell(item, 'password', '密码'));
  row.appendChild(buildOtpCell(item));

  const actions = el('div', 'row-actions');
  const expand = el('button', 'icon-btn' + (open ? ' is-flipped' : ''));
  expand.type = 'button';
  expand.dataset.action = 'expand';
  expand.dataset.id = item.id;
  expand.dataset.icon = 'chevron';
  expand.title = open ? '收起详情' : '展开详情';
  expand.setAttribute('aria-label', expand.title);
  expand.setAttribute('aria-expanded', String(open));
  expand.appendChild(icon('chevron', 16));
  const del = iconButton('trash', '删除', 'delete', { id: item.id });
  del.classList.add('danger');
  actions.append(expand, iconButton('edit', '编辑', 'edit', { id: item.id }), del);
  row.appendChild(actions);

  if (open) row.appendChild(buildDrawer(item));
  return row;
}

function buildField(item, label, field, value, opts = {}) {
  const row = el('div', 'field');
  const content = el('div', 'field-text');
  content.appendChild(el('div', 'field-name', label));
  const val = el('div', 'field-val tx' + (opts.mono ? ' mono' : '') + (opts.masked ? ' masked' : '') + (opts.muted ? ' muted' : ''), value);
  if (!opts.sensitive && !opts.masked && !opts.muted && value) val.title = value;
  content.appendChild(val);
  row.appendChild(content);

  const btns = el('div', 'cell-btns');
  if (opts.toggle) {
    btns.appendChild(iconButton(opts.masked ? 'eye' : 'eyeOff', opts.masked ? '查看' : '隐藏', 'toggle', { id: item.id, field }));
  }
  if (!opts.muted) {
    btns.appendChild(iconButton('copy', '复制' + label, 'copy', { id: item.id, field }));
  }
  row.appendChild(btns);
  return row;
}

function buildFields(item) {
  const grid = el('div', 'fields');
  grid.appendChild(buildField(item, '账号', 'account', item.account || '未填写', { muted: !item.account }));
  grid.appendChild(buildField(item, '邮箱', 'email', item.email || '未填写', { muted: !item.email }));

  const pwd = cachedSecret(item.id, 'password');
  const pwdShown = isRevealed(item.id, 'password') && pwd !== null;
  grid.appendChild(buildField(item, '密码', 'password', pwdShown ? pwd : MASK, { mono: true, masked: !pwdShown, toggle: true, sensitive: true }));

  if (item.has_totp) {
    const seed = cachedSecret(item.id, 'totp_secret');
    const seedShown = isRevealed(item.id, 'totp_secret') && seed !== null;
    grid.appendChild(buildField(item, '2FA 种子', 'totp_secret', seedShown ? seed : MASK, { mono: true, masked: !seedShown, toggle: true, sensitive: true }));
  } else {
    grid.appendChild(buildField(item, '2FA 种子', 'totp_secret', '未设置', { muted: true }));
  }
  return grid;
}

function buildDrawer(item) {
  const drawer = el('div', 'drawer');
  drawer.appendChild(buildFields(item));
  const meta = el('div', 'drawer-meta');
  meta.appendChild(el('span', '', item.has_totp
    ? item.totp_algorithm + ' · ' + item.totp_digits + ' 位 · ' + item.totp_period + ' 秒一换'
    : '没有 2FA，需要的话在编辑里补上'));
  const updated = new Date(item.updated_at).toLocaleString('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  });
  meta.appendChild(el('span', '', '更新于 ' + updated));
  drawer.appendChild(meta);
  return drawer;
}

function buildCard(item) {
  const card = el('article', 'card');
  if (item.broken) card.classList.add('is-broken');
  if (!item.broken && item.has_totp) card.setAttribute('data-totp-id', item.id);

  const head = el('div', 'card-head');
  head.appendChild(buildIdentity(item));
  const actions = el('div', 'row-actions');
  if (!item.broken) actions.appendChild(iconButton('edit', '编辑', 'edit', { id: item.id }));
  const del = iconButton('trash', '删除', 'delete', { id: item.id });
  del.classList.add('danger');
  actions.appendChild(del);
  head.appendChild(actions);
  card.appendChild(head);

  if (item.broken) {
    card.appendChild(el('p', 'card-meta', '用当前密钥解不开这条记录（ID ' + item.id + '），原始密文没被动过。'));
    return card;
  }

  card.appendChild(buildOtpCell(item));
  card.appendChild(buildFields(item));

  const updated = new Date(item.updated_at).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  card.appendChild(el('div', 'card-meta', '更新于 ' + updated));
  return card;
}

/* ---------- 列表事件 ---------- */
async function handleListClick(e) {
  const target = e.target.closest('[data-action]');
  if (!target) return;
  const action = target.dataset.action;

  if (action === 'jump-scope') {
    setScope(target.dataset.scope);
    return;
  }

  const id = target.dataset.id;
  const field = target.dataset.field;
  const item = state.accounts.find((a) => a.id === id);
  if (!item) return;

  if (action === 'expand') {
    if (state.expanded.has(id)) state.expanded.delete(id);
    else state.expanded.add(id);
    render();
  } else if (action === 'edit') {
    openAccountModal(item);
  } else if (action === 'delete') {
    openDeleteModal(item);
  } else if (action === 'toggle' && field) {
    const key = id + ':' + field;
    if (isRevealed(id, field)) {
      if (state.allRevealed) {
        state.allRevealed = false;
        $('toggleAllSecretsBtn').textContent = '全部显示明文';
        state.revealed.clear();
        for (const acc of state.accounts) {
          if (acc.broken) continue;
          state.revealed.add(acc.id + ':password');
          if (acc.has_totp) state.revealed.add(acc.id + ':totp_secret');
        }
      }
      state.revealed.delete(key);
      dropCachedSecret(id, field);
      render();
    } else {
      const ctx = revealContextSnapshot();
      try {
        const value = await ensureSecret(id, field);
        if (!revealContextAlive(ctx) || value === null) return;
        if (!state.accounts.some((a) => a.id === id && !a.broken)) return;
        state.revealed.add(key);
        render();
      } catch (err) {
        if (!revealContextAlive(ctx)) return;
        toast(err.message || '读取失败', 'error');
      }
    }
  } else if (action === 'copy' && field) {
    const labels = { account: '账号', email: '邮箱', password: '密码', totp_secret: '2FA 种子' };
    const sensitive = field === 'password' || field === 'totp_secret';
    const ctx = revealContextSnapshot();
    try {
      const value = sensitive ? await ensureSecret(id, field) : (item[field] || '');
      if (!revealContextAlive(ctx)) return;
      if (value === null) return;
      if (!state.accounts.some((a) => a.id === id && !a.broken)) return;
      if (!value) { toast('这一项是空的', 'error'); return; }
      await copyText(value, labels[field], sensitive, target);
      if (sensitive && !isRevealed(id, field) && revealContextAlive(ctx)) dropCachedSecret(id, field);
    } catch (err) {
      if (!revealContextAlive(ctx)) return;
      toast(err.message || '复制失败', 'error');
    }
  } else if (action === 'copy-totp') {
    const box = target.closest('[data-totp-id]');
    const codeEl = box ? box.querySelector('.otp-code') : null;
    const raw = codeEl ? codeEl.dataset.rawCode : '';
    if (!raw) { toast('验证码还在同步，稍等一下', 'error'); return; }
    await copyText(raw, '验证码', true, target);
  }
}

/* ---------- 本地增量更新：增删改后用接口返回的元数据就地改，不再整表重拉 ---------- */
function upsertAccountLocally(account) {
  if (!account || !account.id) return;
  const idx = state.accounts.findIndex((a) => a.id === account.id);
  if (idx >= 0) state.accounts[idx] = account;
  else state.accounts.unshift(account);
  for (const t of account.tags || []) {
    if (!state.tags.some((x) => x.toLowerCase() === t.toLowerCase())) state.tags.push(t);
  }
  delete state.totpMap[account.id];
  resetTotpRequests();
  if (account.has_totp) requestTotp([account.id]);
  saveSnapshot();
}

/* ---------- 账号弹窗 ---------- */
function renderTagPicker(containerId, selected) {
  const wrap = $(containerId);
  wrap.replaceChildren();
  if (state.tags.length === 0) {
    wrap.appendChild(el('span', 'hint mt-0', '还没有标签，在下面直接输入就行'));
    return;
  }
  for (const tag of state.tags) {
    const chip = el('button', 'tag-chip' + (selected.has(tag) ? ' selected' : ''), tag);
    chip.type = 'button';
    chip.setAttribute('aria-pressed', String(selected.has(tag)));
    chip.addEventListener('click', () => {
      if (selected.has(tag)) selected.delete(tag);
      else selected.add(tag);
      renderTagPicker(containerId, selected);
    });
    wrap.appendChild(chip);
  }
}

function setPasswordVisibility(input, btn, visible) {
  input.type = visible ? 'text' : 'password';
  btn.replaceChildren(icon(visible ? 'eyeOff' : 'eye', 16));
  btn.dataset.icon = visible ? 'eyeOff' : 'eye';
}

function openAccountModal(item = null) {
  state.seedPreviewSeq += 1;
  $('modalError').classList.add('hidden');
  $('editAccountId').value = item ? item.id : '';
  $('editAccountVersion').value = item ? String(item.version || 1) : '';
  $('modalTitle').textContent = item ? '编辑账号' : '新增账号';
  $('fieldAccount').value = item ? item.account : '';
  $('fieldEmail').value = item ? item.email : '';
  $('fieldPassword').value = '';
  $('fieldPassword').required = !item;
  setPasswordVisibility($('fieldPassword'), $('toggleModalPwd'), false);
  $('pwdOptionalHint').textContent = item ? '可留空' : '必填';
  $('fieldTotpSecret').value = '';
  $('fieldTotpSecret').disabled = false;
  $('fieldCustomTags').value = '';
  $('seedPreview').classList.add('hidden');
  $('editPwdHint').classList.toggle('hidden', !item);
  $('editSeedHint').classList.toggle('hidden', !item);
  $('editSeedHint').textContent = item && item.has_totp ? '留空表示保持原有种子不变。' : '留空表示这条账号不设 2FA。';
  state.clearTotp = false;
  const hasSeed = Boolean(item && item.has_totp);
  $('seedManageRow').classList.toggle('hidden', !hasSeed);
  $('clearTotpBtn').textContent = '清除 2FA';
  $('seedStateText').textContent = hasSeed ? '这条账号已设置 2FA 种子' : '';
  $('seedStateText').classList.remove('warn-text');

  const algo = item ? (item.totp_algorithm || 'SHA1') : 'SHA1';
  const digits = item ? (item.totp_digits || 6) : 6;
  const period = item ? (item.totp_period || 30) : 30;
  $('fieldTotpAlgorithm').value = algo;
  $('fieldTotpDigits').value = String(digits);
  $('fieldTotpPeriod').value = String(period);
  $('totpAdvanced').open = algo !== 'SHA1' || digits !== 6 || period !== 30;

  state.modalTags = new Set();
  if (item && Array.isArray(item.tags)) {
    for (const t of item.tags) state.modalTags.add(t);
  } else if (!item && state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__' && state.scope !== '__OVERVIEW__') {
    state.modalTags.add(state.scope);
  }
  renderTagPicker('modalTagPicker', state.modalTags);

  openModal('accountModal', $('fieldAccount'));
}

function closeAccountModal() {
  state.seedPreviewSeq += 1;
  $('accountModal').classList.add('hidden');
  $('fieldPassword').value = '';
  $('fieldTotpSecret').value = '';
  $('seedPreviewCode').textContent = '';
  $('fieldTotpSecret').disabled = false;
  state.clearTotp = false;
  restoreFocus();
}

function setClearTotpState(on) {
  state.clearTotp = Boolean(on);
  const btn = $('clearTotpBtn');
  const hint = $('seedStateText');
  const field = $('fieldTotpSecret');
  if (state.clearTotp) {
    btn.textContent = '撤销清除';
    hint.textContent = '保存后会删除这条账号的 2FA 种子';
    hint.classList.add('warn-text');
    field.value = '';
    field.disabled = true;
    $('seedPreview').classList.add('hidden');
  } else {
    btn.textContent = '清除 2FA';
    hint.textContent = '这条账号已设置 2FA 种子';
    hint.classList.remove('warn-text');
    field.disabled = false;
  }
}

async function updateSeedPreview() {
  // L-2：每次输入/参数变化都换代；await 返回后必须仍是同一请求、同一会话且弹窗仍打开，旧预览码不得覆盖新输入。
  const seq = ++state.seedPreviewSeq;
  const epoch = state.sessionEpoch;
  const zkEpoch = state.zk.epoch;
  const raw = $('fieldTotpSecret').value.trim();
  const box = $('seedPreview');
  if (!raw) { box.classList.add('hidden'); return; }
  const parsed = parseTotpInputClient(raw);
  box.classList.remove('hidden');
  if (parsed.error) {
    $('seedPreviewLabel').textContent = parsed.error;
    $('seedPreviewCode').textContent = '';
    return;
  }
  if (parsed.fromUri) {
    $('fieldTotpAlgorithm').value = parsed.algorithm;
    $('fieldTotpDigits').value = String(parsed.digits);
    $('fieldTotpPeriod').value = String(parsed.period);
  }
  const code = await computeClientTotp(parsed).catch(() => null);
  if (seq !== state.seedPreviewSeq || epoch !== state.sessionEpoch || zkEpoch !== state.zk.epoch
    || state.authenticated !== true || $('accountModal').classList.contains('hidden')) return;
  $('seedPreviewLabel').textContent = '当前验证码（' + parsed.algorithm + ' · ' + parsed.digits + ' 位 · ' + parsed.period + ' 秒）';
  $('seedPreviewCode').textContent = code ? formatCode(code) : '';
}

function openDeleteModal(item) {
  state.deletingId = item.id;
  const label = item.account || item.email || item.id;
  $('deleteConfirmText').textContent = '「' + label + '」会被永久删除，删掉就找不回来了。';
  openModal('deleteModal', $('cancelDeleteBtn'));
}

function closeDeleteModal() {
  state.deletingId = null;
  $('deleteModal').classList.add('hidden');
  restoreFocus();
}

/* ---------- 密码确认弹窗 ---------- */
function askPassword(text, onSubmit) {
  $('pwdModalText').textContent = text;
  $('pwdModalInput').value = '';
  $('pwdModalError').classList.add('hidden');
  state.pwdModalSubmit = onSubmit;
  openModal('pwdModal', $('pwdModalInput'));
}

function closePwdModal() {
  state.pwdModalSubmit = null;
  $('pwdModalInput').value = '';
  $('pwdModal').classList.add('hidden');
  restoreFocus();
}

/* ---------- 标签管理 ---------- */
function openTagManageModal() {
  $('tagManageError').classList.add('hidden');
  $('newTagNameInput').value = '';
  renderTagManage();
  openModal('tagManageModal', $('newTagNameInput'));
}

function tagError(message) {
  const box = $('tagManageError');
  box.textContent = message;
  box.classList.remove('hidden');
}

function renderTagManage() {
  const preset = $('presetTagChips');
  preset.replaceChildren();
  for (const name of PRESET_PLATFORMS) {
    if (state.tags.some((t) => t.toLowerCase() === name.toLowerCase())) continue;
    const chip = el('button', 'tag-chip', '+ ' + name);
    chip.type = 'button';
    chip.addEventListener('click', () => createTag(name));
    preset.appendChild(chip);
  }

  const list = $('tagManageList');
  list.replaceChildren();
  if (state.tags.length === 0) {
    list.appendChild(el('p', 'hint mt-0', '还没有标签。上面输入名字，或者点常用平台加一个。'));
    return;
  }
  for (const tag of state.tags) list.appendChild(buildTagManageRow(tag));
}

/* ---------- v3 标签操作：全部在客户端解密后按条串行回写密文（不再调用 /api/tags） ---------- */
function zkCheckTagName(name) {
  if (!name || name.length > AVZK.LIMITS.tag) throw new Error('标签名称不能为空且不能超过 ' + AVZK.LIMITS.tag + ' 个字符');
  if (AVZK.isReservedCustomTagName(name)) throw new Error('不能使用系统保留分组名');
}

// M-5：从 409/tags_version_conflict 的响应（或回源 GET）取最新目录密文与版本；标签版本是独立 CAS，绝不静默覆盖。
async function zkLatestTagsFromConflict(err, ctx) {
  let version = err && err.data && Number.isInteger(err.data.currentVersion) ? err.data.currentVersion : null;
  let cipher = err && err.data && typeof err.data.tagsCiphertext === 'string' ? err.data.tagsCiphertext : null;
  if (version === null || cipher === null) {
    const snap = await apiFetch('/api/zk/records');
    zkRequireContext(ctx);
    version = Number.isInteger(snap && snap.tagsVersion) ? snap.tagsVersion : 0;
    cipher = snap && typeof snap.tagsCiphertext === 'string' ? snap.tagsCiphertext : null;
  }
  let latest = [];
  if (cipher) {
    try {
      latest = AVZK.normalizeTags(await AVZK.decryptTags(ctx.vaultKey, cipher));
    } catch {
      const e = new Error('标签目录发生版本冲突，且服务器上的最新标签密文无法解密');
      e.code = 'TAGS_VERSION_CONFLICT';
      e.currentVersion = version;
      throw e;
    }
    zkRequireContext(ctx);
  }
  return { version, latest };
}

/* M-5 残留（容量）：normalizeTags 会按本端输入顺序静默截断到 20 个。409 合并若把服务器目录放前面，
 * 本端请求的新标签排在第 21 个就会被悄悄丢弃。下面保留原始请求标签并显式记录被容量取舍掉的标签。 */
function zkNormalizedTagNamesAll(rawTags) {
  if (!Array.isArray(rawTags)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawTags) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim().slice(0, AVZK.LIMITS.tag);
    if (!trimmed || AVZK.isReservedCustomTagName(trimmed)) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

function zkTagsCapacityError(message, details = {}) {
  const e = new Error(message);
  e.code = 'TAGS_CAPACITY_CONFLICT';
  Object.assign(e, details);
  return e;
}

function zkMissingRequestedTags(tags, requested) {
  const kept = new Set((tags || []).map((t) => String(t).toLowerCase()));
  return (requested || []).filter((t) => !kept.has(String(t).toLowerCase()));
}

/** 并集超容量时：preferred（本端请求）整体在前优先保留，再按输入顺序接纳 incoming（服务器最新目录）。 */
function zkMergeTagsForCapacity(preferred, incoming) {
  const unique = [];
  const seen = new Set();
  for (const t of [...(preferred || []), ...(incoming || [])]) {
    if (typeof t !== 'string') continue;
    const key = t.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(t);
  }
  const tags = AVZK.normalizeTags(unique);
  const kept = new Set(tags.map((t) => t.toLowerCase()));
  return { tags, dropped: unique.filter((t) => !kept.has(t.toLowerCase())) };
}

/**
 * 写 zk_tags（必须带当前 tagsVersion）。options.mergeOnConflict=true 用于纯新增/并入标签的操作：
 * 409 时解密响应里的最新目录，在 20 个上限内优先保留本端请求的标签，再尽量接纳服务器目录；被容量取舍掉的
 * 标签通过 droppedTags/capacityWarning 如实返回，调用方必须提示用户，不能当作无冲突的完整合并。
 * 若归一化后的结果缺少任一请求标签，直接抛 TAGS_CAPACITY_CONFLICT，绝不把截断后的内容当成功写入/上报。
 * 其他操作（重命名/删除）遇 409 抛 TAGS_VERSION_CONFLICT，由调用方回源刷新并明确报冲突，不静默覆盖。
 * 锁后（ctx 失效）一律抛 STALE_CONTEXT，不把结果写回本地。
 */
async function zkPersistTags(nextTags, ctx, options = {}) {
  if (!ctx) ctx = zkRequestContext();
  zkRequireContext(ctx);
  const mergeOnConflict = options.mergeOnConflict === true;
  const allowPartialCapacity = options.allowPartialCapacity === true;
  // options.requestedTags：调用方传入归一化前的完整请求清单（例如备份恢复的完整并集），避免被预截断后丢失告警证据。
  const fullRequested = zkNormalizedTagNamesAll(options.requestedTags !== undefined ? options.requestedTags : nextTags);
  const tagLimit = AVZK.LIMITS.tagsPerAccount;
  const overflowDropped = [];
  let requestedAll = fullRequested;
  if (fullRequested.length > tagLimit) {
    if (!allowPartialCapacity) {
      throw zkTagsCapacityError('标签目录上限为 ' + tagLimit + ' 个：本次请求包含 ' + fullRequested.length + ' 个不同标签，未写入服务器，请先清理不再使用的标签后重试', { requestedCount: fullRequested.length, limit: tagLimit });
    }
    // 仅备份恢复等「恢复语义」允许做有损但有明确告警的容量取舍：保留优先级最高的前 20 个，其余进入 droppedTags。
    requestedAll = fullRequested.slice(0, tagLimit);
    for (const t of fullRequested.slice(tagLimit)) overflowDropped.push(t);
  }
  const requested = requestedAll.slice();
  let desired = AVZK.normalizeTags(nextTags);
  let version = Number.isInteger(state.zk.tagsVersion) ? state.zk.tagsVersion : 0;
  const capacityDropped = [];
  const noteCapacityDropped = (names) => {
    for (const name of names || []) {
      if (!capacityDropped.some((t) => t.toLowerCase() === name.toLowerCase())) capacityDropped.push(name);
    }
  };
  noteCapacityDropped(overflowDropped);
  const maxAttempts = 4;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    zkRequireContext(ctx);
    const missingBeforeSend = zkMissingRequestedTags(desired, requested);
    if (missingBeforeSend.length > 0) {
      throw zkTagsCapacityError('标签目录合并后无法保留本端请求的标签「' + missingBeforeSend.join('、') + '」（上限 ' + tagLimit + ' 个）；未写入且未报告成功，请先清理标签后重试', { missingTags: missingBeforeSend, tagsVersion: version, limit: tagLimit });
    }
    const ciphertext = await AVZK.encryptTags(ctx.vaultKey, desired);
    zkRequireContext(ctx);
    let res;
    try {
      res = await apiFetch('/api/zk/tags', { method: 'PUT', body: JSON.stringify({ ciphertext, version }) });
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      const isTagsConflict = Boolean(err && err.status === 409 && err.data && err.data.code === 'tags_version_conflict');
      if (!isTagsConflict) throw err;
      const latestInfo = await zkLatestTagsFromConflict(err, ctx);
      version = latestInfo.version;
      if (!mergeOnConflict) {
        const ce = new Error('标签目录已被其他设备修改（版本冲突），已停止覆盖');
        ce.code = 'TAGS_VERSION_CONFLICT';
        ce.currentVersion = version;
        ce.latestTags = latestInfo.latest;
        throw ce;
      }
      // 纯新增/并入语义：容量内优先保留本端请求，再接纳服务器最新目录；丢弃了谁必须让调用方如实提示。
      const merged = zkMergeTagsForCapacity(desired, latestInfo.latest);
      noteCapacityDropped(merged.dropped);
      desired = merged.tags;
      continue;
    }
    if (!zkContextAlive(ctx)) throw zkStaleError();
    const finalKeys = new Set(desired.map((t) => t.toLowerCase()));
    const missingAfter = zkMissingRequestedTags(desired, requested);
    if (missingAfter.length > 0) {
      // 正常不会到达（发送前已校验）；即便服务器返回 2xx，也绝不把丢失请求标签的结果上报成功。
      throw zkTagsCapacityError('标签目录保存结果未能保留本端请求的标签「' + missingAfter.join('、') + '」；未计为成功，请回源核对目录', { missingTags: missingAfter, tagsVersion: version, limit: tagLimit });
    }
    const droppedTags = capacityDropped.filter((t) => !finalKeys.has(t.toLowerCase()));
    const overflowDroppedFinal = overflowDropped.filter((t) => !finalKeys.has(t.toLowerCase()));
    const capacityWarning = droppedTags.length > 0
      ? (allowPartialCapacity
        ? '标签目录已达上限（' + tagLimit + ' 个）：本次请求共涉及 ' + fullRequested.length + ' 个不同标签，按优先级仅保留了 ' + requestedAll.length + ' 个，未能纳入目录的标签「' + droppedTags.join('、') + '」'
        : '标签目录已达上限（' + tagLimit + ' 个）：冲突合并时已优先保留本端请求的标签，但未能纳入其他端/服务器原有标签「' + droppedTags.join('、') + '」')
      : '';
    const newVersion = Number.isInteger(res && res.tagsVersion) ? res.tagsVersion : version + 1;
    // 并发标签写入的 2xx 可能乱序到达：版本只前进不回退（否则下一次写入会拿旧版本触发无谓 409）。
    state.zk.tagsVersion = Math.max(Number.isInteger(state.zk.tagsVersion) ? state.zk.tagsVersion : 0, newVersion);
    state.zk.tagsBroken = false; // 已成功写入可解密的标签目录密文
    return { ok: true, tags: desired, tagsVersion: state.zk.tagsVersion, tagsCiphertext: res && typeof res.tagsCiphertext === 'string' ? res.tagsCiphertext : ciphertext, droppedTags, overflowDropped: overflowDroppedFinal, requestedCount: fullRequested.length, capacityWarning };
  }
  const e = new Error('标签目录被其他设备反复修改，保存未成功，请刷新后重试');
  e.code = 'TAGS_VERSION_CONFLICT';
  throw e;
}

async function zkCreateTag(clean) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  zkCheckTagName(clean);
  if (state.tags.some((t) => t.toLowerCase() === clean.toLowerCase())) throw new Error('该标签已存在');
  const candidate = AVZK.normalizeTags([...state.tags, clean]);
  if (!candidate.some((t) => t.toLowerCase() === clean.toLowerCase())) {
    throw zkTagsCapacityError('标签数量已达上限（' + AVZK.LIMITS.tagsPerAccount + ' 个），无法新增「' + clean + '」；未写入目录，请先清理不再使用的标签', { limit: AVZK.LIMITS.tagsPerAccount });
  }
  const saved = await zkPersistTags(candidate, ctx, { mergeOnConflict: true });
  if (!zkContextAlive(ctx)) throw zkStaleError();
  // 并发新增时旧成功回包可能较晚到达：与当前本地目录取并集，不丢掉另一请求已写入的标签。
  state.tags = zkUnionTags(state.tags, saved.tags);
  return saved;
}

/** 重命名标签：逐个更新带旧标签的账号（PUT + 乐观锁），全部成功后才更新标签列表密文。 */
async function zkRenameTag(oldName, newName) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  zkCheckTagName(newName);
  const oldLower = oldName.toLowerCase();
  const newLower = newName.toLowerCase();
  let updated = 0;
  let conflicts = 0;
  let failed = 0;
  let lastError = null;
  const affectedIds = state.accounts
    .filter((a) => !a.broken && Array.isArray(a.tags) && a.tags.some((t) => t.toLowerCase() === oldLower))
    .map((a) => a.id);
  for (const id of affectedIds) {
    if (!zkContextAlive(ctx)) throw zkStaleError();
    const current = state.accounts.find((a) => a.id === id && !a.broken);
    if (!current) continue;
    const curTags = Array.isArray(current.tags) ? current.tags : [];
    if (!curTags.some((t) => t.toLowerCase() === oldLower)) continue;
    const nextTags = AVZK.normalizeTags(curTags.map((t) => (t.toLowerCase() === oldLower ? newName : t)));
    const nextData = { ...current, tags: nextTags, updated_at: zkNowMs() };
    try {
      const saved = await zkUpdateAccountRecord(current.id, current.version || 1, nextData, ctx);
      if (!zkReplaceLocalAccount(current.id, nextData, saved.version, ctx)) throw zkStaleError();
      updated++;
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      if (err && (err.status === 409 || err.status === 404)) conflicts++;
      else { failed++; lastError = err; }
    }
  }
  if (conflicts > 0 || failed > 0) {
    await loadZkAccounts();
    if (!zkContextAlive(ctx)) throw zkStaleError();
  }
  const replaced = [];
  const seen = new Set();
  const push = (x) => { const k = x.toLowerCase(); if (!seen.has(k)) { seen.add(k); replaced.push(x); } };
  for (const t of state.tags) { if (t.toLowerCase() === oldLower) push(newName); else push(t); }
  push(newName);
  let desired = AVZK.normalizeTags(replaced);
  if (conflicts > 0 || failed > 0) {
    const stillOld = state.accounts.some((a) => !a.broken && (a.tags || []).some((t) => t.toLowerCase() === oldLower));
    const hasNew = state.accounts.some((a) => !a.broken && (a.tags || []).some((t) => t.toLowerCase() === newLower));
    if (stillOld && !desired.some((t) => t.toLowerCase() === oldLower)) desired = AVZK.normalizeTags([...desired, oldName]);
    if (hasNew && !desired.some((t) => t.toLowerCase() === newLower)) desired = AVZK.normalizeTags([...desired, newName]);
  }
  let persistError = null;
  let tagsConflict = false;
  try {
    const saved = await zkPersistTags(desired, ctx, { mergeOnConflict: false });
    if (!zkContextAlive(ctx)) throw zkStaleError();
    state.tags = saved.tags;
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    if (err && err.code === 'TAGS_VERSION_CONFLICT') {
      tagsConflict = true;
      // M-5：标签目录被其他设备改过——回源取最新账号/标签后刷新；不覆盖对方目录。
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    } else {
      persistError = (err && err.message) || '标签列表保存失败';
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    }
  }
  return { updated, conflicts, failed, lastError, persistError, tagsConflict, tagsVersion: state.zk.tagsVersion };
}

/** 删除标签：逐个从账号 tags 移除（PUT + 乐观锁），全部成功后才更新标签列表密文。 */
async function zkDeleteTag(name) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  const lower = name.toLowerCase();
  let updated = 0;
  let conflicts = 0;
  let failed = 0;
  let lastError = null;
  const affectedIds = state.accounts
    .filter((a) => !a.broken && Array.isArray(a.tags) && a.tags.some((t) => t.toLowerCase() === lower))
    .map((a) => a.id);
  for (const id of affectedIds) {
    if (!zkContextAlive(ctx)) throw zkStaleError();
    const current = state.accounts.find((a) => a.id === id && !a.broken);
    if (!current) continue;
    const curTags = Array.isArray(current.tags) ? current.tags : [];
    if (!curTags.some((t) => t.toLowerCase() === lower)) continue;
    const nextTags = AVZK.normalizeTags(curTags.filter((t) => t.toLowerCase() !== lower));
    const nextData = { ...current, tags: nextTags, updated_at: zkNowMs() };
    try {
      const saved = await zkUpdateAccountRecord(current.id, current.version || 1, nextData, ctx);
      if (!zkReplaceLocalAccount(current.id, nextData, saved.version, ctx)) throw zkStaleError();
      updated++;
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      if (err && (err.status === 409 || err.status === 404)) conflicts++;
      else { failed++; lastError = err; }
    }
  }
  if (conflicts > 0 || failed > 0) {
    await loadZkAccounts();
    if (!zkContextAlive(ctx)) throw zkStaleError();
  }
  let desired = state.tags.filter((t) => t.toLowerCase() !== lower);
  if (conflicts > 0 || failed > 0) {
    // 冲突账号仍带旧标签：标签列表保留旧名，避免这些账号在侧栏里失去归属；重试即可收敛。
    if (state.accounts.some((a) => !a.broken && (a.tags || []).some((t) => t.toLowerCase() === lower))) {
      desired = AVZK.normalizeTags([...desired, name]);
    }
  }
  let persistError = null;
  let tagsConflict = false;
  try {
    const saved = await zkPersistTags(desired, ctx, { mergeOnConflict: false });
    if (!zkContextAlive(ctx)) throw zkStaleError();
    state.tags = saved.tags;
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    if (err && err.code === 'TAGS_VERSION_CONFLICT') {
      tagsConflict = true;
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    } else {
      persistError = (err && err.message) || '标签列表保存失败';
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    }
  }
  return { updated, conflicts, failed, lastError, persistError, tagsConflict, tagsVersion: state.zk.tagsVersion };
}

function buildTagManageRow(tag) {
  const row = el('div', 'tag-row');
  const count = state.accounts.filter((a) => inScope(a, tag)).length;
  row.append(
    el('span', 'tag-row-name tx', tag),
    el('span', 'tag-row-count', count + ' 个账号'),
  );

  const rename = el('button', 'btn sm', '重命名');
  rename.type = 'button';
  const del = el('button', 'btn sm', '删除');
  del.type = 'button';
  row.append(rename, del);

  rename.addEventListener('click', () => {
    const input = el('input', 'input');
    input.type = 'text';
    input.maxLength = 32;
    input.value = tag;
    input.id = 'tagRenameInput';
    input.setAttribute('aria-label', '新的标签名');
    const save = el('button', 'btn sm primary', '保存');
    save.type = 'button';
    const cancel = el('button', 'btn sm', '取消');
    cancel.type = 'button';
    row.replaceChildren(input, save, cancel);
    input.focus();
    input.select();
    const restore = () => renderTagManage();
    cancel.addEventListener('click', restore);
    const submit = async () => {
      const next = input.value.trim();
      if (!next || next === tag) { restore(); return; }
      if (zkIsActive()) {
        const ctx = zkRequestContext();
        try {
          const r = await zkRenameTag(tag, next);
          if (!zkContextAlive(ctx)) return;
          const hasIssue = r.conflicts > 0 || r.failed > 0 || r.persistError || r.tagsConflict;
          if (r.updated > 0 && state.scope === tag && !hasIssue) state.scope = next;
          if (hasIssue) {
            render();
            renderTagManage();
            let msg = '标签重命名未全部完成：已更新 ' + r.updated + ' 条';
            if (r.conflicts > 0) msg += '，' + r.conflicts + ' 条因版本冲突未写入';
            if (r.failed > 0) msg += '，' + r.failed + ' 条写入失败' + (r.lastError && r.lastError.message ? '（' + r.lastError.message + '）' : '');
            if (r.tagsConflict) msg += '；标签目录版本冲突（409），其他设备刚修改了标签目录，未覆盖对方修改';
            if (r.persistError) msg += '；标签列表保存失败：' + r.persistError;
            msg += '。列表已按服务器最新数据刷新，请核对后重试。';
            tagError(msg);
            return;
          }
          toast('已改名为「' + next + '」');
          render();
          renderTagManage();
          return;
        } catch (err) {
          if (!zkContextAlive(ctx)) return;
          if (err && err.code === 'TAGS_VERSION_CONFLICT') {
            await loadZkAccounts();
            if (!zkContextAlive(ctx)) return;
            render();
            renderTagManage();
            tagError('标签目录版本冲突（409）：标签已被其他设备修改，列表已刷新，请核对后重试。');
            return;
          }
          renderTagManage();
          tagError(err.message || '重命名失败');
          return;
        }
      }
      try {
        await apiFetch('/api/tags', { method: 'PUT', body: JSON.stringify({ oldName: tag, newName: next }) });
        if (state.scope === tag) state.scope = next;
        toast('已改名为「' + next + '」');
        await loadAccounts();
        renderTagManage();
      } catch (err) {
        restore();
        tagError(err.message || '重命名失败');
      }
    };
    save.addEventListener('click', submit);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); submit(); }
      if (e.key === 'Escape') { e.preventDefault(); restore(); }
    });
  });

  del.addEventListener('click', () => {
    const text = el('span', 'tag-row-name', '删除「' + tag + '」？账号会留着，只是不再属于这个标签。');
    const yes = el('button', 'btn sm danger', '删除');
    yes.type = 'button';
    const no = el('button', 'btn sm', '取消');
    no.type = 'button';
    row.replaceChildren(text, yes, no);
    yes.addEventListener('click', async () => {
      if (zkIsActive()) {
        const ctx = zkRequestContext();
        try {
          const r = await zkDeleteTag(tag);
          if (!zkContextAlive(ctx)) return;
          const hasIssue = r.conflicts > 0 || r.failed > 0 || r.persistError || r.tagsConflict;
          if (state.scope === tag && !hasIssue) state.scope = '__OVERVIEW__';
          if (hasIssue) {
            render();
            renderTagManage();
            let msg = '标签删除未全部完成：已从 ' + r.updated + ' 条账号移除';
            if (r.conflicts > 0) msg += '，' + r.conflicts + ' 条因版本冲突未写入';
            if (r.failed > 0) msg += '，' + r.failed + ' 条写入失败' + (r.lastError && r.lastError.message ? '（' + r.lastError.message + '）' : '');
            if (r.tagsConflict) msg += '；标签目录版本冲突（409），其他设备刚修改了标签目录，未覆盖对方修改';
            if (r.persistError) msg += '；标签列表保存失败：' + r.persistError;
            msg += '。列表已按服务器最新数据刷新，请核对后重试。';
            tagError(msg);
            return;
          }
          toast('标签已删除');
          render();
          renderTagManage();
          return;
        } catch (err) {
          if (!zkContextAlive(ctx)) return;
          if (err && err.code === 'TAGS_VERSION_CONFLICT') {
            await loadZkAccounts();
            if (!zkContextAlive(ctx)) return;
            render();
            renderTagManage();
            tagError('标签目录版本冲突（409）：标签已被其他设备修改，列表已刷新，请核对后重试。');
            return;
          }
          renderTagManage();
          tagError(err.message || '删除失败');
          return;
        }
      }
      try {
        await apiFetch('/api/tags', { method: 'DELETE', body: JSON.stringify({ name: tag }) });
        if (state.scope === tag) state.scope = '__OVERVIEW__';
        toast('标签已删除');
        await loadAccounts();
        renderTagManage();
      } catch (err) {
        renderTagManage();
        tagError(err.message || '删除失败');
      }
    });
    no.addEventListener('click', () => renderTagManage());
  });

  return row;
}

async function createTag(name) {
  $('tagManageError').classList.add('hidden');
  const clean = String(name || '').trim();
  if (!clean) return;
  if (zkIsActive()) {
    const ctx = zkRequestContext();
    try {
      const saved = await zkCreateTag(clean);
      if (!zkContextAlive(ctx)) return;
      $('newTagNameInput').value = '';
      render();
      renderTagManage();
      if (saved && saved.capacityWarning) {
        const notice = '已添加标签「' + clean + '」，但' + saved.capacityWarning + '。请核对目录，必要时清理标签后重试。';
        tagError(notice);
        toast(notice, 'error');
      } else {
        toast('已添加标签「' + clean + '」');
      }
    } catch (err) {
      if (!zkContextAlive(ctx)) return;
      if (err && err.code === 'TAGS_VERSION_CONFLICT') {
        await loadZkAccounts();
        if (!zkContextAlive(ctx)) return;
        render();
        renderTagManage();
        tagError('标签目录被其他设备反复修改，已刷新，请核对后重试。');
        return;
      }
      if (err && err.code === 'TAGS_CAPACITY_CONFLICT') {
        const msg = err.message || '标签目录已达上限，添加未完成';
        tagError(msg);
        toast(msg, 'error');
        return;
      }
      tagError(err.message || '添加失败');
    }
    return;
  }
  try {
    await apiFetch('/api/tags', { method: 'POST', body: JSON.stringify({ name: clean }) });
    $('newTagNameInput').value = '';
    toast('已添加标签「' + clean + '」');
    await loadAccounts();
    renderTagManage();
  } catch (err) {
    tagError(err.message || '添加失败');
  }
}

/* ---------- 分组内导入 / 导出 ---------- */
/* 顶部胶囊把弹窗分成「导入」「导出」两个工作区，一次只显示一个 */
function setTextIoTab(tab, opts) {
  const exportOn = tab === 'export';
  // 离开导入工作区即取消尚未完成的 TXT 读取，迟到明文不得再写入隐藏的导入 textarea。
  if (exportOn) state.textImportReadSeq += 1;
  const importTab = $('textIoTabImport');
  const exportTab = $('textIoTabExport');
  importTab.setAttribute('aria-selected', String(!exportOn));
  exportTab.setAttribute('aria-selected', String(exportOn));
  importTab.tabIndex = exportOn ? -1 : 0;
  exportTab.tabIndex = exportOn ? 0 : -1;
  // 胶囊滑块只改 data-tab，由 CSS transition 做带一点回弹的滑动
  $('textIoTabs').dataset.tab = exportOn ? 'export' : 'import';
  const importPanel = $('textIoImportPanel');
  const exportPanel = $('textIoExportPanel');
  importPanel.setAttribute('aria-hidden', String(exportOn));
  exportPanel.setAttribute('aria-hidden', String(!exportOn));
  importPanel.inert = exportOn;
  exportPanel.inert = !exportOn;
  $('textIoError').classList.add('hidden');
  if (opts && opts.focus) (exportOn ? exportTab : importTab).focus();
}

function openTextIoModal() {
  const scope = state.scope;
  if (scope === '__ALL__') {
    toast('先在左边选一个标签或「未分组」，再导入导出', 'error');
    return;
  }
  $('batchImportText').value = '';
  $('batchImportFile').value = '';
  $('textExportPwd').value = '';
  state.textImportReadSeq += 1;
  $('textIoGroupBadge').textContent = '作用于「' + scopeTitle(scope) + '」';
  setTextIoTab('import');
  openModal('textIoModal', $('batchImportText'));
}

async function runImport() {
  const errBox = $('textIoError');
  errBox.classList.add('hidden');
  const scope = state.scope;
  if (scope === '__ALL__') {
    errBox.textContent = '先选一个标签或「未分组」再导入';
    errBox.classList.remove('hidden');
    return;
  }
  const text = $('batchImportText').value;
  if (!text.trim()) {
    errBox.textContent = '先粘贴内容，或者选一个 .txt 文件';
    errBox.classList.remove('hidden');
    return;
  }
  const btn = $('doBatchImportBtn');
  btn.disabled = true;
  btn.textContent = '导入中…';
  const v3ctx = zkIsActive() ? zkRequestContext() : null;
  try {
    if (zkIsActive()) {
      const res = await zkRunImport(text, scope);
      if (!zkContextAlive(v3ctx)) return;
      let summary = '新增 ' + res.imported + ' 条，覆盖 ' + (res.updated || 0) + ' 条';
      if (res.recoveredCreates > 0) summary += '，其中 ' + res.recoveredCreates + ' 条创建响应异常但已回源确认落库';
      if (res.recoveredDetaches > 0) summary += '，其中 ' + res.recoveredDetaches + ' 条剥离响应异常但已回源确认生效（新副本已保留）';
      if (res.pendingDetaches > 0) summary += '，' + res.pendingDetaches + ' 条仅部分完成/待回源确认';
      if (res.pendingCreates > 0) summary += '，' + res.pendingCreates + ' 条创建结果待确认（未计入成功）';
      if (res.aliasDeduped > 0) summary += '，同源重复行合并 ' + res.aliasDeduped + ' 行';
      if (res.failedCount > 0 || res.tagsError) {
        let msg = summary;
        if (res.failedCount > 0) msg += '，有 ' + res.failedCount + ((res.pendingDetaches > 0 || res.pendingCreates > 0) ? ' 条未完整成功/待确认：' : ' 条未导入：') + (res.errors || []).join('；');
        if (res.tagsError) msg += '；标签列表同步失败：' + res.tagsError;
        errBox.textContent = msg;
        errBox.classList.remove('hidden');
      } else {
        hideModal('textIoModal');
        toast('导入完成：' + summary);
      }
      return;
    }
    const res = await apiFetch('/api/accounts/batch-import', {
      method: 'POST',
      body: JSON.stringify({ text, tag: scope }),
    });
    const summary = '新增 ' + res.imported + ' 条，覆盖 ' + (res.updated || 0) + ' 条';
    if (res.failedCount > 0) {
      errBox.textContent = summary + '，有 ' + res.failedCount + ' 行没导入：' + (res.errors || []).join('；');
      errBox.classList.remove('hidden');
    } else {
      hideModal('textIoModal');
      toast('导入完成：' + summary);
    }
    await loadAccounts();
  } catch (err) {
    if (v3ctx && !zkContextAlive(v3ctx)) return;
    errBox.textContent = err.message || '导入失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '导入到当前分组';
  }
}

async function runExport(mode) {
  const errBox = $('textIoError');
  errBox.classList.add('hidden');
  const scope = state.scope;
  if (scope === '__ALL__') {
    errBox.textContent = '文本导出只能在标签或「未分组」里用；要导出全部数据请用「备份与恢复」';
    errBox.classList.remove('hidden');
    return;
  }
  if (zkIsActive()) {
    // v3：文本在浏览器本地解密生成，不上传、不再要求管理员密码。
    const btn = mode === 'copy' ? $('doTextCopyExportBtn') : $('doTextExportBtn');
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = '生成中…';
    try {
      const res = AVZK.buildTextExport(state.accounts, scope);
      if (res.error) {
        errBox.textContent = res.error;
        errBox.classList.remove('hidden');
        return;
      }
      // L-3：损坏记录不得被静默丢掉后仍显示完整成功。文本格式无法证明完整 → 显式中止。
      if (res.brokenCount > 0) {
        const msg = '有 ' + res.brokenCount + ' 条记录无法用当前 VaultKey 解密（损坏或密钥不匹配），无法确认文本导出完整，已中止导出，未生成下载/复制内容。请先处理损坏记录；加密备份同样会拒绝不完整数据。';
        errBox.textContent = msg;
        errBox.classList.remove('hidden');
        toast('存在损坏记录，已中止文本导出', 'error');
        return;
      }
      if (res.unsafeCount > 0) {
        errBox.textContent = res.warning + ' 本次仅包含其余 ' + res.count + ' 条，导出内容不完整。';
        errBox.classList.remove('hidden');
      }
      const out = res.text || '';
      if (!out) {
        toast(res.unsafeCount > 0 ? '没有可导出的账号（部分记录含无法写入文本格式的字符）' : '这个分组里没有可导出的账号', 'error');
        return;
      }
      if (mode === 'copy') {
        await copyText(out, res.count + ' 条账号文本', true);
      } else {
        const blob = new Blob([out], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = el('a');
        const safe = scope === '__UNTAGGED__' ? 'untagged' : scope.replace(/[^a-zA-Z0-9\\u4e00-\\u9fa5_-]/g, '_');
        a.href = url;
        a.download = 'accounts-' + safe + '-' + new Date().toISOString().slice(0, 10) + '.txt';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
        toast('已导出 ' + res.count + ' 条' + (res.unsafeCount > 0 ? '（另有 ' + res.unsafeCount + ' 条被跳过，导出不完整）' : ''));
      }
      $('textExportPwd').value = '';
    } catch (err) {
      errBox.textContent = err.message || '导出失败';
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
    return;
  }
  const password = $('textExportPwd').value;
  if (!password) {
    errBox.textContent = '先输入管理员密码';
    errBox.classList.remove('hidden');
    $('textExportPwd').focus();
    return;
  }
  const btn = mode === 'copy' ? $('doTextCopyExportBtn') : $('doTextExportBtn');
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = '处理中…';
  try {
    const res = await apiFetch('/api/accounts/text-export', {
      method: 'POST',
      body: JSON.stringify({ password, tag: scope }),
      skipAuthRedirect: true,
    });
    const out = res.text || '';
    if (!out) { toast('这个分组里没有可导出的账号', 'error'); return; }
    if (mode === 'copy') {
      await copyText(out, res.count + ' 条账号文本', true);
    } else {
      const blob = new Blob([out], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = el('a');
      const safe = scope === '__UNTAGGED__' ? 'untagged' : scope.replace(/[^a-zA-Z0-9\\u4e00-\\u9fa5_-]/g, '_');
      a.href = url;
      a.download = 'accounts-' + safe + '-' + new Date().toISOString().slice(0, 10) + '.txt';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
      toast('已导出 ' + res.count + ' 条');
    }
    $('textExportPwd').value = '';
  } catch (err) {
    errBox.textContent = err.message || '导出失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

/* ---------- 事件绑定 ---------- */
function setViewMode(mode) {
  if (state.prefs.viewMode === mode) return;
  state.prefs.viewMode = mode;
  savePrefs();
  render();
}

function topModalId() {
  for (const id of MODAL_IDS) {
    if (!$(id).classList.contains('hidden')) return id;
  }
  return null;
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const open = topModalId();
    if (open === 'accountModal') closeAccountModal();
    else if (open === 'deleteModal') closeDeleteModal();
    else if (open === 'pwdModal') closePwdModal();
    else if (open === 'pairPhoneModal') closePairPhoneModal();
    else if (open === 'zkMigrateModal') closeZkMigrateModal();
    else if (open) hideModal(open);
    else if (state.query) {
      state.query = '';
      state.page = 1;
      $('searchInput').value = '';
      $('searchBox').classList.remove('has-value');
      render();
    }
    return;
  }
  if (e.key === '/' && !topModalId() && state.authenticated) {
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    e.preventDefault();
    const input = $('searchInput');
    input.focus();
    input.select();
  }
});

$('toggleLoginPwd').appendChild(icon('eye', 16));
$('toggleLoginPwd').dataset.icon = 'eye';
$('toggleLoginPwd').addEventListener('click', () => {
  const input = $('adminPassword');
  setPasswordVisibility(input, $('toggleLoginPwd'), input.type === 'password');
});

$('toggleModalPwd').appendChild(icon('eye', 16));
$('toggleModalPwd').dataset.icon = 'eye';
$('toggleModalPwd').addEventListener('click', () => {
  const input = $('fieldPassword');
  setPasswordVisibility(input, $('toggleModalPwd'), input.type === 'password');
});

for (const id of ['closeModalBtn', 'closeTagManageBtn', 'closeTextIoBtn', 'closeDeleteBtn', 'closePwdBtn', 'closeSettingsBtn', 'closeBackupBtn']) {
  $(id).appendChild(icon('x', 16));
}

$('viewListBtn').addEventListener('click', () => setViewMode('list'));
$('viewCardsBtn').addEventListener('click', () => setViewMode('cards'));

$('sortSelect').addEventListener('change', (e) => {
  state.prefs.sort = e.target.value;
  savePrefs();
  state.page = 1;
  render();
});

$('themeToggleBtn').addEventListener('click', () => {
  const order = ['system', 'light', 'dark'];
  state.prefs.theme = order[(order.indexOf(state.prefs.theme) + 1) % order.length];
  savePrefs();
  applyTheme();
});

$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!$('loginQrPane').classList.contains('hidden')) return;
  const btn = $('loginSubmitBtn');
  const errBox = $('loginError');
  errBox.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = '验证中…';
  try {
    const res = await apiFetch('/api/login', {
      method: 'POST',
      body: JSON.stringify({ password: $('adminPassword').value }),
    });
    $('adminPassword').value = '';
    setLoginMethod('password');
    const ok = await completeLogin(res);
    if (ok && !zkIsActive()) toast('已解锁');
  } catch (err) {
    errBox.textContent = err.message || '登录失败';
    errBox.classList.remove('hidden');
    $('adminPassword').select();
  } finally {
    btn.disabled = false;
    btn.textContent = '解锁';
  }
});

$('lockNowBtn').addEventListener('click', () => lockVault('已锁定，页面上的明文已清除'));
$('logoutBtn').addEventListener('click', async () => {
  const btn = $('logoutBtn');
  if (btn.disabled) return;
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = '退出中…';
  try {
    await lockVault('已退出登录', { logoutMode: 'await' });
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

$('addAccountBtn').addEventListener('click', () => openAccountModal(null));
$('emptyAddBtn').addEventListener('click', () => openAccountModal(null));
$('emptyImportBtn').addEventListener('click', openTextIoModal);
$('emptyWidenBtn').addEventListener('click', () => {
  state.scope = '__ALL__';
  state.page = 1;
  render();
});
$('closeModalBtn').addEventListener('click', closeAccountModal);
$('cancelModalBtn').addEventListener('click', closeAccountModal);
$('closeDeleteBtn').addEventListener('click', closeDeleteModal);
$('cancelDeleteBtn').addEventListener('click', closeDeleteModal);

$('tagManageBtn').addEventListener('click', openTagManageModal);
$('closeTagManageBtn').addEventListener('click', () => hideModal('tagManageModal'));
$('doneTagManageBtn').addEventListener('click', () => hideModal('tagManageModal'));
$('createTagBtn').addEventListener('click', () => createTag($('newTagNameInput').value));
$('newTagNameInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); createTag($('newTagNameInput').value); }
});
$('fieldCustomTags').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); $('accountForm').requestSubmit(); }
});

/* 打开弹窗时记住焦点来源，关闭后还回去 */
let focusBeforeModal = null;

function openModal(id, focusEl) {
  focusBeforeModal = document.activeElement;
  $(id).classList.remove('hidden');
  if (focusEl) focusEl.focus();
}

function hideModal(id) {
  if (id === 'textIoModal') state.textImportReadSeq += 1;
  $(id).classList.add('hidden');
  restoreFocus();
}

function restoreFocus() {
  if (focusBeforeModal && focusBeforeModal.isConnected) focusBeforeModal.focus();
  focusBeforeModal = null;
}

/* 点击弹窗外的遮罩关闭；带输入的弹窗不关，避免误触丢内容 */
const BACKDROP_CLOSABLE = ['deleteModal', 'settingsModal', 'pairPhoneModal'];

for (const id of BACKDROP_CLOSABLE) {
  $(id).addEventListener('mousedown', (e) => {
    if (e.target !== e.currentTarget) return;
    if (id === 'deleteModal') closeDeleteModal();
    else if (id === 'pairPhoneModal') closePairPhoneModal();
    else hideModal(id);
  });
}

$('groupTextIoBtn').addEventListener('click', openTextIoModal);
$('closeTextIoBtn').addEventListener('click', () => hideModal('textIoModal'));
$('cancelTextIoBtn').addEventListener('click', () => hideModal('textIoModal'));

$('textIoTabImport').addEventListener('click', () => setTextIoTab('import'));
$('textIoTabExport').addEventListener('click', () => setTextIoTab('export'));
$('textIoTabs').addEventListener('keydown', (e) => {
  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    e.preventDefault();
    setTextIoTab($('textIoTabExport').getAttribute('aria-selected') === 'true' ? 'import' : 'export', { focus: true });
  } else if (e.key === 'Home') {
    e.preventDefault();
    setTextIoTab('import', { focus: true });
  } else if (e.key === 'End') {
    e.preventDefault();
    setTextIoTab('export', { focus: true });
  }
});

$('batchImportFile').addEventListener('change', async (e) => {
  const input = e.target;
  const file = input.files[0];
  if (!file) return;
  // M-8 残留：File.text() 可能被大文件/恶意页面/主线程卡顿拖到锁定或重新选择之后才兑现。
  // 捕获独立代际 + 会话/加密代际 + 选择与导入上下文；await 之后任何一项变化都不允许写 DOM/状态/提示。
  const seq = ++state.textImportReadSeq;
  const epoch = state.sessionEpoch;
  const zkEpoch = state.zk.epoch;
  const scope = state.scope;
  const readStillCurrent = () => seq === state.textImportReadSeq
    && epoch === state.sessionEpoch
    && zkEpoch === state.zk.epoch
    && state.authenticated === true
    && input === $('batchImportFile')
    && Boolean(input.files && input.files[0] === file)
    && state.scope === scope
    && !$('textIoModal').classList.contains('hidden')
    && $('textIoTabImport').getAttribute('aria-selected') === 'true';
  if (file.size > MAX_TEXT_IMPORT_FILE_BYTES) {
    input.value = '';
    const msg = 'TXT 文件超过 2 MB，未读取。请拆分文件后分批导入。';
    $('textIoError').textContent = msg;
    $('textIoError').classList.remove('hidden');
    toast(msg, 'error');
    return;
  }
  try {
    $('textIoError').classList.add('hidden');
    const text = await file.text();
    if (!readStillCurrent()) return;
    $('batchImportText').value = text;
    toast('已读入 ' + file.name);
  } catch {
    if (!readStillCurrent()) return;
    toast('读取 TXT 文件失败，请重试', 'error');
  }
});
$('doBatchImportBtn').addEventListener('click', runImport);
$('doTextCopyExportBtn').addEventListener('click', () => runExport('copy'));
$('textExportForm').addEventListener('submit', (e) => {
  e.preventDefault();
  runExport('download');
});

$('fieldTotpSecret').addEventListener('input', () => {
  if (state.clearTotp && $('fieldTotpSecret').value.trim()) setClearTotpState(false);
  updateSeedPreview();
});
$('clearTotpBtn').addEventListener('click', () => {
  if ($('seedManageRow').classList.contains('hidden')) return;
  setClearTotpState(!state.clearTotp);
});
$('fieldTotpAlgorithm').addEventListener('change', updateSeedPreview);
$('fieldTotpDigits').addEventListener('change', updateSeedPreview);
$('fieldTotpPeriod').addEventListener('input', updateSeedPreview);

$('searchInput').addEventListener('input', (e) => {
  state.query = e.target.value;
  state.page = 1;
  if (state.query && state.scope === '__OVERVIEW__') state.scope = '__ALL__';
  $('searchBox').classList.toggle('has-value', Boolean(state.query));
  renderList();
  updateTotpDom();
});

$('prevPageBtn').addEventListener('click', () => {
  if (state.page > 1) { state.page--; render(); scrollMainTop(); }
});
$('nextPageBtn').addEventListener('click', () => {
  if (state.page >= state.totalPages) return;
  state.page++;
  render();
  scrollMainTop();
});

$('pageSizeSelect').addEventListener('change', (e) => setPageSize(e.target.value));

$('pageJumpInput').addEventListener('change', (e) => jumpToPage(e.target.value));
$('pageJumpInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    jumpToPage(e.target.value);
    e.target.blur();
  }
});

$('refreshBtn').addEventListener('click', () => { loadAccounts(); toast('已刷新'); });

$('toggleAllSecretsBtn').addEventListener('click', async () => {
  const btn = $('toggleAllSecretsBtn');
  if (state.allRevealed) {
    state.allRevealed = false;
    state.revealed.clear();
    state.secretCache.clear();
    btn.textContent = '全部显示明文';
    render();
    return;
  }
  if (zkIsActive()) {
    // v3：账号密码与种子已在本页内存，全部显示只是把内存明文放进已解锁的展示缓存，不请求服务器。
    const v3ctx = revealContextSnapshot();
    if (!revealContextAlive(v3ctx)) return;
    state.secretCache.clear();
    for (const acc of state.accounts) {
      if (acc.broken) continue;
      state.secretCache.set(acc.id, { password: acc.password || '', totp_secret: acc.totp_secret || '' });
    }
    state.allRevealed = true;
    btn.textContent = '全部隐藏明文';
    render();
    return;
  }
  btn.disabled = true;
  btn.textContent = '读取中…';
  const ctx = revealContextSnapshot();
  try {
    const res = await apiFetch('/api/accounts/reveal-all', { method: 'POST', body: JSON.stringify({}) });
    // H-1/W2：迟到回包必须复核独立 sessionEpoch + authenticated + zk.unlocked；锁后不得回填 secretCache/allRevealed。
    if (!revealContextAlive(ctx)) return;
    for (const [id, val] of Object.entries(res.secrets || {})) {
      if (state.accounts.some((a) => a.id === id && !a.broken)) state.secretCache.set(id, val);
    }
    state.allRevealed = true;
    btn.textContent = '全部隐藏明文';
    render();
  } catch (err) {
    if (!revealContextAlive(ctx)) return;
    toast(err.message || '读取失败', 'error');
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

  const extra = $('fieldCustomTags').value.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
  const tags = Array.from(new Set([...state.modalTags, ...extra]));
  const id = $('editAccountId').value;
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
  if (id) payload.version = Number($('editAccountVersion').value) || 1;
  if (id && state.clearTotp) payload.clear_totp = true;

  saveBtn.disabled = true;
  saveBtn.textContent = '保存中…';
  const saveCtx = zkIsActive() ? zkRequestContext() : null;
  try {
    if (zkIsActive()) {
      const saved = await zkSaveAccountFromForm(id, payload);
      if (!zkContextAlive(saveCtx) || !saved || saved.stale) return;
      if (saved.viaReadback) toast('新增响应异常，已回源确认落库，账号已加密保存');
      else toast(saved.created ? '账号已加密保存' : '已保存修改');
      closeAccountModal();
      render();
      return;
    }
    if (id) {
      const res = await apiFetch('/api/accounts/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify(payload) });
      state.secretCache.delete(id);
      state.revealed.delete(id + ':password');
      state.revealed.delete(id + ':totp_secret');
      upsertAccountLocally(res.account);
      toast('已保存修改');
    } else {
      const res = await apiFetch('/api/accounts', { method: 'POST', body: JSON.stringify(payload) });
      upsertAccountLocally(res.account);
      toast('账号已加密保存');
    }
    closeAccountModal();
    render();
  } catch (err) {
    if (zkIsActive()) {
      if (!zkContextAlive(saveCtx)) return;
      if (err && (err.createPending || err.createRejected)) {
        // 创建结果待确认 / 被明确拒绝：按 zkCreateAccountRecord 的真实语义提示，不套用“编辑冲突”文案。
        if (err.createRejected && err.status === 409) {
          await loadZkAccounts();
          if (!zkContextAlive(saveCtx)) return;
        }
        errBox.textContent = err.message || '保存结果待确认';
      } else if (err && err.status === 409) {
        await loadZkAccounts();
        if (!zkContextAlive(saveCtx)) return;
        const latest = id ? state.accounts.find((a) => a.id === id && !a.broken) : null;
        if (latest) {
          $('editAccountVersion').value = String(latest.version || 1);
          errBox.textContent = '保存冲突（409）：这条记录已在其他设备被修改。列表已刷新为最新版本，请核对后再保存；再次保存将覆盖最新版本。';
        } else {
          errBox.textContent = '保存冲突（409）：这条记录已不存在。列表已刷新，请关闭弹窗后重新添加。';
        }
      } else if (err && err.status === 404) {
        await loadZkAccounts();
        if (!zkContextAlive(saveCtx)) return;
        errBox.textContent = '这条记录已不存在（可能已在其他设备删除），列表已刷新。';
      } else {
        errBox.textContent = err.message || '保存失败';
      }
      errBox.classList.remove('hidden');
      return;
    }
    errBox.textContent = err.message || '保存失败';
    errBox.classList.remove('hidden');
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = '保存';
  }
});

$('confirmDeleteBtn').addEventListener('click', async () => {
  if (!state.deletingId) return;
  const deletedId = state.deletingId;
  const btn = $('confirmDeleteBtn');
  btn.disabled = true;
  btn.textContent = '删除中…';
  try {
    if (zkIsActive()) {
      const ctx = zkRequestContext();
      zkRequireContext(ctx);
      const item = state.accounts.find((a) => a.id === deletedId);
      if (!item) {
        closeDeleteModal();
        toast('这条记录已不存在，已刷新列表', 'error');
        await loadZkAccounts();
        return;
      }
      try {
        await zkDeleteAccountRecord(deletedId, item.version || 1, ctx);
      } catch (err) {
        if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) return;
        if (err && (err.status === 409 || err.status === 404)) {
          closeDeleteModal();
          toast(err.status === 409
            ? '删除冲突（409）：这条记录已在其他设备被修改，列表已刷新，请确认后重新删除。'
            : '这条记录已不存在，列表已刷新。', 'error');
          await loadZkAccounts();
          if (!zkContextAlive(ctx)) return;
          return;
        }
        throw err;
      }
      if (!zkContextAlive(ctx)) return;
      state.secretCache.delete(deletedId);
      state.revealed.delete(deletedId + ':password');
      state.revealed.delete(deletedId + ':totp_secret');
      state.expanded.delete(deletedId);
      delete state.totpMap[deletedId];
      // L-2 残留：删除也使该 ID（以及其他仍在计算的请求）作废旧代，绝不允许迟到结果把缓存写回来。
      resetTotpRequests();
      state.accounts = state.accounts.filter((a) => a.id !== deletedId);
      closeDeleteModal();
      toast('已删除');
      render();
      return;
    }
    await apiFetch('/api/accounts/' + encodeURIComponent(deletedId), { method: 'DELETE' });
    state.secretCache.delete(deletedId);
    state.expanded.delete(deletedId);
    delete state.totpMap[deletedId];
    resetTotpRequests();
    state.accounts = state.accounts.filter((a) => a.id !== deletedId);
    closeDeleteModal();
    toast('已删除');
    saveSnapshot();
    render();
  } catch (err) {
    if (!state.authenticated) return;
    toast(err.message || '删除失败', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = '删除';
  }
});

$('closePwdBtn').addEventListener('click', closePwdModal);
$('cancelPwdBtn').addEventListener('click', closePwdModal);
$('pwdModalForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const handler = state.pwdModalSubmit;
  const value = $('pwdModalInput').value;
  if (!handler) return;
  if (!value) {
    $('pwdModalError').textContent = '请输入管理员密码';
    $('pwdModalError').classList.remove('hidden');
    return;
  }
  const btn = $('confirmPwdBtn');
  btn.disabled = true;
  btn.textContent = '处理中…';
  try {
    await handler(value);
    closePwdModal();
  } catch (err) {
    $('pwdModalError').textContent = err.message || '操作失败';
    $('pwdModalError').classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '继续';
  }
});

/* ---------- 设置 ---------- */
$('settingsModalBtn').addEventListener('click', () => {
  $('settingIdleMinutes').value = String(state.prefs.idleMinutes);
  $('settingHiddenLock').value = state.prefs.hiddenLock;
  $('settingClipboardSeconds').value = String(state.prefs.clipboardSeconds);
  openModal('settingsModal', $('settingIdleMinutes'));
  loadSessionsList();
});
$('closeSettingsBtn').addEventListener('click', () => hideModal('settingsModal'));
$('saveSettingsBtn').addEventListener('click', () => {
  state.prefs.idleMinutes = Number($('settingIdleMinutes').value);
  state.prefs.hiddenLock = $('settingHiddenLock').value;
  const nextClipboardSeconds = Number($('settingClipboardSeconds').value);
  state.prefs.clipboardSeconds = nextClipboardSeconds;
  if (nextClipboardSeconds <= 0) forgetClipboardClear();
  savePrefs();
  touchActivity();
  hideModal('settingsModal');
  toast('设置已保存');
});
$('revokeAllSessionsBtn').addEventListener('click', async () => {
  try {
    await apiFetch('/api/sessions/revoke-all', { method: 'POST', body: JSON.stringify({}) });
    await lockVault('所有会话已撤销，请重新解锁', { logoutMode: 'skip' });
  } catch (err) {
    toast(err.message || '撤销失败', 'error');
  }
});

/* ---------- 绑定手机：网页端二维码属于高敏凭证，仅存在内存中，关闭即清除 ---------- */
function stopPairPhoneTimer() {
  // 序号递增使所有在途 createPairPhoneCode 响应/旧定时器回调失效（W4）。
  state.pairPhoneSeq += 1;
  if (state.pairPhoneTimer) {
    clearInterval(state.pairPhoneTimer);
    state.pairPhoneTimer = null;
  }
}

function closePairPhoneModal() {
  stopPairPhoneTimer();
  $('pairPhoneQr').removeAttribute('src');
  hideModal('pairPhoneModal');
}

function updatePairPhoneCountdown() {
  // 过期时间是服务器时间；统一用本机时间 + serverOffsetMs 的后端校准时间比较（W4）。
  const nowMs = Date.now() + (Number.isFinite(state.serverOffsetMs) ? state.serverOffsetMs : 0);
  const left = Math.max(0, Math.ceil((state.pairPhoneExpiresAt - nowMs) / 1000));
  const label = $('pairPhoneCountdown');
  const content = $('pairPhoneContent');
  if (left > 0) {
    label.textContent = '二维码 ' + left + ' 秒后失效 · 仅可使用一次';
    label.classList.remove('is-expired');
    content.classList.remove('is-expired');
    return;
  }
  label.textContent = '二维码已失效，请点击「重新生成」';
  label.classList.add('is-expired');
  content.classList.add('is-expired');
  stopPairPhoneTimer();
}

function renderPairPhoneQr(payload) {
  // qrcode-generator（MIT）在本地生成 SVG，再以 data URI 交给 CSP 允许的 img-src 'self' data:
  const qr = qrcode(0, 'M');
  qr.addData(payload);
  qr.make();
  const svg = qr.createSvgTag({ cellSize: 5, margin: 2, scalable: true });
  $('pairPhoneQr').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
}

async function createPairPhoneCode() {
  stopPairPhoneTimer();
  const seq = state.pairPhoneSeq;
  const epoch = state.sessionEpoch;
  const zkEpoch = state.zk.epoch;
  const stillValid = () => seq === state.pairPhoneSeq
    && epoch === state.sessionEpoch
    && zkEpoch === state.zk.epoch
    && state.authenticated === true
    && !state.serviceDown
    && !$('pairPhoneModal').classList.contains('hidden');
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneContent').classList.remove('is-expired');
  $('pairPhoneLoading').classList.remove('hidden');
  $('regeneratePairBtn').disabled = true;
  try {
    const res = await apiFetch('/api/mobile/pair/create', { method: 'POST', body: JSON.stringify({}) });
    if (!stillValid()) return; // 锁定/退出/关闭弹窗/重新生成后迟到的响应：不渲染配对码、不启动计时
    if (!res || !res.pair_code || !res.server_url) throw new Error('服务器未返回有效的配对码');
    const payload = JSON.stringify({ server_url: res.server_url, pair_code: res.pair_code });
    renderPairPhoneQr(payload);
    state.pairPhoneExpiresAt = Number(res.expires_at) || (Date.now() + (state.serverOffsetMs || 0) + 60 * 1000);
    $('pairPhoneLoading').classList.add('hidden');
    $('pairPhoneContent').classList.remove('hidden');
    updatePairPhoneCountdown();
    if (!stillValid()) {
      stopPairPhoneTimer();
      $('pairPhoneQr').removeAttribute('src');
      $('pairPhoneContent').classList.add('hidden');
      state.pairPhoneExpiresAt = 0;
      return;
    }
    state.pairPhoneTimer = setInterval(() => {
      if (!stillValid()) {
        stopPairPhoneTimer();
        $('pairPhoneQr').removeAttribute('src');
        $('pairPhoneContent').classList.add('hidden');
        state.pairPhoneExpiresAt = 0;
        return;
      }
      updatePairPhoneCountdown();
    }, 250);
  } catch (err) {
    if (!stillValid()) return;
    $('pairPhoneLoading').classList.add('hidden');
    const box = $('pairPhoneError');
    box.textContent = err.message || '生成配对码失败，请稍后重试';
    box.classList.remove('hidden');
  } finally {
    if (stillValid()) $('regeneratePairBtn').disabled = false;
  }
}

$('pairPhoneBtn').addEventListener('click', () => {
  hideModal('settingsModal');
  $('pairPhoneQr').removeAttribute('src');
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneLoading').classList.remove('hidden');
  $('regeneratePairBtn').disabled = false;
  openModal('pairPhoneModal', $('donePairBtn'));
  createPairPhoneCode();
});
$('closePairPhoneBtn').addEventListener('click', closePairPhoneModal);
$('donePairBtn').addEventListener('click', closePairPhoneModal);
$('regeneratePairBtn').addEventListener('click', createPairPhoneCode);

/* ---------- 登录方式：主密码 / 手机扫码登录网页 ---------- */
function renderQrToImage(imgEl, text) {
  // qrcode-generator（MIT）纯前端生成 SVG，再以 data URI 交给 CSP 允许的 img-src 'self' data:
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const svg = qr.createSvgTag({ cellSize: 5, margin: 2, scalable: true });
  imgEl.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
  imgEl.classList.remove('hidden');
  $('loginQrPlaceholder').classList.add('hidden');
  $('loginQrFrame').classList.remove('is-expired');
}

function showQrPlaceholder() {
  const img = $('loginQrImg');
  img.classList.add('hidden');
  img.removeAttribute('src');
  $('loginQrPlaceholder').classList.remove('hidden');
  $('loginQrFrame').classList.remove('is-expired');
}

function showQrSessionExpired() {
  stopQrLoginFlow(false);
  $('loginTabPassword').setAttribute('aria-selected', 'false');
  $('loginTabQr').setAttribute('aria-selected', 'true');
  $('loginPasswordPane').classList.add('hidden');
  $('loginQrPane').classList.remove('hidden');
  $('loginError').classList.add('hidden');
  $('loginQrError').classList.add('hidden');
  showQrPlaceholder();
  $('loginQrStatus').textContent = '登录已退出，请重新扫码';
  $('loginQrCountdown').textContent = '';
  $('loginQrRefreshBtn').disabled = false;
}

function stopQrLoginFlow(clearUi) {
  const q = state.qrLogin;
  q.active = false;
  q.polling = false;
  q.seq = (q.seq || 0) + 1;
  if (q.pollTimer) { clearInterval(q.pollTimer); q.pollTimer = null; }
  if (q.countdownTimer) { clearInterval(q.countdownTimer); q.countdownTimer = null; }
  q.qrToken = '';
  q.pollSecret = '';
  q.expiresAt = 0;
  q.zkPrivateKey = null;
  q.zkPublicKey = '';
  q.zkUnsealKey = null;
  if (clearUi) {
    showQrPlaceholder();
    $('loginQrStatus').textContent = '登录已退出，请重新扫码';
    $('loginQrCountdown').textContent = '';
    $('loginQrError').classList.add('hidden');
    $('loginQrRefreshBtn').disabled = false;
  }
}

function switchLoginTab(tab) {
  const isQr = tab === 'qr';
  $('loginTabPassword').setAttribute('aria-selected', String(!isQr));
  $('loginTabQr').setAttribute('aria-selected', String(isQr));
  $('loginPasswordPane').classList.toggle('hidden', isQr);
  $('loginQrPane').classList.toggle('hidden', !isQr);
  $('loginError').classList.add('hidden');
  if (isQr) startQrLogin();
  else stopQrLoginFlow(true);
}

function markQrLoginExpired() {
  stopQrLoginFlow(false);
  $('loginQrFrame').classList.add('is-expired');
  $('loginQrStatus').textContent = '二维码已失效，请点击下方「刷新二维码」重新生成';
  $('loginQrCountdown').textContent = '';
  $('loginQrRefreshBtn').disabled = false;
}

function updateLoginQrCountdown() {
  const q = state.qrLogin;
  if (!q.active) return;
  const left = Math.max(0, Math.ceil((q.expiresAt - Date.now()) / 1000));
  if (left <= 0) {
    markQrLoginExpired();
    return;
  }
  $('loginQrCountdown').textContent = '二维码 ' + left + ' 秒后失效 · 仅可使用一次';
}

async function pollQrLoginOnce() {
  const q = state.qrLogin;
  if (!q.active || !q.qrToken || q.polling) return;
  const seq = q.seq;
  if (Date.now() >= q.expiresAt) {
    markQrLoginExpired();
    return;
  }
  q.polling = true;
  let res = null;
  try {
    res = await apiFetch('/api/qr-login/poll', {
      method: 'POST',
      body: JSON.stringify({ qr_token: q.qrToken, poll_secret: q.pollSecret }),
      skipAuthRedirect: true,
    });
    if (!q.active || q.seq !== seq) {
      // 在途轮询期间用户已离开或刷新二维码，但服务端已签发会话 Cookie：立即尽力撤销该会话。
      if (res && res.status === 'consumed' && res.csrfToken) {
        fetch('/api/logout', {
          method: 'POST',
          headers: { 'X-CSRF-Token': res.csrfToken },
        }).catch(() => {});
      }
      return;
    }
    if (res.status === 'consumed' && res.csrfToken) {
      await completeQrLogin(q, seq, res);
      return;
    }
    if (res.status === 'expired') {
      markQrLoginExpired();
      return;
    }
    if (res.status === 'scanned') {
      $('loginQrStatus').textContent = '手机已扫描，请在手机上核对浏览器信息并确认登录';
    } else if (res.status === 'approved') {
      $('loginQrStatus').textContent = '手机已确认，正在完成登录…';
    } else {
      $('loginQrStatus').textContent = '请用已登录的 AccountVault App 扫描二维码';
    }
  } catch (err) {
    if (!q.active || q.seq !== seq) {
      // 在途轮询期间用户已离开或刷新二维码，但服务端已签发会话 Cookie：立即尽力撤销该会话。
      if (res && res.status === 'consumed' && res.csrfToken) {
        fetch('/api/logout', {
          method: 'POST',
          headers: { 'X-CSRF-Token': res.csrfToken },
        }).catch(() => {});
      }
      return;
    }
    const msg = err.message || '轮询失败';
    if (/无法连接|网络|加载失败|Failed to fetch|NetworkError|network/i.test(msg)) {
      $('loginQrStatus').textContent = '网络波动，正在重试…';
    } else {
      stopQrLoginFlow(false);
      $('loginQrFrame').classList.add('is-expired');
      $('loginQrStatus').textContent = msg;
      $('loginQrCountdown').textContent = '';
      $('loginQrRefreshBtn').disabled = false;
    }
  } finally {
    if (q.seq === seq) q.polling = false;
  }
}

async function startQrLogin(retried = false) {
  stopQrLoginFlow(true);
  const q = state.qrLogin;
  const seq = q.seq;
  $('loginQrError').classList.add('hidden');
  $('loginQrFrame').classList.remove('is-expired');
  $('loginQrStatus').textContent = '正在生成登录二维码…';
  $('loginQrRefreshBtn').disabled = true;
  try {
    // 登录前无会话：/api/session 在未登录时也返回 zk_enabled/zk_state，用来判定本二维码是否需要临时 ECDH 公钥。
    try {
      const hintRes = await apiFetch('/api/session', { skipAuthRedirect: true });
      if (q.seq !== seq || $('loginQrPane').classList.contains('hidden')) return;
      applyZkSessionHint(hintRes);
    } catch {
      if (q.seq !== seq) return;
    }
    const body = {};
    if (state.zk.loginZkEnabled) {
      const pair = await AVZK.generateEcdhKeyPair();
      if (q.seq !== seq || $('loginQrPane').classList.contains('hidden')) return;
      q.zkPrivateKey = pair.privateKey;
      q.zkPublicKey = pair.publicKey;
      body.zk_public_key = pair.publicKey;
    }
    const res = await apiFetch('/api/qr-login/create', {
      method: 'POST',
      body: JSON.stringify(body),
      skipAuthRedirect: true,
    });
    if (q.seq !== seq || $('loginQrPane').classList.contains('hidden')) return;
    if (!res || !res.qr_token || !res.poll_secret) throw new Error('服务器未返回有效的登录二维码');
    if (res.zk_required === true && !body.zk_public_key) {
      throw Object.assign(new Error('服务器要求零知识扫码登录，请重试'), { code: 'zk_public_key_required' });
    }
    q.qrToken = res.qr_token;
    q.pollSecret = res.poll_secret;
    q.expiresAt = Number(res.expires_at) || (Date.now() + 90 * 1000);
    q.active = true;
    renderQrToImage($('loginQrImg'), res.qr_token);
    $('loginQrStatus').textContent = '请用已登录的 AccountVault App 扫描二维码';
    updateLoginQrCountdown();
    const interval = Math.max(1500, Number(res.poll_interval_ms) || 2000);
    q.pollTimer = setInterval(pollQrLoginOnce, interval);
    q.countdownTimer = setInterval(updateLoginQrCountdown, 250);
    pollQrLoginOnce();
  } catch (err) {
    if (q.seq !== seq) return;
    q.zkPrivateKey = null;
    q.zkPublicKey = '';
    if (!retried && err && err.code === 'zk_public_key_required') {
      state.zk.loginZkEnabled = true;
      startQrLogin(true);
      return;
    }
    $('loginQrStatus').textContent = '生成登录二维码失败';
    const box = $('loginQrError');
    box.textContent = err.message || '生成登录二维码失败，请稍后重试';
    box.classList.remove('hidden');
  } finally {
    if (q.seq === seq) $('loginQrRefreshBtn').disabled = false;
  }
}

$('loginTabPassword').addEventListener('click', () => switchLoginTab('password'));
$('loginTabQr').addEventListener('click', () => switchLoginTab('qr'));
$('loginQrRefreshBtn').addEventListener('click', () => startQrLogin());

/* ---------- 安全设置：双端已登录设备列表 ---------- */
function formatSessionTime(ms) {
  if (!ms) return '—';
  return new Date(ms).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

async function revokeSession(sessionId, isCurrent) {
  if (!sessionId) return;
  try {
    const res = await apiFetch('/api/sessions/' + encodeURIComponent(sessionId), { method: 'DELETE' });
    if (res.current || isCurrent) {
      await lockVault('当前设备已退出登录', { logoutMode: 'skip' });
      return;
    }
    toast('已退出该设备');
    await loadSessionsList();
  } catch (err) {
    toast(err.message || '退出设备失败', 'error');
  }
}

async function loadSessionsList() {
  const box = $('sessionsList');
  if (!box) return;
  box.replaceChildren(el('div', 'sessions-empty', '正在读取已登录设备…'));
  try {
    const data = await apiFetch('/api/sessions');
    const sessions = data.sessions || [];
    box.replaceChildren();
    if (sessions.length === 0) {
      box.appendChild(el('div', 'sessions-empty', '暂无已登录设备'));
      return;
    }
    for (const s of sessions) {
      const row = el('div', 'session-row');
      const main = el('div', 'session-main');
      const name = el('div', 'session-name');
      const label = s.deviceName || (s.type === 'web' ? '网页浏览器' : 'Android 设备');
      const nameText = el('span', 'tx', label);
      nameText.title = label;
      name.appendChild(nameText);
      if (s.current) {
        name.appendChild(el('span', 'session-badge is-current', '当前设备'));
      } else {
        name.appendChild(el('span', 'session-badge', s.type === 'web' ? '网页' : '手机 App'));
      }
      const metaText = (s.type === 'web'
        ? (s.browser || '未知浏览器') + ' · ' + (s.os || '未知系统') + ' · IP ' + (s.ipMasked || '未知')
        : 'AccountVault App · Android') + ' · 最近活跃 ' + formatSessionTime(s.lastActiveAt);
      main.append(name, el('div', 'session-meta', metaText));
      const btn = el('button', 'btn sm session-revoke', '退出');
      btn.type = 'button';
      btn.addEventListener('click', () => revokeSession(s.id, Boolean(s.current)));
      row.append(main, btn);
      box.appendChild(row);
    }
  } catch (err) {
    box.replaceChildren(el('div', 'sessions-empty', err.message || '读取已登录设备失败'));
  }
}
$('refreshSessionsBtn').addEventListener('click', loadSessionsList);

/* ---------- 备份 ---------- */
$('backupModalBtn').addEventListener('click', () => {
  $('backupError').classList.add('hidden');
  applyZkV3UiHints();
  $('backupAdminPassword').value = '';
  $('backupFileInput').value = '';
  openModal('backupModal', $('backupAdminPassword'));
});
$('closeBackupBtn').addEventListener('click', () => hideModal('backupModal'));
$('cancelBackupBtn').addEventListener('click', () => hideModal('backupModal'));

$('backupExportForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errBox = $('backupError');
  errBox.classList.add('hidden');
  errBox.textContent = '';
  const password = $('backupAdminPassword').value;
  if (zkIsActive()) {
    // v3：独立「备份口令」→ PBKDF2→HKDF→AES-GCM，完全在浏览器内加密；不调用旧 /api/backup/export，不要求管理员密码。
    if (!password) {
      errBox.textContent = '先输入备份口令（独立于管理员密码与用户密钥）';
      errBox.classList.remove('hidden');
      $('backupAdminPassword').focus();
      return;
    }
    const btn = $('doExportBackupBtn');
    btn.disabled = true;
    btn.textContent = '加密中…';
    const ctx = zkRequestContext();
    try {
      zkRequireContext(ctx);
      const broken = state.accounts.filter((a) => a.broken).length;
      if (broken > 0) throw new Error('存在 ' + broken + ' 条无法解密的记录，已中止备份以防止生成不完整的备份文件');
      // L-3：标签目录密文损坏/密钥不匹配时不能拿账号里推导出的残缺标签集冒充完整备份。
      if (state.zk.tagsBroken) throw new Error('标签目录密文无法用当前 VaultKey 解密（损坏或密钥不匹配），已中止备份以防止生成丢失/不完整标签的备份文件');
      const records = state.accounts.map((a) => ({
        id: a.id,
        account: a.account || '',
        email: a.email || '',
        password: a.password || '',
        totp_secret: a.totp_secret || '',
        totp_algorithm: a.totp_algorithm || 'SHA1',
        totp_digits: a.totp_digits || 6,
        totp_period: a.totp_period || 30,
        tags: Array.isArray(a.tags) ? a.tags.slice() : [],
        created_at: Number(a.created_at) || 0,
        updated_at: Number(a.updated_at) || 0,
      }));
      const tags = state.tags.slice();
      const backup = await AVZK.createEncryptedBackup(password, { records, tags });
      if (!zkContextAlive(ctx)) return;
      const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = el('a');
      a.href = url;
      a.download = 'vault-v3-backup-' + new Date().toISOString().slice(0, 10) + '.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
      $('backupAdminPassword').value = '';
      toast('v3 加密备份已下载，共 ' + records.length + ' 条；请另行妥善保管备份口令');
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) return;
      errBox.textContent = err.message || '导出失败';
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = '下载加密备份';
    }
    return;
  }
  if (!password) {
    errBox.textContent = '先输入管理员密码';
    errBox.classList.remove('hidden');
    return;
  }
  const btn = $('doExportBackupBtn');
  btn.disabled = true;
  btn.textContent = '生成中…';
  try {
    const res = await apiFetch('/api/backup/export', { method: 'POST', body: JSON.stringify({ password }), skipAuthRedirect: true });
    const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = el('a');
    a.href = url;
    a.download = 'vault-backup-' + new Date().toISOString().slice(0, 10) + '.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
    $('backupAdminPassword').value = '';
    toast('备份已下载，共 ' + res.backup.record_count + ' 条');
  } catch (err) {
    errBox.textContent = err.message || '导出失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '下载加密备份';
  }
});

$('backupRestoreForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errBox = $('backupError');
  errBox.classList.add('hidden');
  errBox.textContent = '';
  const password = $('backupAdminPassword').value;
  const file = $('backupFileInput').files[0];
  if (zkIsActive()) {
    if (!password) {
      errBox.textContent = '先输入备份口令';
      errBox.classList.remove('hidden');
      $('backupAdminPassword').focus();
      return;
    }
    if (!file) {
      errBox.textContent = '先选择备份文件';
      errBox.classList.remove('hidden');
      return;
    }
    if (file.size > MAX_BACKUP_FILE_BYTES) {
      $('backupFileInput').value = '';
      errBox.textContent = '备份文件超过 2 MB，未读取。请选择不超过 2 MB 的 v3 加密备份。';
      errBox.classList.remove('hidden');
      return;
    }
    const btn = $('doImportBackupBtn');
    btn.disabled = true;
    btn.textContent = '校验并恢复…';
    const ctx = zkRequestContext();
    try {
      zkRequireContext(ctx);
      let backup;
      try {
        backup = JSON.parse(await file.text());
      } catch {
        if (!zkContextAlive(ctx)) return;
        throw new Error('备份文件不是有效的 JSON');
      }
      if (!zkContextAlive(ctx)) return;
      const payload = await AVZK.decryptEncryptedBackup(password, backup);
      if (!zkContextAlive(ctx)) return;
      const normalized = AVZK.normalizeBackupPayload(payload, zkNowMs());
      if (!zkContextAlive(ctx)) return;
      const conflictMode = $('backupConflictMode').value;
      if (!['skip', 'merge-new', 'overwrite'].includes(conflictMode)) throw new Error('无效的冲突处理策略');
      const modeLabels = { skip: '跳过', 'merge-new': '另存为新记录', overwrite: '覆盖' };
      const r = await zkRestoreBackupRecords(normalized, conflictMode);
      if (!zkContextAlive(ctx)) return;
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) return;
      let summary = '新增 ' + r.imported + '，跳过 ' + r.skipped + '，覆盖 ' + r.overwritten;
      if (r.recoveredCreates > 0) summary += '（其中 ' + r.recoveredCreates + ' 条创建响应异常但已回源确认落库）';
      const pendingCount = Number(r.pendingCreates) || 0;
      const tagWarnParts = [];
      if (r.tagsWarning) tagWarnParts.push(r.tagsWarning);
      if (Array.isArray(r.recordTagsTruncated) && r.recordTagsTruncated.length > 0) {
        tagWarnParts.push('部分记录自身标签超过单条 ' + AVZK.LIMITS.tagsPerAccount + ' 个上限，超出部分未随记录保存：「' + r.recordTagsTruncated.join('、') + '」');
      }
      const tagWarning = tagWarnParts.join('；');
      const hardIssue = r.conflicts > 0 || r.failed > 0 || pendingCount > 0 || Boolean(r.tagsError);
      if (hardIssue || tagWarning) {
        let msg = (hardIssue ? '恢复未全部成功' : '恢复已写入记录，但标签目录未完整同步') + '（策略：' + modeLabels[conflictMode] + '）：' + summary;
        if (r.conflicts > 0) msg += '；' + r.conflicts + ' 条因版本冲突未写入';
        if (r.failed > 0) msg += '；' + r.failed + ' 条写入失败';
        if (pendingCount > 0) msg += '；' + pendingCount + ' 条创建结果待确认（可能稍后落库，已保留尝试信息，不会自动重试；请刷新核对）';
        if (r.errors && r.errors.length) msg += '：' + r.errors.slice(0, 8).join('；');
        if (r.tagsError) msg += '；标签列表同步失败：' + r.tagsError;
        if (tagWarning) msg += '；' + tagWarning + '。记录已恢复，但标签目录未完整同步：未能纳入目录的标签见上，请清理不再使用的标签后重试恢复或收敛';
        if (hardIssue) msg += '。已成功的记录不会回滚，请核对后重试。';
        $('backupAdminPassword').value = '';
        $('backupFileInput').value = '';
        errBox.textContent = msg;
        errBox.classList.remove('hidden');
        toast(hardIssue ? '恢复未全部成功，请查看提示' : '记录已恢复但标签目录未完整同步，请查看提示', 'error');
      } else {
        $('backupAdminPassword').value = '';
        $('backupFileInput').value = '';
        hideModal('backupModal');
        toast('恢复完成：' + summary);
      }
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) return;
      errBox.textContent = err.message || '恢复失败';
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = '校验并恢复';
    }
    return;
  }
  if (!password) {
    errBox.textContent = '先输入管理员密码';
    errBox.classList.remove('hidden');
    return;
  }
  if (!file) {
    errBox.textContent = '先选择备份文件';
    errBox.classList.remove('hidden');
    return;
  }
  if (file.size > MAX_BACKUP_FILE_BYTES) {
    $('backupFileInput').value = '';
    errBox.textContent = '备份文件超过 2 MB，未读取。请选择不超过 2 MB 的加密备份。';
    errBox.classList.remove('hidden');
    return;
  }
  const btn = $('doImportBackupBtn');
  btn.disabled = true;
  btn.textContent = '校验中…';
  try {
    const backup = JSON.parse(await file.text());
    const res = await apiFetch('/api/backup/import', {
      method: 'POST',
      body: JSON.stringify({ password, conflictMode: $('backupConflictMode').value, backup }),
      skipAuthRedirect: true,
    });
    $('backupAdminPassword').value = '';
    $('backupFileInput').value = '';
    hideModal('backupModal');
    toast('恢复完成：新增 ' + res.imported + '，跳过 ' + res.skipped + '，覆盖 ' + res.overwritten);
    await loadAccounts();
  } catch (err) {
    errBox.textContent = err.message || '恢复失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '校验并恢复';
  }
});

$('upgradeV1Btn').addEventListener('click', () => {
  askPassword('升级会把这批旧版密文重新加密成新版格式，账号内容不会变。', async (password) => {
    const res = await apiFetch('/api/maintenance/upgrade-v1', {
      method: 'POST',
      body: JSON.stringify({ password, dryRun: false }),
      skipAuthRedirect: true,
    });
    toast('已升级 ' + res.upgraded + ' 条记录');
    await loadAccounts();
  });
});

$('accountsContainer').addEventListener('click', handleListClick);

/* ==========================================================================
 * 零知识（v3）客户端：解锁、数据层、迁移与扫码登录
 * 安全边界：用户密钥/管理员密码/备份口令只在输入框与瞬时局部变量；VaultKey 以不可导出 CryptoKey 仅存于 state.zk；
 * 明文只存在于已解锁页面的 state.accounts / state.tags / secretCache；任何锁定/退出/切后台/离开页面立即清空。
 * ========================================================================== */
function zkIsActive() {
  return state.zk.enabled === true && state.zk.state === 'active';
}

function zkHasSensitiveMaterial() {
  return Boolean(state.zk.vaultKey || state.zk.unlocked || state.zk.migrating || state.zk.enabled);
}

function zkNowMs() {
  // 用服务器校准后的时间写入密文内时间戳，与旧服务端 Date.now() 语义一致。
  return Math.floor(Date.now() + (Number.isFinite(state.serverOffsetMs) ? state.serverOffsetMs : 0));
}

async function zkSha256Hex(text) {
  const bytes = typeof text === 'string' ? new TextEncoder().encode(text) : AVZK.toUint8Array(text);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  let out = '';
  for (const b of digest) out += b.toString(16).padStart(2, '0');
  return out;
}

function applyZkSessionHint(res) {
  if (!res || typeof res !== 'object') return;
  if (typeof res.zk_enabled === 'boolean') state.zk.loginZkEnabled = res.zk_enabled;
  if (!state.zk.statusLoaded) {
    if (typeof res.zk_enabled === 'boolean') state.zk.enabled = res.zk_enabled;
    if (typeof res.zk_state === 'string') state.zk.state = res.zk_state;
  }
}

function applyZkStatus(data) {
  if (!data || typeof data !== 'object') return;
  syncClock(data.serverNow);
  state.zk.enabled = data.zk_enabled === true;
  state.zk.state = typeof data.zk_state === 'string' ? data.zk_state : (state.zk.enabled ? 'active' : 'legacy');
  state.zk.bundle = data.keyBundle && typeof data.keyBundle === 'object' ? data.keyBundle : null;
  state.zk.statusLoaded = true;
  state.zk.loginZkEnabled = state.zk.enabled;
  updateZkMigrationEntry();
  applyZkV3UiHints();
}

// 迁移入口只在「状态已加载 && zk_enabled !== true && state !== active」时显示；active 时永久隐藏并清空文案。
function updateZkMigrationEntry() {
  const show = state.zk.statusLoaded && state.zk.enabled !== true && state.zk.state !== 'active';
  const migrating = show && state.zk.state === 'migrating';
  $('zkMigrateBtn').classList.toggle('hidden', !show);
  $('zkSettingsBlock').classList.toggle('hidden', !show);
  $('zkMigratingBanner').classList.toggle('hidden', !migrating);
  if (show) {
    $('zkMigrateBtn').textContent = migrating ? '继续零知识迁移' : '零知识加密';
    $('zkSettingsDesc').textContent = migrating
      ? '检测到尚未完成的零知识迁移。续传时需再次输入管理员密码与用户密钥，用已有密钥包解封 VaultKey 后继续加密剩余旧记录并全量核对。'
      : '启用后，账号密码与 2FA 种子只在浏览器本机加解密，服务器只保存密文；管理员密码无法恢复用户密钥。';
    $('zkSettingsMigrateBtn').textContent = migrating ? '继续迁移' : '启用零知识加密…';
    $('zkMigratingBannerText').textContent = '零知识加密迁移尚未完成：仍有旧记录未转换，请继续迁移以完成启用。';
  } else {
    $('zkMigrateBtn').textContent = '';
    $('zkSettingsDesc').textContent = '';
    $('zkSettingsMigrateBtn').textContent = '';
    $('zkMigratingBannerText').textContent = '';
  }
}

// v3 模式下文本导出不再要求管理员密码；备份口令框的语义切换为独立「备份口令」。
function applyZkV3UiHints() {
  const active = zkIsActive();
  $('textExportPwdBlock').classList.toggle('hidden', active);
  $('textExportV3Note').classList.toggle('hidden', !active);
  $('textExportHint').textContent = active
    ? '导出的是明文文本，只在本机由已解锁的账号数据生成，请自己保管好。要连标签一起备份全部数据，用「备份与恢复」。'
    : '导出的是明文文本，请自己保管好。要连标签一起备份全部数据，用「备份与恢复」。';
  const pwd = $('backupAdminPassword');
  pwd.placeholder = active ? '输入备份口令（独立于管理员密码与用户密钥）' : '输入管理员密码确认身份';
  pwd.setAttribute('aria-label', active ? '备份口令' : '管理员密码');
  // v3 模式下备份口令与管理员密码完全独立：切换字段语义并禁用隐藏 admin 用户名，避免密码管理器自动填入管理员密码。
  pwd.setAttribute('autocomplete', active ? 'new-password' : 'current-password');
  pwd.name = active ? 'backup-passphrase' : 'admin-password';
  for (const id of ['backupExportUsername', 'backupRestoreUsername']) {
    const userNode = $(id);
    if (!userNode) continue;
    userNode.disabled = active;
    userNode.value = active ? '' : 'admin';
  }
  $('backupExportHint').textContent = active
    ? 'v3 备份使用你在此单独输入的「备份口令」在浏览器本地加密（PBKDF2 600000 次 + HKDF + AES-256-GCM），包含全部账号与标签。备份口令不上传，也不是管理员密码或用户密钥，请单独妥善保管。'
    : '备份文件是加密的（AES-256-GCM，带完整性签名），包含全部账号和标签。恢复时优先使用当前 ENCRYPTION_KEY；若备份由旧密钥加密，且服务端在密钥轮换期间仍配置对应的 ENCRYPTION_KEY_OLD，可恢复并自动改用当前主密钥重新保存。导入完成前须保留匹配的旧密钥。';
  $('backupExportV3Hint').classList.toggle('hidden', !active);
  $('backupRestoreV3Hint').classList.toggle('hidden', !active);
}

/* ---------- v3 解锁页 ---------- */
async function handleZkUnlockSubmit(e) {
  e.preventDefault();
  if (!zkIsActive()) return;
  const errBox = $('zkUnlockError');
  errBox.textContent = '';
  errBox.classList.add('hidden');
  const input = $('zkUnlockInput');
  const userKey = input.value;
  if (!userKey) {
    errBox.textContent = '请输入用户密钥';
    errBox.classList.remove('hidden');
    input.focus();
    return;
  }
  const btn = $('zkUnlockBtn');
  if (btn.disabled) return;
  btn.disabled = true;
  btn.textContent = '正在派生并校验密钥…';
  const epoch = state.zk.epoch;
  try {
    if (!state.zk.bundle) throw new Error('服务器未返回密钥包，无法解锁');
    const unlocked = await AVZK.unlockKeyBundle(state.zk.bundle, userKey);
    // 异步 PBKDF2 返回后必须复核：期间可能已锁定、退出或切换到别的会话。
    if (epoch !== state.zk.epoch || !state.authenticated || !zkIsActive()) {
      return;
    }
    input.value = '';
    state.zk.vaultKey = unlocked.vaultKey;
    state.zk.unlocked = true;
    await enterZkVault();
    if (epoch + 1 === state.zk.epoch || state.zk.unlocked) toast('保险箱已解锁');
  } catch (err) {
    if (epoch !== state.zk.epoch) return;
    if (err && err.code === 'BAD_USER_KEY') {
      errBox.textContent = '用户密钥不正确，无法解封 VaultKey。请核对后重试（用户密钥不会上传或找回）。';
    } else if (err && err.code === 'INVALID_BUNDLE') {
      errBox.textContent = '服务器密钥包格式无效或已损坏：' + (err.message || '无法解锁');
    } else {
      errBox.textContent = err.message || '解锁失败，请稍后重试';
    }
    errBox.classList.remove('hidden');
    input.select();
  } finally {
    btn.disabled = false;
    btn.textContent = '解锁保险箱';
  }
}

/* ---------- v3 账号读写（只调用 /api/zk/records* 与 /api/zk/tags） ---------- */
function zkUiAccountFromData(data, id, version) {
  return {
    ...data,
    id,
    version: Number(version) || 1,
    has_totp: Boolean(data.totp_secret),
    broken: false,
    encryption_version: 'v3',
  };
}

/* M-7：上下文守卫。sessionEpoch 独立于 zk.epoch；vaultKey 身份、authenticated、unlocked、zk active 全部复核。
 * 所有 await 之后若上下文已失效（锁定/退出/切后台/重新登录），只允许抛 STALE_CONTEXT 并放弃本地写入；回源由新会话重新拉取。 */
function zkRequestContext() {
  return { sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch, vaultKey: state.zk.vaultKey };
}

function zkContextAlive(ctx) {
  return Boolean(ctx)
    && ctx.sessionEpoch === state.sessionEpoch
    && ctx.zkEpoch === state.zk.epoch
    && state.authenticated === true
    && state.zk.unlocked === true
    && state.zk.vaultKey === ctx.vaultKey
    && zkIsActive();
}

function zkStaleError() {
  const err = new Error('保险箱已锁定，操作已中止');
  err.code = 'STALE_CONTEXT';
  return err;
}

function zkRequireContext(ctx) {
  if (!zkContextAlive(ctx)) throw zkStaleError();
}

function zkReplaceLocalAccount(id, data, version, ctx) {
  if (!zkContextAlive(ctx)) return false;
  const idx = state.accounts.findIndex((a) => a.id === id);
  const acc = zkUiAccountFromData(data, id, version);
  if (idx >= 0) state.accounts[idx] = acc;
  else state.accounts.push(acc);
  state.secretCache.delete(id);
  state.revealed.delete(id + ':password');
  state.revealed.delete(id + ':totp_secret');
  delete state.totpMap[id];
  // L-2 残留：同 ID 的种子/算法/周期可能已变。换代使旧在途计算/旧接口回包失效，
  // 同时释放该 ID 的 inflight 占位，确保随后 requestTotp([id]) 能立即按新种子重发。
  resetTotpRequests();
  return true;
}

function zkAddLocalAccount(id, data, version, ctx) {
  if (!zkContextAlive(ctx)) return false;
  state.accounts.unshift(zkUiAccountFromData(data, id, version));
  state.secretCache.delete(id);
  state.revealed.delete(id + ':password');
  state.revealed.delete(id + ':totp_secret');
  delete state.totpMap[id];
  return true;
}

/* 写请求失败的确定性矩阵（Finding A/B）：
 *  - rejected：仅当服务器以明确 HTTP 4xx 处理并拒绝（400/401/403/404/409/410/422 等），且不是 408/425/429。
 *    此时服务端已作出拒绝决定，不会延迟应用；只有明确 4xx（如 409 version_conflict）才允许走原补偿分支。
 *  - uncertain：其余全部（无 status / status 0 / 408 Request Timeout / 425 Too Early / 429 Too Many Requests /
 *    任意 5xx / 响应解析失败 / 2xx 但回包不可核验 / 连接重置或超时）。这类写入可能已在服务器落库或仍在途中，
 *    绝不能据此删除新副本、断言未写入或自动重试。 */
function zkWriteFailureCertainty(err) {
  const status = Number(err && err.status);
  if (Number.isInteger(status) && status >= 400 && status < 500 && status !== 408 && status !== 425 && status !== 429) return 'rejected';
  return 'uncertain';
}

/** 仅当服务器确实回了明确的 4xx 拒绝（且非超时/限流/过早起手）时，才能证明这次写入没有提交。 */
function zkResponseProvablyRejected(err) {
  return zkWriteFailureCertainty(err) === 'rejected';
}

function zkPendingCreateAttempts() {
  if (!Array.isArray(state.zk.pendingCreates)) state.zk.pendingCreates = [];
  return state.zk.pendingCreates;
}

/** 记住一次结果待确认的创建尝试（仅 id + 密文，非明文）；供后续回源/刷新核对，绝不据此自动重发。 */
function zkRememberPendingCreate(attempt) {
  if (!attempt || typeof attempt.id !== 'string' || typeof attempt.ciphertext !== 'string') return;
  const list = zkPendingCreateAttempts();
  if (!list.some((p) => p && p.id === attempt.id)) list.push({ id: attempt.id, ciphertext: attempt.ciphertext, at: Date.now() });
}

function zkForgetPendingCreate(id) {
  if (!Array.isArray(state.zk.pendingCreates)) return;
  state.zk.pendingCreates = state.zk.pendingCreates.filter((p) => !p || p.id !== id);
}

/**
 * 创建一条 v3 记录。发送前固定客户端生成的 id 与密文；返回值三态：
 *  - { status: 'confirmed', id, version, viaReadback }：服务器 2xx 明确回包，或（响应丢失/不可核验时）全量回源按
 *    id + ciphertext 找到并解密核对为本次提交的内容 → 记录已落库，调用方按真实成功处理。
 *  - { status: 'pending', id, ciphertext, reason }：结果不确定且回源也无法确认（回源失败、暂未看到、密文/内容不一致）。
 *    服务器仍可能延迟提交；调用方不得报“未写入/未导入/原记录未改动”，须记 pending、保留尝试信息、不自动重试。
 *  - { status: 'rejected', id, ciphertext, reason, cause }：仅明确 HTTP 4xx 拒绝（非 408/425/429）才返回；本次未写入。
 * STALE_CONTEXT（锁定/退出/切换）始终以异常抛出。发送前的本地校验/加密异常（未构造请求）也按原样抛出，属确定未发出。
 */
async function zkCreateAccountRecord(data, forcedId, ctx) {
  zkRequireContext(ctx);
  const id = forcedId || AVZK.randomUuid();
  const plaintext = AVZK.serializeStoredAccount(data);
  if (new TextEncoder().encode(plaintext).length > 20000) throw new Error('这条记录内容过长，超过单条密文容量限制');
  const ciphertext = await AVZK.encryptRecord(ctx.vaultKey, id, plaintext);
  zkRequireContext(ctx);
  // 发送前固定 id + ciphertext：回源核验只认这一对，绝不重新加密、换 UUID 或自动重发。
  const attempt = { id, ciphertext };

  async function settleByReadback(cause, certainty) {
    const causeStatus = Number(cause && cause.status);
    const fail = (status, reason, extra) => {
      const result = Object.assign({ status, id, ciphertext, cause: cause || null, reason }, extra || {});
      if (status === 'pending') zkRememberPendingCreate(result);
      return result;
    };
    // 强制全量回源（不是差异接口），拿真实密文/版本/标签核对本次尝试是否已落库。
    const read = await zkReadFullRemoteRecordsForRecovery(ctx);
    if (!read.ok) {
      const detail = read.error && read.error.message ? '：' + read.error.message : '';
      return fail('pending', '回源读取失败，无法确认本次创建是否已落库' + detail);
    }
    const row = read.records.find((r) => r && r.id === id);
    if (!row) {
      if (certainty === 'rejected') return fail('rejected', '服务器明确拒绝创建（HTTP ' + causeStatus + '），且回源未见该记录');
      return fail('pending', '回源暂未看到本次创建的记录，服务器仍可能延迟提交');
    }
    if (typeof row.ciphertext !== 'string' || row.ciphertext !== ciphertext) {
      if (certainty === 'rejected') return fail('rejected', '服务器明确拒绝创建（HTTP ' + causeStatus + '）；回源发现同 ID 记录的内容与本次提交的密文不一致', { conflict: true });
      return fail('pending', '回源发现同 ID 记录的内容与本次提交的密文不一致，无法确认是本次创建', { conflict: true });
    }
    let dec;
    try {
      dec = await zkDecryptRecoveryRecord(row, ctx);
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      return fail('pending', '回源已见同 ID/密文的记录，但无法解密核验：' + ((err && err.message) || '格式无效'));
    }
    // 解密后的存储明文必须与本次提交完全一致（id + ciphertext + 解密内容三重核对）。
    if (AVZK.serializeStoredAccount(dec.data) !== plaintext) {
      return fail('pending', '回源同 ID/密文记录解密后的内容与本次提交不一致，无法确认是本次创建', { conflict: true });
    }
    zkForgetPendingCreate(id);
    return {
      status: 'confirmed', id, ciphertext, viaReadback: true, recovered: true,
      version: dec.version,
      createdAt: Number(row.createdAt) || Number(data.created_at) || 0,
      updatedAt: Number(row.updatedAt) || Number(data.updated_at) || 0,
      cause: cause || null,
    };
  }

  let res;
  try {
    res = await apiFetch('/api/zk/records', { method: 'POST', body: JSON.stringify({ id, ciphertext }) });
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    const certainty = zkWriteFailureCertainty(err);
    const status = Number(err && err.status);
    if (certainty === 'rejected') {
      // 409 record_exists 表示同 ID 记录已存在（可能是本客户端更早一次其实已落库的延迟尝试）：回源确认是否就是本次密文。
      if (status === 409) return await settleByReadback(err, certainty);
      return { status: 'rejected', id, ciphertext, cause: err, reason: '服务器明确拒绝创建（HTTP ' + status + '）：' + ((err && err.message) || '请求被拒绝') };
    }
    // status 0/408/425/429/5xx、连接重置/超时、响应解析失败等：结果不确定，强制回源核对。
    return await settleByReadback(err, certainty);
  }
  zkRequireContext(ctx);
  const rec = res && res.record;
  const returnedVersion = Number(rec && rec.version);
  if (!rec || rec.id !== id || !Number.isInteger(returnedVersion) || returnedVersion < 1) {
    // 2xx 却缺/坏 record：同样不可核验，不能当成功也不能当失败，回源按 id+ciphertext 核对。
    const unknown = Object.assign(new Error('服务器未返回可核验的创建结果'), { code: 'CREATE_OUTCOME_UNKNOWN' });
    return await settleByReadback(unknown, 'uncertain');
  }
  zkForgetPendingCreate(id);
  return {
    status: 'confirmed', id, ciphertext, viaReadback: false,
    version: returnedVersion,
    createdAt: Number(rec.createdAt) || Number(data.created_at) || 0,
    updatedAt: Number(rec.updatedAt) || Number(data.updated_at) || 0,
  };
}

async function zkUpdateAccountRecord(id, version, data, ctx) {
  zkRequireContext(ctx);
  const plaintext = AVZK.serializeStoredAccount(data);
  if (new TextEncoder().encode(plaintext).length > 20000) throw new Error('这条记录内容过长，超过单条密文容量限制');
  const ciphertext = await AVZK.encryptRecord(ctx.vaultKey, id, plaintext);
  zkRequireContext(ctx);
  let res;
  try {
    res = await apiFetch('/api/zk/records/' + encodeURIComponent(id), {
      method: 'PUT',
      body: JSON.stringify({ ciphertext, version: Number(version) || 1 }),
    });
  } catch (err) {
    // M-4 残留：fetch 抛错只说明「没拿到可用响应」，不等于服务器未提交（响应可能在提交后丢失）。
    // 保留原始异常并附上真实的不确定信号；只有明确的 HTTP 4xx 拒绝才可证明未应用。
    if (err && typeof err === 'object') err.updateOutcomeUnknown = !zkResponseProvablyRejected(err);
    throw err;
  }
  zkRequireContext(ctx);
  const rec = res && res.record;
  const expectedVersion = (Number(version) || 1) + 1;
  // 不再用 \`version + 1\` 伪造成功回包元数据：2xx 却缺/坏 record 时同样属于「结果待确认」。
  if (!rec || rec.id !== id || !Number.isInteger(Number(rec.version)) || Number(rec.version) !== expectedVersion) {
    const unknown = new Error('服务器未返回可核验的更新结果，写入是否生效待回源确认');
    unknown.code = 'UPDATE_OUTCOME_UNKNOWN';
    unknown.updateOutcomeUnknown = true;
    throw unknown;
  }
  return { id, version: Number(rec.version), updatedAt: Number(rec.updatedAt) || data.updated_at };
}

async function zkDeleteAccountRecord(id, version, ctx) {
  zkRequireContext(ctx);
  const res = await apiFetch('/api/zk/records/' + encodeURIComponent(id) + '?version=' + encodeURIComponent(String(version)), { method: 'DELETE' });
  zkRequireContext(ctx);
  return res || { ok: true };
}

/* M-4 残留：剥离 PUT 的结果不确定时，先回源读取真实密文/版本/标签；回源只用于识别「已确认成功」或维持 pending。 */
async function zkReadFullRemoteRecordsForRecovery(ctx) {
  let lastErr = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    zkRequireContext(ctx);
    try {
      const data = await apiFetch('/api/zk/records');
      zkRequireContext(ctx);
      if (!data || data.full !== true || !Array.isArray(data.records)) throw new Error('回源未返回完整密文快照');
      return { ok: true, records: data.records };
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      lastErr = err;
      // 响应丢失后连接可能只是瞬断；重试一次。仍失败则保持「不确定」，由调用方保留新副本并如实上报。
      if (attempt === 0) await new Promise((resolve) => setTimeout(resolve, 80));
    }
  }
  return { ok: false, error: lastErr };
}

async function zkDecryptRecoveryRecord(row, ctx) {
  if (!row || typeof row.id !== 'string' || typeof row.ciphertext !== 'string' || !Number.isInteger(Number(row.version))) {
    throw new Error('回源记录元数据或密文无效');
  }
  const text = await AVZK.decryptRecord(ctx.vaultKey, row.id, row.ciphertext);
  zkRequireContext(ctx);
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw new Error('回源密文解密后不是有效 JSON'); }
  const data = AVZK.normalizeStoredAccount(parsed);
  return { data, version: Number(row.version), updatedAt: Number(row.updatedAt) || data.updated_at || 0 };
}

/**
 * 读取服务器上的原记录 + 刚创建的新记录，解密后按 version / 密文内容 / 目标标签判定剥离结果：
 *  - applied：原记录 version 已前进且已剥离目标标签，新记录可核验 → 保留新记录并计确认成功（recovered）；
 *  - pending（observedOld）：回源暂见原记录 version 未前进且仍带目标标签 → 不能证明剥离未提交！延迟的 PUT 仍可能
 *    正在服务器处理中，随后才落库。这里只报告观察结果，绝不授权删除新记录；
 *  - unknown：回源失败、缺失、解密失败、并发导致的状态不一致、新记录内容/版本不符 → 同样一律不删新记录。
 * 自动补偿 DELETE 只允许在服务器明确 4xx 拒绝（非 408/425/429）的确定拒绝分支，与本函数无关。
 */
async function zkInspectDetachOutcome({ sourceId, sourceVersion, targetLower, created, freshData, ctx }) {
  const read = await zkReadFullRemoteRecordsForRecovery(ctx);
  if (!read.ok) {
    const detail = read.error && read.error.message ? '：' + read.error.message : '';
    return { outcome: 'unknown', reason: '回源读取失败' + detail, newPresent: null };
  }
  const sourceRow = read.records.find((r) => r && r.id === sourceId);
  const newRow = read.records.find((r) => r && r.id === created.id);
  if (!newRow) {
    return { outcome: 'unknown', reason: '回源未找到刚创建的新记录，无法确认副本存在', newPresent: false };
  }
  let newDec;
  try {
    newDec = await zkDecryptRecoveryRecord(newRow, ctx);
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    return { outcome: 'unknown', reason: '新记录无法解密/格式无效，无法核验副本内容', newPresent: true };
  }
  const expectedNewPlain = AVZK.serializeStoredAccount(freshData);
  const actualNewPlain = AVZK.serializeStoredAccount(newDec.data);
  const newVerified = newDec.version === created.version && actualNewPlain === expectedNewPlain;
  const baseNew = { newPresent: true, newVerified, newData: newDec.data, newVersion: newDec.version };
  if (!sourceRow) return { outcome: 'unknown', reason: '回源未找到原记录，无法确认其标签与版本', ...baseNew };
  let srcDec;
  try {
    srcDec = await zkDecryptRecoveryRecord(sourceRow, ctx);
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    return { outcome: 'unknown', reason: '原记录无法解密/格式无效，无法确认是否已剥离', ...baseNew };
  }
  const sourceHasTarget = srcDec.data.tags.some((t) => String(t).toLowerCase() === targetLower);
  if (srcDec.version === sourceVersion && sourceHasTarget) {
    if (!newVerified) return { outcome: 'unknown', reason: '回源确认原记录未应用剥离，但新记录内容/版本与创建结果不一致，不能安全补偿删除', ...baseNew };
    return { outcome: 'pending', observedOld: true, reason: '回源暂见原记录版本未前进且仍保留目标标签', newVersion: newDec.version };
  }
  if (srcDec.version > sourceVersion && !sourceHasTarget) {
    if (!newVerified) return { outcome: 'unknown', reason: '原记录已剥离目标标签，但新记录内容/版本与创建结果不一致，无法确认导入副本', ...baseNew };
    return { outcome: 'applied', sourceData: srcDec.data, sourceVersion: srcDec.version, newData: newDec.data, newVersion: newDec.version };
  }
  if (srcDec.version > sourceVersion && sourceHasTarget) {
    return { outcome: 'unknown', reason: '原记录版本已前进但仍保留目标标签（可能被其他端并发修改），不能确认剥离已生效', ...baseNew };
  }
  if (srcDec.version === sourceVersion && !sourceHasTarget) {
    return { outcome: 'unknown', reason: '原记录版本未前进却已不含目标标签（回源状态不一致），不能确认已生效或未应用', ...baseNew };
  }
  return { outcome: 'unknown', reason: '原记录回源版本异常（' + srcDec.version + '），无法确认剥离结果', ...baseNew };
}

async function zkSaveAccountFromForm(id, payload) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  let existing = null;
  if (id) {
    existing = state.accounts.find((a) => a.id === id);
    if (!existing) throw Object.assign(new Error('这条记录已不存在，可能已在其他设备删除'), { status: 404 });
    if (existing.broken) throw new Error('这条记录无法用当前 VaultKey 解密，不能编辑');
  }
  const raw = {
    account: payload.account,
    email: payload.email,
    password: payload.password,
    totp_secret: payload.totp_secret,
    totp_algorithm: payload.totp_algorithm,
    totp_digits: payload.totp_digits,
    totp_period: payload.totp_period,
    tags: payload.tags,
  };
  if (id && payload.clear_totp) raw.clear_totp = true;
  const norm = AVZK.normalizeAccountInput(raw, existing ? { ...existing } : null);
  if (norm.error) throw new Error(norm.error);
  const now = zkNowMs();
  const plain = { ...norm.data, created_at: existing ? (existing.created_at || now) : now, updated_at: now };
  let saved;
  if (id) {
    saved = await zkUpdateAccountRecord(id, existing.version || 1, plain, ctx);
    if (!zkReplaceLocalAccount(id, plain, saved.version, ctx)) return { created: false, stale: true };
  } else {
    const created = await zkCreateAccountRecord(plain, undefined, ctx);
    if (created.status === 'pending') {
      // Finding B：新增可能已经/即将在服务器落库，绝不能提示“保存失败”诱导用户换 UUID 重试。
      const pendingErr = new Error('新增结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建并稍后落库。已保留本次尝试信息用于后续刷新核对，未计入成功，也不会自动重试。请刷新核对真实状态；确认前不要重复保存，以免生成重复记录。');
      pendingErr.code = 'CREATE_OUTCOME_PENDING';
      pendingErr.createPending = true;
      throw pendingErr;
    }
    if (created.status === 'rejected') {
      const rejectedErr = new Error('新增未成功：' + created.reason + '。本次创建未写入，原记录未受影响。');
      rejectedErr.code = 'CREATE_REJECTED';
      rejectedErr.createRejected = true;
      rejectedErr.status = created.cause && created.cause.status;
      rejectedErr.data = created.cause && created.cause.data;
      throw rejectedErr;
    }
    saved = created;
    if (!zkAddLocalAccount(saved.id, plain, saved.version, ctx)) return { created: true, stale: true, id: saved.id };
  }
  // 新标签并入自定义标签列表并加密写回 zk_tags；失败时如实提示，但已保存的账号不回滚。
  let nextTags = state.tags.slice();
  let tagsAdded = false;
  for (const t of plain.tags) {
    if (!nextTags.some((x) => x.toLowerCase() === t.toLowerCase())) { nextTags.push(t); tagsAdded = true; }
  }
  if (tagsAdded) {
    try {
      const persisted = await zkPersistTags(nextTags, ctx, { mergeOnConflict: true });
      if (!zkContextAlive(ctx)) throw zkStaleError();
      state.tags = zkUnionTags(state.tags, persisted.tags);
      if (persisted.capacityWarning) toast('账号已保存；但' + persisted.capacityWarning + '。请核对标签目录，必要时清理标签后重试。', 'error');
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      // 容量冲突时不要把截断后的本地列表伪装成已同步；保留原目录，明确提示账号已保存但标签目录未写入。
      if (!(err && err.code === 'TAGS_CAPACITY_CONFLICT')) state.tags = AVZK.normalizeTags(nextTags);
      toast('账号已保存，但标签列表未能同步到服务器：' + (err.message || '请稍后重试'), 'error');
    }
  }
  if (!zkContextAlive(ctx)) throw zkStaleError();
  if (plain.totp_secret) requestTotp([saved.id]);
  return { created: !id, id: saved.id, viaReadback: saved.viaReadback === true };
}

function zkUnionTags(base, extra) {
  const out = Array.isArray(base) ? base.slice() : [];
  for (const t of extra || []) {
    if (typeof t !== 'string') continue;
    if (!out.some((x) => x.toLowerCase() === t.toLowerCase())) out.push(t);
  }
  return AVZK.normalizeTags(out);
}

/** 全量拉取 /api/zk/records 并在内存解密。epoch 变化（锁定/切换）返回 null；任何一条 GCM 失败只标记该条 broken。 */
async function zkFetchSnapshot(vaultKey, epoch) {
  const data = await apiFetch('/api/zk/records');
  if (epoch !== state.zk.epoch || !state.authenticated) return null;
  if (!data || !Array.isArray(data.records) || data.full !== true) throw new Error('服务器未返回完整的 v3 密文快照');
  syncClock(data.serverNow);
  const accounts = [];
  let failCount = 0;
  let tagsBroken = false;
  for (const row of data.records) {
    const id = row && typeof row.id === 'string' ? row.id : '';
    const version = Number(row && row.version) || 1;
    const createdAt = Number(row && row.createdAt) || 0;
    const updatedAt = Number(row && row.updatedAt) || 0;
    try {
      if (!id || typeof row.ciphertext !== 'string') throw new Error('记录元数据无效');
      const text = await AVZK.decryptRecord(vaultKey, id, row.ciphertext);
      if (epoch !== state.zk.epoch || !state.authenticated) return null;
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error('明文不是有效 JSON');
      }
      const rec = AVZK.normalizeStoredAccount(parsed);
      accounts.push({
        ...rec,
        id,
        version,
        created_at: rec.created_at || createdAt || 0,
        updated_at: rec.updated_at || updatedAt || rec.created_at || createdAt || 0,
        has_totp: Boolean(rec.totp_secret),
        broken: false,
        encryption_version: 'v3',
      });
    } catch {
      failCount++;
      accounts.push({
        id: id || 'invalid-row-' + accounts.length,
        version,
        account: '',
        email: '',
        password: '',
        totp_secret: '',
        totp_algorithm: 'SHA1',
        totp_digits: 6,
        totp_period: 30,
        tags: [],
        created_at: createdAt,
        updated_at: updatedAt,
        has_totp: false,
        broken: true,
        encryption_version: 'unknown',
      });
    }
  }
  let tags = [];
  if (typeof data.tagsCiphertext === 'string' && data.tagsCiphertext) {
    try {
      const decoded = await AVZK.decryptTags(vaultKey, data.tagsCiphertext);
      if (epoch !== state.zk.epoch || !state.authenticated) return null;
      tags = AVZK.normalizeTags(decoded);
    } catch {
      tagsBroken = true;
    }
  }
  if (epoch !== state.zk.epoch || !state.authenticated) return null;
  // 与旧版一致：账号里出现但标签列表未列出的标签也并入显示分组。
  const merged = [];
  const seen = new Set();
  for (const t of tags) { if (!seen.has(t.toLowerCase())) { seen.add(t.toLowerCase()); merged.push(t); } }
  for (const a of accounts) {
    if (a.broken) continue;
    for (const t of a.tags || []) { if (!seen.has(t.toLowerCase())) { seen.add(t.toLowerCase()); merged.push(t); } }
  }
  const tagsVersion = Number.isInteger(data.tagsVersion) ? data.tagsVersion : 0;
  // Finding B：此前结果待确认的创建尝试，若全量回源出现同 ID 且密文逐字节一致的记录，说明延迟提交已落库 → 清除 pending。
  // 只比对 id+ciphertext（非明文）；密文不同的同 ID 记录不属于本次尝试，保持 pending，绝不据此认领或删除。
  let pendingConfirmed = 0;
  if (Array.isArray(state.zk.pendingCreates) && state.zk.pendingCreates.length > 0) {
    const rowById = new Map();
    for (const row of data.records) if (row && typeof row.id === 'string') rowById.set(row.id, row);
    const stillPending = [];
    for (const p of state.zk.pendingCreates) {
      const row = p ? rowById.get(p.id) : null;
      if (row && typeof row.ciphertext === 'string' && row.ciphertext === p.ciphertext) pendingConfirmed++;
      else stillPending.push(p);
    }
    state.zk.pendingCreates = stillPending;
  }
  return { accounts, tags: AVZK.normalizeTags(merged), failCount, tagsBroken, cursor: Number(data.cursor) || 0, tagsVersion, pendingConfirmed };
}

function zkApplySnapshot(snap) {
  state.accounts = snap.accounts;
  state.tags = snap.tags;
  state.decryptFailedCount = snap.failCount;
  state.legacyV1Count = 0;
  state.zk.cursor = snap.cursor || 0;
  state.zk.tagsVersion = Number.isInteger(snap.tagsVersion) ? snap.tagsVersion : 0;
  state.zk.tagsBroken = Boolean(snap.tagsBroken);
  // L-2：刷新/回源后种子、算法、周期可能已变；旧 TOTP 码与旧显示缓存全部作废，由当前页重新计算。
  state.totpMap = {};
  resetTotpRequests();
  clearRevealedSecrets();
  if (state.scope !== '__OVERVIEW__' && state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__') {
    if (!state.tags.some((t) => t.toLowerCase() === String(state.scope).toLowerCase())) state.scope = '__OVERVIEW__';
  }
  updateBanners();
  if (snap.tagsBroken) toast('标签密文无法用当前 VaultKey 解密或被损坏，标签分组暂不可用。', 'error');
}

async function loadZkAccounts() {
  if (!zkIsActive() || !state.zk.vaultKey || !state.zk.unlocked) return null;
  const epoch = state.zk.epoch;
  const vaultKey = state.zk.vaultKey;
  $('loadingBanner').classList.remove('hidden');
  try {
    const snap = await zkFetchSnapshot(vaultKey, epoch);
    if (!snap || epoch !== state.zk.epoch || !state.authenticated || !state.zk.unlocked || state.zk.vaultKey !== vaultKey) return null;
    zkApplySnapshot(snap);
    render();
    startTotpLoop();
    if (snap.pendingConfirmed > 0) toast('此前待确认的新增有 ' + snap.pendingConfirmed + ' 条已回源确认落库，已纳入列表');
    return snap;
  } catch (err) {
    if (!state.serviceDown && epoch === state.zk.epoch && state.authenticated) toast(err.message || '加载失败', 'error');
    return null;
  } finally {
    $('loadingBanner').classList.add('hidden');
  }
}

/** v3 文本导入：解析、合并、逐条加密写回全部在客户端完成。 */
async function zkRunImport(text, scope) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  const parsed = AVZK.parseTextImport(text, scope);
  if (parsed.error) throw new Error(parsed.error);
  const targetTag = parsed.targetTag;
  const targetTags = parsed.targetTags;
  // M-3：按现有记录解析写入计划；同批 \`Alice\` 与 \`alice@example.com\` 命中的是同一源 ID，只生成一个 matched 计划，
  // 后行覆盖密码/显式字段，缺失的邮箱/TOTP 由前行与现有记录保留（合批去重）；新记录在 fresh 中。
  const plan = AVZK.planTextImport(parsed, state.accounts, targetTag);
  let imported = 0;
  let updated = 0;
  let failed = 0;
  let detachFailures = 0;
  let compensated = 0;
  let recoveredDetaches = 0;
  let pendingDetaches = 0;
  let pendingCreates = 0;
  let recoveredCreates = 0;
  const errors = parsed.errors.slice();
  for (const entry of plan.matched) {
    zkRequireContext(ctx);
    const current = state.accounts.find((a) => a.id === entry.id && !a.broken);
    if (!current) {
      failed++;
      errors.push('「' + (entry.incoming.account || entry.incoming.email || '未命名账号') + '」写入失败：原记录已不存在');
      continue;
    }
    const label = current.account || current.email || entry.incoming.account || entry.incoming.email || '未命名账号';
    const now = zkNowMs();
    try {
      const curTags = AVZK.normalizeTags(current.tags || []);
      const merged = AVZK.withAccountTimestamps({ ...AVZK.mergeImportedAccount(current, entry.incoming), tags: targetTags }, current, now);
      if (curTags.length > 1 && targetTag !== '__UNTAGGED__') {
        // M-4 create-first：先创建新记录，成功后再条件更新旧记录（剥离目标标签）；旧记录若失败则尽量补偿删除新记录。
        // 这样旧记录在 POST 失败时不会提前丢失目标标签；只有完整成功才计入 updated。
        const remainingTags = curTags.filter((t) => t.toLowerCase() !== targetTag.toLowerCase());
        const freshData = AVZK.withAccountTimestamps({ ...merged, tags: targetTags }, null, now);
        let created;
        try {
          created = await zkCreateAccountRecord(freshData, undefined, ctx);
        } catch (err) {
          if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
          failed++;
          errors.push('「' + label + '」写入失败：' + ((err && err.message) || '未知错误') + '（创建请求未发出，原记录与标签未被改动）');
          continue;
        }
        if (created.status === 'rejected') {
          // 只有服务器明确 4xx 拒绝才可确定未创建；此时尚未发 detach，旧记录/标签原样保留。
          failed++;
          errors.push('「' + label + '」写入失败：' + created.reason + '；未开始剥离旧记录，原记录与标签未被改动');
          continue;
        }
        if (created.status === 'pending') {
          // Finding B：创建结果不确定（响应丢失/超时/5xx 且回源暂未见）→ 不得开始 detach、不得断言未写入、不得自动重试。
          pendingCreates++;
          failed++;
          errors.push('「' + label + '」创建结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建，新记录可能稍后落库。已保留本次尝试信息（ID 与密文已固定，不会自动重试或改用新 ID），未计入成功，也未开始剥离旧记录。请刷新核对真实状态；确认前不要重复导入或删除任何一方。');
          continue;
        }
        if (created.viaReadback) recoveredCreates++;
        const detached = AVZK.withAccountTimestamps({ ...current, tags: remainingTags }, current, now);
        try {
          const savedDetach = await zkUpdateAccountRecord(current.id, current.version || 1, detached, ctx);
          if (!zkReplaceLocalAccount(current.id, detached, savedDetach.version, ctx)) throw zkStaleError();
          if (!zkAddLocalAccount(created.id, freshData, created.version, ctx)) throw zkStaleError();
          updated++;
        } catch (err) {
          if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
          const uncertainOutcome = Boolean(err && err.updateOutcomeUnknown === true);
          if (uncertainOutcome) {
            // M-4 残留：PUT 已提交或仍在途中但响应丢失/不可核验时，catch 不等于未执行。先回源核验原记录+新记录。
            const recovery = await zkInspectDetachOutcome({
              sourceId: current.id,
              sourceVersion: current.version || 1,
              targetLower: targetTag.toLowerCase(),
              created,
              freshData,
              ctx,
            });
            if (recovery.outcome === 'applied') {
              // 最安全的可核验策略：新副本已创建且回源可解密核对；原记录版本已前进并确实剥离目标标签 → 保留新副本并计成功。
              if (!zkReplaceLocalAccount(current.id, recovery.sourceData, recovery.sourceVersion, ctx)) throw zkStaleError();
              if (!zkAddLocalAccount(created.id, recovery.newData, recovery.newVersion, ctx)) throw zkStaleError();
              updated++;
              recoveredDetaches++;
              continue;
            }
            // 除「已确认生效」外的所有结果（包括回源暂见旧状态 observedOld、回源失败、状态不一致）都只能是待确认：
            // 延迟的 PUT 仍可能在服务器落库，绝不能把“即时回源未见提交”当作删除新副本的依据。保留新旧两副本，不计成功。
            detachFailures++;
            pendingDetaches++;
            failed++;
            let keptLocal = false;
            if (recovery.newPresent === true && recovery.newData) {
              // 回源已读到新记录并解密成功，但源记录状态/新记录版本与内容无法完成闭环：保留实际读到的副本。
              if (zkAddLocalAccount(created.id, recovery.newData, recovery.newVersion, ctx)) keptLocal = true;
            } else if (recovery.newPresent === null || recovery.newPresent === undefined) {
              // 回源读取失败：POST 的 2xx 已确认创建过新副本，先按已确认的创建结果保留在本地，等待回源刷新核对。
              if (zkAddLocalAccount(created.id, freshData, created.version, ctx)) keptLocal = true;
            }
            const why = recovery.reason || '回源状态无法判定';
            if (recovery.observedOld) {
              errors.push('「' + label + '」多标签拆分结果待确认：剥离请求的结果不确定（' + ((err && err.message) || '未知错误') + '），' + why + '；但服务器仍可能正在处理该剥离请求，不能据此认定未应用。已保留新副本' + (keptLocal ? '' : '（回源暂未能核验其内容）') + '，未计入成功，也未重试剥离或删除任何一方。请刷新核对真实状态；确认前不要删除新副本。');
            } else if (keptLocal) {
              errors.push('「' + label + '」多标签拆分仅部分完成、需回源确认：新副本已保留，但无法确认原记录是否已剥离目标标签（' + why + '）；未计入成功。请稍后刷新或回源核对真实状态，确认前不要删除新副本。');
            } else {
              errors.push('「' + label + '」多标签拆分状态不明、需回源确认：' + why + '；未确认新副本仍存在，未计入成功。请回源核对该记录，确认前不要删除任何一方。');
            }
            continue;
          }
          detachFailures++;
          failed++;
          // 确定拒绝：只有服务器明确 4xx（非 408/425/429）拒绝了剥离，才允许补偿删除刚创建的新记录。
          // 补偿失败/响应不确定也要如实报告，并由末尾 loadZkAccounts 回源展示真实状态。
          const deleteVersion = created.version;
          let deleteOk = false;
          let deleteErrText = '';
          let deleteProvablyRejected = false;
          try {
            await zkDeleteAccountRecord(created.id, deleteVersion, ctx);
            deleteOk = true;
            compensated++;
          } catch (ce) {
            if (!zkContextAlive(ctx) || (ce && ce.code === 'STALE_CONTEXT')) throw zkStaleError();
            deleteErrText = (ce && ce.message) || '补偿删除未获确认';
            deleteProvablyRejected = zkResponseProvablyRejected(ce);
          }
          const reason = (err && err.status === 409) ? '原记录版本冲突（409）' : ((err && err.message) || '旧记录剥离标签失败');
          if (deleteOk) {
            errors.push('「' + label + '」多标签拆分未完成：' + reason + '；已补偿删除刚创建的新记录，回源确认原记录及其原标签保持完整，未计入成功。请刷新后重试。');
          } else if (deleteProvablyRejected) {
            errors.push('「' + label + '」多标签拆分未完成：' + reason + '；补偿删除新记录被服务器拒绝（' + deleteErrText + '），服务器可能留下一条重复的新记录，已回源刷新，请人工核对。');
          } else {
            errors.push('「' + label + '」多标签拆分未完成：' + reason + '；补偿删除新记录的响应不确定（' + deleteErrText + '），新记录可能仍存在，已回源刷新，请人工核对。');
          }
          continue;
        }
      } else {
        const saved = await zkUpdateAccountRecord(current.id, current.version || 1, merged, ctx);
        if (!zkReplaceLocalAccount(current.id, merged, saved.version, ctx)) throw zkStaleError();
        updated++;
      }
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      failed++;
      errors.push('「' + label + '」写入失败：' + ((err && err.message) || '未知错误'));
    }
  }
  for (const item of plan.fresh) {
    zkRequireContext(ctx);
    const now = zkNowMs();
    const freshLabel = item.data.account || item.data.email || '未命名账号';
    const freshData = AVZK.withAccountTimestamps(item.data, null, now);
    let created;
    try {
      created = await zkCreateAccountRecord(freshData, undefined, ctx);
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      failed++;
      // 仅发送前的本地校验/加密异常会抛到这里：请求未构造，属确定未写入。
      errors.push('「' + freshLabel + '」写入失败：' + ((err && err.message) || '未知错误') + '（创建请求未发出）');
      continue;
    }
    if (created.status === 'pending') {
      pendingCreates++;
      failed++;
      errors.push('「' + freshLabel + '」创建结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建，新记录可能稍后落库。已保留本次尝试信息（ID 与密文已固定，不会自动重试或改用新 ID），未计入成功。请刷新核对真实状态；确认前不要重复导入，以免生成重复记录。');
      continue;
    }
    if (created.status === 'rejected') {
      failed++;
      errors.push('「' + freshLabel + '」写入失败：' + created.reason + '；本次未创建任何记录');
      continue;
    }
    try {
      if (!zkAddLocalAccount(created.id, freshData, created.version, ctx)) throw zkStaleError();
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      failed++;
      errors.push('「' + freshLabel + '」本地列表更新失败：' + ((err && err.message) || '未知错误'));
      continue;
    }
    imported++;
    if (created.viaReadback) recoveredCreates++;
  }
  let tagsError = '';
  if ((imported > 0 || updated > 0) && targetTags.length > 0) {
    zkRequireContext(ctx);
    const union = zkUnionTags(state.tags, targetTags);
    if (union.length !== state.tags.length) {
      try {
        const saved = await zkPersistTags(union, ctx, { mergeOnConflict: true });
        if (!zkContextAlive(ctx)) throw zkStaleError();
        state.tags = zkUnionTags(state.tags, saved.tags);
        // 合并触发容量取舍时不得当作无冲突完整成功：把被取舍的服务器标签如实带到导入结果提示里。
        if (saved.capacityWarning) tagsError = saved.capacityWarning + '；请核对标签目录';
      } catch (err) {
        if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
        tagsError = (err && err.message) || '标签列表保存失败';
        state.tags = union;
      }
    }
  }
  zkRequireContext(ctx);
  // 无论有无冲突/失败都回源重建（锁后仅允许新会话回源；这里 ctx 仍有效）。
  await loadZkAccounts();
  if (!zkContextAlive(ctx)) throw zkStaleError();
  return {
    total: parsed.total, imported, updated, failedCount: errors.length, errors: errors.slice(0, 20), tagsError,
    dedupedInBatch: plan.dedupedInBatch, aliasDeduped: plan.aliasDeduped, detachFailures, compensated, recoveredDetaches, pendingDetaches,
    pendingCreates, recoveredCreates,
  };
}

/** v3 加密备份恢复：只把已解密的记录重新加密为新的 v3 密文；409/404 如实计入冲突，不声称全部成功。 */
async function zkRestoreBackupRecords(normalized, mode) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  const out = {
    imported: 0, skipped: 0, overwritten: 0, conflicts: 0, failed: 0, errors: [], tagsError: '',
    tagsWarning: '', capacityWarning: '', droppedTags: [], recordTagsTruncated: [], pendingCreates: 0, recoveredCreates: 0, requestedTagCount: 0,
  };
  // 仅基于恢复前已有记录的 ID 快照判定冲突，不按邮箱跨服务回退，也不把同批新创建的记录纳入后续匹配。
  const existingById = new Map();
  for (const item of state.accounts) {
    if (item && item.id) existingById.set(item.id, item);
  }
  const reservedCreateIds = new Set(existingById.keys());
  for (const rec of normalized.records) {
    zkRequireContext(ctx);
    const label = rec.data.account || rec.data.email || rec.sourceId || '未命名账号';
    try {
      const existing = rec.sourceId ? (existingById.get(rec.sourceId) || null) : null;
      if (existing && mode === 'skip') { out.skipped++; continue; }
      const now = zkNowMs();
      if (existing && mode === 'overwrite') {
        const data = { ...rec.data, updated_at: now };
        const saved = await zkUpdateAccountRecord(existing.id, existing.version || 1, data, ctx);
        if (!zkReplaceLocalAccount(existing.id, data, saved.version, ctx)) throw zkStaleError();
        existingById.set(existing.id, { ...existing, version: saved.version });
        out.overwritten++;
        continue;
      }
      // 新建：无冲突时尽量保留源 ID 以保证重复恢复幂等；merge-new 或 ID 已被占用时生成新 UUID。
      let preferredId;
      if (mode !== 'merge-new' && rec.sourceId && !reservedCreateIds.has(rec.sourceId)) {
        preferredId = rec.sourceId;
        reservedCreateIds.add(preferredId);
      }
      const data = existing ? { ...rec.data, updated_at: now } : { ...rec.data };
      const created = await zkCreateAccountRecord(data, preferredId, ctx);
      if (created.status === 'pending') {
        // Finding B：备份恢复创建结果不确定 → 待确认（不报写入失败、不自动重试/换 UUID、不谎称未写入）。
        out.pendingCreates++;
        out.errors.push('「' + label + '」创建结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建，新记录可能稍后落库。已保留本次尝试信息（ID 与密文已固定，不会自动重试或改用新 ID），未计入成功。请刷新核对真实状态；确认前不要重复导入，以免生成重复记录。');
        continue;
      }
      if (created.status === 'rejected') {
        out.failed++;
        out.errors.push('「' + label + '」写入失败：' + created.reason);
        continue;
      }
      if (!zkAddLocalAccount(created.id, data, created.version, ctx)) throw zkStaleError();
      out.imported++;
      if (created.viaReadback) out.recoveredCreates++;
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      if (err && (err.status === 409 || err.status === 404)) {
        out.conflicts++;
        out.errors.push('「' + label + '」' + (err.status === 409 ? '版本冲突，未覆盖' : '匹配记录已不存在，未写入'));
      } else {
        out.failed++;
        out.errors.push('「' + label + '」写入失败：' + ((err && err.message) || '未知错误'));
      }
    }
  }
  // M-5 残留（备份恢复容量）：先收集归一化前的完整并集（已有目录 → 备份顶层完整标签 → 记录标签 → 被单条截断的标签证据），
  // 绝不能在送入 zkPersistTags 之前就 normalizeTags 截到 20，否则超出的标签静默消失、无从告警。
  const rawUnion = [];
  const unionSeen = new Set();
  const pushUnion = (t) => {
    if (typeof t !== 'string') return;
    const trimmed = t.trim();
    if (!trimmed) return;
    const key = trimmed.toLowerCase();
    if (unionSeen.has(key)) return;
    unionSeen.add(key);
    rawUnion.push(trimmed);
  };
  for (const t of state.tags || []) pushUnion(t);
  for (const t of normalized.tagsAll || normalized.tags || []) pushUnion(t);
  for (const rec of normalized.records) for (const t of rec.data.tags || []) pushUnion(t);
  for (const t of normalized.recordDroppedTags || []) pushUnion(t);
  const tagLimit = AVZK.LIMITS.tagsPerAccount;
  const requestedAll = zkNormalizedTagNamesAll(rawUnion);
  const desired = requestedAll.slice(0, tagLimit);
  out.requestedTagCount = requestedAll.length;
  out.recordTagsTruncated = Array.isArray(normalized.recordDroppedTags) ? normalized.recordDroppedTags.slice() : [];
  try {
    // M-5：恢复标签为纯并入语义 → 409 合并最新服务器目录后重试，不删除其他端标签。
    // allowPartialCapacity：记录已恢复后目录仍硬上限 20；超出部分按优先级保留前 20 并必须用 droppedTags/capacityWarning 如实告警。
    const saved = await zkPersistTags(desired, ctx, { mergeOnConflict: true, requestedTags: requestedAll, allowPartialCapacity: true });
    if (!zkContextAlive(ctx)) throw zkStaleError();
    state.tags = zkUnionTags(state.tags, saved.tags);
    out.droppedTags = (saved.droppedTags || []).slice();
    out.capacityWarning = saved.capacityWarning || '';
    out.tagsWarning = saved.capacityWarning || '';
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    out.tagsError = (err && err.message) || '标签列表保存失败';
    state.tags = desired;
    // 即使目录写入失败，也把因容量未能纳入的标签清单带回给调用方（告警证据不能丢）。
    out.droppedTags = requestedAll.slice(tagLimit);
    if (out.droppedTags.length > 0) {
      out.capacityWarning = '标签目录已达上限（' + tagLimit + ' 个）：本次请求共涉及 ' + requestedAll.length + ' 个不同标签，未能纳入目录的标签「' + out.droppedTags.join('、') + '」';
      out.tagsWarning = out.capacityWarning;
    }
  }
  return out;
}

/* ---------- 扫码登录 v3：消费一次性二维码后解封 VaultKey（只在内存） ---------- */
async function completeQrLogin(q, seq, res) {
  if (q.seq !== seq || !q.active) return;
  const csrf = res.csrfToken;
  const qrToken = q.qrToken;
  const privateKey = q.zkPrivateKey;
  const sealed = res.zk_sealed_key;
  const serverSaidZk = res.zk_required === true;
  stopQrLoginFlow(true); // 丢弃临时私钥/令牌并停止轮询；本地 privateKey 仅在本函数闭包内继续使用
  state.csrfToken = csrf;
  syncClock(res.serverNow);
  setLoginMethod('qr');
  state.authenticated = true;
  let status;
  try {
    status = await apiFetch('/api/zk/status');
  } catch (err) {
    if (!state.serviceDown && state.authenticated) {
      await lockVault('扫码登录后无法确认保险箱加密状态，请重新扫码：' + (err.message || ''));
    }
    return;
  }
  if (!state.authenticated) return;
  applyZkStatus(status);
  if (!zkIsActive()) {
    if (serverSaidZk) {
      await lockVault('扫码响应与服务端加密状态不一致，请刷新页面后重新扫码');
      return;
    }
    state.zk.vaultKey = null;
    state.zk.unlocked = false;
    enterVault();
    toast('手机扫码登录成功');
    return;
  }
  // active：必须由本页临时私钥解封 VaultKey；任何缺失/解封失败都不回退到 v2，也不进入保险箱。
  let rawVaultKey = null;
  let vaultKey = null;
  try {
    AVZK.validateKeyBundle(state.zk.bundle);
    if (!privateKey) throw new Error('本页临时私钥已清除，请重新生成二维码');
    if (!sealed) throw new Error('服务器未返回零知识密钥材料');
    // keyCheck 是 VaultKey 的承诺值：解封函数内部重算并常量时间比对，空库也拒绝任意 32 字节注入。
    rawVaultKey = await AVZK.unsealQrVaultKey(privateKey, sealed, qrToken, state.zk.bundle);
    if (!state.authenticated) { AVZK.wipe(rawVaultKey); rawVaultKey = null; return; }
    if (!(await AVZK.verifyKeyCheck(rawVaultKey, state.zk.bundle))) throw new Error('解出的 VaultKey 未通过 keyCheck 校验');
    vaultKey = await AVZK.importVaultKey(rawVaultKey);
  } catch (err) {
    if (rawVaultKey) AVZK.wipe(rawVaultKey);
    if (state.authenticated) {
      await lockVault('零知识扫码登录失败：' + (err.message || '密钥解封失败') + '。请重新扫码');
    }
    return;
  } finally {
    if (rawVaultKey) AVZK.wipe(rawVaultKey);
  }
  if (!state.authenticated || !zkIsActive()) return;
  // VaultKey 确认：verifier 是用户密钥的校验值，无法由 VaultKey 反推；这里用解出的 VaultKey 对服务器数据做
  // AES-GCM 认证解密（密钥确认）。若存在记录却一条都解不开（或只有标签且解不开），视为密钥不匹配并拒绝进入。
  let snap;
  try {
    snap = await zkFetchSnapshot(vaultKey, state.zk.epoch);
  } catch (err) {
    if (!state.serviceDown && state.authenticated && !zkIsActive()) return;
    if (!state.serviceDown && state.authenticated) {
      await lockVault('零知识扫码登录失败：无法读取并校验保险箱数据（' + (err.message || '') + '），请重新扫码');
    }
    return;
  }
  if (!snap) return;
  const decryptedCount = snap.accounts.length - snap.failCount;
  if ((snap.accounts.length > 0 && decryptedCount === 0) || (snap.accounts.length === 0 && snap.tagsBroken)) {
    await lockVault('零知识扫码登录失败：收到的密钥无法解开保险箱数据，密钥校验未通过。请重新扫码');
    return;
  }
  state.zk.vaultKey = vaultKey;
  state.zk.unlocked = true;
  await enterZkVault(snap);
  toast('手机扫码登录成功');
}

/* ---------- Web 专属迁移：legacy → migrating → active ---------- */
function zkMigrateShowError(message) {
  const box = $('zkMigrateError');
  box.textContent = message;
  box.classList.remove('hidden');
}

function zkMigrateClearError() {
  const box = $('zkMigrateError');
  box.textContent = '';
  box.classList.add('hidden');
}

function zkSetMigrateBusy(busy) {
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2', 'zkMigrateAck', 'zkMigrateSubmitBtn', 'closeZkMigrateBtn', 'cancelZkMigrateBtn']) {
    const node = $(id);
    if (node) node.disabled = Boolean(busy);
  }
}

function resetZkMigrationDom() {
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2']) {
    const node = $(id);
    if (node) node.value = '';
  }
  const ack = $('zkMigrateAck');
  if (ack) ack.checked = false;
  const err = $('zkMigrateError');
  if (err) { err.textContent = ''; err.classList.add('hidden'); }
  const prog = $('zkMigrateProgress');
  if (prog) prog.classList.add('hidden');
  const fill = $('zkMigrateProgressFill');
  if (fill) fill.style.width = '0%';
  const bar = $('zkMigrateProgressBar');
  if (bar) bar.setAttribute('aria-valuenow', '0');
  const txt = $('zkMigrateProgressText');
  if (txt) txt.textContent = '';
  zkSetMigrateBusy(false);
}

function configureZkMigrateForm() {
  const migrating = state.zk.state === 'migrating';
  const corrupt = migrating && !state.zk.bundle;
  const block2 = $('zkMigrateUserKey2Block');
  const resume = $('zkMigrateResumeNotice');
  const running = Boolean(state.zk.migrating && state.zk.migrating.running);
  if (corrupt) {
    $('zkMigrateTitle').textContent = '零知识加密迁移状态异常';
    resume.textContent = '服务器处于迁移中状态，但没有可用的密钥包（zk_state_corrupt）。请勿重新生成新密钥；请联系管理员或从加密备份恢复。';
    resume.classList.remove('hidden');
    block2.classList.add('hidden');
    $('zkMigrateUserKeyLabel').textContent = '用户密钥';
    $('zkMigrateSubmitBtn').textContent = '无法继续';
    $('zkMigrateAckBlock').classList.add('hidden');
    $('zkMigrateSubmitBtn').disabled = true;
    return;
  }
  if (migrating) {
    $('zkMigrateTitle').textContent = '继续零知识加密迁移';
    resume.textContent = '检测到尚未完成的迁移：部分记录已转换为 v3 密文。请输入管理员密码和当初设置的用户密钥，用服务器上的密钥包解封 VaultKey 后继续处理剩余旧记录；已转换的行不会再次当作 v2 加密。';
    resume.classList.remove('hidden');
    block2.classList.add('hidden');
    $('zkMigrateUserKeyLabel').textContent = '用户密钥（解封已有密钥包）';
    $('zkMigrateUserKeyHint').textContent = '必须与迁移开始时设置的用户密钥一致；输入错误将无法解包，不能继续，也不会生成新密钥覆盖。';
    $('zkMigrateSubmitBtn').textContent = running ? '正在迁移…' : '验证并继续迁移';
    $('zkMigrateAckBlock').classList.remove('hidden');
  } else {
    $('zkMigrateTitle').textContent = '启用零知识加密';
    resume.classList.add('hidden');
    resume.textContent = '';
    block2.classList.remove('hidden');
    $('zkMigrateUserKeyLabel').textContent = '设置用户密钥';
    $('zkMigrateUserKeyHint').textContent = '只在本机参与 PBKDF2 派生，永不上传服务器；请使用独立于管理员密码、足够强的口令。会先做 Unicode NFKC 规范化。';
    $('zkMigrateSubmitBtn').textContent = running ? '正在迁移…' : '生成密钥并开始迁移';
    $('zkMigrateAckBlock').classList.remove('hidden');
  }
  $('zkMigrateSubmitBtn').disabled = Boolean(running);
}

async function openZkMigrateModal() {
  if (!state.authenticated) return;
  if (state.zk.migrating && state.zk.migrating.running) return;
  try {
    const st = await apiFetch('/api/zk/status');
    if (!state.authenticated) return;
    applyZkStatus(st);
  } catch (err) {
    if (!state.serviceDown) toast(err.message || '无法获取零知识迁移状态', 'error');
    return;
  }
  if (zkIsActive()) {
    toast('零知识加密已启用，无需迁移');
    updateZkMigrationEntry();
    return;
  }
  if (!$('settingsModal').classList.contains('hidden')) hideModal('settingsModal');
  resetZkMigrationDom();
  configureZkMigrateForm();
  openModal('zkMigrateModal', $('zkMigrateAdminPassword'));
}

function closeZkMigrateModal() {
  if (state.zk.migrating && state.zk.migrating.running) {
    toast('迁移正在进行，请等待完成；如需中断可刷新页面，稍后重新输入密钥续传。');
    return;
  }
  state.zk.migrating = null;
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2']) $(id).value = '';
  hideModal('zkMigrateModal');
}

function zkUpdateProgress(done, total, label) {
  const count = Number(total) || 0;
  const pct = count > 0 ? Math.max(0, Math.min(100, Math.round((Number(done) / count) * 100))) : 100;
  const bar = $('zkMigrateProgressBar');
  bar.setAttribute('aria-valuenow', String(pct));
  $('zkMigrateProgressFill').style.width = pct + '%';
  $('zkMigrateProgressText').textContent = (label ? label + ' ' : '') + '已转换 ' + Number(done) + ' / ' + count + ' 条';
}

/**
 * 迁移主循环：source → 每批 ≤20 加密提交 → 冲突重新 source（累计最多 5 轮）→ 全量 v3 解密核对条数/ID 摘要/字段 →
 * 通过后才加密自定义标签并 finalize。任何一步失败都抛错，服务器保持 migrating 供续传。
 */
async function zkRunMigration(session) {
  const MAX_CONFLICT_ROUNDS = 5;
  const token = session.token;
  const alive = () => state.zk.migrating === session && state.zk.migrating.token === token && state.authenticated && !state.serviceDown;
  const manifest = session.manifest;
  if (!manifest || typeof manifest.count !== 'number' || typeof manifest.digest !== 'string') throw new Error('服务器未返回有效的迁移清单');
  const expectedDigests = session.expected;
  let conflictRounds = 0;
  let totalConverted = 0;
  let lastSource = null;
  while (true) {
    if (!alive()) return;
    const src = await apiFetch('/api/zk/migration/source');
    if (!alive()) return;
    if (!src || !Array.isArray(src.records)) throw new Error('迁移源数据响应无效');
    if (src.manifest && (src.manifest.count !== manifest.count || src.manifest.digest !== manifest.digest)) {
      throw new Error('迁移清单与开始时冻结的清单不一致，已停止迁移');
    }
    lastSource = src;
    totalConverted = Number(src.convertedCount) || 0;
    zkUpdateProgress(totalConverted, manifest.count, '正在读取并加密旧记录…');
    if (src.records.length === 0) break;
    const queue = src.records.slice();
    while (queue.length > 0) {
      if (!alive()) return;
      const batch = queue.splice(0, 20);
      const chunk = [];
      for (const row of batch) {
        const id = row && row.id;
        const version = row && row.version;
        if (typeof id !== 'string' || !id || !Number.isInteger(version) || version < 1) throw new Error('迁移源记录缺少有效的 ID 或版本');
        let base;
        try {
          base = AVZK.normalizeStoredAccount(row.data);
        } catch (err) {
          throw new Error('迁移源记录 ' + id + ' 明文格式无效：' + (err.message || '无法规范化'));
        }
        const now = zkNowMs();
        const createdAt = base.created_at || now;
        const updatedAt = base.updated_at || createdAt;
        const plain = { ...base, created_at: createdAt, updated_at: updatedAt };
        const plaintext = AVZK.serializeStoredAccount(plain);
        const digest = await zkSha256Hex(plaintext);
        if (!alive()) return;
        const ciphertext = await AVZK.encryptRecord(session.vaultKey, id, plaintext);
        if (!alive()) return;
        expectedDigests.set(id, digest);
        chunk.push({ id, version, ciphertext });
      }
      const res = await apiFetch('/api/zk/migration/chunk', { method: 'POST', body: JSON.stringify({ records: chunk }) });
      if (!alive()) return;
      if (!res || !Array.isArray(res.results)) throw new Error('迁移分批响应无效');
      syncClock(res.serverNow);
      const byId = new Map(res.results.map((r) => [r && r.id, r]));
      let conflictInBatch = 0;
      for (const item of chunk) {
        const r = byId.get(item.id);
        if (r && r.ok === true) {
          totalConverted++;
        } else if (r && r.ok === false && r.reason === 'version_conflict') {
          conflictInBatch++;
          expectedDigests.delete(item.id);
        } else if (!r) {
          throw new Error('迁移分批响应缺少记录 ' + item.id + ' 的结果，请稍后重试续传');
        } else {
          throw new Error('迁移分批写入记录 ' + item.id + ' 失败：' + (r.reason || '未知原因'));
        }
      }
      if (totalConverted > manifest.count) throw new Error('迁移计数超过冻结清单，已停止迁移');
      zkUpdateProgress(totalConverted, manifest.count, conflictInBatch > 0 ? '有记录发生版本冲突，重新读取后重试…' : '正在加密并写入 v3 密文…');
      if (conflictInBatch > 0) {
        conflictRounds++;
        if (conflictRounds > MAX_CONFLICT_ROUNDS) {
          throw new Error('迁移期间记录持续发生版本冲突（已重试 ' + MAX_CONFLICT_ROUNDS + ' 轮），请稍后重新打开续传');
        }
        queue.length = 0; // 其余行版本可能也过期：丢弃当前快照剩余队列，重新 GET source
      }
    }
  }
  if (!alive()) return;
  // ---- 全量解密核对：条数、ID 摘要、每条明文可解析且字段完整/类型有效、本会话加密过的行逐字节摘要一致 ----
  zkUpdateProgress(totalConverted, manifest.count, '正在全量解密核对迁移结果…');
  const allData = await apiFetch('/api/zk/records');
  if (!alive()) return;
  syncClock(allData.serverNow);
  if (!allData || !Array.isArray(allData.records) || allData.full !== true) throw new Error('全量核对失败：服务器未返回完整的 v3 快照');
  const rows = allData.records;
  if (rows.length !== manifest.count) {
    throw new Error('全量核对失败：服务器有 ' + rows.length + ' 条记录，与冻结清单 ' + manifest.count + ' 条不一致，未完成启用');
  }
  const PROTOCOL_FIELDS = ['account', 'email', 'password', 'totp_secret', 'totp_algorithm', 'totp_digits', 'totp_period', 'tags', 'created_at', 'updated_at'];
  const idsSeen = new Set();
  const recordTags = [];
  for (const row of rows) {
    if (!alive()) return;
    if (!row || typeof row.id !== 'string' || typeof row.ciphertext !== 'string') throw new Error('全量核对失败：存在元数据无效的记录');
    if (idsSeen.has(row.id)) throw new Error('全量核对失败：存在重复的记录 ID ' + row.id);
    idsSeen.add(row.id);
    let text;
    try {
      text = await AVZK.decryptRecord(session.vaultKey, row.id, row.ciphertext);
    } catch {
      throw new Error('全量核对失败：记录 ' + row.id + ' 无法用 VaultKey 解密，未完成启用');
    }
    if (!alive()) return;
    const expected = expectedDigests.get(row.id);
    if (expected) {
      const actual = await zkSha256Hex(text);
      if (actual !== expected) throw new Error('全量核对失败：记录 ' + row.id + ' 解密后的明文与迁移源不一致，未完成启用');
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error('全量核对失败：记录 ' + row.id + ' 明文不是有效 JSON，未完成启用');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('全量核对失败：记录 ' + row.id + ' 明文不是对象');
    for (const field of PROTOCOL_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(parsed, field)) throw new Error('全量核对失败：记录 ' + row.id + ' 缺少协议字段 ' + field + '，未完成启用');
    }
    let norm;
    try {
      norm = AVZK.normalizeStoredAccount(parsed);
    } catch (err) {
      throw new Error('全量核对失败：记录 ' + row.id + ' 明文字段无效（' + (err.message || '解析失败') + '），未完成启用');
    }
    for (const t of norm.tags || []) recordTags.push(t);
  }
  const computedDigest = await AVZK.computeManifestDigest(Array.from(idsSeen));
  if (computedDigest !== manifest.digest) {
    throw new Error('全量核对失败：解密得到的 ID 清单摘要与开始时冻结的清单不一致，未完成启用');
  }
  if (!alive()) return;
  // ---- 核对通过：加密自定义标签（并入账号中出现的标签）后 finalize ----
  const customTags = lastSource && Array.isArray(lastSource.customTags) ? lastSource.customTags : [];
  const finalTags = zkUnionTags(customTags, recordTags);
  let tagsCiphertext;
  try {
    tagsCiphertext = await AVZK.encryptTags(session.vaultKey, finalTags);
  } catch {
    throw new Error('标签密文生成失败，未完成启用');
  }
  if (!alive()) return;
  zkUpdateProgress(manifest.count, manifest.count, '核对通过，正在完成启用…');
  const fin = await apiFetch('/api/zk/migration/finalize', { method: 'POST', body: JSON.stringify({ tags_ciphertext: tagsCiphertext }) });
  if (!alive()) return;
  syncClock(fin && fin.serverNow);
  if (!fin || fin.zk_enabled !== true || fin.zk_state !== 'active') throw new Error('服务器未确认迁移完成，请稍后重新打开迁移窗口重试');
  // 切换为 active：丢弃迁移会话（明文摘要 Map 清空），保留已解封的 VaultKey 直接进入 v3 模式并重新加载。
  session.running = false;
  if (session.expected) session.expected.clear();
  state.zk.migrating = null;
  state.zk.enabled = true;
  state.zk.state = 'active';
  state.zk.statusLoaded = true;
  state.zk.loginZkEnabled = true;
  state.zk.bundle = fin.keyBundle || session.bundle;
  state.zk.vaultKey = session.vaultKey;
  state.zk.unlocked = true;
  state.zk.migrateTokenSeq = (state.zk.migrateTokenSeq || 0) + 1;
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2']) $(id).value = '';
  zkSetMigrateBusy(false);
  updateZkMigrationEntry();
  applyZkV3UiHints();
  hideModal('zkMigrateModal');
  toast('零知识加密已启用，正在进入 v3 模式');
  await enterZkVault();
}

async function handleZkMigrateSubmit(e) {
  e.preventDefault();
  zkMigrateClearError();
  if (state.zk.migrating && state.zk.migrating.running) return;
  if (!state.authenticated) return;
  const wasMigrating = state.zk.state === 'migrating';
  if (wasMigrating && !state.zk.bundle) {
    zkMigrateShowError('服务器处于迁移中状态，但缺少密钥包，无法继续；请勿重新生成新密钥。');
    return;
  }
  if (state.zk.enabled === true || state.zk.state === 'active') {
    zkMigrateShowError('零知识加密已启用，迁移入口永久关闭。');
    return;
  }
  const adminPassword = $('zkMigrateAdminPassword').value;
  const userKey = $('zkMigrateUserKey').value;
  const userKey2 = $('zkMigrateUserKey2').value;
  if (!adminPassword) { zkMigrateShowError('请输入管理员密码'); $('zkMigrateAdminPassword').focus(); return; }
  if (!userKey) { zkMigrateShowError(wasMigrating ? '请输入用户密钥以解包已有密钥包' : '请设置用户密钥'); $('zkMigrateUserKey').focus(); return; }
  if (!wasMigrating) {
    if (!userKey2) { zkMigrateShowError('请再次输入用户密钥以确认'); $('zkMigrateUserKey2').focus(); return; }
    if (userKey !== userKey2) { zkMigrateShowError('两次输入的用户密钥不一致，请重新确认'); $('zkMigrateUserKey2').focus(); $('zkMigrateUserKey2').select(); return; }
  }
  if (!$('zkMigrateAck').checked) {
    zkMigrateShowError('请先勾选确认：用户密钥永不上传、丢失无法找回，你已妥善备份。');
    return;
  }
  const epoch = state.zk.epoch;
  let session = null;
  zkSetMigrateBusy(true);
  $('zkMigrateProgress').classList.remove('hidden');
  let stageText = wasMigrating ? '正在验证管理员密码并读取已有密钥包…' : '正在派生密钥（PBKDF2 600000 次，请稍候）…';
  if (!wasMigrating) zkUpdateProgress(0, 0, stageText);
  else zkUpdateProgress(0, 0, stageText);
  try {
    let startRes;
    let bundle;
    let vaultKey;
    if (wasMigrating) {
      // 续传：使用服务器已有密钥包，不生成新 salt / 新 VaultKey。
      startRes = await apiFetch('/api/zk/migration/start', { method: 'POST', body: JSON.stringify({ password: adminPassword }), skipAuthRedirect: true });
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      if (!startRes || startRes.resumed !== true || !startRes.keyBundle) throw new Error('服务器状态已变化，请关闭迁移窗口后重新打开');
      $('zkMigrateAdminPassword').value = '';
      bundle = startRes.keyBundle;
      zkUpdateProgress(0, Number(startRes.manifest && startRes.manifest.count) || 0, '正在校验用户密钥并解封已有 VaultKey…');
      const unlocked = await AVZK.unlockKeyBundle(bundle, userKey);
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      vaultKey = unlocked.vaultKey;
      $('zkMigrateUserKey').value = '';
      state.zk.enabled = false;
      state.zk.state = 'migrating';
      state.zk.bundle = bundle;
      updateZkMigrationEntry();
    } else {
      zkUpdateProgress(0, 0, '正在生成新 salt 并派生密钥（PBKDF2 600000 次，请稍候）…');
      const created = await AVZK.createKeyBundle(userKey);
      let generatedRaw = created.vaultKeyRaw;
      let generatedKey;
      try {
        generatedKey = await AVZK.importVaultKey(generatedRaw);
      } finally {
        AVZK.wipe(generatedRaw);
        generatedRaw = null;
      }
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      bundle = created.bundle;
      startRes = await apiFetch('/api/zk/migration/start', { method: 'POST', body: JSON.stringify({ password: adminPassword, key_bundle: bundle }), skipAuthRedirect: true });
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      if (startRes && startRes.resumed === true) {
        // 另一处已开始迁移：丢弃刚生成的 VaultKey，必须用服务器返回的密钥包 + 用户输入密钥解包；失败不能继续。
        generatedKey = null;
        if (!startRes.keyBundle) throw new Error('服务器已有迁移但未返回密钥包，无法继续');
        bundle = startRes.keyBundle;
        $('zkMigrateAdminPassword').value = '';
        const unlocked = await AVZK.unlockKeyBundle(bundle, userKey);
        if (epoch !== state.zk.epoch || !state.authenticated) return;
        vaultKey = unlocked.vaultKey;
      } else {
        if (!startRes || startRes.ok !== true || startRes.zk_state !== 'migrating') throw new Error('服务器未确认迁移已开始');
        // L-1：必须拿到服务器回显的 bundle（缺省不得按本地 bundle 放行）；它必须通过完整 validate，
        // 且与本地生成规范化 bundle 的全部字段一致（含 verifier 与 keyCheck）。
        if (!startRes.keyBundle || typeof startRes.keyBundle !== 'object') {
          generatedKey = null;
          throw new Error('服务器未回显密钥包，无法确认其与本地生成的一致，已停止迁移');
        }
        const returned = startRes.keyBundle;
        let bundleSame = false;
        try {
          AVZK.validateKeyBundle(returned);
          bundleSame = AVZK.keyBundlesEqual(returned, bundle);
        } catch (bundleErr) {
          generatedKey = null;
          throw new Error('服务器返回的密钥包无效（' + ((bundleErr && bundleErr.message) || '格式错误') + '），已停止迁移');
        }
        if (!bundleSame) {
          generatedKey = null;
          throw new Error('服务器返回的密钥包与本地生成的不一致，已停止迁移');
        }
        bundle = returned;
        vaultKey = generatedKey;
      }
      state.zk.enabled = false;
      state.zk.state = 'migrating';
      state.zk.bundle = bundle;
      state.zk.statusLoaded = true;
      updateZkMigrationEntry();
      $('zkMigrateAdminPassword').value = '';
      $('zkMigrateUserKey').value = '';
      $('zkMigrateUserKey2').value = '';
    }
    if (epoch !== state.zk.epoch || !state.authenticated) return;
    if (!vaultKey || !bundle) throw new Error('迁移密钥初始化失败');
    if (!startRes.manifest || typeof startRes.manifest.count !== 'number' || typeof startRes.manifest.digest !== 'string') {
      throw new Error('服务器未返回有效的迁移清单');
    }
    state.zk.statusLoaded = true;
    state.zk.enabled = false;
    state.zk.state = 'migrating';
    state.zk.bundle = bundle;
    state.zk.migrateTokenSeq = (state.zk.migrateTokenSeq || 0) + 1;
    session = {
      token: state.zk.migrateTokenSeq,
      vaultKey,
      bundle,
      manifest: startRes.manifest,
      expected: new Map(),
      running: true,
    };
    state.zk.migrating = session;
    updateZkMigrationEntry();
    configureZkMigrateForm();
    $('zkMigrateProgress').classList.remove('hidden');
    zkUpdateProgress(0, startRes.manifest.count, '准备读取迁移源数据…');
    await zkRunMigration(session);
  } catch (err) {
    if (epoch !== state.zk.epoch || !state.authenticated) return;
    if (session) {
      session.running = false;
      if (session.expected) session.expected.clear();
      if (state.zk.migrating === session) state.zk.migrating = null;
    }
    $('zkMigrateProgress').classList.add('hidden');
    $('zkMigrateAdminPassword').value = '';
    if (state.zk.state === 'migrating') {
      $('zkMigrateUserKey').value = '';
      $('zkMigrateUserKey2').value = '';
    }
    zkSetMigrateBusy(false);
    configureZkMigrateForm();
    updateZkMigrationEntry();
    if (err && err.code === 'BAD_USER_KEY') {
      zkMigrateShowError('用户密钥不正确，无法解包服务器上的迁移密钥包，迁移未继续。已转换的记录仍保持 v3，可重新输入正确密钥续传。');
      $('zkMigrateUserKey').focus();
    } else if (err && err.code === 'zk_already_enabled') {
      zkMigrateShowError('零知识加密已在别处启用，迁移入口已关闭。请刷新页面后重新登录。');
    } else {
      zkMigrateShowError((err && err.message) || '迁移失败，已保留服务器进度，可稍后重新输入密钥续传');
      if (err && err.code === 'invalid_password') $('zkMigrateAdminPassword').focus();
    }
  } finally {
    if (epoch === state.zk.epoch && state.zk.state !== 'active') {
      zkSetMigrateBusy(false);
      configureZkMigrateForm();
    }
  }
}

/* ---------- 新 UI 事件绑定 ---------- */
$('zkUnlockForm').addEventListener('submit', handleZkUnlockSubmit);
$('zkUnlockInput').addEventListener('input', () => {
  const err = $('zkUnlockError');
  if (!err.classList.contains('hidden')) { err.textContent = ''; err.classList.add('hidden'); }
});
$('toggleZkUnlockPwd').appendChild(icon('eye', 16));
$('toggleZkUnlockPwd').dataset.icon = 'eye';
$('toggleZkUnlockPwd').addEventListener('click', () => {
  const input = $('zkUnlockInput');
  setPasswordVisibility(input, $('toggleZkUnlockPwd'), input.type === 'password');
});
$('zkUnlockLogoutBtn').addEventListener('click', async () => {
  const btn = $('zkUnlockLogoutBtn');
  if (btn.disabled) return;
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = '退出中…';
  try {
    await lockVault('已退出登录', { logoutMode: 'await' });
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});
$('zkMigrateBtn').addEventListener('click', openZkMigrateModal);
$('zkSettingsMigrateBtn').addEventListener('click', openZkMigrateModal);
$('zkBannerContinueBtn').addEventListener('click', openZkMigrateModal);
$('zkMigrateForm').addEventListener('submit', handleZkMigrateSubmit);
$('closeZkMigrateBtn').addEventListener('click', closeZkMigrateModal);
$('cancelZkMigrateBtn').addEventListener('click', closeZkMigrateModal);

/* ---------- 启动 ---------- */
for (const sel of document.querySelectorAll('select.select')) enhanceSelect(sel);

const appMain = $('appMain');
appMain.addEventListener('scroll', () => {
  $('topBar').classList.toggle('is-stuck', appMain.scrollTop > 1);
  if (csState.ctrl) closeCsMenu();
}, { passive: true });

$('serviceDownRetry').addEventListener('click', () => window.location.reload());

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
      <stop offset="0%" stop-color="#0f766e"/>
      <stop offset="100%" stop-color="#115e59"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="16" fill="url(#g)"/>
  <path d="M32 13L48 20V31C48 41.5 41.2 49.4 32 52C22.8 49.4 16 41.5 16 31V20L32 13Z" fill="none" stroke="#ffffff" stroke-width="3.6" stroke-linejoin="round"/>
  <circle cx="32" cy="29.5" r="4.5" fill="#ffffff"/>
  <path d="M32 34V41.5" stroke="#ffffff" stroke-width="3.6" stroke-linecap="round"/>
</svg>`;

async function handleWorkerRequest(request, env, ctx) {
    try {
      const url = new URL(request.url);
      const pathname = url.pathname;
      const method = request.method.toUpperCase();
      const isApi = pathname.startsWith('/api/');

      // 0. 站点图标（支持 /favicon.svg 与 /favicon.ico）
      if ((pathname === '/favicon.svg' || pathname === '/favicon.ico') && method === 'GET') {
        const faviconHeaders = {
          ...buildSecurityHeaders({ isHtml: false }),
          'Content-Type': 'image/svg+xml; charset=utf-8',
          'Cache-Control': 'public, max-age=86400',
        };
        delete faviconHeaders.Pragma;
        return new Response(FAVICON_SVG, {
          status: 200,
          headers: faviconHeaders,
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
      await ensureDatabaseSchema(env.DB, env);
      // M-3：借 ctx.waitUntil 做粗粒度（每 isolate 最多 5 分钟一次）的过期状态清理，不阻塞当前响应。
      scheduleCoarseMaintenance(env, ctx);

      // 4. 网页端登录与原生移动端免 Cookie 凭证入口
      if (pathname === '/api/login' && method === 'POST') {
        return handleLogin(request, env);
      }

      if (pathname === '/api/mobile/login' && method === 'POST') {
        return handleMobileLogin(request, env);
      }

      if (pathname === '/api/mobile/refresh' && method === 'POST') {
        return handleMobileRefresh(request, env);
      }

      if (pathname === '/api/mobile/pair/exchange' && method === 'POST') {
        return handleExchangeMobilePairCode(request, env);
      }

      // 手机扫码登录网页：创建/轮询发生在登录前，同源校验 + IP 限流保护，不要求 Cookie
      if (pathname === '/api/qr-login/create' && method === 'POST') {
        return handleCreateQrLogin(request, env);
      }

      if (pathname === '/api/qr-login/poll' && method === 'POST') {
        return handlePollQrLogin(request, env);
      }

      // 5. 鉴权：显式携带 Authorization 时只认 Bearer；否则沿用网页端 Cookie 会话
      let mobileAuth = null;
      let session = null;
      if (request.headers.get('Authorization')) {
        const bearerResult = await verifyMobileBearer(request, env);
        if (!bearerResult.ok) {
          return jsonResponse(
            { error: bearerResult.error, code: bearerResult.code },
            bearerResult.status
          );
        }
        mobileAuth = bearerResult.auth;
      } else {
        session = await verifySession(request, env);
      }

      if (pathname === '/api/session' && method === 'GET') {
        const zkSessionState = await readZkVaultState(env);
        if (!session) {
          return jsonResponse(
            { authenticated: false, serverNow: Date.now(), zk_enabled: zkSessionState.enabled, zk_state: zkSessionState.state },
            200
          );
        }
        return jsonResponse(
          {
            authenticated: true,
            csrfToken: session.csrf_token,
            serverNow: Date.now(),
            expiresAt: session.expires_at,
            idleTimeoutSeconds: SESSION_IDLE_TIMEOUT_SECONDS,
            zk_enabled: zkSessionState.enabled,
            zk_state: zkSessionState.state,
          },
          200
        );
      }

      if (pathname === '/api/logout' && method === 'POST') {
        // L-6：同时带 Bearer（显式 Authorization 优先生效）时不能用 /api/logout 清 Cookie 了事；
        // 该请求没有经过 Cookie 会话校验，也无从撤销网页会话，明确引导改用 /api/mobile/logout。
        if (mobileAuth && !session) {
          return jsonResponse(
            { error: '该请求使用 Bearer 凭证，请调用 POST /api/mobile/logout 退出当前移动设备；/api/logout 仅处理网页 Cookie 会话', code: 'use_mobile_logout' },
            403
          );
        }
        if (session) {
          const csrfCheck = await validateCsrf(request, session);
          if (!csrfCheck.ok) {
            return jsonResponse({ error: csrfCheck.error }, 403);
          }
        }
        return handleLogout(request, env, session);
      }

      // H-2：移动端无生物识别时的管理员密码回退验证。仅接受 Bearer；成功不返回/不轮换任何令牌。
      if (pathname === '/api/mobile/reauth' && method === 'POST') {
        if (!mobileAuth) {
          return jsonResponse(
            { error: '移动端二次验证接口需要 Bearer 访问令牌', code: 'bearer_required' },
            401
          );
        }
        return handleMobileReauth(request, env, mobileAuth);
      }

      // 6. 受保护 API 路由
      if (isApi) {
        if (!session && !mobileAuth) {
          return jsonResponse({ error: '未登录或会话已失效，请重新登录' }, 401);
        }

        const isStateChanging = method === 'POST' || method === 'PUT' || method === 'DELETE' || method === 'PATCH';
        // Bearer 是显式凭证而非浏览器自动携带的 Cookie，因此无需 CSRF Token；
        // Cookie 模式下的 CSRF + Origin 校验保持原样，一个字节都不放松。
        if (isStateChanging && !mobileAuth) {
          const csrfCheck = await validateCsrf(request, session);
          if (!csrfCheck.ok) {
            return jsonResponse({ error: csrfCheck.error }, 403);
          }
        }

        // v3 零知识接口统一入口：只允许状态查询/迁移/盲存储路由，服务端不读业务密文内容。
        if (pathname.startsWith('/api/zk/')) {
          return handleZkRequest(request, env, session, mobileAuth, pathname, method, ctx);
        }
        // 旧版客户端提示：迁移中/启用后，旧 v2 业务接口一律返回明确升级/迁移提示，避免静默 broken。
        const zkGateState = await readZkVaultState(env);
        const isLegacyVaultApi =
          pathname === '/api/tags' ||
          pathname.startsWith('/api/accounts') ||
          pathname === '/api/totp' ||
          pathname.startsWith('/api/backup/') ||
          pathname === '/api/maintenance/upgrade-v1';
        if (isLegacyVaultApi && (zkGateState.enabled || zkGateState.state !== 'legacy')) {
          // HF-STARTING-GATE：starting（迁移初始化租约中）与 migrating 同属「迁移进行中」，旧客户端必须得到
          // migration_in_progress；只有已启用后的状态才返回 client_upgrade_required。
          const zkMigrating = zkGateState.state === 'migrating' || zkGateState.state === 'starting';
          return jsonResponse(
            {
              error: zkMigrating
                ? '服务端正在升级到零知识加密 v3，请稍后使用新版 AccountVault 客户端'
                : '服务端已启用零知识加密（v3），请升级到 AccountVault 1.4.0 或更高版本；旧版无法读取 v3 密文',
              code: zkMigrating ? 'migration_in_progress' : 'client_upgrade_required',
              min_version: '1.4.0',
              zk_enabled: zkGateState.enabled,
              zk_state: zkGateState.state,
            },
            426
          );
        }

        // 原生 App 的退出当前设备（只接受 Bearer，且必须是原生客户端）
        if (pathname === '/api/mobile/logout' && method === 'POST') {
          const browserBlocked = rejectBrowserOriginForMobileAuth(request);
          if (browserBlocked) return browserBlocked;
          if (!mobileAuth) {
            return jsonResponse({ error: '移动端退出接口需要 Bearer 访问令牌' }, 401);
          }
          return handleMobileLogout(env, mobileAuth);
        }

        // 已登录设备列表：网页端 Cookie 与 App Bearer 均可读取
        if (pathname === '/api/mobile/devices' && method === 'GET') {
          return handleListMobileDevices(env, mobileAuth ? mobileAuth.storeId : null);
        }

        // 踢出设备：Cookie 模式已在上方执行 CSRF；Bearer 模式直接按令牌归属授权
        const mobileDeviceMatch = pathname.match(/^\/api\/mobile\/devices\/([^/]+)$/);
        if (mobileDeviceMatch && method === 'DELETE') {
          return handleDeleteMobileDevice(
            mobileDeviceMatch[1],
            env,
            mobileAuth ? mobileAuth.storeId : null
          );
        }

        // 网页端「安全设置 -> 绑定手机」生成 60 秒一次性二维码；不允许 App Bearer 调用
        if (pathname === '/api/mobile/pair/create' && method === 'POST') {
          if (!session || mobileAuth) {
            return jsonResponse({ error: '扫码绑定仅允许已登录的网页端发起' }, 403);
          }
          return handleCreateMobilePairCode(request, env);
        }

        // App 扫网页登录码：只接受 Bearer 移动端会话
        if (pathname === '/api/qr-login/inspect' && method === 'POST') {
          if (!mobileAuth) {
            return jsonResponse({ error: '该操作仅允许已登录的 App 设备执行' }, 403);
          }
          return handleInspectQrLogin(request, env, mobileAuth);
        }

        if (pathname === '/api/qr-login/approve' && method === 'POST') {
          if (!mobileAuth) {
            return jsonResponse({ error: '该操作仅允许已登录的 App 设备执行' }, 403);
          }
          return handleApproveQrLogin(request, env, mobileAuth);
        }

        // 双端统一的已登录会话列表（网页浏览器 + 移动 App）
        if (pathname === '/api/sessions' && method === 'GET') {
          return handleListSessions(env, session, mobileAuth, Date.now(), ctx);
        }

        // 按会话 ID 清退单个网页或移动设备
        const sessionMatch = pathname.match(/^\/api\/sessions\/([^/]+)$/);
        if (sessionMatch && method === 'DELETE') {
          return handleDeleteSessionById(sessionMatch[1], env, session, mobileAuth, request);
        }

        if (pathname === '/api/sessions/revoke-all' && method === 'POST') {
          return handleRevokeAllSessions(env, request);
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
          return handleListAccounts(env, {
            paginated:
              url.searchParams.has('limit') ||
              url.searchParams.has('offset') ||
              url.searchParams.has('group') ||
              url.searchParams.has('q'),
            limit: Number(url.searchParams.get('limit')) || 40,
            offset: Number(url.searchParams.get('offset')) || 0,
            group: url.searchParams.get('group') || '',
            q: url.searchParams.get('q') || '',
            sort: url.searchParams.get('sort') || 'updated',
          });
        }

        if (pathname === '/api/accounts' && method === 'POST') {
          return handleCreateAccount(request, env);
        }

        if (pathname === '/api/accounts/batch-import' && method === 'POST') {
          return handleBatchTextImport(request, env);
        }

        if (pathname === '/api/accounts/text-export' && method === 'POST') {
          return handleBatchTextExport(request, env, session, mobileAuth);
        }

        if (pathname === '/api/totp' && method === 'GET') {
          return handleGetTotpCodes(env, {
            ids: url.searchParams.has('ids') ? url.searchParams.get('ids').split(',') : null,
            windows: Number(url.searchParams.get('windows')) || 2,
          });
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
          return handleExportBackup(request, env, session, mobileAuth);
        }

        if (pathname === '/api/backup/import' && method === 'POST') {
          return handleImportBackup(request, env, session, mobileAuth);
        }

        if (pathname === '/api/maintenance/upgrade-v1' && method === 'POST') {
          return handleUpgradeV1Records(request, env, session, mobileAuth);
        }

        return jsonResponse({ error: '接口不存在' }, 404);
      }

      // 7. 页面路由
      if ((pathname === '/' || pathname === '/login') && method === 'GET') {
        const nonce = generateCspNonce();
        return htmlResponse(renderAppPage(Boolean(session), nonce), 200, nonce);
      }

      // I-1：未知非 API 路径同样返回统一安全头（HTTPS 时由入口再附 HSTS）。
      return new Response('Not Found', {
        status: 404,
        headers: {
          ...buildSecurityHeaders({ isHtml: false }),
          'Content-Type': 'text/plain; charset=utf-8',
        },
      });
    } catch (err) {
      if (isZkLegacyWriteBlockedError(err)) {
        return jsonResponse(
          { error: '服务端已启用零知识加密（v3）或正在迁移，旧客户端写入已拒绝，请升级到 AccountVault 1.4.0 或更高版本', code: 'client_upgrade_required', min_version: '1.4.0' },
          426
        );
      }
      console.error('[VaultError]', err instanceof Error ? err.name : 'UnknownError');
      return jsonResponse({ error: '服务器内部错误，请稍后重试' }, 500);
    }
}

/**
 * I-1：统一按本次请求的真实协议处理 HSTS —— 只有 HTTPS 响应才带 Strict-Transport-Security，
 * 本地 HTTP（ALLOW_INSECURE_LOCAL_DEV）响应绝不输出 HSTS。其余安全头已由各响应构造函数 / favicon / 404 统一附带。
 */
function applyTransportSecurityHeaders(response, request) {
  if (!response || !response.headers) return response;
  let isHttps = false;
  try {
    isHttps = new URL(request.url).protocol === 'https:';
  } catch {
    isHttps = false;
  }
  if (isHttps) {
    response.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  } else {
    response.headers.delete('Strict-Transport-Security');
  }
  return response;
}

export default {
  async fetch(request, env, ctx) {
    let response;
    try {
      response = await handleWorkerRequest(request, env, ctx);
    } catch (err) {
      console.error('[VaultError]', err instanceof Error ? err.name : 'UnknownError');
      response = isZkLegacyWriteBlockedError(err)
        ? jsonResponse({ error: '服务端已启用零知识加密（v3）或正在迁移，旧客户端写入已拒绝，请升级到 AccountVault 1.4.0 或更高版本', code: 'client_upgrade_required', min_version: '1.4.0' }, 426)
        : jsonResponse({ error: '服务器内部错误，请稍后重试' }, 500);
    }
    return applyTransportSecurityHeaders(response, request);
  },
};
