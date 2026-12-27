/**
 * 账号保险箱（AccountVault）Cloudflare Worker 单文件实现
 *
 * 同一个 Worker 同时提供：
 * - 网页端界面（GET /、/login 返回的 HTML/CSS/JS 内嵌于本文件）
 * - 网页端 Cookie + CSRF API
 * - 原生 Android App 使用的 Bearer API
 *
 * 部署绑定与变量：
 * - D1 Database 绑定：DB
 * - Secret ADMIN_PASSWORD：至少 6 位，且含大写字母、小写字母、数字、特殊字符
 * - Secret ENCRYPTION_KEY：UTF-8 字节长度至少 32 字节的高强度随机密钥
 * - 可选 Secret ENCRYPTION_KEY_OLD：仅密钥轮换期间用于只读回退
 * - 可选变量 ALLOW_INSECURE_LOCAL_DEV：仅本地运行器使用，生产环境不得设置
 *
 * 文件按 MODULE 注释分段。除 renderAppPage 由 .dev/src 经 .dev/build.mjs 生成外，
 * 其余代码都以本文件为唯一源码。账号、会话、设备、配对码与限流状态均以密文写入 D1。
 */

/* ==================== MODULE: src/crypto.js ==================== */

/**
 * 加密与密钥派生模块 (AES-256-GCM + HKDF-SHA256 + AAD)
 * - 强制 ENCRYPTION_KEY 至少 32 字节（按 UTF-8 字节长度计算）
 * - v2 密文：独立 96-bit 随机 IV + AAD 绑定记录 ID 与上下文
 * - 兼容读取 v1 密文格式（无 AAD，使用 v1 HKDF 上下文）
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
 * 派生 v1 密文格式的 AES-256-GCM 密钥（仅用于读取 v1 密文）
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
 * - v2：AES-256-GCM + AAD 校验
 * - v1：无 AAD 的兼容格式
 * - 可选 fallbackSecret（ENCRYPTION_KEY_OLD）仅在主密钥解密失败时尝试；
 *   返回的 usedFallbackKey 供调用方判断是否需要重新加密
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
    // 同时返回单窗口字段 code / nextCode，供只读取这两个字段的调用方使用
    code: codes[0],
    nextCode: codes[1] || '',
  };
}

/* ==================== MODULE: src/database.js ==================== */

/**
 * D1 数据库访问与幂等自动初始化
 * - DB 绑定名与 muse_accounts 表名固定，保持对既有数据的兼容
 * - 已有表缺少 version 列时自动补齐（乐观锁）
 * - 会话、登录限流、设备、配对码、扫码状态一律以密文存储：D1 中不含明文会话信息与时间记录
 * - 首次请求若检测到既有明文会话/限流表，会幂等迁移或清理，并把账号的创建/更新时间写入密文
 */

let schemaReadyPromise = null;

// 仅用于测试/隔离环境在切换 D1 绑定后重置「建表已完成」缓存；生产请求不会调用。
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
  // 1. 账号主表（表名与列保持稳定，不破坏既有数据）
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
        payload TEXT NOT NULL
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

  // 8. 旧明文表迁移 / 清理（幂等）
  if (env && env.ENCRYPTION_KEY) {
    await migrateLegacyPlaintextTables(db, env);
    await cleanupReservedInternalTags(db, env).catch(() => {});
  }
}

/**
 * 一次性迁移：把既有明文表里的数据搬进加密表或清理，并把账号的明文时间戳挪进密文。
 * 幂等：没有旧数据时不会产生任何写入。
 */
async function migrateLegacyPlaintextTables(db, env) {
  // 每个库只需要迁移一次：完成后写一个无关紧要的标记行，后面的 isolate 直接跳过
  const done = await db.prepare("SELECT key FROM vault_meta WHERE key = 'storage_v2_migrated'").first();
  if (done) return;

  // a) 既有明文会话表 admin_sessions：把未过期的会话加密搬进 admin_sessions_v2，然后删除该表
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

  // c) vault_meta 的 updated_at 不保留明文时间（固定写 0）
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
 * 一次性清理误写入的内部保留标签（尤其 __OVERVIEW__）：
 * 从账号密文与自定义标签列表中移除，避免网页端点击该标签被当作保留 scope 跳回总览。
 * 使用 vault_meta 标记保证只执行一次；读取时 normalizeTags 也同步过滤，双层兜底。
 */
async function cleanupReservedInternalTags(db, env) {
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
    .prepare('DELETE FROM muse_accounts WHERE id = ?')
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

/**
 * M-5：分批写入并逐条校验 D1 返回的 meta.changes。
 * - 每条 op = { stmt, expectChanges=1, verify?, meta? }；只有 changes 等于预期才算 applied。
 * - changes 为 0（版本冲突 / 条件不满足）或异常值进入 conflicts，调用方必须如实报告，不能计入成功数。
 * - 某一批 db.batch 抛错 / 返回结果数量不符时立即停止：该批按 D1 语义视为未生效，之前已确认的批次保留在 applied。
 * - 兼容极简本地 D1 mock（结果没有数值 meta.changes）时，可用 op.verify() 回读确认；真实 D1 永远走 changes 校验。
 */
async function runCheckedWriteBatch(db, ops) {
  const applied = [];
  const conflicts = [];
  for (let i = 0; i < ops.length; i += CLEANUP_BATCH_SIZE) {
    const chunk = ops.slice(i, i + CLEANUP_BATCH_SIZE);
    let results;
    try {
      results = await db.batch(chunk.map((op) => op.stmt));
    } catch (err) {
      return {
        applied,
        conflicts,
        failed: { message: err instanceof Error ? err.message : String(err), startIndex: i },
      };
    }
    if (!Array.isArray(results) || results.length !== chunk.length) {
      return { applied, conflicts, failed: { message: '批量写入返回结果数量不匹配', startIndex: i } };
    }
    for (let j = 0; j < chunk.length; j++) {
      const op = chunk[j];
      const result = results[j];
      const meta = op.meta || {};
      if (!result || result.success === false) {
        conflicts.push({ ...meta, reason: 'write_failed' });
        continue;
      }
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
        if (verified) applied.push(meta);
        else conflicts.push({ ...meta, reason: 'unverified' });
        continue;
      }
      if (rawChanges === (op.expectChanges ?? 1)) {
        applied.push(meta);
      } else if (rawChanges === 0) {
        conflicts.push({ ...meta, reason: 'conflict' });
      } else {
        conflicts.push({ ...meta, reason: 'unexpected_changes', changes: rawChanges });
      }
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
    let changed = 0;
    if (cur.payload === null) {
      const res = await env.DB.prepare(
        'INSERT INTO login_limits_v2 (id, payload) VALUES (?, ?) ON CONFLICT(id) DO NOTHING'
      )
        .bind(id, payload)
        .run();
      changed = res?.meta?.changes ?? 0;
    } else {
      const res = await env.DB.prepare('UPDATE login_limits_v2 SET payload = ? WHERE id = ? AND payload = ?')
        .bind(payload, id, cur.payload)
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
      if (nowMs - w >= RATE_WINDOW_MS) { n = 0; w = nowMs; l = 0; lv = 0; }
    }
    if (l > nowMs) {
      result.blocked = true;
      result.retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
      return null; // 锁定期内：只读不写
    }
    if (l > 0) { n = 0; l = 0; } // 锁刚到期：新一轮名额
    n += 1;
    if (n > IP_FAIL_THRESHOLD) {
      lv += 1;
      l = nowMs + lockSecondsForLevel(lv) * 1000;
      result.blocked = true;
      result.retryAfterSeconds = lockSecondsForLevel(lv);
    }
    return { n, w, l, lv };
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
      retryAfterSeconds = lockSec;
      return { ...st, lv, l: nowMs + lockSec * 1000 };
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

// 全站失败计数：只用于给「失败响应」加延迟（拖慢分布式撞库），不锁定管理员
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
    return { n, w, l: 0, lv: 0 };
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
  let principal = '';
  if (mobileAuth?.storeId) principal = `mdev:${mobileAuth.storeId}`;
  else if (session?.sid) principal = `session:${session.sid}`;
  if (!principal) return '';
  return `reauth:${principal}|ip:${getClientIp(request, env)}`;
}

async function reserveReauthAttempt(env, scopeKey, nowMs = Date.now()) {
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
      if (nowMs - w >= RATE_WINDOW_MS) { n = 0; w = nowMs; l = 0; lv = 0; }
    }
    if (l > nowMs) {
      result.blocked = true;
      result.retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
      return null;
    }
    if (l > 0) { n = 0; l = 0; }
    n += 1;
    if (n > REAUTH_FAIL_THRESHOLD) {
      lv += 1;
      const lockSec = lockSecondsForLevel(lv);
      l = nowMs + lockSec * 1000;
      result.blocked = true;
      result.retryAfterSeconds = lockSec;
    }
    return { n, w, l, lv };
  });
  if (!mutation.ok) {
    result.blocked = true;
    result.retryAfterSeconds = Math.max(result.retryAfterSeconds, FAIL_CLOSED_RETRY_AFTER_SECONDS);
  }
  return result;
}

async function recordReauthFailure(env, scopeKey, nowMs = Date.now()) {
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
    if (n >= REAUTH_FAIL_THRESHOLD) {
      const lv = (Number(st.lv) || 0) + 1;
      const lockSec = lockSecondsForLevel(lv);
      retryAfterSeconds = lockSec;
      return { ...st, lv, l: nowMs + lockSec * 1000 };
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
  const scopeKey = getReauthScopeKey(request, env, session, mobileAuth);
  if (!scopeKey) return { ok: false, reason: 'rate_limited', retryAfterSeconds: FAIL_CLOSED_RETRY_AFTER_SECONDS };
  const gate = await reserveReauthAttempt(env, scopeKey, nowMs);
  if (gate.blocked) return { ok: false, reason: 'rate_limited', retryAfterSeconds: gate.retryAfterSeconds };
  const valid = await verifyAdminPassword(inputPassword, env);
  if (!valid) {
    const fail = await recordReauthFailure(env, scopeKey, nowMs);
    if (fail.retryAfterSeconds > 0) {
      return { ok: false, reason: 'rate_limited', retryAfterSeconds: fail.retryAfterSeconds };
    }
    return { ok: false, reason: 'wrong_password' };
  }
  await clearReauthFailures(env, scopeKey);
  return { ok: true };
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
    return { n: n + 1, w, l: 0, lv: 0 };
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
  const res = await env.DB.prepare('SELECT id, payload FROM login_limits_v2').all();
  const rows = res?.results || [];
  const dead = [];
  for (const row of rows) {
    let expired = false;
    try {
      const dec = await decryptRecord(row.id, row.payload, env.ENCRYPTION_KEY, env.ENCRYPTION_KEY_OLD);
      const rec = dec.data || {};
      const w = Number(rec.w) || 0;
      const l = Number(rec.l) || 0;
      const expiry = Math.max(w > 0 ? w + RATE_WINDOW_MS : 0, l > 0 ? l : 0);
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
    const deleteStatements = [
      'DELETE FROM admin_sessions_v2',
      // 移动端长期会话与尚未使用的扫码配对码也必须一并作废；任一失败都不得返回成功
      'DELETE FROM mobile_devices_v2',
      'DELETE FROM mobile_pair_codes_v2',
      'DELETE FROM qr_auth_v2',
    ];
    for (const sql of deleteStatements) {
      const res = await env.DB.prepare(sql).run();
      // 逐条校验返回值：success:false 或缺少数值 meta.changes 都不得当作成功。
      // 全表 DELETE 的 changes 可为任意非负数（0 也合法），所以这里只要求是 number。
      if (!res || res.success === false || typeof res.meta?.changes !== 'number') {
        // 可能已有前面的表被删除：保持“部分会话可能仍有效”的原文案；绝不返回 ok:true，也不清 Cookie。
        return revokeAllFailed();
      }
    }
  } catch {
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
 * 任意已轮换的 Refresh Token 再次出现时都能被识别为重放，无需保存令牌明文。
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
  const next = {
    ...rec,
    refresh_hash: newRefreshHash,
    refresh_generation: nextGeneration,
    last_active_at: nowMs,
    expires_at: nowMs + MOBILE_REFRESH_TTL_MS,
    revoked: 0,
  };
  const nextPayload = await encryptRecordV2(id, next, env.ENCRYPTION_KEY);
  const updateRes = await env.DB.prepare(
    'UPDATE mobile_devices_v2 SET payload = ? WHERE id = ? AND payload = ?'
  )
    .bind(nextPayload, id, row.payload)
    .run();
  if (!updateRes || updateRes.success === false || (updateRes.meta?.changes ?? 0) !== 1) {
    // 并发刷新时只有一方能成功；另一方视为旧令牌重放，吊销设备避免令牌双花
    await env.DB.prepare('DELETE FROM mobile_devices_v2 WHERE id = ?').bind(id).run().catch(() => {});
    return jsonResponse(
      { error: '刷新令牌已被并发使用，设备会话已吊销，请重新登录', code: 'refresh_replayed' },
      401
    );
  }

  return jsonResponse(
    await signOutMobileSessionResponse(
      env,
      id,
      deviceId,
      sanitizeMobileDeviceName(rec.device_name),
      nextGeneration,
      newRefreshToken,
      next.expires_at,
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

/**
 * 网页端生成绑定二维码内容：仅允许已有的 Cookie 会话 + CSRF 调用（路由层已校验）。
 * 配对码只以 keyedIndexId 作为主键、payload 只存 v2 密文，60 秒过期且兑换一次即删除。
 */
async function handleCreateMobilePairCode(request, env, nowMs = Date.now()) {
  // M-3：不在配对码创建热路径同步全表清理；过期码由粗粒度维护清理，兑换时对单条记录精确判定过期。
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
      if (nowMs - w >= RATE_WINDOW_MS) {
        n = 0;
        w = nowMs;
        l = 0;
        lv = 0;
      }
    }
    if (l > nowMs) {
      result.blocked = true;
      result.retryAfterSeconds = Math.max(1, Math.ceil((l - nowMs) / 1000));
      return null;
    }
    if (l > 0) {
      n = 0;
      l = 0;
    }
    n += 1;
    if (n > QR_LOGIN_CREATE_LIMIT) {
      lv += 1;
      const lockSec = lockSecondsForLevel(lv);
      l = nowMs + lockSec * 1000;
      result.blocked = true;
      result.retryAfterSeconds = lockSec;
    }
    return { n, w, l, lv };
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
 * POST /api/qr-login/create：登录页未认证即可调用，但必须同源（Origin 校验）并受 IP 限流保护。
 * qr_token 写入二维码；poll_secret 只返回给当前网页内存，绝不进入二维码。
 */
async function handleCreateQrLogin(request, env, nowMs = Date.now()) {
  const originCheck = validateOrigin(request);
  if (!originCheck.ok) return jsonResponse({ error: originCheck.error }, 403);

  const gate = await reserveQrLoginCreateAttempt(env, request, nowMs);
  if (gate.blocked) {
    return jsonResponse(
      { error: `生成二维码过于频繁，请 ${gate.retryAfterSeconds} 秒后再试`, retryAfterSeconds: gate.retryAfterSeconds },
      429,
      { 'Retry-After': String(gate.retryAfterSeconds) }
    );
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

  const next = {
    ...rec,
    state: 'approved',
    approved_at: nowMs,
    approved_by: mobileAuth.storeId,
    scanned_device_name: mobileAuth.deviceName || rec.scanned_device_name || '账号保险箱（AccountVault） App',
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
    await env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(prevId).run();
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
    },
    200,
    { 'Set-Cookie': cookieHeader }
  );
}

/* ==================== 双端已登录会话列表与逐个清退 ==================== */

async function handleListSessions(env, session, mobileAuth, nowMs = Date.now()) {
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
  for (let i = 0; i < deadWeb.length; i += CLEANUP_BATCH_SIZE) {
    await env.DB.batch(
      deadWeb.slice(i, i + CLEANUP_BATCH_SIZE).map((id) => env.DB.prepare('DELETE FROM admin_sessions_v2 WHERE id = ?').bind(id))
    ).catch(() => {});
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
  await setVaultMeta(env.DB, TAGS_META_KEY, payload);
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
  // 未携带分页参数时返回全量结构，供网页端使用。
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
  if (isReservedCustomTagName(rawName)) {
    return jsonResponse({ error: '不能使用系统保留分组名' }, 400);
  }

  const existing = await loadSavedCustomTags(env);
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
    const result = await runCheckedWriteBatch(env.DB, ops);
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

function tagChangeWriteFailureResponse(accountResult) {
  const partial = accountResult.updatedAccounts > 0;
  return jsonResponse(
    {
      ok: false,
      partial,
      error: `账号标签更新过程中数据库写入失败（已成功 ${accountResult.updatedAccounts} 条，自定义标签未修改）；请刷新后重试`,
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
  const existingTags = await loadSavedCustomTags(env);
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
  if (accountResult.failed) return tagChangeWriteFailureResponse(accountResult);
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
  const existingTags = await loadSavedCustomTags(env);
  const remaining = existingTags.filter((t) => t.toLowerCase() !== nameLower);

  const accountResult = await updateAccountsForTagChange(env, {
    matchName: name,
    transformTags: (currentTags) => currentTags.filter((t) => t.toLowerCase() !== nameLower),
    nowMs: Date.now(),
  });
  if (accountResult.failed) return tagChangeWriteFailureResponse(accountResult);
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
 * - 新行是「邮箱----密码」这种拿邮箱当账号的写法时，不覆盖已有记录单独填写的账号名；
 * - 新行没写 2FA 种子（两段式 账号----密码，或种子留空）→ 保留已有记录的种子及其算法/位数/周期；
 * - 新行没写邮箱 → 保留已有记录的邮箱。
 * 要清掉种子请在编辑弹窗里点「清除 2FA」。
 */
function mergeImportedAccount(existing, incoming) {
  const hasNewTotp = Boolean(incoming.totp_secret);
  const hasOldTotp = Boolean(existing && existing.totp_secret);
  const useNewTotp = hasNewTotp || !hasOldTotp;
  return {
    ...incoming,
    // 导入行把邮箱填在「账号」位置（account === email）时，不覆盖已有账号名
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
  const ops = [];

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
        ops.push({
          stmt: updateRawAccountStmt(env.DB, {
            id: match.row.id,
            payload: encryptedPayload,
            expectedVersion: match.row.version ?? 1,
          }),
          meta: { kind: 'update', id: match.row.id, countAs: 'updated' },
          expectChanges: 1,
          verify: () => accountPayloadMatches(env.DB, match.row.id, encryptedPayload),
        });
      } else {
        // 原记录同时属于多个标签分组 -> 从原记录剥离当前标签（保护其他平台），并在当前分组写入新记录
        const remainingTags = match.tags.filter((t) => t.toLowerCase() !== targetTag.toLowerCase());
        const detachedData = withAccountTimestamps({ ...match.data, tags: remainingTags }, match.row, now);
        const detachedPayload = await encryptRecordV2(match.row.id, detachedData, env.ENCRYPTION_KEY);
        ops.push({
          stmt: updateRawAccountStmt(env.DB, {
            id: match.row.id,
            payload: detachedPayload,
            expectedVersion: match.row.version ?? 1,
          }),
          meta: { kind: 'update', action: 'detach', id: match.row.id, countAs: 'updated' },
          expectChanges: 1,
          verify: () => accountPayloadMatches(env.DB, match.row.id, detachedPayload),
        });

        const newId = crypto.randomUUID();
        const newData = withAccountTimestamps({ ...mergeImportedAccount(match.data, itemData), tags: targetTags }, null, now);
        const encryptedPayload = await encryptRecordV2(newId, newData, env.ENCRYPTION_KEY);
        ops.push({
          stmt: insertRawAccountStmt(env.DB, { id: newId, payload: encryptedPayload }),
          meta: { kind: 'insert', action: 'attach', id: newId, countAs: 'attached' },
          expectChanges: 1,
          verify: () => accountPayloadMatches(env.DB, newId, encryptedPayload),
        });
      }
    } else {
      const id = crypto.randomUUID();
      const newData = withAccountTimestamps(itemData, null, now);
      const encryptedPayload = await encryptRecordV2(id, newData, env.ENCRYPTION_KEY);
      ops.push({
        stmt: insertRawAccountStmt(env.DB, { id, payload: encryptedPayload }),
        meta: { kind: 'insert', id, countAs: 'imported' },
        expectChanges: 1,
        verify: () => accountPayloadMatches(env.DB, id, encryptedPayload),
      });
    }
  }

  // M-5：分片 ≤100 条执行并逐条校验 meta.changes；冲突/失败不计入成功数，如实返回 partial 与冲突明细。
  const writeResult = await runCheckedWriteBatch(env.DB, ops);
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

  if (appliedOps > 0 && targetTags.length > 0) {
    try {
      await mergeCustomTags(env, targetTags);
    } catch {
      return jsonResponse(
        {
          ok: false,
          partial: true,
          error: `账号写入已生效 ${appliedOps} 项，但自定义标签元数据保存失败，请重试`,
          tag: targetTag,
          total: lines.length,
          ...countFields,
          dedupedInBatch,
          conflictCount,
        },
        500
      );
    }
  }

  if (writeResult.failed) {
    return jsonResponse(
      {
        ok: false,
        partial: appliedOps > 0,
        error: `批量写入中断：已确认生效 ${appliedOps} 项写入，其余未写入（该批已回滚）；请刷新后重试`,
        tag: targetTag,
        total: lines.length,
        ...countFields,
        dedupedInBatch,
        failedCount: errors.length,
        errors: errors.slice(0, 20),
        conflictCount,
      },
      500
    );
  }
  if (conflictCount > 0) {
    return jsonResponse(
      {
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
        conflicts: writeResult.conflicts
          .map((c) => ({ id: c.id, action: c.action || c.kind || 'write', reason: c.reason }))
          .slice(0, 50),
      },
      409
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
    },
    200
  );
}

async function handleBatchTextExport(request, env, session, mobileAuth, nowMs = Date.now()) {
  const bodyRes = await readJsonBodySafe(request);
  if (bodyRes.error) return jsonResponse({ error: bodyRes.error }, bodyRes.status);

  const password = typeof bodyRes.data?.password === 'string' ? bodyRes.data.password : '';
  // H-2：二次验密走独立限流命名空间（会话/设备 + IP），先预占再验密，失败退避，成功清零。
  const reauth = await verifyAdminPasswordForReauth(request, env, session, mobileAuth, password, nowMs);
  if (!reauth.ok) {
    if (reauth.reason === 'rate_limited') return reauthRateLimitedResponse(reauth.retryAfterSeconds);
    return jsonResponse({ error: '管理员密码验证失败，无法导出', code: 'invalid_password' }, 401);
  }

  const filterTag = typeof bodyRes.data?.tag === 'string' ? bodyRes.data.tag.trim() : '';
  if (!filterTag || filterTag === '__ALL__' || filterTag === '全部账号') {
    return jsonResponse(
      { error: '文本格式导出仅支持在具体标签分组内进行；如需整体导出包含标签的全部数据，请使用「备份/恢复」导出加密 JSON' },
      400
    );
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
 * 加密备份、安全恢复与受控的 v1 到 v2 密文升级模块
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
  const writeResult = await runCheckedWriteBatch(env.DB, ops);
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
  // M-5：逐条校验 meta.changes；版本冲突的账号未被覆盖，不计入 upgraded，如实返回 partial/conflicts。
  const writeResult = await runCheckedWriteBatch(env.DB, ops);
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
  <title>账号保险箱（AccountVault）</title>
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

/* ---------- 服务不可用（配置校验 503）：停在原地给出原因，不自动刷新 ---------- */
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
      <h1 class="login-title">账号保险箱（AccountVault）</h1>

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
        <p class="hint">打开已登录的「账号保险箱（AccountVault）」App → 扫一扫登录网页。二维码 90 秒内有效且只能使用一次，确认前请核对手机上显示的浏览器信息。</p>
        <button id="loginQrRefreshBtn" class="btn block mt-10" type="button">刷新二维码</button>
      </div>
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
        <div class="brand-name">账号保险箱（AccountVault）</div>
      </div>

      <nav class="nav" id="sideNav" aria-label="分组导航"></nav>

      <div class="side-foot">
        <button class="foot-btn" id="tagManageBtn" type="button">标签管理</button>
        <button class="foot-btn" id="themeToggleBtn" type="button">外观：跟随系统</button>
        <button class="foot-btn" id="settingsModalBtn" type="button">安全设置</button>
        <button class="foot-btn" id="backupModalBtn" type="button">备份与恢复</button>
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
              <label class="label" for="textExportPwd">导出</label>
              <input id="textExportPwd" name="admin-password" class="input" type="password" autocomplete="current-password" spellcheck="false" autocapitalize="off" autocorrect="off" placeholder="输入管理员密码确认身份" />
              <p class="hint">导出的是明文文本，请自己保管好。要连标签一起备份全部数据，用「备份与恢复」。</p>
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
          <input type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />
          <span class="label">导出</span>
          <p class="hint mt-0">备份文件是加密的（AES-256-GCM，带完整性签名），包含全部账号和标签。恢复时优先使用当前 ENCRYPTION_KEY；若备份由旧密钥加密，且服务端在密钥轮换期间仍配置对应的 ENCRYPTION_KEY_OLD，可恢复并自动改用当前主密钥重新保存。导入完成前须保留匹配的旧密钥。</p>
          <input id="backupAdminPassword" name="admin-password" class="input mt-10" type="password" autocomplete="current-password" spellcheck="false" autocapitalize="off" autocorrect="off" aria-label="管理员密码" placeholder="输入管理员密码确认身份" />
          <button id="doExportBackupBtn" type="submit" class="btn primary block mt-10">下载加密备份</button>
        </form>
        <div class="divider"></div>
        <form id="backupRestoreForm" class="block" autocomplete="off">
          <input type="text" name="username" autocomplete="username" value="admin" class="offscreen" tabindex="-1" aria-hidden="true" readonly />
          <span class="label">恢复</span>
          <div class="file-row">
            <input id="backupFileInput" type="file" accept="application/json,.json" aria-label="选择备份文件" />
          </div>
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

  <!-- 服务不可用（运行时配置校验 503）：留在原地说明原因，不自动刷新 -->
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

/* 账号保险箱（AccountVault）前端逻辑：全部走 DOM API，不拼 innerHTML */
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
const MODAL_IDS = ['accountModal', 'deleteModal', 'pwdModal', 'settingsModal', 'pairPhoneModal', 'backupModal', 'tagManageModal', 'textIoModal'];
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
  secretCache: new Map(),
  revealed: new Set(),
  expanded: new Set(),
  allRevealed: false,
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
  lastCopiedSensitive: false,
  clipboardClearSeq: 0,       // 新复制或显式遗忘时递增，使旧定时器和已移交清理失效；锁定不清
  clipboardLockEpoch: 0,      // 每次清空页面状态时递增，用于识别跨越锁屏的在途复制
  clipboardAttemptSeq: 0,     // 每次复制尝试的唯一编号
  clipboardLastWriteSeq: 0,   // 最近一次成功写入剪贴板的复制尝试编号
  pairPhoneTimer: null,
  pairPhoneExpiresAt: 0,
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
  state.lastCopiedSensitive = false;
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
  state.lastCopiedSensitive = Boolean(sensitive);
  let timerId = null;
  timerId = setTimeout(async () => {
    if (state.clipboardTimer !== timerId) return;
    if (!isClipboardOwner(seq, writeSeq)) {
      state.clipboardTimer = null;
      state.lastCopiedValue = null;
      state.lastCopiedSensitive = false;
      return;
    }
    state.clipboardTimer = null;
    const target = state.lastCopiedValue;
    state.lastCopiedValue = null;
    state.lastCopiedSensitive = false;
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

function wipeSensitiveState() {
  const pendingClipboard = state.lastCopiedValue;
  const pendingClearSeq = state.clipboardClearSeq;
  const pendingWriteSeq = state.clipboardLastWriteSeq;
  // 取消当前 pending 的定时器但不递增 clipboardClearSeq：已经移交的清理仍应完成。
  if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
  state.clipboardTimer = null;
  state.lastCopiedValue = null;
  state.lastCopiedSensitive = false;
  state.clipboardLockEpoch += 1;
  stopQrLoginFlow(true);
  state.accounts = [];
  state.tags = [];
  state.totpMap = {};
  state.secretCache.clear();
  state.revealed.clear();
  state.expanded.clear();
  state.allRevealed = false;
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
  for (const id of ['fieldPassword', 'fieldTotpSecret', 'backupAdminPassword', 'textExportPwd', 'batchImportText', 'pwdModalInput', 'adminPassword']) {
    $(id).value = '';
  }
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
  if (!state.authenticated || state.serviceDown) return;
  if (document.visibilityState === 'hidden') {
    stopTotpLoop();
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
    throw new Error(message);
  }
  if (res.status === 401 && url !== '/api/login' && !options.skipAuthRedirect) {
    await lockVault('登录状态已失效，请重新解锁', { logoutMode: 'skip' });
    throw new Error(data.error || '未登录');
  }
  if (res.status === 403 && state.authenticated && url !== '/api/login' && url !== '/api/session') {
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
      throw new Error(msg);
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
      throw new Error(msg);
    }
    const msg = '操作被拒绝（HTTP 403）' + detail + '：暂时无法核验登录状态，请稍后重试或刷新页面。';
    toast(msg, 'error');
    throw new Error(msg);
  }
  if (!res.ok) throw new Error(data.error || '请求失败（' + res.status + '）');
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
    warn.textContent = '有 ' + state.decryptFailedCount + ' 条记录用当前密钥解不开。原始密文没被动过，请确认 ENCRYPTION_KEY 是否改过。';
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
  $('loginView').classList.remove('hidden');
  if (!preferQrExpired) $('adminPassword').focus();
}

function showVault() {
  state.authenticated = true;
  $('loginView').classList.add('hidden');
  $('vaultView').classList.remove('hidden');
  startAutoLockWatchers();
}

function enterVault() {
  stopQrLoginFlow(true);
  state.scope = '__OVERVIEW__';
  clearSnapshot();
  showVault();
  loadAccounts();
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
    if (res.authenticated && res.csrfToken) {
      state.csrfToken = res.csrfToken;
      enterVault();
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
  if (totpFlushTimer) { clearTimeout(totpFlushTimer); totpFlushTimer = null; }
}

function requestTotp(ids) {
  if (Date.now() < totpBackoffUntil) return;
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
  ids.forEach((id) => totpInflight.add(id));
  try {
    const data = await apiFetch('/api/totp?windows=' + TOTP_WINDOWS + '&ids=' + encodeURIComponent(ids.join(',')));
    if (!state.authenticated) return;
    syncClock(data.serverNow);
    Object.assign(state.totpMap, data.codes || {});
    updateTotpDom();
  } catch (err) {
    totpBackoffUntil = Date.now() + 5000;
    if (!state.serviceDown) {
      $('clockSyncBadge').textContent = '验证码同步失败，稍后重试';
      $('clockDot').classList.add('warn');
    }
  } finally {
    ids.forEach((id) => totpInflight.delete(id));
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
    total === 0 ? '还没有账号，先添加第一条记录' : (withTotp === total ? '全部账号运行正常' : '账号库运行正常')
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
  const res = await apiFetch('/api/accounts/' + encodeURIComponent(id) + '/reveal', {
    method: 'POST',
    body: JSON.stringify({ fields: [field] }),
  });
  const merged = { ...(state.secretCache.get(id) || {}), ...res };
  state.secretCache.set(id, merged);
  return merged[field] || '';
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
      try {
        await ensureSecret(id, field);
        state.revealed.add(key);
        render();
      } catch (err) {
        toast(err.message || '读取失败', 'error');
      }
    }
  } else if (action === 'copy' && field) {
    const labels = { account: '账号', email: '邮箱', password: '密码', totp_secret: '2FA 种子' };
    const sensitive = field === 'password' || field === 'totp_secret';
    try {
      const value = sensitive ? await ensureSecret(id, field) : (item[field] || '');
      if (!value) { toast('这一项是空的', 'error'); return; }
      await copyText(value, labels[field], sensitive, target);
      if (sensitive && !isRevealed(id, field)) dropCachedSecret(id, field);
    } catch (err) {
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

/* ---------- 本地增量更新：增删改后用接口返回的元数据就地更新，不整表重拉 ---------- */
function upsertAccountLocally(account) {
  if (!account || !account.id) return;
  const idx = state.accounts.findIndex((a) => a.id === account.id);
  if (idx >= 0) state.accounts[idx] = account;
  else state.accounts.unshift(account);
  for (const t of account.tags || []) {
    if (!state.tags.some((x) => x.toLowerCase() === t.toLowerCase())) state.tags.push(t);
  }
  delete state.totpMap[account.id];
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
  $('accountModal').classList.add('hidden');
  $('fieldPassword').value = '';
  $('fieldTotpSecret').value = '';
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
  try {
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
    state.csrfToken = res.csrfToken || '';
    syncClock(res.serverNow);
    setLoginMethod('password');
    enterVault();
    toast('已解锁');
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
  const file = e.target.files[0];
  if (!file) return;
  if (file.size > MAX_TEXT_IMPORT_FILE_BYTES) {
    e.target.value = '';
    const msg = 'TXT 文件超过 2 MB，未读取。请拆分文件后分批导入。';
    $('textIoError').textContent = msg;
    $('textIoError').classList.remove('hidden');
    toast(msg, 'error');
    return;
  }
  try {
    $('textIoError').classList.add('hidden');
    $('batchImportText').value = await file.text();
    toast('已读入 ' + file.name);
  } catch {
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
  btn.disabled = true;
  btn.textContent = '读取中…';
  try {
    const res = await apiFetch('/api/accounts/reveal-all', { method: 'POST', body: JSON.stringify({}) });
    for (const [id, val] of Object.entries(res.secrets || {})) state.secretCache.set(id, val);
    state.allRevealed = true;
    btn.textContent = '全部隐藏明文';
    render();
  } catch (err) {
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
  try {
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
    await apiFetch('/api/accounts/' + encodeURIComponent(deletedId), { method: 'DELETE' });
    state.secretCache.delete(deletedId);
    state.expanded.delete(deletedId);
    delete state.totpMap[deletedId];
    state.accounts = state.accounts.filter((a) => a.id !== deletedId);
    closeDeleteModal();
    toast('已删除');
    saveSnapshot();
    render();
  } catch (err) {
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
  const left = Math.max(0, Math.ceil((state.pairPhoneExpiresAt - Date.now()) / 1000));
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
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneContent').classList.remove('is-expired');
  $('pairPhoneLoading').classList.remove('hidden');
  $('regeneratePairBtn').disabled = true;
  try {
    const res = await apiFetch('/api/mobile/pair/create', { method: 'POST', body: JSON.stringify({}) });
    if (!res || !res.pair_code || !res.server_url) throw new Error('服务器未返回有效的配对码');
    const payload = JSON.stringify({ server_url: res.server_url, pair_code: res.pair_code });
    renderPairPhoneQr(payload);
    state.pairPhoneExpiresAt = Number(res.expires_at) || (Date.now() + 60 * 1000);
    $('pairPhoneLoading').classList.add('hidden');
    $('pairPhoneContent').classList.remove('hidden');
    updatePairPhoneCountdown();
    state.pairPhoneTimer = setInterval(() => {
      if ($('pairPhoneModal').classList.contains('hidden')) {
        stopPairPhoneTimer();
        return;
      }
      updatePairPhoneCountdown();
    }, 250);
  } catch (err) {
    $('pairPhoneLoading').classList.add('hidden');
    const box = $('pairPhoneError');
    box.textContent = err.message || '生成配对码失败，请稍后重试';
    box.classList.remove('hidden');
  } finally {
    $('regeneratePairBtn').disabled = false;
  }
}

$('pairPhoneBtn').addEventListener('click', () => {
  hideModal('settingsModal');
  $('pairPhoneQr').removeAttribute('src');
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneLoading').classList.remove('hidden');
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
  if (Date.now() >= q.expiresAt) {
    markQrLoginExpired();
    return;
  }
  q.polling = true;
  try {
    const res = await apiFetch('/api/qr-login/poll', {
      method: 'POST',
      body: JSON.stringify({ qr_token: q.qrToken, poll_secret: q.pollSecret }),
      skipAuthRedirect: true,
    });
    if (!q.active) return;
    if (res.status === 'consumed' && res.csrfToken) {
      const csrf = res.csrfToken;
      stopQrLoginFlow(true);
      state.csrfToken = csrf;
      syncClock(res.serverNow);
      setLoginMethod('qr');
      enterVault();
      toast('手机扫码登录成功');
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
      $('loginQrStatus').textContent = '请用已登录的账号保险箱（AccountVault） App 扫描二维码';
    }
  } catch (err) {
    if (!q.active) return;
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
    q.polling = false;
  }
}

async function startQrLogin() {
  stopQrLoginFlow(true);
  const q = state.qrLogin;
  const seq = q.seq;
  $('loginQrError').classList.add('hidden');
  $('loginQrFrame').classList.remove('is-expired');
  $('loginQrStatus').textContent = '正在生成登录二维码…';
  $('loginQrRefreshBtn').disabled = true;
  try {
    const res = await apiFetch('/api/qr-login/create', {
      method: 'POST',
      body: JSON.stringify({}),
      skipAuthRedirect: true,
    });
    if (q.seq !== seq || $('loginQrPane').classList.contains('hidden')) return;
    if (!res || !res.qr_token || !res.poll_secret) throw new Error('服务器未返回有效的登录二维码');
    q.qrToken = res.qr_token;
    q.pollSecret = res.poll_secret;
    q.expiresAt = Number(res.expires_at) || (Date.now() + 90 * 1000);
    q.active = true;
    renderQrToImage($('loginQrImg'), res.qr_token);
    $('loginQrStatus').textContent = '请用已登录的账号保险箱（AccountVault） App 扫描二维码';
    updateLoginQrCountdown();
    const interval = Math.max(1500, Number(res.poll_interval_ms) || 2000);
    q.pollTimer = setInterval(pollQrLoginOnce, interval);
    q.countdownTimer = setInterval(updateLoginQrCountdown, 250);
    pollQrLoginOnce();
  } catch (err) {
    if (q.seq !== seq) return;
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
$('loginQrRefreshBtn').addEventListener('click', startQrLogin);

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
        : '账号保险箱（AccountVault） App · Android') + ' · 最近活跃 ' + formatSessionTime(s.lastActiveAt);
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
  const password = $('backupAdminPassword').value;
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
  const password = $('backupAdminPassword').value;
  const file = $('backupFileInput').files[0];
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
 * Cloudflare Worker 入口与路由分发：先处理站点图标、HTTPS 强制、运行时配置校验与建表，
 * 再按路径分派登录、扫码、受保护 API 与页面路由。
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
          return handleListSessions(env, session, mobileAuth);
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
      response = jsonResponse({ error: '服务器内部错误，请稍后重试' }, 500);
    }
    return applyTransportSecurityHeaders(response, request);
  },
};
