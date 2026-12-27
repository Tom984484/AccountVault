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
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const TEXT_UNSAFE_RE = /----|[\r\n]/;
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
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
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

  /* ---------- 迁移清单摘要（协议：base64url(SHA-256(UTF8(ids.join("\n"))))） ---------- */

  async function computeManifestDigest(ids) {
    if (!Array.isArray(ids)) throw new ZkError('INVALID_MANIFEST', 'ID 列表必须为数组');
    const sorted = ids.map((x) => String(x)).sort();
    const bytes = utf8Encode(sorted.join('\n'));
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
    if (/^otpauth:\/\//i.test(input)) {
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
    const cleaned = secret.replace(/[\s-]/g, '').replace(/=+$/g, '').toUpperCase();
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
   * 解析 `----` 批量文本（纯逻辑，不联网）。返回 { ok, total, items:[{key,data}], dedupedInBatch, errors } 或 { error }。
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
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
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
   *   同批 `Alice----p1` 与 `alice@example.com----p2` 经由 account 别名/email key 命中同一源，必须合批去重，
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
   * 生成指定分组的 `----` 文本（纯逻辑，不联网）。accounts 为已解密账号数组（broken 标记的计入 brokenCount）。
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
      text: lines.join('\n'),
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
