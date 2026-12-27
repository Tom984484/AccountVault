// 生成 AccountVault v3 跨端加密向量（固定随机数，仅供互操作测试，不可用于生产）。
// 运行：node .dev/generate-zk-vectors.mjs
import { writeFileSync } from 'node:fs';
import path from 'node:path';

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');
const seq = (start, length) => Uint8Array.from({ length }, (_, i) => (start + i) & 0xff);
const hex = (bytes) => Buffer.from(bytes).toString('hex');

async function pbkdf2(password, salt, iterations) {
  const material = await crypto.subtle.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, 256));
}
async function hkdf(ikm, salt, info, length = 32) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8));
}
async function gcm(keyBytes, iv, aad, plaintext) {
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, plaintext));
}
async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(text)));
}

const userKey = 'Correct-Horse-Battery-账号保险箱-Staple-2026';
const iterations = 600000;
const salt = seq(0x10, 32);
const master = await pbkdf2(userKey, salt, iterations);
const kek = await hkdf(master, salt, te.encode('accountvault-v3:kek'));
const authDerived = await hkdf(master, salt, te.encode('accountvault-v3:auth'));
const vaultKey = seq(0x80, 32);
// VaultKey 承诺值：与用户口令派生无关，仅用于确认解包/扫码得到的 32 字节确实是这个 VaultKey。
const keyCheck = new Uint8Array(await crypto.subtle.digest(
  'SHA-256',
  Buffer.concat([Buffer.from('accountvault-v3:vault-key-check|', 'utf8'), Buffer.from(vaultKey)])
));
const keyWrapIv = seq(0x30, 12);
const keyWrapAad = te.encode(`accountvault-v3:key-bundle|${iterations}|${b64u(salt)}`);
const wrapped = await gcm(kek, keyWrapIv, keyWrapAad, vaultKey);
const bundle = {
  version: 3,
  kdf: { name: 'PBKDF2-HMAC-SHA256', iterations, salt: b64u(salt) },
  keyWrap: { alg: 'AES-256-GCM', iv: b64u(keyWrapIv), ciphertext: b64u(wrapped) },
  verifier: b64u(authDerived),
  keyCheck: b64u(keyCheck),
};

const recordId = '11111111-1111-4111-8111-111111111111';
const record = {
  account: '示例账号',
  email: 'demo@example.com',
  password: 'P@ssw0rd-示例-"quoted"\\slash',
  totp_secret: 'JBSWY3DPEHPK3PXP',
  totp_algorithm: 'SHA1',
  totp_digits: 6,
  totp_period: 30,
  tags: ['工作', '个人'],
  created_at: 1767225600000,
  updated_at: 1767225660000,
};
const plaintextJson = JSON.stringify(record);
const recordIv = seq(0x50, 12);
const recordAad = te.encode(`accountvault:v3|muse_accounts:account|${recordId}`);
const recordCiphertext = `v3.${b64u(recordIv)}.${b64u(await gcm(vaultKey, recordIv, recordAad, te.encode(plaintextJson)))}`;

const tagsRaw = JSON.stringify({ tags: ['工作', '个人'] });
const tagsIv = seq(0x70, 12);
const tagsAad = te.encode('accountvault:v3|vault_meta:tags|zk_tags');
const tagsCiphertext = `v3.${b64u(tagsIv)}.${b64u(await gcm(vaultKey, tagsIv, tagsAad, te.encode(tagsRaw)))}`;

const backupPassword = 'Backup-Passphrase-备份口令-2026';
const backupSalt = seq(0xa0, 32);
const backupMaster = await pbkdf2(backupPassword, backupSalt, iterations);
const backupKey = await hkdf(backupMaster, backupSalt, te.encode('accountvault-v3:backup-key'));
const backupIv = seq(0xb0, 12);
const backupPayload = JSON.stringify({
  format: 'accountvault-v3-backup-payload',
  version: 1,
  exportedAt: 1767225700000,
  tags: ['工作', '个人'],
  records: [record],
});
const backupCiphertext = b64u(await gcm(backupKey, backupIv, te.encode('accountvault-v3:backup|1'), te.encode(backupPayload)));

const out = {
  protocol: 'accountvault-v3-test-vectors',
  version: 1,
  note: '固定随机数的公开互操作向量，仅用于测试；严禁用于真实保险箱。',
  encoding: 'base64url without padding; UTF-8; JSON numbers are integers',
  kdf: {
    userKey,
    userKeyNfkc: userKey.normalize('NFKC'),
    iterations,
    saltHex: hex(salt),
    saltB64: b64u(salt),
    masterHex: hex(master),
    kekHex: hex(kek),
    authDerivedHex: hex(authDerived),
    infoKek: 'accountvault-v3:kek',
    infoAuth: 'accountvault-v3:auth',
  },
  keyBundle: {
    plaintextVaultKeyHex: hex(vaultKey),
    keyCheckHex: hex(keyCheck),
    keyCheckFormula: 'base64url(SHA-256(UTF8("accountvault-v3:vault-key-check|") || rawVaultKey))',
    keyWrapIvHex: hex(keyWrapIv),
    keyWrapAad: `accountvault-v3:key-bundle|${iterations}|${b64u(salt)}`,
    wrappedVaultKeyHex: hex(wrapped),
    verifier: bundle.verifier,
    bundle,
    canonicalBundleJson: JSON.stringify(bundle),
  },
  record: {
    id: recordId,
    context: 'muse_accounts:account',
    aad: `accountvault:v3|muse_accounts:account|${recordId}`,
    ivHex: hex(recordIv),
    plaintextJson,
    plaintextFields: record,
    ciphertext: recordCiphertext,
  },
  tags: {
    metaKey: 'zk_tags',
    aad: 'accountvault:v3|vault_meta:tags|zk_tags',
    ivHex: hex(tagsIv),
    plaintextJson: tagsRaw,
    ciphertext: tagsCiphertext,
  },
  backup: {
    password: backupPassword,
    iterations,
    saltBase64url: b64u(backupSalt),
    saltHex: hex(backupSalt),
    masterHex: hex(backupMaster),
    backupKeyHex: hex(backupKey),
    ivHex: hex(backupIv),
    aad: 'accountvault-v3:backup|1',
    info: 'accountvault-v3:backup-key',
    plaintextJson: backupPayload,
    ciphertextBase64url: backupCiphertext,
    envelope: {
      format: 'accountvault-v3-backup',
      version: 1,
      kdf: { name: 'PBKDF2-HMAC-SHA256', iterations, salt: b64u(backupSalt) },
      cipher: { alg: 'AES-256-GCM', iv: b64u(backupIv), ciphertext: backupCiphertext },
      createdAt: 1767225700000,
    },
  },
};

const target = path.resolve('docs', 'ZK_TEST_VECTORS.json');
writeFileSync(target, JSON.stringify(out, null, 2) + '\n', 'utf8');
console.log('[zk-vectors] wrote', target);
console.log('bundle.verifier=' + bundle.verifier);
console.log('record.ciphertext=' + recordCiphertext);
console.log('tags.ciphertext=' + tagsCiphertext);
console.log('masterHex=' + hex(master));
console.log('kekHex=' + hex(kek));
void td;
