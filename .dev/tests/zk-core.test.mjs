// v3 零知识客户端纯函数 / 协议向量测试。运行：
//   node --test .dev/tests/zk-core.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const AVZK = createRequire(import.meta.url)(path.join(ROOT, '.dev', 'src', 'zk.js'));
const V = JSON.parse(readFileSync(path.join(ROOT, 'docs', 'ZK_TEST_VECTORS.json'), 'utf8'));

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const b64 = (s) => Uint8Array.from(Buffer.from(s, 'base64url'));

test('base64url：无填充编解码、严格拒绝非法输入', () => {
  const bytes = AVZK.randomBytes(65);
  const enc = AVZK.bytesToBase64Url(bytes);
  assert.match(enc, /^[A-Za-z0-9_-]+$/);
  assert.equal(enc.includes('='), false);
  assert.deepEqual(AVZK.base64UrlToBytes(enc), bytes);
  assert.deepEqual(AVZK.base64UrlToBytes(''), new Uint8Array(0));
  for (const bad of ['a+b', 'a/b', 'YWJj=', 'a', '****', 123, null]) {
    assert.throws(() => AVZK.base64UrlToBytes(bad), /Base64URL/);
  }
});

test('向量：PBKDF2 master / HKDF KEK / authDerived 字节一致', async () => {
  const { kdf } = V;
  const salt = unhex(kdf.saltHex);
  assert.equal(AVZK.bytesToBase64Url(salt), kdf.saltB64);
  const master = await AVZK.deriveMasterRaw(kdf.userKey, salt, kdf.iterations);
  assert.equal(hex(master), kdf.masterHex);
  const kek = await AVZK.hkdfSha256(master, salt, AVZK.utf8Encode(kdf.infoKek), 32);
  assert.equal(hex(kek), kdf.kekHex);
  const auth = await AVZK.hkdfSha256(master, salt, AVZK.utf8Encode(kdf.infoAuth), 32);
  assert.equal(hex(auth), kdf.authDerivedHex);
  assert.equal(AVZK.bytesToBase64Url(auth), V.keyBundle.verifier);
  const keyCheck = await AVZK.computeKeyCheck(unhex(V.keyBundle.plaintextVaultKeyHex));
  assert.equal(keyCheck, V.keyBundle.bundle.keyCheck);
  AVZK.wipe(master, kek, auth);
});

test('向量：固定随机数生成 key bundle 与给定 bundle 完全一致，并能解包 VaultKey', async () => {
  const kb = V.keyBundle;
  const created = await AVZK.createKeyBundle(V.kdf.userKey, {
    salt: unhex(V.kdf.saltHex),
    iv: unhex(kb.keyWrapIvHex),
    vaultKeyRaw: unhex(kb.plaintextVaultKeyHex),
  });
  assert.equal(JSON.stringify(created.bundle), kb.canonicalBundleJson);
  const wrapped = Buffer.concat([Buffer.from(created.bundle.keyWrap.ciphertext, 'base64url')]).toString('hex');
  assert.equal(wrapped, kb.wrappedVaultKeyHex);
  assert.equal(created.bundle.verifier, kb.verifier);
  assert.equal(created.bundle.keyCheck, kb.bundle.keyCheck);
  assert.equal(JSON.parse(kb.canonicalBundleJson).keyCheck, kb.bundle.keyCheck);
  AVZK.wipe(created.vaultKeyRaw);

  const raw = await AVZK.unwrapVaultKeyRaw(kb.bundle, V.kdf.userKey);
  assert.equal(hex(raw), kb.plaintextVaultKeyHex);
  const unlocked = await AVZK.unlockKeyBundle(kb.bundle, V.kdf.userKey);
  assert.equal(unlocked.vaultKey.type, 'secret');
  assert.equal(unlocked.vaultKey.extractable, false);
  assert.equal(unlocked.vaultKey.algorithm.name, 'AES-GCM');
  assert.equal(unlocked.vaultKey.algorithm.length, 256);
  AVZK.wipe(raw);
});

test('向量：错误用户密钥被 verifier 常量时间校验拒绝，篡改 bundle 被拒绝', async () => {
  const bundle = V.keyBundle.bundle;
  await assert.rejects(() => AVZK.unlockKeyBundle(bundle, V.kdf.userKey + 'x'), (e) => e.code === 'BAD_USER_KEY');
  const badVerifier = { ...bundle, verifier: AVZK.bytesToBase64Url(AVZK.randomBytes(32)) };
  await assert.rejects(() => AVZK.unlockKeyBundle(badVerifier, V.kdf.userKey), (e) => e.code === 'BAD_USER_KEY');
  const badIter = { ...bundle, kdf: { ...bundle.kdf, iterations: 1000 } };
  await assert.rejects(() => AVZK.unlockKeyBundle(badIter, V.kdf.userKey), (e) => e.code === 'INVALID_BUNDLE');
  const shortWrap = { ...bundle, keyWrap: { ...bundle.keyWrap, ciphertext: AVZK.bytesToBase64Url(new Uint8Array(10)) } };
  await assert.rejects(() => AVZK.unlockKeyBundle(shortWrap, V.kdf.userKey), (e) => e.code === 'INVALID_BUNDLE');
  // keyCheck 是 VaultKey 承诺：把它换掉后即便 verifier/KEK/解包都正确，也必须拒绝该 VaultKey
  const badKeyCheck = { ...bundle, keyCheck: AVZK.bytesToBase64Url(AVZK.randomBytes(32)) };
  await assert.rejects(() => AVZK.unwrapVaultKeyRaw(badKeyCheck, V.kdf.userKey), (e) => e.code === 'BAD_KEY_CHECK');
  const oldBundle = { ...bundle };
  delete oldBundle.keyCheck;
  await assert.rejects(() => AVZK.unwrapVaultKeyRaw(oldBundle, V.kdf.userKey), (e) => e.code === 'INVALID_BUNDLE');
  const shortCheck = { ...bundle, keyCheck: AVZK.bytesToBase64Url(new Uint8Array(16)) };
  await assert.rejects(() => AVZK.unwrapVaultKeyRaw(shortCheck, V.kdf.userKey), (e) => e.code === 'INVALID_BUNDLE');
  // NFKC：用户密钥里的全角 Ａ 在派生前规范化为 A
  const mine = await AVZK.createKeyBundle('Key－Ａ', { salt: AVZK.randomBytes(32), iv: AVZK.randomBytes(12), vaultKeyRaw: AVZK.randomBytes(32) });
  const ok = await AVZK.unwrapVaultKeyRaw(mine.bundle, 'Key-A');
  assert.equal(ok.length, 32);
  AVZK.wipe(ok, mine.vaultKeyRaw);
});

test('向量：账号记录 AAD 正确，固定 IV 加密逐字节一致，解密得到固定明文', async () => {
  const salt = unhex(V.kdf.saltHex);
  const { data } = AVZK.normalizeAccountInput(V.record.plaintextFields, null, { allowTextUnsafe: true });
  const stored = { ...data, created_at: V.record.plaintextFields.created_at, updated_at: V.record.plaintextFields.updated_at };
  assert.equal(AVZK.serializeStoredAccount(stored), V.record.plaintextJson);

  const rawKey = unhex(V.keyBundle.plaintextVaultKeyHex);
  const key = await AVZK.importVaultKey(rawKey);
  const computed = await AVZK.encryptRecord(key, V.record.id, V.record.plaintextJson, { iv: unhex(V.record.ivHex) });
  assert.equal(computed, V.record.ciphertext);
  const plain = await AVZK.decryptRecord(key, V.record.id, V.record.ciphertext);
  assert.equal(plain, V.record.plaintextJson);
  const norm = AVZK.normalizeStoredAccount(JSON.parse(plain));
  assert.deepEqual(norm, V.record.plaintextFields);

  // AAD 绑定 recordId：换 ID 必然解密失败
  await assert.rejects(() => AVZK.decryptRecord(key, '22222222-2222-4222-8222-222222222222', V.record.ciphertext), (e) => e.code === 'DECRYPT_FAILED');
  // 密文篡改
  const tampered = V.record.ciphertext.slice(0, -2) + (V.record.ciphertext.endsWith('AA') ? 'AB' : 'AA');
  await assert.rejects(() => AVZK.decryptRecord(key, V.record.id, tampered), (e) => e.code === 'DECRYPT_FAILED');
  await assert.rejects(() => AVZK.decryptRecord(key, V.record.id, 'v2.whatever'), (e) => e.code === 'INVALID_CIPHERTEXT');
});

test('向量：标签密文固定 IV 逐字节一致，AAD 域分离', async () => {
  const key = await AVZK.importVaultKey(unhex(V.keyBundle.plaintextVaultKeyHex));
  const enc = await AVZK.encryptTags(key, ['工作', '个人'], { iv: unhex(V.tags.ivHex) });
  assert.equal(enc, V.tags.ciphertext);
  assert.deepEqual(await AVZK.decryptTags(key, V.tags.ciphertext), ['工作', '个人']);
  // 同一 VaultKey 下，把记录密文冒充标签密文会因 AAD 不同而失败
  await assert.rejects(() => AVZK.decryptTags(key, V.record.ciphertext), (e) => e.code === 'DECRYPT_FAILED');
  await assert.rejects(() => AVZK.decryptRecord(key, 'zk_tags', V.tags.ciphertext), (e) => /DECRYPT_FAILED|INVALID_CIPHERTEXT/.test(e.code));
});

test('向量：v3 加密备份信封（独立备份口令，PBKDF2→HKDF→AES-GCM）逐字节一致并可跨端解密', async () => {
  const vb = V.backup;
  const payload = JSON.parse(vb.plaintextJson);
  const created = await AVZK.createEncryptedBackup(vb.password, { records: payload.records, tags: payload.tags }, {
    salt: unhex(vb.saltHex),
    iv: unhex(vb.ivHex),
    createdAt: payload.exportedAt,
    exportedAt: payload.exportedAt,
  });
  assert.equal(created.cipher.ciphertext, vb.ciphertextBase64url);
  assert.equal(JSON.stringify(created), JSON.stringify(vb.envelope));
  assert.equal(created.kdf.iterations, vb.iterations);
  assert.equal(created.cipher.alg, 'AES-256-GCM');

  const opened = await AVZK.decryptEncryptedBackup(vb.password, vb.envelope);
  assert.equal(JSON.stringify(opened), vb.plaintextJson);
  const normalized = AVZK.normalizeBackupPayload(opened, 1);
  assert.equal(normalized.records.length, 1);
  assert.equal(normalized.records[0].sourceId, null);
  assert.equal(normalized.records[0].data.password, V.record.plaintextFields.password);
  assert.deepEqual(normalized.tags, ['工作', '个人']);

  await assert.rejects(() => AVZK.decryptEncryptedBackup(vb.password + 'x', vb.envelope), (e) => e.code === 'BAD_BACKUP_PASSPHRASE');
  const tampered = JSON.parse(JSON.stringify(vb.envelope));
  tampered.cipher.ciphertext = tampered.cipher.ciphertext.slice(0, -3) + (tampered.cipher.ciphertext.endsWith('AAA') ? 'AAB' : 'AAA');
  await assert.rejects(() => AVZK.decryptEncryptedBackup(vb.password, tampered), (e) => e.code === 'BAD_BACKUP_PASSPHRASE');
  await assert.rejects(() => AVZK.decryptEncryptedBackup(vb.password, { ...vb.envelope, format: 'muse-vault-encrypted-backup' }), (e) => e.code === 'INVALID_BACKUP');
  // AAD 域绑定：改 createdAt 不影响解密（不在 AAD），但改 format/version/cipher.alg 必须拒绝
  await assert.rejects(() => AVZK.decryptEncryptedBackup(vb.password, { ...vb.envelope, version: 2 }), (e) => e.code === 'INVALID_BACKUP');
});

test('ECDH P-256：raw 公钥 65 字节未压缩点，seal/unseal 只对持有临时私钥与 qr_token 的 Web 端解出 VaultKey', async () => {
  const web = await AVZK.generateEcdhKeyPair();
  assert.equal(web.publicKeyRaw.length, 65);
  assert.equal(web.publicKeyRaw[0], 0x04);
  assert.deepEqual(AVZK.base64UrlToBytes(web.publicKey), web.publicKeyRaw);
  const vaultKeyRaw = unhex(V.keyBundle.plaintextVaultKeyHex);
  const sealed = await AVZK.sealQrVaultKey(web.publicKey, vaultKeyRaw, 'qr-token-abc');
  const obj = JSON.parse(sealed);
  assert.equal(obj.v, 1);
  assert.equal(AVZK.base64UrlToBytes(obj.epk).length, 65);
  assert.equal(AVZK.base64UrlToBytes(obj.iv).length, 12);
  assert.equal(AVZK.base64UrlToBytes(obj.ciphertext).length, 48);
  const bundle = V.keyBundle.bundle;
  const opened = await AVZK.unsealQrVaultKey(web.privateKey, sealed, 'qr-token-abc', bundle);
  assert.equal(hex(opened), V.keyBundle.plaintextVaultKeyHex);
  assert.equal(await AVZK.verifyKeyCheck(opened, bundle.keyCheck), true);
  assert.equal(await AVZK.verifyKeyCheck(opened, AVZK.randomBytes(32)), false);
  // 错误 qr_token（AAD 不匹配）、错误私钥、篡改 epk 均失败
  await assert.rejects(() => AVZK.unsealQrVaultKey(web.privateKey, sealed, 'qr-token-other', bundle), (e) => e.code === 'INVALID_SEALED_KEY');
  const other = await AVZK.generateEcdhKeyPair();
  await assert.rejects(() => AVZK.unsealQrVaultKey(other.privateKey, sealed, 'qr-token-abc', bundle), (e) => e.code === 'INVALID_SEALED_KEY');
  await assert.rejects(() => AVZK.unsealQrVaultKey(null, sealed, 'qr-token-abc', bundle), (e) => e.code === 'MISSING_PRIVATE_KEY');
  // keyCheck 不匹配（攻击者用自己选择的 32 字节替换 VaultKey，哪怕空库无密文兜底）必须丢弃拒绝
  const wrongKeyCheck = await AVZK.computeKeyCheck(AVZK.randomBytes(32));
  await assert.rejects(() => AVZK.unsealQrVaultKey(web.privateKey, sealed, 'qr-token-abc', wrongKeyCheck), (e) => e.code === 'BAD_KEY_CHECK');
  await assert.rejects(() => AVZK.unsealQrVaultKey(web.privateKey, sealed, 'qr-token-abc', undefined), (e) => e.code === 'INVALID_BUNDLE' || e.code === 'INVALID_BYTES');
  const oldBundle = { ...bundle };
  delete oldBundle.keyCheck;
  await assert.rejects(() => AVZK.unsealQrVaultKey(web.privateKey, sealed, 'qr-token-abc', oldBundle), (e) => e.code === 'INVALID_BUNDLE');
  const bad = JSON.parse(sealed);
  bad.ciphertext = AVZK.bytesToBase64Url(new Uint8Array(10));
  await assert.rejects(() => AVZK.unsealQrVaultKey(web.privateKey, bad, 'qr-token-abc', bundle), (e) => e.code === 'INVALID_SEALED_KEY');
});

test('迁移清单摘要：b64url(SHA-256(UTF8(ids.sort().join("\\n"))))，空集合为 SHA-256 空串', async () => {
  const digest = async (ids) => createHash('sha256').update(Buffer.from(ids.join('\n'), 'utf8')).digest('base64url');
  for (const ids of [[], ['a'], ['b', 'a'], ['id-10', 'id-2', 'id-1']]) {
    assert.equal(await AVZK.computeManifestDigest(ids), await digest(ids.slice().sort()));
  }
  assert.equal(await AVZK.computeManifestDigest([]), '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU');
  assert.notEqual(await AVZK.computeManifestDigest(['a', 'b']), await AVZK.computeManifestDigest(['b', 'a', 'c']));
});

test('L-1 keyBundlesEqual：完整规范化比较（含 keyCheck/verifier/keyWrap）；无效或旧 bundle 抛错而非视为相等', async () => {
  const bundle = V.keyBundle.bundle;
  assert.equal(AVZK.keyBundlesEqual(bundle, JSON.parse(JSON.stringify(bundle))), true);
  assert.equal(AVZK.keyBundlesEqual(bundle, { ...bundle, keyCheck: AVZK.bytesToBase64Url(AVZK.randomBytes(32)) }), false);
  assert.equal(AVZK.keyBundlesEqual(bundle, { ...bundle, verifier: AVZK.bytesToBase64Url(AVZK.randomBytes(32)) }), false);
  assert.equal(AVZK.keyBundlesEqual(bundle, { ...bundle, kdf: { ...bundle.kdf, salt: AVZK.bytesToBase64Url(AVZK.randomBytes(32)) } }), false);
  assert.equal(AVZK.keyBundlesEqual(bundle, { ...bundle, keyWrap: { ...bundle.keyWrap, iv: AVZK.bytesToBase64Url(AVZK.randomBytes(12)) } }), false);
  const oldBundle = { ...bundle };
  delete oldBundle.keyCheck;
  assert.throws(() => AVZK.keyBundlesEqual(bundle, oldBundle), (e) => e.code === 'INVALID_BUNDLE');
  assert.throws(() => AVZK.keyBundlesEqual(oldBundle, bundle), (e) => e.code === 'INVALID_BUNDLE');
  assert.throws(() => AVZK.keyBundlesEqual(bundle, { ...bundle, keyCheck: 'AAAA' }), (e) => e.code === 'INVALID_BUNDLE');
});

test('M-3 planTextImport：同批 Alice 与 alice@example.com 命中同一现有记录只生成一个计划并合批去重，保留原标签/缺失 TOTP', () => {
  const existing = [
    { id: 'source-1', account: 'Alice', email: 'alice@example.com', password: 'old', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA256', totp_digits: 8, totp_period: 60, tags: ['工作'], updated_at: 100, broken: false },
    { id: 'source-2', account: 'Bob', email: 'bob@example.com', password: 'bobold', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作', '个人'], updated_at: 90, broken: false },
    { id: 'source-broken', account: 'Alice', email: 'alice@example.com', password: 'x', tags: ['工作'], updated_at: 999, broken: true },
    { id: 'other-tag', account: 'Alice', email: 'alice@example.com', password: 'y', totp_secret: '', tags: ['个人'], updated_at: 500, broken: false },
  ];
  const parsed = AVZK.parseTextImport([
    'Alice----Pass1----',
    'alice@example.com----Pass2----GEZDGNBVGY3TQOJQ',
    'ALICE----Pass3',
    'bob----BobNew',
    'new-user----FreshPass----JBSWY3DPEHPK3PXP',
  ].join('\n'), '工作');
  assert.equal(parsed.ok, true);
  // parse 先按同一 key 把 Alice 与 ALICE 合为一行（dedupedInBatch=1）；alice@example.com 是不同 key，留给 plan 识别同源。
  assert.equal(parsed.items.length, 4);
  assert.equal(parsed.dedupedInBatch, 1);
  const plan = AVZK.planTextImport(parsed, existing, '工作');
  assert.equal(plan.targetTag, '工作');
  assert.equal(plan.aliasDeduped, 1, 'alice@example.com 行经别名命中已被 alice key 命中的同一个 source-1，应合批去重');
  assert.equal(plan.dedupedInBatch, 2);
  assert.equal(plan.matched.length, 2, 'source-1 与 source-2 各只生成一个计划');
  assert.equal(plan.fresh.length, 1);
  const alicePlan = plan.matched.find((m) => m.id === 'source-1');
  assert.ok(alicePlan);
  assert.equal(alicePlan.duplicateLines, 1);
  assert.equal(alicePlan.incoming.account, 'ALICE', '显式账号行（ALICE）后行覆盖账号名；邮箱式行不会冲掉独立账号名');
  assert.equal(alicePlan.incoming.email, 'alice@example.com');
  assert.equal(alicePlan.incoming.password, 'Pass3', '后行密码覆盖前行');
  assert.equal(alicePlan.incoming.totp_secret, 'GEZDGNBVGY3TQOJQ', '后行显式 TOTP 应覆盖');
  // 现有记录 outer merge：显式新种子生效；若无新种子/邮箱则保留现有值
  const mergedAlice = AVZK.mergeImportedAccount(existing[0], alicePlan.incoming);
  assert.equal(mergedAlice.password, 'Pass3');
  assert.equal(mergedAlice.totp_secret, 'GEZDGNBVGY3TQOJQ');
  assert.equal(mergedAlice.email, 'alice@example.com');
  assert.equal(mergedAlice.account, 'ALICE');
  const bobPlan = plan.matched.find((m) => m.id === 'source-2');
  assert.equal(bobPlan.incoming.password, 'BobNew');
  assert.equal(bobPlan.incoming.email, '');
  assert.equal(bobPlan.incoming.totp_secret, '');
  const mergedBob = AVZK.mergeImportedAccount(existing[1], bobPlan.incoming);
  assert.equal(mergedBob.email, 'bob@example.com', '未写邮箱应保留原邮箱');
  // bob 原无 TOTP；若原记录有 TOTP，未写种子的导入应保留原种子及其参数
  const bobWithTotp = { ...existing[1], totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30 };
  const mergedBobTotp = AVZK.mergeImportedAccount(bobWithTotp, bobPlan.incoming);
  assert.equal(mergedBobTotp.totp_secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(mergedBobTotp.totp_algorithm, 'SHA1');
  // 无新种子（整批都没有）时也保留
  const parsedNoNewTotp = AVZK.parseTextImport('Alice----OnlyPass\nnew-user----Fresh', '工作');
  const planNoNew = AVZK.planTextImport(parsedNoNewTotp, existing, '工作');
  const mergedKeepTotp = AVZK.mergeImportedAccount(existing[0], planNoNew.matched[0].incoming);
  assert.equal(mergedKeepTotp.totp_secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(mergedKeepTotp.totp_algorithm, 'SHA256');
  assert.equal(mergedKeepTotp.totp_digits, 8);
  assert.equal(mergedKeepTotp.totp_period, 60);
  assert.equal(mergedKeepTotp.email, 'alice@example.com');
  // broken 记录不参与别名映射；其他标签组的同名记录不参与本组计划
  assert.ok(!plan.matched.some((m) => m.id === 'source-broken' || m.id === 'other-tag'));
  assert.equal(plan.fresh[0].data.password, 'FreshPass');
  // 空匹配：全部是 fresh，无去重
  const planFresh = AVZK.planTextImport(AVZK.parseTextImport('new-a----p1\nnew-a----p2', '工作'), [], '工作');
  assert.equal(planFresh.matched.length, 0);
  assert.equal(planFresh.fresh.length, 1);
  assert.equal(planFresh.fresh[0].data.password, 'p2');
  assert.equal(planFresh.aliasDeduped, 0);
  assert.equal(planFresh.dedupedInBatch, 1);
  assert.throws(() => AVZK.planTextImport({ error: 'x' }, existing, '工作'), (e) => e.code === 'INVALID_IMPORT');
});

test('纯逻辑：文本导入合并规则（保邮箱/保留旧种子、后行覆盖、4 列、错误行）', () => {
  const parsed = AVZK.parseTextImport([
    'alice----NewPass1----',
    'bob@example.com----BobPass2',
    'carol----CarolPass3----JBSWY3DPEHPK3PXP',
    'carol----CarolNewPass4',
    'bad line without delimiters',
    'dave----too----many----cols----here',
    'eve----short',
  ].join('\n'), '工作');
  assert.equal(parsed.ok, true);
  assert.equal(parsed.total, 7);
  assert.equal(parsed.dedupedInBatch, 1);
  assert.equal(parsed.items.length, 4);
  assert.equal(parsed.errors.length, 2);
  const byKey = new Map(parsed.items.map((x) => [x.key, x.data]));
  assert.equal(byKey.get('alice').account, 'alice');
  assert.equal(byKey.get('alice').password, 'NewPass1');
  assert.deepEqual(byKey.get('alice').tags, ['工作']);
  const bob = byKey.get('bob@example.com');
  assert.equal(bob.account, 'bob@example.com');
  assert.equal(bob.email, 'bob@example.com');
  const carol = byKey.get('carol');
  assert.equal(carol.password, 'CarolNewPass4');
  assert.equal(carol.totp_secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(byKey.get('eve').password, 'short');

  // 分组保留旧值
  const merged = AVZK.mergeImportedAccount(
    { account: 'alice', email: 'alice@example.com', password: 'old', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA256', totp_digits: 8, totp_period: 60, tags: ['工作'] },
    { account: 'alice@example.com', email: 'alice@example.com', password: 'new', totp_secret: '', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'] }
  );
  assert.equal(merged.account, 'alice');
  assert.equal(merged.email, 'alice@example.com');
  assert.equal(merged.password, 'new');
  assert.equal(merged.totp_secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(merged.totp_algorithm, 'SHA256');
  assert.equal(merged.totp_period, 60);

  assert.match(AVZK.parseTextImport('x', '__ALL__').error, /具体标签分组/);
  assert.match(AVZK.parseTextImport('user----pass', '__overview__').error, /保留标签/);
  assert.match(AVZK.parseTextImport('   ', '工作').error, /请输入/);
  assert.match(AVZK.parseTextImport('a----b----c----d', '工作').errors[0], /第 1 行校验失败：邮箱格式不正确/);
});

test('纯逻辑：文本导出按分组/更新时间去重、拒绝保留名、跳过 ---- 或换行符（含四列往返）', () => {
  const accounts = [
    { id: '1', account: 'alice', email: 'alice@example.com', password: 'new', totp_secret: '', tags: ['工作'], updated_at: 30 },
    { id: '2', account: 'alice', email: 'alice@example.com', password: 'old', totp_secret: 'JBSWY3DPEHPK3PXP', tags: ['工作'], updated_at: 20 },
    { id: '3', account: 'bob', email: '', password: 'bobpw', totp_secret: 'JBSWY3DPEHPK3PXP', tags: ['工作'], updated_at: 10 },
    { id: '4', account: 'carol', email: 'carol@example.com', password: 'c----pw', totp_secret: '', tags: ['工作'], updated_at: 15 },
    { id: '5', account: 'dave', email: 'dave@example.com', password: 'dpw', totp_secret: '', tags: ['个人'], updated_at: 25 },
    { id: '6', account: '', email: '', password: '', tags: [], broken: true },
  ];
  const res = AVZK.buildTextExport(accounts, '工作');
  assert.equal(res.ok, true);
  assert.equal(res.text, 'alice----new\nbob----bobpw----JBSWY3DPEHPK3PXP');
  assert.equal(res.count, 2);
  assert.equal(res.dedupedCount, 1);
  assert.equal(res.unsafeCount, 1);
  assert.equal(res.brokenCount, 1);
  assert.match(res.warning, /1 条记录/);
  assert.match(AVZK.buildTextExport(accounts, '__ALL__').error, /具体标签分组/);
  assert.match(AVZK.buildTextExport(accounts, '全部账号').error, /具体标签分组/);
  assert.match(AVZK.buildTextExport(accounts, '__overview__').error, /具体标签分组/);
  assert.deepEqual(AVZK.buildTextExport([], '工作'), { ok: true, tag: '工作', count: 0, dedupedCount: 0, brokenCount: 0, unsafeCount: 0, warning: '', text: '' });
});

test('纯逻辑：账号输入校验（文本不安全字符、保留标签、编辑留空保留原密码/种子、otpauth 空 secret 明确报错）', () => {
  assert.equal(AVZK.parseTotpInput('otpauth://totp/Issuer:user?secret=').error, 'otpauth:// 链接中缺少 secret 参数');
  assert.equal(AVZK.parseTotpInput('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP').error, '仅支持 otpauth://totp/ 类型的动态令牌');
  assert.equal(AVZK.parseTotpInput('otpauth://totp/x?secret=%20').error, 'otpauth:// 链接中缺少 secret 参数');
  const parsedUri = AVZK.parseTotpInput('otpauth://totp/Example:alice@example.com?secret=jbswy3dpehpk3pxp&algorithm=SHA256&digits=8&period=60');
  assert.deepEqual(parsedUri, { secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA256', digits: 8, period: 60 });
  assert.match(AVZK.parseTotpInput('JBSWY3DPEHPK3PXP', { period: 5 }).error, /15 至 300/);

  assert.match(AVZK.normalizeAccountInput({ account: 'a----b', password: 'p' }).error, /账号不能包含 ----/);
  assert.match(AVZK.normalizeAccountInput({ account: 'a', password: 'p----q' }).error, /密码不能包含 ----/);
  assert.match(AVZK.normalizeAccountInput({ account: 'a', password: 'p', tags: ['__all__'] }).error, /系统保留标签/);
  assert.match(AVZK.normalizeAccountInput({ account: 'a', email: 'bad', password: 'p' }).error, /邮箱格式不正确/);
  assert.match(AVZK.normalizeAccountInput({ account: '', email: '', password: 'p' }).error, /至少填写一项/);
  assert.match(AVZK.normalizeAccountInput({ account: 'a', password: '' }).error, /请输入账号密码/);
  assert.match(AVZK.normalizeAccountInput({ account: 'a', password: 'p', totp_secret: 'short' }).error, /2FA 种子格式不正确/);
  // 备份恢复允许文本不安全字符
  const unsafe = AVZK.normalizeAccountInput({ account: 'a----b', email: 'x@y.z', password: 'p\nq', totp_secret: '', tags: ['__all__', '工作'] }, null, { allowTextUnsafe: true });
  assert.equal(unsafe.error, undefined);
  assert.equal(unsafe.data.account, 'a----b');
  assert.equal(unsafe.data.password, 'p\nq');
  assert.deepEqual(unsafe.data.tags, ['工作']);

  const existing = { account: 'alice', email: 'alice@example.com', password: 'OldPwd', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA256', totp_digits: 8, totp_period: 60, tags: ['工作'] };
  const kept = AVZK.normalizeAccountInput({ account: 'alice', email: 'alice@example.com', password: '', totp_secret: '', totp_algorithm: 'SHA256', totp_digits: 8, totp_period: 60, tags: ['工作', '个人'] }, existing);
  assert.equal(kept.error, undefined);
  assert.equal(kept.data.password, 'OldPwd');
  assert.equal(kept.data.totp_secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(kept.data.totp_algorithm, 'SHA256');
  assert.equal(kept.data.totp_period, 60);
  assert.deepEqual(kept.data.tags, ['工作', '个人']);
  const cleared = AVZK.normalizeAccountInput({ account: 'alice', email: 'alice@example.com', password: '', totp_secret: '', clear_totp: true, tags: [] }, existing);
  assert.equal(cleared.data.totp_secret, '');
  assert.equal(cleared.data.totp_algorithm, 'SHA1');
  assert.equal(cleared.data.password, 'OldPwd');
  const changed = AVZK.normalizeAccountInput({ account: 'alice', email: 'alice@example.com', password: '', totp_secret: 'GEZDGNBVGY3TQOJQ', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: [] }, existing);
  assert.equal(changed.data.totp_secret, 'GEZDGNBVGY3TQOJQ');
  assert.equal(changed.data.totp_algorithm, 'SHA1');
});

test('纯逻辑：加密备份 payload 严格校验（类型、TOTP、时间戳、源 id 仅参考）', () => {
  const base = {
    format: 'accountvault-v3-backup-payload', version: 1, exportedAt: 1000, tags: ['工作'],
    records: [{ id: '11111111-1111-4111-8111-111111111111', account: 'alice', email: 'alice@example.com', password: 'p----q', totp_secret: 'JBSWY3DPEHPK3PXP', totp_algorithm: 'SHA1', totp_digits: 6, totp_period: 30, tags: ['工作'], created_at: 10, updated_at: 20 }],
  };
  const ok = AVZK.normalizeBackupPayload(base, 999);
  assert.equal(ok.records.length, 1);
  assert.equal(ok.records[0].sourceId, '11111111-1111-4111-8111-111111111111');
  assert.equal(ok.records[0].data.password, 'p----q');
  assert.equal(ok.records[0].data.created_at, 10);
  assert.equal(ok.records[0].data.updated_at, 20);
  const bads = [
    [{ ...base.records[0], password: 123 }, /password 字段必须为字符串/],
    [{ ...base.records[0], tags: '工作' }, /tags 字段必须为字符串数组/],
    [{ ...base.records[0], tags: [1] }, /含非字符串项/],
    [{ ...base.records[0], totp_digits: '6' }, /totp_digits 字段必须为数字/],
    [{ ...base.records[0], account: 'a', email: '', password: '' }, /请输入账号密码/],
    [{ ...base.records[0], totp_secret: 'bad' }, /2FA 种子格式不正确/],
  ];
  for (const [rec, re] of bads) {
    assert.throws(() => AVZK.normalizeBackupPayload({ ...base, records: [rec] }, 999), (e) => e.code === 'INVALID_BACKUP' && re.test(e.message));
  }
  assert.throws(() => AVZK.normalizeBackupPayload({ ...base, tags: [1] }, 999), (e) => e.code === 'INVALID_BACKUP');
  const noId = AVZK.normalizeBackupPayload({ ...base, records: [{ ...base.records[0], id: 'bad id!' }] }, 999);
  assert.equal(noId.records[0].sourceId, null);
  // M-5 残留（备份恢复容量）：顶层 tags / 单条记录 tags 归一化截断不得抹掉告警证据。
  assert.deepEqual(ok.tagsAll, ['工作']);
  assert.deepEqual(ok.droppedTags, []);
  assert.deepEqual(ok.recordDroppedTags, []);
  const manyTop = Array.from({ length: 22 }, (_, i) => 'TopTag' + String(i).padStart(2, '0'));
  const manyRec = Array.from({ length: 22 }, (_, i) => 'RecTag' + String(i).padStart(2, '0'));
  const overflow = { ...base, tags: manyTop, records: [{ ...base.records[0], tags: manyRec }] };
  const ov = AVZK.normalizeBackupPayload(overflow, 999);
  assert.equal(ov.tags.length, 20, '兼容旧字段：tags 仍最多 20 个');
  assert.deepEqual(ov.tags, manyTop.slice(0, 20));
  assert.equal(ov.tagsAll.length, 22, 'tagsAll 必须保留归一化前完整 22 个标签作为容量审计输入');
  assert.deepEqual(ov.tagsAll, manyTop);
  assert.deepEqual(ov.droppedTags, manyTop.slice(20), '被顶层容量截掉的标签必须作为 droppedTags 证据返回');
  assert.equal(ov.records[0].data.tags.length, 20, '单条记录仍最多存 20 个标签');
  assert.deepEqual(ov.recordDroppedTags, manyRec.slice(20), '单条记录被截掉的标签同样保留告警证据');
  // 去重/清洗（trim、保留名）后仍保留顺序与证据：重复项不算容量溢出，保留名被清洗。
  const messy = AVZK.normalizeBackupPayload({ ...base, tags: [' 工作 ', '工作', '未分组', ...manyTop.slice(0, 21)] }, 999);
  assert.equal(messy.tagsAll[0], '工作');
  assert.ok(!messy.tagsAll.includes('未分组'));
  assert.equal(messy.tagsAll.length, 22);
  assert.deepEqual(messy.droppedTags, [manyTop[19], manyTop[20]]);
});

/* ---------- 明文缓冲清理（真实 WebCrypto 解密返回的字节缓冲） ---------- */

/**
 * 临时包一层 crypto.subtle.decrypt：保留实际解密返回的底层缓冲引用，并在返回瞬间拷贝一份原始字节。
 * 这样既能看到真实明文，又能在被测函数返回/抛错后检查同一块底层缓冲是否已经清零。
 */
async function withDecryptCapture(fn) {
  const subtle = globalThis.crypto.subtle;
  const original = subtle.decrypt;
  const calls = [];
  subtle.decrypt = async function captureDecrypt(...args) {
    const result = await original.apply(subtle, args);
    calls.push({ buffer: result, before: new Uint8Array(result).slice() });
    return result;
  };
  let value;
  let error = null;
  try {
    value = await fn();
  } catch (err) {
    error = err;
  } finally {
    subtle.decrypt = original;
  }
  return { value, error, calls };
}

const isZeroed = (buffer) => new Uint8Array(buffer).every((b) => b === 0);

test('内存卫生：decryptRecord 在解码成功/失败后都清零明文字节缓冲，返回字符串与密文不受影响', async () => {
  const key = await AVZK.importVaultKey(unhex(V.keyBundle.plaintextVaultKeyHex));
  const envelope = V.record.ciphertext;
  const okRes = await withDecryptCapture(() => AVZK.decryptRecord(key, V.record.id, envelope));
  assert.equal(okRes.error, null);
  assert.equal(okRes.value, V.record.plaintextJson);
  assert.equal(okRes.calls.length, 1);
  assert.equal(hex(okRes.calls[0].before), hex(AVZK.utf8Encode(V.record.plaintextJson)), '捕获到的应是实际解出的记录明文字节');
  assert.ok(isZeroed(okRes.calls[0].buffer), '成功返回后底层记录明文字节缓冲必须已清零');
  assert.equal(envelope, V.record.ciphertext, '不得改动调用方传入的密文');
  assert.equal(await AVZK.decryptRecord(key, V.record.id, envelope), V.record.plaintextJson, '同一密文必须仍可再次解密');

  const badBytes = Uint8Array.from([0xff, 0xfe, 0x80, 0x41]);
  const badEnvelope = await AVZK.encryptRecord(key, V.record.id, badBytes, { iv: AVZK.randomBytes(12) });
  const badRes = await withDecryptCapture(() => AVZK.decryptRecord(key, V.record.id, badEnvelope));
  assert.equal(badRes.error && badRes.error.code, 'INVALID_RECORD');
  assert.equal(badRes.calls.length, 1);
  assert.equal(hex(badRes.calls[0].before), 'fffe8041');
  assert.ok(isZeroed(badRes.calls[0].buffer), 'UTF-8 解码失败抛出后底层记录明文字节缓冲也必须清零');
});

test('内存卫生：decryptTagsRaw 在解码成功/失败后都清零明文字节缓冲，标签结果与密文不受影响', async () => {
  const key = await AVZK.importVaultKey(unhex(V.keyBundle.plaintextVaultKeyHex));
  const okRes = await withDecryptCapture(() => AVZK.decryptTagsRaw(key, V.tags.ciphertext));
  assert.equal(okRes.error, null);
  assert.equal(okRes.value, V.tags.plaintextJson);
  assert.equal(okRes.calls.length, 1);
  assert.equal(hex(okRes.calls[0].before), hex(AVZK.utf8Encode(V.tags.plaintextJson)), '捕获到的应是实际解出的标签明文字节');
  assert.ok(isZeroed(okRes.calls[0].buffer), '成功返回后底层标签明文字节缓冲必须已清零');
  assert.deepEqual(await AVZK.decryptTags(key, V.tags.ciphertext), ['工作', '个人'], '同一密文后续解密不受 wipe 影响');

  const badBytes = Uint8Array.from([0xc3, 0x28, 0xff]);
  const badEnvelope = await AVZK.encryptTagsRaw(key, badBytes, { iv: AVZK.randomBytes(12) });
  const badRes = await withDecryptCapture(() => AVZK.decryptTagsRaw(key, badEnvelope));
  assert.equal(badRes.error && badRes.error.code, 'INVALID_TAGS');
  assert.equal(badRes.calls.length, 1);
  assert.equal(hex(badRes.calls[0].before), 'c328ff');
  assert.ok(isZeroed(badRes.calls[0].buffer), 'UTF-8 解码失败抛出后底层标签明文字节缓冲也必须清零');
});

test('内存卫生：decryptEncryptedBackup 在成功、JSON 解析失败、结构校验失败后都清零明文字节缓冲', async () => {
  const vb = V.backup;
  const okRes = await withDecryptCapture(() => AVZK.decryptEncryptedBackup(vb.password, vb.envelope));
  assert.equal(okRes.error, null);
  assert.equal(JSON.stringify(okRes.value), vb.plaintextJson);
  assert.equal(okRes.calls.length, 1);
  assert.equal(hex(okRes.calls[0].before), hex(AVZK.utf8Encode(vb.plaintextJson)), '捕获到的应是实际解出的备份明文字节');
  assert.ok(isZeroed(okRes.calls[0].buffer), '成功返回后底层备份明文字节缓冲必须已清零');
  assert.equal(JSON.stringify(await AVZK.decryptEncryptedBackup(vb.password, vb.envelope)), vb.plaintextJson, '同一备份信封必须仍可再次解密');

  // 用向量里的备份密钥构造“AES-GCM 认证通过但内容非法”的信封：分别覆盖 JSON.parse 抛错与结构校验抛错。
  const backupKey = await globalThis.crypto.subtle.importKey('raw', unhex(vb.backupKeyHex), { name: 'AES-GCM' }, false, ['encrypt']);
  const makeBadEnvelope = async (text) => {
    const iv = AVZK.randomBytes(12);
    const ct = await AVZK.encryptAesGcm(backupKey, iv, AVZK.utf8Encode(vb.aad), AVZK.utf8Encode(text));
    const env = JSON.parse(JSON.stringify(vb.envelope));
    env.cipher.iv = AVZK.bytesToBase64Url(iv);
    env.cipher.ciphertext = AVZK.bytesToBase64Url(ct);
    return env;
  };

  const badJson = '{"format":"accountvault-v3-backup-payload",';
  const badJsonEnvelope = await makeBadEnvelope(badJson);
  const badJsonRes = await withDecryptCapture(() => AVZK.decryptEncryptedBackup(vb.password, badJsonEnvelope));
  assert.equal(badJsonRes.error && badJsonRes.error.code, 'INVALID_BACKUP');
  assert.match(badJsonRes.error.message, /不是有效的 JSON/);
  assert.equal(badJsonRes.calls.length, 1);
  assert.equal(hex(badJsonRes.calls[0].before), hex(AVZK.utf8Encode(badJson)));
  assert.ok(isZeroed(badJsonRes.calls[0].buffer), 'JSON 解析失败抛出后底层备份明文字节缓冲必须清零');

  const badShape = JSON.stringify({ format: 'accountvault-v3-backup-payload', version: 1, exportedAt: 1, records: {}, tags: [] });
  const badShapeEnvelope = await makeBadEnvelope(badShape);
  const badShapeRes = await withDecryptCapture(() => AVZK.decryptEncryptedBackup(vb.password, badShapeEnvelope));
  assert.equal(badShapeRes.error && badShapeRes.error.code, 'INVALID_BACKUP');
  assert.match(badShapeRes.error.message, /结构无效/);
  assert.equal(badShapeRes.calls.length, 1);
  assert.equal(hex(badShapeRes.calls[0].before), hex(AVZK.utf8Encode(badShape)));
  assert.ok(isZeroed(badShapeRes.calls[0].buffer), '结构校验失败抛出后底层备份明文字节缓冲必须清零');
});

test('Web 扫码登录提示：位于 #loginQrPane 的可见段落内，文案逐字一致且无内联事件', () => {
  const html = readFileSync(path.join(ROOT, '.dev', 'src', 'page.html'), 'utf8');
  const paneStart = html.indexOf('<div id="loginQrPane"');
  assert.ok(paneStart >= 0, '应存在 #loginQrPane');
  const paneEnd = html.indexOf('</form>', paneStart);
  assert.ok(paneEnd > paneStart, '应能定位扫码登录面板边界');
  const pane = html.slice(paneStart, paneEnd);
  const copy = '扫码确认前请勿切换或最小化当前页面';
  const occurrences = html.split(copy).length - 1;
  assert.equal(occurrences, 1, '提示文案应只出现一次');
  const hint = pane.match(/<p\b([^>]*)>([^<]*)<\/p>/g).find((p) => p.includes(copy));
  assert.ok(hint, '提示必须位于 #loginQrPane 内');
  const attrs = hint.slice(2, hint.indexOf('>'));
  assert.ok(/\bclass="[^"]*\bhint\b[^"]*"/.test(attrs), '提示复用现有 .hint 样式');
  assert.ok(!/\bhidden\b/.test(attrs) && !/\bstyle\s*=/.test(attrs), '提示本身不得隐藏或带内联样式');
  assert.ok(!/\bon[a-z]+\s*=/i.test(hint), '提示不得包含内联事件');
  assert.equal(hint.slice(hint.indexOf('>') + 1, hint.lastIndexOf('</p>')), copy, '提示文案必须与要求逐字一致');
});
