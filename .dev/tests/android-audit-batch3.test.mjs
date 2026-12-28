// 第 3 批 Android 免编译回归与静态复现测试（AUD-02 / AUD-03 / AUD-05）。
// 真实 Kotlin 编译与 JUnit 执行交由 GitHub Actions build-android.yml 完成。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve('.');
const networkKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/core/Network.kt'), 'utf8');
const engineKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/core/zk/ZkVaultEngine.kt'), 'utf8');
const clipKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/core/ClipboardHelper.kt'), 'utf8');

test('AUD-02: 盲写防重放改用 retryOnConnectionFailure(false) 路由而非 isOneShot()，且 TokenAuthenticator 不提前 close response', () => {
  // 1) 不得再通过 isOneShot() 包装盲写请求体（OkHttp 4.12 遇到 followUpBody.isOneShot() 会直接中止 401 刷新重试）
  assert.doesNotMatch(
    networkKt,
    /override fun isOneShot\(\)\s*:\s*Boolean\s*=\s*true/,
    '盲写请求不得使用 isOneShot()=true 包装，否则 401 刷新后 OkHttp 会中止重试并触发误吊销'
  );
  // 2) 必须使用独立 retryOnConnectionFailure(false) 客户端/路由保护盲写请求
  assert.match(
    networkKt,
    /retryOnConnectionFailure\(false\)/,
    '盲写请求必须路由至 retryOnConnectionFailure(false) 客户端以防止连接异常透明重放'
  );
  assert.match(
    networkKt,
    /isBlindWriteRequest\(/,
    'NetworkHub 必须存在盲写请求识别与路由逻辑'
  );
  assert.match(
    networkKt,
    /callFactory\(/,
    'VaultApi 的 Retrofit 构建必须通过 callFactory 分流普通请求与盲写请求'
  );

  // 3) TokenAuthenticator.authenticate 内部不得在返回 null 或重试前提前调用 response.close()
  const authClassMatch = networkKt.match(/class TokenAuthenticator[\s\S]*?private fun responseCount/);
  assert.ok(authClassMatch, 'Network.kt 必须包含 TokenAuthenticator.authenticate');
  assert.doesNotMatch(
    authClassMatch[0],
    /response\.close\(\)/,
    'TokenAuthenticator.authenticate 不得提前调用 response.close()，否则返回 null 时外层 Retrofit 无法读取错误体'
  );
});

test('AUD-03: ZkVaultEngine 所有状态访问受 stateLock 保护，且加密使用独立拷贝的 keySnapshot 并在 finally 清零', () => {
  assert.match(engineKt, /private val stateLock\s*=\s*Any\(\)/, 'ZkVaultEngine 必须有 stateLock 互斥锁');
  assert.match(engineKt, /private var keyEpoch\s*:\s*Long\s*=\s*0L/, 'ZkVaultEngine 必须维护 keyEpoch 防止锁后旧响应回写或继续上传');
  assert.match(engineKt, /private fun snapshotKey\(\)/, 'ZkVaultEngine 必须通过 snapshotKey() 返回拷贝后的 VaultKey');
  assert.match(engineKt, /withKeySnapshot/, 'ZkVaultEngine 业务读写必须通过 withKeySnapshot 获取并在 finally 清零临时密钥副本');
  // 不得再把原始 vaultKey 引用直接返回给无锁调用方
  assert.doesNotMatch(
    engineKt,
    /private fun requireKey\(\)\s*:\s*ByteArray\s*=\s*\r?\n?\s*vaultKey\?\.takeIf/,
    '不得再直接返回原始可变 vaultKey 字段引用'
  );
  // copyVaultKeyForWrap 必须在 stateLock 内原子完成校验与拷贝
  const wrapFn = engineKt.match(/fun copyVaultKeyForWrap\(\): ByteArray\?[\s\S]*?\n    \}/);
  assert.ok(wrapFn, '缺少 copyVaultKeyForWrap');
  assert.match(wrapFn[0], /synchronized\(stateLock\)/, 'copyVaultKeyForWrap 必须在 stateLock 内原子校验与拷贝');
});

test('AUD-05: ClipboardHelper.clearIfOwned 必须在 resetOwnershipLocked 清零摘要前拷贝摘要并在 finally 清零副本', () => {
  const fnMatch = clipKt.match(/fun clearIfOwned\(\)[\s\S]*?\n    \}/);
  assert.ok(fnMatch, 'ClipboardHelper 必须包含 clearIfOwned()');
  const body = fnMatch[0];
  // 复现旧缺陷：直接赋值 val expected = lastCopiedDigest 后立刻调用 resetOwnershipLocked()（会 fill(0)）
  assert.doesNotMatch(
    body,
    /val expected\s*=\s*lastCopiedDigest\s*\r?\n\s*resetOwnershipLocked\(\)/,
    'clearIfOwned 不得在未拷贝的情况下把 lastCopiedDigest 交给 resetOwnershipLocked() 清零'
  );
  assert.match(
    body,
    /lastCopiedDigest\?\.copyOf\(\)/,
    'clearIfOwned 必须先 copyOf() 再清零原持有数组'
  );
  assert.match(
    body,
    /expected\.fill\(0\)/,
    'clearIfOwned 必须在 finally 中清零临时摘要副本'
  );
});
