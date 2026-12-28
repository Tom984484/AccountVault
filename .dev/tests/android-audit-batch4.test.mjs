// 第 4 批 Android 免编译回归与静态复现测试（AUD-01 / AUD-06 / AUD-07）。
// 真实 Kotlin 编译与 JUnit 执行交由 GitHub Actions build-android.yml 完成。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve('.');
const rootKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/ui/MuseVaultRoot.kt'), 'utf8');
const screenKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/ui/screens/VaultScreen.kt'), 'utf8');
const mainKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/MainActivity.kt'), 'utf8');
const vmKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/ui/VaultViewModel.kt'), 'utf8');
const repoKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/core/VaultRepository.kt'), 'utf8');
const committerKt = readFileSync(path.join(ROOT, 'android/src/main/java/com/muse/vault/core/offline/OfflineSnapshotCommitter.kt'), 'utf8');

test('AUD-01: 应用锁期间严禁任何 Dialog/ModalBottomSheet/ZkGateDialog 覆盖锁屏遮罩，且 ViewModel 敏感入口校验 appLocked', () => {
  // 1) MuseVaultRoot 必须将 appLocked 传入 VaultScreen
  assert.match(
    rootKt,
    /VaultScreen\(\s*viewModel\s*=\s*viewModel,\s*appLocked\s*=/,
    'MuseVaultRoot 必须把应用锁状态 appLocked 传入 VaultScreen'
  );
  // 2) VaultScreen 接收 appLocked 并在 appLocked=true 时不组合 ZkGateDialog 及各类弹层窗口
  assert.match(
    screenKt,
    /fun VaultScreen\(\s*viewModel:\s*VaultViewModel,\s*appLocked:\s*Boolean\s*=\s*false\s*\)/,
    'VaultScreen 必须接收 appLocked 参数'
  );
  assert.match(
    screenKt,
    /if\s*\(\s*!appLocked\s*\)\s*\{[\s\S]*?ZkGateDialog\(viewModel = viewModel\)/,
    'ZkGateDialog 及弹层窗口必须在 !appLocked 分支内组合，防止独立 Dialog 窗口盖住 AppLockOverlay'
  );
  // 3) ViewModel 层防御：writeBlocked、revealSecret、copyPassword、安全设置与 revokeDevice 均校验 appLocked
  const writeBlockedMatch = vmKt.match(/private fun writeBlocked\(\): ApiException\?[\s\S]*?\n    \}/);
  assert.ok(writeBlockedMatch, '缺少 writeBlocked()');
  assert.match(writeBlockedMatch[0], /appLocked/, 'writeBlocked() 必须拦截 appLocked 状态');

  const revealMatch = vmKt.match(/fun revealSecret\([\s\S]*?\n    \}/);
  assert.ok(revealMatch, '缺少 revealSecret()');
  assert.match(revealMatch[0], /appLocked/, 'revealSecret() 必须拦截 appLocked 状态');

  const copyMatch = vmKt.match(/fun copyPassword\([\s\S]*?\n    \}/);
  assert.ok(copyMatch, '缺少 copyPassword()');
  assert.match(copyMatch[0], /appLocked/, 'copyPassword() 必须拦截 appLocked 状态');

  const bioMatch = vmKt.match(/fun setBiometricLock\([\s\S]*?(?:\n    \}|\n    fun )/);
  assert.ok(bioMatch, '缺少 setBiometricLock()');
  assert.match(bioMatch[0], /appLocked/, 'setBiometricLock() 必须拦截 appLocked 状态');

  const revokeMatch = vmKt.match(/suspend fun revokeDevice\([\s\S]*?\n    \}/);
  assert.ok(revokeMatch, '缺少 revokeDevice()');
  assert.match(revokeMatch[0], /appLocked/, 'revokeDevice() 必须拦截 appLocked 状态');
});

test('AUD-06: enableOfflineModeSnapshot 在同一 commit 锁内原子落盘 offlineMode=true，且 ViewModel 后台完成时同步离线状态并复位 offlineBusy', () => {
  // 1) OfflineSnapshotCommitter 支持元数据失败时在锁内回滚快照
  assert.match(
    committerKt,
    /rollbackOnMetadataFailure:\s*Boolean\s*=\s*false/,
    'OfflineSnapshotCommitter.commit 必须支持 rollbackOnMetadataFailure 原子回滚'
  );
  // 2) VaultRepository.enableOfflineModeSnapshot 必须在 persistSnapshot 的 writeMetadata（即 commit 锁内）写入 setOfflineMode(true)
  const enableMatch = repoKt.match(/suspend fun enableOfflineModeSnapshot\(\): Long[\s\S]*?\n    \}/);
  assert.ok(enableMatch, '缺少 enableOfflineModeSnapshot()');
  assert.match(
    enableMatch[0],
    /rollbackOnMetadataFailure\s*=\s*true|persistSnapshot\([\s\S]*?persistOfflineMode\s*=\s*true/,
    'enableOfflineModeSnapshot 必须在 commit 锁内持久化 offlineMode 并启用失败回滚'
  );
  assert.doesNotMatch(
    enableMatch[0],
    /val savedAt = persistSnapshot\([^\n]*\)\r?\n\s*val modePersisted = try \{\r?\n\s*store\.setOfflineMode\(true\)/,
    '不得在 persistSnapshot 释放 committer 锁后再锁外写入 store.setOfflineMode(true)'
  );

  // 3) VaultViewModel.setOfflineModeEnabled 不得在磁盘已提交后仅复位 offlineBusy 就早退丢弃状态，也不得卡死 offlineBusy=true
  const switchMatch = vmKt.match(/fun setOfflineModeEnabled\(enabled: Boolean\)[\s\S]*?\n    \}\r?\n\r?\n    \/\*\*/);
  assert.ok(switchMatch, '缺少 setOfflineModeEnabled()');
  assert.doesNotMatch(
    switchMatch[0],
    /if \(!unlockGate\.isCurrent\(generation\) \|\| !_state\.value\.zkUnlocked\) return@launch/,
    '切回在线模式不得在不复位 offlineBusy 的情况下提前 return@launch'
  );
  assert.doesNotMatch(
    switchMatch[0],
    /enableOfflineModeSnapshot\(\) \}\r?\n\s*if \(!unlockGate\.isValid[\s\S]*?_state\.update \{ it\.copy\(offlineBusy = false\) \}\r?\n\s*return@launch/,
    '开启离线已落盘后即使切后台也必须同步 _state.offlineMode=true，不得早退造成内存与磁盘撕裂'
  );
});

test('AUD-07: 离线模式下禁止调用联网 reauthenticateAdmin，且应用锁回退提供离线用户密钥解锁入口', () => {
  // 1) VaultViewModel.reauthenticateAdmin 必须在离线模式下立即拒绝（零网络）
  const reauthMatch = vmKt.match(/fun reauthenticateAdmin\([\s\S]*?\n    \}/);
  assert.ok(reauthMatch, '缺少 reauthenticateAdmin()');
  assert.match(
    reauthMatch[0],
    /_state\.value\.offlineMode/,
    'reauthenticateAdmin 必须在离线模式下立即拒绝，严禁发起联网请求'
  );

  // 2) MainActivity.AppUnlockPasswordDialog 必须接收离线回退用户密钥解锁回调，且离线时不再强迫在线验证 ADMIN_PASSWORD
  assert.match(
    mainKt,
    /canFallbackToUserKey\s*=/,
    'MainActivity 必须向 AppUnlockPasswordDialog 传入 canFallbackToUserKey'
  );
  assert.match(
    mainKt,
    /onFallbackToUserKey\s*=/,
    'MainActivity 必须向 AppUnlockPasswordDialog 传入 onFallbackToUserKey 回调调用 releaseAppLockToLockedVault()'
  );
  const dialogMatch = mainKt.match(/private fun AppUnlockPasswordDialog\([\s\S]*$/);
  assert.ok(dialogMatch, '缺少 AppUnlockPasswordDialog');
  assert.match(
    dialogMatch[0],
    /改用用户密钥离线解锁/,
    '离线模式下的应用锁回退对话框必须提供「改用用户密钥离线解锁」入口'
  );
});
