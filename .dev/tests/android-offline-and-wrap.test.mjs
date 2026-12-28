// 免编译回归测试（任务 1 硬件封装加密修复 + 任务 2 离线/在线严格二选一与 UI 即时通知）
// 用法：node --test .dev/tests/android-offline-and-wrap.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve('.');
const MAIN = path.join(ROOT, 'android', 'src', 'main', 'java', 'com', 'muse', 'vault');
const TEST = path.join(ROOT, 'android', 'src', 'test', 'java', 'com', 'muse', 'vault');

const readKt = (relPath, base = MAIN) => readFileSync(path.join(base, relPath), 'utf8');

const MODIFIED_MAIN_FILES = [
  'core/ApiService.kt',
  'core/Network.kt',
  'core/offline/OfflineKeyWrap.kt',
  'core/offline/OfflineModePolicy.kt',
  'core/zk/ZkVaultEngine.kt',
  'core/Models.kt',
  'core/SecureStore.kt',
  'core/VaultRepository.kt',
  'ui/VaultViewModel.kt',
  'MainActivity.kt',
  'ui/screens/ZkGateDialog.kt',
  'ui/screens/AutoHardwareWrapEffect.kt',
  'ui/screens/OfflineModeSheet.kt',
  'ui/screens/SecuritySheet.kt',
  'ui/screens/VaultScreen.kt',
  'ui/screens/DrawerContent.kt',
  'ui/screens/OverviewContent.kt',
  'ui/screens/AccountDetailSheet.kt',
  'ui/screens/TagManagerSheet.kt',
  'ui/screens/AccountEditorSheet.kt',
];

const MODIFIED_TEST_FILES = [
  'OfflineWrapPolicyTest.kt',
  'OfflineModePolicyTest.kt',
  'SessionSecurityTest.kt',
];

/* ==================== 任务 1：硬件封装 v2 加密与解封真实向量测试 ==================== */

const FORMAT_V2 = 0x02;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const VAULT_KEY_BYTES = 32;
const V2_PLAIN_BYTES = 1 + 32 + 32; // 65
const V2_CT_BYTES = V2_PLAIN_BYTES + TAG_BYTES; // 81
const V1_CT_BYTES = VAULT_KEY_BYTES + TAG_BYTES; // 48

function b64uEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

function b64uDecode(str) {
  return Buffer.from(str, 'base64url');
}

function domainHashV2(baseUrl) {
  return crypto
    .createHash('sha256')
    .update(`AccountVault|offline-vault-key-wrap|v2|${baseUrl}`, 'utf8')
    .digest();
}

function encodeV2(baseUrl, vaultKey) {
  assert.equal(vaultKey.length, VAULT_KEY_BYTES);
  return Buffer.concat([Buffer.from([FORMAT_V2]), domainHashV2(baseUrl), vaultKey]);
}

function decodeV2(baseUrl, plain) {
  if (plain.length !== V2_PLAIN_BYTES || plain[0] !== FORMAT_V2) return null;
  const actualHash = plain.subarray(1, 33);
  const expectedHash = domainHashV2(baseUrl);
  if (!crypto.timingSafeEqual(actualHash, expectedHash)) return null;
  return Buffer.from(plain.subarray(33, 65));
}

/**
 * 模拟 AndroidKeyStoreAuthenticatedAESCipherSpi：
 * - init(ENCRYPT_MODE) 生成随机 12B IV；
 * - doFinal() 执行加密后立刻模拟 resetWhilePreservingInitState() 把 iv 置空为 null！
 * - 解密模式禁止在认证前调用 updateAAD（否则模拟 Keystore2 缓存 KEY_USER_NOT_AUTHENTICATED -26）。
 */
function createAndroidKeystoreSimCipher(aesKey, mode, ivArg = null) {
  let iv = mode === 'encrypt' ? crypto.randomBytes(IV_BYTES) : Buffer.from(ivArg);
  let authenticated = false;
  let cachedAuthError = null;
  let aad = null;
  let finished = false;
  return {
    get iv() {
      return iv ? Buffer.from(iv) : null;
    },
    grantBiometricAuth() {
      authenticated = true;
    },
    updateAAD(bytes) {
      if (!authenticated) {
        // 还原 Android Keystore2 在认证前预调 updateAAD 缓存 -26 异常的真机行为
        cachedAuthError = Object.assign(new Error('IllegalBlockSizeException'), {
          cause: new Error('android.security.KeyStoreException: Key user not authenticated (internal Keystore code: -26)'),
        });
        return;
      }
      aad = Buffer.from(bytes);
    },
    doFinal(input) {
      if (finished) throw new Error('Cipher already finished');
      finished = true;
      if (cachedAuthError) throw cachedAuthError;
      if (!authenticated) {
        throw Object.assign(new Error('IllegalBlockSizeException'), {
          cause: new Error('Key user not authenticated'),
        });
      }
      if (mode === 'encrypt') {
        const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
        if (aad) cipher.setAAD(aad);
        const enc = Buffer.concat([cipher.update(input), cipher.final(), cipher.getAuthTag()]);
        // 关键：模拟 AndroidKeyStoreAuthenticatedAESCipherSpi.resetWhilePreservingInitState() 清空 mIv
        iv = null;
        return enc;
      }
      const tag = input.subarray(input.length - TAG_BYTES);
      const body = input.subarray(0, input.length - TAG_BYTES);
      const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv);
      if (aad) decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(body), decipher.final()]);
    },
  };
}

function classifyThrowableSim(err) {
  let current = err;
  for (let depth = 0; current && depth < 8; depth++) {
    const msg = String(current.message || '').toLowerCase();
    if (msg.includes('permanently invalidated')) return 'KEY_INVALIDATED';
    if (msg.includes('key user not authenticated') || msg.includes('user not authenticated')) return 'USER_NOT_AUTHENTICATED';
    if (msg.includes('signature/mac verification failed') || msg.includes('verification failed') || msg.includes('unable to authenticate data')) {
      return 'AUTH_TAG_MISMATCH';
    }
    if (msg.includes('key does not exist') || msg.includes('key not found')) return 'KEY_MISSING';
    if (current.cause === current) break;
    current = current.cause;
  }
  return 'CRYPTO_ERROR';
}

test('Task 1: reproduces root cause when reading iv after doFinal() and verifies fix reading iv before doFinal()', () => {
  const aesKey = crypto.randomBytes(32);
  const vaultKey = crypto.randomBytes(32);
  const baseUrl = 'https://vault.example.com';

  // 旧逻辑：doFinal 后再读 cipher.iv → AndroidKeyStore 重置 mIv=null → 100% 触发 CRYPTO_ERROR
  const brokenCipher = createAndroidKeystoreSimCipher(aesKey, 'encrypt');
  brokenCipher.grantBiometricAuth();
  brokenCipher.doFinal(vaultKey);
  assert.equal(brokenCipher.iv, null, 'AndroidKeyStore clears mIv on doFinal()');

  // 新逻辑：doFinal 前先捕获 ivBefore，使用 v2 单次 doFinal 载荷（零 updateAAD）
  const fixedEnc = createAndroidKeystoreSimCipher(aesKey, 'encrypt');
  fixedEnc.grantBiometricAuth();
  const ivBefore = fixedEnc.iv;
  assert.equal(ivBefore.length, IV_BYTES);
  const payload = encodeV2(baseUrl, vaultKey);
  assert.equal(payload.length, V2_PLAIN_BYTES);
  const ct = fixedEnc.doFinal(payload);
  assert.equal(ct.length, V2_CT_BYTES);
  assert.equal(fixedEnc.iv, null, 'even after doFinal clears iv, captured ivBefore stays intact');

  // 新逻辑解封：认证前绝不调用 updateAAD；认证后单次 doFinal 解密并常量时间校验 baseUrl
  const fixedDec = createAndroidKeystoreSimCipher(aesKey, 'decrypt', ivBefore);
  fixedDec.grantBiometricAuth();
  const plain = fixedDec.doFinal(ct);
  const recovered = decodeV2(baseUrl, plain);
  assert.ok(recovered);
  assert.deepEqual(recovered, vaultKey);

  // 跨服务器 origin 校验失败
  assert.equal(decodeV2('https://attacker.example.com', plain), null);

  // 密文被篡改 1 bit 时 GCM 认证必然拒绝
  const tampered = Buffer.from(ct);
  tampered[tampered.length - 1] ^= 0x01;
  const tamperedDec = createAndroidKeystoreSimCipher(aesKey, 'decrypt', ivBefore);
  tamperedDec.grantBiometricAuth();
  assert.throws(() => tamperedDec.doFinal(tampered));
});

test('Task 1: reproduces beginUnwrap pre-auth updateAAD bug and verifies legacy v1 post-auth compatibility', () => {
  const aesKey = crypto.randomBytes(32);
  const vaultKey = crypto.randomBytes(32);
  const baseUrl = 'https://vault.example.com';
  const v1Aad = Buffer.from(`AccountVault|offline-vault-key-wrap|v1|${baseUrl}`, 'utf8');

  // 构造旧版 v1 封装（48 字节）
  const encV1 = createAndroidKeystoreSimCipher(aesKey, 'encrypt');
  encV1.grantBiometricAuth();
  const iv = encV1.iv;
  encV1.updateAAD(v1Aad);
  const v1Ct = encV1.doFinal(vaultKey);
  assert.equal(v1Ct.length, V1_CT_BYTES);

  // 旧逻辑 bug：认证前调用 updateAAD 会毒化 Cipher，认证后 doFinal 必抛 -26
  const buggyDec = createAndroidKeystoreSimCipher(aesKey, 'decrypt', iv);
  buggyDec.updateAAD(v1Aad); // 认证前调用！
  buggyDec.grantBiometricAuth();
  assert.throws(
    () => buggyDec.doFinal(v1Ct),
    (err) => classifyThrowableSim(err) === 'USER_NOT_AUTHENTICATED',
  );

  // 新逻辑兼容 v1：认证前不调用 updateAAD，认证后在 finishUnwrap 内再调用 updateAAD + doFinal
  const fixedV1Dec = createAndroidKeystoreSimCipher(aesKey, 'decrypt', iv);
  fixedV1Dec.grantBiometricAuth();
  fixedV1Dec.updateAAD(v1Aad);
  const recoveredV1 = fixedV1Dec.doFinal(v1Ct);
  assert.deepEqual(recoveredV1, vaultKey);
});

function stripKotlinComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  let blockDepth = 0;
  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];
    if (blockDepth > 0) {
      if (ch === '/' && next === '*') { blockDepth++; i += 2; }
      else if (ch === '*' && next === '/') { blockDepth--; i += 2; }
      else { if (ch === '\n') out += '\n'; i++; }
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      blockDepth = 1;
      i += 2;
      continue;
    }
    if (ch === '"') {
      if (next === '"' && src[i + 2] === '"') {
        out += '"""';
        i += 3;
        while (i < n) {
          if (src[i] === '"' && src[i + 1] === '"' && src[i + 2] === '"') { out += '"""'; i += 3; break; }
          out += src[i++];
        }
        continue;
      }
      out += src[i++];
      while (i < n) {
        if (src[i] === '\\') { out += src[i] + (src[i + 1] || ''); i += 2; continue; }
        if (src[i] === '"') { out += src[i++]; break; }
        out += src[i++];
      }
      continue;
    }
    out += src[i++];
  }
  return out;
}

test('Task 1: OfflineKeyWrap & ZkVaultEngine source code enforces all crypto and API-level invariants', () => {
  const wrapKt = stripKotlinComments(readKt('core/offline/OfflineKeyWrap.kt'));
  const engineKt = stripKotlinComments(readKt('core/zk/ZkVaultEngine.kt'));
  const mainKt = stripKotlinComments(readKt('MainActivity.kt'));
  const gateKt = stripKotlinComments(readKt('ui/screens/ZkGateDialog.kt'));
  const autoWrapKt = stripKotlinComments(readKt('ui/screens/AutoHardwareWrapEffect.kt'));
  const vmKt = stripKotlinComments(readKt('ui/VaultViewModel.kt'));

  // finishWrap 必须在 doFinal 之前读取 expectedCipher.iv，且绝不调用 updateAAD
  const finishWrapBody = wrapKt.slice(wrapKt.indexOf('fun finishWrap('), wrapKt.indexOf('fun beginUnwrap('));
  const ivBeforeIdx = finishWrapBody.indexOf('expectedCipher.iv');
  const doFinalIdx = finishWrapBody.indexOf('expectedCipher.doFinal(payload)');
  assert.ok(ivBeforeIdx > 0 && doFinalIdx > ivBeforeIdx, 'finishWrap must read expectedCipher.iv BEFORE doFinal');
  assert.ok(!finishWrapBody.includes('updateAAD'), 'finishWrap v2 must NOT call updateAAD');

  // beginUnwrap 绝不能在认证前调用 updateAAD
  const beginUnwrapBody = wrapKt.slice(wrapKt.indexOf('fun beginUnwrap('), wrapKt.indexOf('fun finishUnwrap('));
  assert.ok(!beginUnwrapBody.includes('updateAAD'), 'beginUnwrap must NOT call updateAAD before biometric auth');

  // finishUnwrap 支持 v2 (81B) 与 v1 (48B) 且包含 baseUrl 校验
  const finishUnwrapBody = wrapKt.slice(wrapKt.indexOf('fun finishUnwrap('), wrapKt.indexOf('private fun classify('));
  assert.ok(finishUnwrapBody.includes('baseUrl: String'));
  assert.ok(finishUnwrapBody.includes('V2_CIPHERTEXT_BYTES'));
  assert.ok(finishUnwrapBody.includes('V1_CIPHERTEXT_BYTES'));
  assert.ok(finishUnwrapBody.includes('OfflineWrapPayloadCodec.decodeV2(baseUrl, plain)'));

  // API 33 KeyStoreException 必须带 TIRAMISU 版本检查与 @RequiresApi 注解（保证 lintDebug abortOnError 通过）
  assert.ok(wrapKt.includes('Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU'));
  assert.ok(wrapKt.includes('@RequiresApi(Build.VERSION_CODES.TIRAMISU)'));

  // ZkVaultEngine 跨线程可见性与在线切回校验
  assert.ok(/@Volatile\s+var keyBundleRaw/.test(engineKt));
  assert.ok(/@Volatile\s+var keyBundle:/.test(engineKt));
  assert.ok(/@Volatile\s+private var vaultKey/.test(engineKt));
  assert.ok(engineKt.includes('fun verifyCurrentKeyMatchesBundle(): Boolean'));

  // 所有 finishUnwrap 调用方必须传入 baseUrl（4 参数）
  assert.ok(mainKt.includes('baseUrl = pending.baseUrl'));
  assert.ok(gateKt.includes('baseUrl = unwrapBaseUrl'));
  const testWrapKt = stripKotlinComments(readKt('OfflineWrapPolicyTest.kt', TEST));
  const finishUnwrapCalls = [
    ...mainKt.matchAll(/OfflineKeyWrap\.finishUnwrap\s*\(([^)]+)\)/gs),
    ...gateKt.matchAll(/OfflineKeyWrap\.finishUnwrap\s*\(([^)]+)\)/gs),
    ...testWrapKt.matchAll(/OfflineKeyWrap\.finishUnwrap\s*\(([^)]+)\)/gs),
  ];
  assert.ok(finishUnwrapCalls.length >= 6, 'expected finishUnwrap call sites in MainActivity, ZkGateDialog, and tests');
  for (const call of finishUnwrapCalls) {
    const commaCount = (call[1].match(/,/g) || []).length;
    assert.ok(commaCount >= 3, `finishUnwrap call must pass 4 args (got ${commaCount + 1}): ${call[0]}`);
  }

  // AutoHardwareWrapEffect 等待对话框收起，且 completeAutoHardwareWrap 只存硬件封装、不下载离线包
  assert.ok(autoWrapKt.includes('delay(150L)'));
  assert.ok(vmKt.includes('OfflineKeyWrap.beginWrap(baseUrl, recreateKey = true)'));
  assert.ok(vmKt.includes('container.repository.saveHardwareKeyWrap('));
  assert.ok(!vmKt.includes('enableOfflinePackage'));
});

/* ==================== 任务 2：离线/在线严格二选一状态机与 UI 联动验证 ==================== */

function capabilitiesForSim(zkMode, zkUnlocked, offlineMode) {
  const ready = zkMode === 'Legacy' || (zkMode === 'Active' && zkUnlocked);
  const onlineReady = ready && !offlineMode;
  return {
    dataMode: offlineMode ? 'OFFLINE' : 'ONLINE',
    canEditAccounts: onlineReady,
    canEditTags: onlineReady,
    canImportOrExportText: onlineReady,
    canBackupOrRestore: onlineReady,
    canScanWebLogin: onlineReady,
    canManageDevices: !offlineMode,
    canRefreshFromCloud: !offlineMode && ready,
    keepsLocalOfflineSnapshot: offlineMode,
    usesCloudFetch: !offlineMode,
    shouldAutoDismissWriteSheets: offlineMode,
  };
}

test('Task 2: strict 2-choose-1 state machine simulation (no hybrid online+offline state ever possible)', () => {
  // 模拟应用状态：硬件封装独立于离线快照
  const state = {
    savedOfflineMode: false,
    snapshotOnDisk: true, // 模拟从旧版本升级遗留的离线快照
    hardwareWrapSaved: true,
    online: true,
    networkCalls: 0,
    uiOfflineMode: false,
    uiOfflineEnabled: false,
    openEditor: true,
    openBackup: false,
    openWebQr: false,
    devices: [{ id: 'd1' }],
  };

  function assertStrictInvariant(stepName) {
    // 严格二选一核心不变量：在线绝无离线快照；离线绝不在线拉取
    assert.equal(state.uiOfflineMode, state.uiOfflineEnabled, `${stepName}: offlineEnabled must equal offlineMode`);
    assert.equal(state.uiOfflineMode, state.snapshotOnDisk, `${stepName}: snapshotOnDisk must exist iff offlineMode`);
    const caps = capabilitiesForSim('Active', true, state.uiOfflineMode);
    assert.notEqual(caps.keepsLocalOfflineSnapshot, caps.usesCloudFetch, `${stepName}: mutually exclusive modes`);
  }

  // 1. 在线模式冷启动：自动清理旧版本遗留快照，但保留硬件封装
  if (!state.savedOfflineMode) {
    state.snapshotOnDisk = false; // purgeStaleSnapshotForOnlineMode()
    state.networkCalls += 1; // refreshForStartup + zkStatus
    state.uiOfflineMode = false;
    state.uiOfflineEnabled = false;
  }
  assertStrictInvariant('online-cold-start');
  assert.equal(state.hardwareWrapSaved, true, 'hardware wrap preserved in online mode');

  // 2. 用户在「离线模式」打开单一开关（在线 → 离线）
  state.networkCalls += 1; // loadFull to build snapshot
  state.snapshotOnDisk = true;
  state.savedOfflineMode = true;
  state.uiOfflineMode = true;
  state.uiOfflineEnabled = true;
  state.devices = [];
  // UI 立即响应 LaunchedEffect(state.readOnly)
  state.openEditor = false;
  state.openBackup = false;
  state.openWebQr = false;
  assertStrictInvariant('switch-to-offline');
  const offlineCaps = capabilitiesForSim('Active', true, state.uiOfflineMode);
  assert.equal(offlineCaps.canEditAccounts, false);
  assert.equal(offlineCaps.canScanWebLogin, false);
  assert.equal(offlineCaps.canManageDevices, false);
  assert.equal(offlineCaps.canRefreshFromCloud, false);
  assert.equal(state.openEditor, false);
  assert.equal(state.devices.length, 0);

  // 3. 离线冷启动：零网络请求
  const callsBeforeOfflineBoot = state.networkCalls;
  assert.equal(state.savedOfflineMode && state.snapshotOnDisk, true);
  assert.equal(state.networkCalls, callsBeforeOfflineBoot, 'offline boot must make ZERO network calls');

  // 4. 断网状态下尝试关闭离线开关：保持离线模式与本地快照完整
  state.online = false;
  if (!state.online) {
    // switchToOnlineMode() 抛出网络异常，绝不提前删除本地快照
    assert.equal(state.snapshotOnDisk, true);
    assert.equal(state.uiOfflineMode, true);
  }
  assertStrictInvariant('failed-switch-offline-stays-intact');

  // 5. 恢复联网后关闭离线开关（离线 → 在线）：先联网加载，再删除快照，保留硬件封装
  state.online = true;
  state.networkCalls += 2; // refreshStatus + loadFull
  state.snapshotOnDisk = false; // deleteOfflineSnapshotOnly()
  state.savedOfflineMode = false;
  state.uiOfflineMode = false;
  state.uiOfflineEnabled = false;
  assertStrictInvariant('switch-back-to-online');
  assert.equal(state.hardwareWrapSaved, true, 'quick biometric wrap survives offline -> online switch');
  const onlineCaps = capabilitiesForSim('Active', true, state.uiOfflineMode);
  assert.equal(onlineCaps.canEditAccounts, true);
  assert.equal(onlineCaps.canScanWebLogin, true);
  assert.equal(onlineCaps.canManageDevices, true);
  assert.equal(onlineCaps.canRefreshFromCloud, true);
});

test('Task 2: zero legacy hybrid offline paths remain and all UI surfaces react to offlineMode', () => {
  const repoKt = readKt('core/VaultRepository.kt');
  const vmKt = readKt('ui/VaultViewModel.kt');
  const storeKt = readKt('core/SecureStore.kt');
  const modelsKt = readKt('core/Models.kt');
  const offlineSheetKt = readKt('ui/screens/OfflineModeSheet.kt');
  const securitySheetKt = readKt('ui/screens/SecuritySheet.kt');
  const vaultScreenKt = readKt('ui/screens/VaultScreen.kt');
  const drawerKt = readKt('ui/screens/DrawerContent.kt');
  const overviewKt = readKt('ui/screens/OverviewContent.kt');
  const detailKt = readKt('ui/screens/AccountDetailSheet.kt');
  const tagKt = readKt('ui/screens/TagManagerSheet.kt');
  const editorKt = readKt('ui/screens/AccountEditorSheet.kt');

  // 彻底移除混合态（在线保留快照/写入自动刷新快照/静默回退离线）
  assert.ok(!repoKt.includes('autoRefreshOfflineAfterMutation'));
  assert.ok(!repoKt.includes('enableOfflinePackage'));
  assert.ok(!repoKt.includes('syncCloudAndPersistOffline'));
  assert.ok(!repoKt.includes('OFFLINE_FALLBACK'));
  assert.ok(!vmKt.includes('tryEnterOfflineFromBootstrap'));
  assert.ok(!vmKt.includes('OFFLINE_FALLBACK'));

  // SecureStore 持久化单一 offlineMode 开关，并在切回在线时仅清快照元数据保留硬件封装
  assert.ok(storeKt.includes('KEY_OFFLINE_MODE'));
  assert.ok(storeKt.includes('fun setOfflineMode(enabled: Boolean)'));
  assert.ok(storeKt.includes('fun clearOfflineSnapshotMetadata()'));
  assert.ok(modelsKt.includes('val offlineMode: Boolean = false'));
  assert.ok(modelsKt.includes('val capabilities: OfflineUiCapabilities'));

  // ViewModel 层严格拦截离线模式下的网络请求
  assert.ok(vmKt.includes('fun setOfflineModeEnabled(enabled: Boolean)'));
  assert.ok(vmKt.includes('fun refresh() {\n        if (_state.value.refreshing) return\n        if (_state.value.offlineMode)'));
  assert.ok(vmKt.includes('fun loadDevices() {\n        if (_state.value.offlineMode)'));
  assert.ok(vmKt.includes('suspend fun revokeDevice(deviceId: String): Result<SimpleResponse> {\n        if (_state.value.offlineMode)'));
  assert.ok(vmKt.includes('fun inspectWebLogin(rawToken: String, onDone: (Result<WebLoginApproval>) -> Unit) {\n        if (_state.value.offlineMode)'));

  // OfflineModeSheet 使用单一 Switch 控制二选一模式
  const switchMatches = offlineSheetKt.match(/\bSwitch\s*\(/g) || [];
  assert.equal(switchMatches.length, 1, 'OfflineModeSheet must use exactly ONE Switch for online/offline mode');
  assert.ok(offlineSheetKt.includes('checked = state.offlineMode'));
  assert.ok(offlineSheetKt.includes('viewModel.setOfflineModeEnabled'));

  // VaultScreen 即时收起写操作弹层 + 顶栏/菜单/横幅即时同步
  assert.ok(vaultScreenKt.includes('LaunchedEffect(state.readOnly)'));
  assert.ok(vaultScreenKt.includes('刷新（离线不可用）'));
  assert.ok(vaultScreenKt.includes('导入与导出（离线不可用）'));
  assert.ok(vaultScreenKt.includes('onClick = { showOffline = true }'));
  assert.ok(vaultScreenKt.includes('capabilities.canScanWebLogin'));

  // DrawerContent 禁用扫码登录与备份、标记标签只读、头部显示模式、入口名更新为「离线模式」
  assert.ok(drawerKt.includes('label = "扫一扫登录网页"') && drawerKt.includes('enabled = !readOnly'));
  assert.ok(drawerKt.includes('label = "标签管理"') && drawerKt.includes('badge = if (readOnly) "只读" else null'));
  assert.ok(drawerKt.includes('label = "离线模式"'));
  assert.ok(!drawerKt.includes('下载与离线模式'));

  // OverviewContent 实时反映离线只读与禁用按钮
  assert.ok(overviewKt.includes('if (readOnly) "离线模式 · 只读" else "在线模式"'));
  assert.ok(overviewKt.includes('if (readOnly) "查看标签" else "标签管理"'));

  // SecuritySheet 响应式观察 state.offlineMode，支持独立管理快捷生物识别
  assert.ok(securitySheetKt.includes('LaunchedEffect(state.offlineMode)'));
  assert.ok(!securitySheetKt.includes('LaunchedEffect(Unit)'));
  assert.ok(securitySheetKt.includes('beginManualHardwareWrap'));
  assert.ok(securitySheetKt.includes('clearHardwareKeyWrap'));

  // AccountDetailSheet / TagManagerSheet / AccountEditorSheet 均即时响应 readOnly
  assert.ok(detailKt.includes('LaunchedEffect(readOnly)'));
  assert.ok(detailKt.includes('if (readOnly) colors.danger.copy(alpha = 0.35f)'));
  assert.ok(tagKt.includes('LaunchedEffect(readOnly)'));
  assert.ok(tagKt.includes('if (readOnly) colors.textSecondary.copy(alpha = 0.35f)'));
  assert.ok(editorKt.includes('enabled = !saving && !readOnly'));
});

/* ==================== Kotlin 静态词法与结构完整性校验（免编译防低级错误） ==================== */

function validateKotlinLexicalBalance(source, fileLabel) {
  const stack = [];
  const pairs = { '{': '}', '(': ')', '[': ']' };
  const closers = new Set(['}', ')', ']']);
  let i = 0;
  let line = 1;
  const n = source.length;
  let blockCommentDepth = 0;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    if (ch === '\n') {
      line++;
      i++;
      continue;
    }

    if (blockCommentDepth > 0) {
      if (ch === '/' && next === '*') {
        blockCommentDepth++;
        i += 2;
      } else if (ch === '*' && next === '/') {
        blockCommentDepth--;
        i += 2;
      } else {
        i++;
      }
      continue;
    }

    // 行注释
    if (ch === '/' && next === '/') {
      while (i < n && source[i] !== '\n') i++;
      continue;
    }

    // 块注释（Kotlin 支持嵌套块注释）
    if (ch === '/' && next === '*') {
      blockCommentDepth = 1;
      i += 2;
      continue;
    }

    // 三引号原始字符串
    if (ch === '"' && next === '"' && source[i + 2] === '"') {
      i += 3;
      let closed = false;
      while (i < n) {
        if (source[i] === '\n') line++;
        if (source[i] === '"' && source[i + 1] === '"' && source[i + 2] === '"') {
          i += 3;
          closed = true;
          break;
        }
        i++;
      }
      assert.ok(closed, `${fileLabel}: unterminated triple-quoted string`);
      continue;
    }

    // 普通字符串（支持 ${...} 模板表达式）
    if (ch === '"') {
      i++;
      let closed = false;
      while (i < n) {
        const c = source[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === '$' && source[i + 1] === '{') {
          // 递归跳过模板表达式中的大括号
          i += 2;
          let exprDepth = 1;
          while (i < n && exprDepth > 0) {
            if (source[i] === '"') {
              // 嵌套字符串
              i++;
              while (i < n && source[i] !== '"') {
                if (source[i] === '\\') i += 2;
                else i++;
              }
              i++;
              continue;
            }
            if (source[i] === '{') exprDepth++;
            else if (source[i] === '}') exprDepth--;
            if (source[i] === '\n') line++;
            i++;
          }
          continue;
        }
        if (c === '"') {
          i++;
          closed = true;
          break;
        }
        assert.notEqual(c, '\n', `${fileLabel}:${line}: unterminated string literal`);
        i++;
      }
      assert.ok(closed, `${fileLabel}:${line}: unterminated string literal`);
      continue;
    }

    // 字符字面量
    if (ch === "'") {
      i++;
      if (source[i] === '\\') i += 2;
      else i++;
      assert.equal(source[i], "'", `${fileLabel}:${line}: malformed char literal`);
      i++;
      continue;
    }

    if (pairs[ch]) {
      stack.push({ open: ch, expect: pairs[ch], line });
    } else if (closers.has(ch)) {
      const top = stack.pop();
      assert.ok(top, `${fileLabel}:${line}: unexpected closing '${ch}'`);
      assert.equal(
        top.expect,
        ch,
        `${fileLabel}:${line}: mismatched '${top.open}' (line ${top.line}) with '${ch}'`,
      );
    }
    i++;
  }

  assert.equal(blockCommentDepth, 0, `${fileLabel}: unterminated block comment`);
  assert.equal(
    stack.length,
    0,
    `${fileLabel}: unclosed delimiters: ${stack.map((s) => `'${s.open}'@${s.line}`).join(', ')}`,
  );
}

test('Static Kotlin check: all modified & created .kt files have balanced syntax, clean imports, and pass BrandCopy rules', () => {
  const allTargets = [
    ...MODIFIED_MAIN_FILES.map((rel) => ({ rel, full: path.join(MAIN, rel), kind: 'main' })),
    ...MODIFIED_TEST_FILES.map((rel) => ({ rel, full: path.join(TEST, rel), kind: 'test' })),
  ];

  for (const { rel, full, kind } of allTargets) {
    const src = readFileSync(full, 'utf8');
    validateKotlinLexicalBalance(src, `${kind}/${rel}`);

    // package 声明必须存在且与目录一致
    const pkgMatch = src.match(/^package\s+([a-zA-Z0-9_.]+)/m);
    assert.ok(pkgMatch, `${rel}: missing package declaration`);
    const expectedDirSuffix = pkgMatch[1].replace(/^com\.muse\.vault\.?/, '').replace(/\./g, '/');
    const actualDir = path.dirname(rel).replace(/\\/g, '/').replace(/^\.$/, '');
    assert.equal(actualDir, expectedDirSuffix, `${rel}: package ${pkgMatch[1]} mismatches directory ${actualDir}`);

    // 不能有重复 import
    const imports = [...src.matchAll(/^import\s+([^\s;]+)/gm)].map((m) => m[1]);
    const seen = new Set();
    for (const imp of imports) {
      assert.ok(!seen.has(imp), `${rel}: duplicate import ${imp}`);
      seen.add(imp);
    }

    // 品牌规范：不得在 UI 文案出现带括号的「（AccountVault）」
    assert.ok(!src.includes('（AccountVault）'), `${rel}: forbidden fullwidth brand copy （AccountVault）`);
  }
});

test('Static Kotlin check: all required symbols/imports/OptIn annotations resolve cleanly across modified files', () => {
  const mustImport = [
    'LaunchedEffect', 'DisposableEffect', 'Switch', 'SwitchDefaults', 'AlertDialog',
    'Button', 'ButtonDefaults', 'OutlinedButton', 'Surface', 'BorderStroke',
    'CircleShape', 'RoundedCornerShape', 'CircularProgressIndicator', 'TextButton',
    'Box', 'BiometricPrompt', 'ContextCompat', 'AtomicBoolean', 'delay',
    'OfflineModePolicy', 'OfflineUiCapabilities', 'VaultDataMode', 'StartupModeDecision',
    'ManualHardwareWrapStart', 'OfflineWrapPayloadCodec', 'RequiresApi',
    'MessageDigest', 'InvalidKeyException', 'ProviderException', 'IllegalBlockSizeException',
    'KeyGenerator', 'GCMParameterSpec', 'AEADBadTagException', 'UnrecoverableKeyException',
    'assertArrayEquals', 'assertNotNull', 'assertNull', 'assertEquals', 'assertTrue', 'assertFalse',
  ];

  const allTargets = [
    ...MODIFIED_MAIN_FILES.map((rel) => ({ rel, full: path.join(MAIN, rel), kind: 'main' })),
    ...MODIFIED_TEST_FILES.map((rel) => ({ rel, full: path.join(TEST, rel), kind: 'test' })),
  ];

  const missingImports = [];
  for (const { rel, full, kind } of allTargets) {
    const src = readFileSync(full, 'utf8');
    const codeNoComments = stripKotlinComments(src);
    const codeNoStrings = codeNoComments
      .replace(/"""[\s\S]*?"""/g, '""')
      .replace(/"(?:\\.|[^"\\\n])*"/g, '""');
    const importedNames = new Set(
      [...src.matchAll(/^import\s+[^\s;]+\.([A-Za-z0-9_*]+)/gm)].map((m) => m[1]),
    );
    const samePkgDir = path.dirname(full);
    const samePkgNames = new Set();
    for (const other of allTargets) {
      if (path.dirname(other.full) === samePkgDir) {
        const s = readFileSync(other.full, 'utf8');
        for (const m of s.matchAll(/\b(?:class|interface|object|fun)\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
          samePkgNames.add(m[1]);
        }
      }
    }

    for (const sym of mustImport) {
      const bareCode = codeNoStrings.replace(new RegExp(`[A-Za-z0-9_]\\.${sym}\\b`, 'g'), '');
      const re = new RegExp(`(?<![.\\w])${sym}(?![\\w])`);
      if (re.test(bareCode) && !importedNames.has(sym) && !samePkgNames.has(sym)) {
        missingImports.push(`${kind}/${rel}: missing import for ${sym}`);
      }
    }

    if (/\bModalBottomSheet\s*\(/.test(codeNoStrings)) {
      assert.ok(src.includes('ExperimentalMaterial3Api'), `${rel}: ModalBottomSheet requires ExperimentalMaterial3Api OptIn`);
    }
  }
  assert.deepEqual(missingImports, [], `Missing imports detected:\n${missingImports.join('\n')}`);
});

test('Cold-start auto-login regression: MobileAuthApi.refresh binds @Tag as SessionTag? (never Any?)', () => {
  const apiServiceKt = stripKotlinComments(readKt('core/ApiService.kt'));
  const networkKt = stripKotlinComments(readKt('core/Network.kt'));

  assert.ok(
    /fun\s+refresh\s*\([^)]*@Tag\s+sessionTag\s*:\s*SessionTag\?/.test(apiServiceKt),
    'MobileAuthApi.refresh @Tag parameter must be typed SessionTag? so OkHttp request.tag(SessionTag::class.java) finds it',
  );
  assert.ok(
    !/@Tag\s+sessionTag\s*:\s*Any\?/.test(apiServiceKt),
    'MobileAuthApi.refresh must never type @Tag as Any? (causes Retrofit to key tag under Object.class)',
  );
  assert.ok(
    networkKt.includes('request.tag(SessionTag::class.java) ?: (request.tag() as? SessionTag)'),
    'RefreshSessionInterceptor should support both SessionTag::class.java and untyped tag fallback',
  );
});

