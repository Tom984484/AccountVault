# 账号保险箱（AccountVault）Android 客户端指南

本文是 [README.md](../README.md) 的 Android 使用、安装、构建与已知限制说明。当前对外版本为 **2.0.0**（`versionName` 2.0.0、`versionCode` 10）。

## 1. 获取与安装

- **GitHub Releases**：正式签名 APK 仅通过 **Releases** 页面发布（<https://github.com/Tom984484/AccountVault/releases>）。推送 `v*` Tag 后，GitHub Actions 的 `Build Android APK` 工作流会在四个签名 Secret 齐全时创建 Release 并附带签名 Release APK。
- **Actions 产物**：推送到 `main`、推送 `v*` Tag，或在仓库 **Actions → Build Android APK → Run workflow** 手动触发。每次运行都会执行 Android Lint（`lintDebug`）与 JVM 单元测试（`testDebugUnitTest`）。在运行页底部 **Artifacts** 下载对应 APK（`AccountVault-<ref>-debug.apk` / `AccountVault-<ref>-release.apk`）。
- **仓库不提交构建产物或签名材料**：`signing/` 是用户本地构建用签名材料目录（已被 `.gitignore` 排除），不得进入 git、发布基线、zip 包或附件；仓库不附带 APK、keystore 或签名口令。

## 2. 本机构建

需要 JDK 17（CI 使用 Temurin 17，本地也可用较新的 JDK 21）、Android SDK `compileSdk 35`、Build Tools `35.0.0` 与 Gradle Wrapper：

```bash
./gradlew assembleDebug      # android/build/outputs/apk/debug/，可安装的调试包
./gradlew assembleRelease    # 有签名环境变量时签名；否则为未签名包，仅本机检查，不能安装或发布
```

Windows 使用 `gradlew.bat`。Debug 包 `applicationId` 带 `.debug` 后缀、版本名带 `-debug`，与正式包并存但数据不互通；正式包只能由同一签名密钥的后续版本覆盖升级。改动签名密钥或从 Debug 换到 Release 前请先备份（零知识模式用加密 JSON 备份，旧版用服务端备份），因为 Android 不允许签名不一致的包直接升级。

### Release 签名 Secrets

对 `main` 推送与手动触发，签名可选；对 `v*` Tag 发布，四个 Secrets 全部必填，否则工作流在构建前失败，不产出 APK，也不会创建 GitHub Release。

1. 在本地生成（或使用已有）JKS 签名文件，**切勿提交到仓库**：

```bash
keytool -genkeypair -v -keystore release.keystore -alias muse \
  -keyalg RSA -keysize 2048 -validity 10000
```

2. 将 keystore 转为无换行的 Base64（Linux / macOS：`base64 -w0 release.keystore > release.keystore.b64`；Windows PowerShell：`[Convert]::ToBase64String([IO.File]::ReadAllBytes("release.keystore")) | Set-Content -NoNewline -Encoding ascii release.keystore.b64`）。
3. GitHub 仓库 → **Settings → Secrets and variables → Actions → New repository secret**，添加四个 Secret（名称必须完全一致）：

| Secret 名称 | 内容 |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | `release.keystore.b64` 的全部内容 |
| `KEYSTORE_PASSWORD` | keystore 密码 |
| `KEY_ALIAS` | 密钥别名（上例为 `muse`） |
| `KEY_PASSWORD` | 密钥密码（通常与 keystore 密码一致） |

4. 四个 Secrets 全部非空时，工作流才会解码临时 keystore、构建 Release APK，并用 `apksigner verify` 校验签名；临时 keystore 在构建 Job 结束时无条件删除。任一缺失时：`main`/手动触发只构建并上传 Debug APK；`v*` Tag 直接失败。
5. 维护者发布 Tag 的示例（仅在最终验收通过且四个 Secrets 已配置后执行；已推送的版本 Tag 不应移动或覆盖）：`git tag v2.0.0 && git push origin v2.0.0`。

> **签名材料归用户本地所有。** `signing/` 被 `.gitignore` 排除，不随仓库、发布基线、zip 包或 Release 附件交付。签名密钥丢失后无法再发布可覆盖升级的正式包，请自行离线备份；公网克隆者无法复现同一签名身份。更完整的 CI、构建与测试细节见 [DEVELOPMENT.md](DEVELOPMENT.md)。

## 3. 首次登录

- **方式一（地址 + 管理员密码）**：输入自己的 Worker 根地址（不硬编码服务器；自动补全 `https://` 并去掉末尾 `/`；显式 `http://` 会被拒绝）。只接受**公网 HTTPS 根地址**：回环、私有/链路本地/保留 IP、单标签主机、本地保留域与常见 DNS 重绑定通配域名均拒绝，路径、查询串、片段、用户名密码也不允许。连接时 `PublicOnlyDns` 还会校验系统 DNS 返回的全部 IPv4/IPv6 地址：结果必须非空且每个地址均为公网，任一非公网即拒绝整次解析，生产不提供内网或回环例外。管理员密码仅在登录请求中使用一次，登录页输入只保存在当前界面内存，提交时立即清空，切后台/锁屏/离开登录页也会清空；不写入本机存储。
- **方式二（扫码绑定）**：网页端 **安全设置 → 绑定手机** 生成 60 秒一次性二维码；App 登录页右上角 **扫码登录** 在 App 内用 CameraX 预览 + 纯 ZXing 解码（不依赖 Google Play 服务，首次申请 CAMERA 权限）。扫码后先展示目标主机名与完整源站，手动「确认并绑定」后才兑换并保存该服务器。

## 4. 解锁与日常使用

- **零知识解锁**：服务器启用零知识加密后，登录或启动会先查询 `/api/zk/status`，然后要求输入**用户密钥**，或（已启用离线包/快捷生物识别且本机支持时）通过系统生物识别/设备凭据解封 `VaultKey`。所有路径都必须通过密钥包 `keyCheck` 的常量时间校验，失败即丢弃并拒绝进入。服务器正在迁移时，App 会提示在 Web 完成迁移，期间不调用任何旧业务接口。
- **快速解锁**：`Active` 且本机已有独立 `OfflineKeyWrap` 硬件封装、保险箱仍锁定时，应用启动锁只做**一次**生物识别/设备凭据认证即可同时解除应用锁与解锁保险箱；其他情况沿用既有应用锁流程（Keystore `CryptoObject` + 在线时管理员密码回退）。
- **独立设置入口**：侧边栏 **安全设置 → 快捷生物识别解锁（零知识）** 可随时手动开启、重新封装或清除硬件封装；它与在线/离线模式无关，不下载离线快照。首次用用户密钥**在线手动解锁成功**且已开启生物识别锁、尚无有效封装时，会一次性提示开启快捷生物识别解锁；取消/失败不阻塞、不循环、不清 `VaultKey`。
- **长期免登录**：Access Token 有效期 15 分钟，Refresh Token 60 天滑动、每次刷新轮换。刷新临时失败（断网/超时/403/409/426/429/5xx）保留凭证与离线包，可稍后重试；只有明确 `401` 才视为吊销。
- **账号总览与列表**：登录后默认进入「账号总览」，展示账号总数、已启用 2FA、未分组等统计与分组分布。v2 模式下列表由服务端分页/搜索/排序；v3 模式下在客户端对已解密的内存数据做搜索、标签过滤、排序与分页，不向服务器发送搜索词。
- **TOTP**：零知识模式下由客户端用本机时钟 + 服务器时间校准（`/api/zk/status` 的 `serverNow`）按 RFC 6238 计算，每秒刷新，离线只读时同样可用。
- **标签、文本导入导出、加密备份**：零知识模式下都在客户端解密 → 修改 → 重新以密文写回；Android 文本导出仍先经 `/api/mobile/reauth` 验证管理员密码（与零知识数据无关），再在本机生成文本。加密备份使用独立「备份口令」，支持 `skip` / `merge-new` / `overwrite` 冲突策略；导入文件按原始字节限长 2 MiB。标签目录满 20 个时不为本端新增而驱逐服务器已有标签，备份恢复的目录容量告警会明确显示。
- **扫一扫登录网页**：App 侧边抽屉「扫一扫登录网页」；扫码后展示浏览器、系统、掩码 IP 与有效期，确认时用 Keystore `CryptoObject` 强生物识别/设备凭据（不可用时在线回退到应用内管理员密码，经 `POST /api/mobile/reauth` 验密）。零知识服务器要求 App 已解锁保险箱：确认时生成临时 P-256 密钥对，用 ECDH + HKDF 派生封装密钥，将 `VaultKey` 以 AES-256-GCM 封装为 `zk_sealed_key` 提交；确认框会提示“请保持保险箱处于解锁状态”。
- **安全设置**：应用启动锁、禁止截屏与最近任务预览（`FLAG_SECURE`）、剪贴板定时清除（15/30/60 秒/关闭，Android 13+ 标记敏感内容）、查看并踢出已登录设备/会话。

## 5. 在线 / 离线严格二选一模式

侧边抽屉 **「离线模式」**（位于「加密备份与恢复」下方）提供单一模式开关，仅对已完成零知识迁移的服务器可用：

- **在线模式**：所有读写直接走云端盲存储接口，磁盘**绝不保留**离线快照包；启动时清理旧版本或异常中断残留的快照（保留独立硬件封装 `VaultKey`）。在线模式断网时绝不暗中切换离线，只提示在线连接失败。
- **开启离线模式（在线 → 离线）**：联网全量拉取最新密文（记录、`tagsCiphertext`、`tagsVersion`、`key_bundle`、cursor），在内存用 Android Keystore 非导出 AES-256-GCM 包密钥加密成单一私密包，并在 `OfflineSnapshotCommitter` 唯一互斥锁内原子完成临时文件写入、`fsync`、替换 `filesDir/offline_vault/vault_snapshot.v3` 与 `offlineMode=true` 持久化（元数据写入失败则锁内回滚并保持在线模式）。随后立即切入离线只读并通知全部界面控件：零云端拉取，编辑、标签修改、导入导出、备份恢复、扫码登录审批与设备管理全部禁用。
- **离线只读可用**：解锁后在内存查看账号、搜索、标签过滤、复制密码（Android 13+ `EXTRA_SENSITIVE`）、本机时钟 TOTP；顶部常驻「离线只读」与上次同步时间提示。
- **关闭离线模式（离线 → 在线）**：先联网校验 `/api/zk/status` 与当前 `VaultKey` 仍匹配服务端最新密钥包，并全量拉取最新云端密文；确认成功后经 `OfflineSnapshotCommitter.wipe` 删除本地离线快照与包密钥并置 `offlineMode=false`，**保留独立的硬件封装 `VaultKey`**。断网或失败时保留离线包不动。
- **吊销擦除**：仅明确吊销（业务 `401` 且 `code != invalid_password`，或刷新端点 `/api/mobile/refresh` 明确 `401`）才同时擦除离线包与硬件封装密钥；`403`、`409`、`426`、`429`、`5xx`、断网/超时与管理员密码错误均保留离线副本。清除结果逐项校验，未完成会提示“离线副本清除未完成”，不虚报成功。
- **锁屏/切后台**：立即清零 `VaultKey` 与明文缓存，再次查看需重新解锁；解锁在途时同样无条件锁定，迟到结果被拒绝并清零（`UnlockEpochGuard`）。

### 硬件封装 `VaultKey`（v2 格式）

操作系统认证绑定密钥独立于离线快照存在，在线与离线模式均可使用：

- Keystore 别名基名 `av_offline_vaultkey_wrap_v1`，API 30+ 实际使用 `_v2` 后缀；AES-256-GCM 256 位、不可导出、`setUserAuthenticationRequired(true)`、auth-per-use。
- **v2 载荷**：`version(1B=0x02) || SHA-256("AccountVault|offline-vault-key-wrap|v2|" + baseUrl)(32B) || rawVaultKey(32B)`，共 65 字节，作为 AES-256-GCM 认证明文在系统认证成功后用单次 `doFinal()` 加密；密文 81 字节（65 + 16 字节 GCM 标签），IV 12 字节。v2 不调用 `updateAAD`（避免 auth-per-use 密钥跨 IPC 异常），仍以域哈希常量时间绑定 `baseUrl`。
- 解封兼容旧版 v1 的 48 字节密文（认证成功后补 `updateAAD("AccountVault|offline-vault-key-wrap|v1|" + baseUrl)`）。`beginUnwrap` 只加载已存在的密钥，缺失返回 `KEY_MISSING`，绝不隐式新建；`finishWrap` 在 `doFinal()` 前读取 IV，避免部分厂商 Keystore 清空状态后返回空 IV。
- 永久失败（`KEY_MISSING`、`KEY_INVALIDATED`、`KEY_UNRECOVERABLE`、`AUTH_TAG_MISMATCH`、`WRAP_MALFORMED`）清除旧封装与别名后回退用户密钥输入；临时失败（`USER_NOT_AUTHENTICATED`、`CIPHER_MISMATCH`、`CRYPTO_ERROR`）保留原封装供重试。
- 格式与密钥生命周期的完整规范见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 第 4 节，密钥层次见 [SECURITY.md](SECURITY.md) 第 3、8 节。

## 6. 已知限制

- **单管理员模型**：只有一个 `ADMIN_PASSWORD`，没有多用户、角色或共享保险箱；所有获得管理员密码的人都能登录服务器（但仍需用户密钥才能解密数据）。
- **用户密钥不可找回**：当前版本不提供用户密钥找回、托管或修改入口；忘记即永久失去数据。请把用户密钥与备份口令分别存于可信的离线位置，不要与 `ADMIN_PASSWORD` 复用。
- **迁移不可逆且仅 Web**：迁移只能由已登录的网页 Cookie 会话发起；`active` 后入口永久关闭，没有迁回旧版的功能。详见 [MIGRATION.md](MIGRATION.md)。
- **旧客户端不兼容零知识模式**：迁移中或启用后，旧业务接口对旧 App 返回 `426`；旧版 App 无法批准零知识扫码登录。
- **离线模式的范围**：仅支持已完成零知识迁移的服务器；仅只读（不能新增、编辑、删除、改标签、备份/恢复、导入/导出或扫码审批）；数据是上次同步的快照。离线包不会在后台自动定时下载，需联网时显式开启开关下载。
- **文本格式的固有限制**：`----` 文本以换行分行、以 `----` 分列；账号、邮箱、密码、2FA 种子中含 `----` 或 CR/LF 的记录无法无损写入文本，会被跳过并提示改用加密 JSON 备份。单次文本导入最多 500 行；导入文件最大 2 MiB；普通 API 请求体最大 64 KiB。
- **字段与容量上限**：账号 ≤128 字符、邮箱 ≤254、密码 ≤512、标签名 ≤32 字符且每个账号最多 20 个标签、TOTP 种子 8–256 个 Base32 字符、周期 15–300 秒、位数 6/8。单条加密记录或标签列表密文 UTF-8 长度 ≤24 KiB；离线快照明文 ≤16 MiB；迁移每批 1–20 条；加密 JSON 备份本身限制 2 MiB；标签目录上限 20 个。
- **多请求流程与待确认边界**：多标签导入是客户端 create-first + 条件剥离的多请求流程，不是服务端事务；不确定的创建/剥离会进入“待确认”并回源核对，不自动重试或换 UUID。普通编辑/备份覆盖仍按各自失败语义处理。
- **运行环境**：Android 最低 8.0（API 26）；Web 需要支持 WebCrypto 的现代浏览器与安全上下文（HTTPS 或 localhost）。Worker 受 Cloudflare D1/Worker 的配额与单次请求限制。
- **发布产物与供应链**：仓库不附带 APK、keystore 或签名口令；正式发布状态、官方 APK 与校验值以仓库 Actions/Releases 为准。签名有效只证明由对应私钥签发，不等于已通过独立安全审计。
- **验证边界**：当前没有设备/模拟器/instrumented 测试，也没有真机真实网络验证；AndroidKeyStore 的实际密钥生成/授权、`BiometricPrompt(CryptoObject)`、真实 SAF 时序、OEM ROM 行为等仍以真机实测为准。详细覆盖见 [SECURITY.md](SECURITY.md) 与 [DEVELOPMENT.md](DEVELOPMENT.md)。
