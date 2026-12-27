# 账号保险箱（AccountVault）— Cloudflare Workers + D1 + 原生 Android

私人账号与 2FA 管理系统的生产级双端交付物：在原有 Cloudflare Worker + D1 后端上增加独立的移动端 Bearer 会话体系、Refresh Token Rotation、双端扫码互登、无感分页与账号总览；提供完整 Kotlin + Jetpack Compose Android App（应用名「账号保险箱」）；通过 GitHub Actions 自动测试、编译并上传 Debug 与 Release APK。

> 所有账号密码、2FA 种子、移动端设备记录与配对码均只以加密密文写入 D1。主密码不落盘，Bearer Token 由 Android Keystore 保护的 `EncryptedSharedPreferences` 保存，日志中不输出任何敏感值。

## 项目目录结构

```text
.
├── .github/
│   └── workflows/
│       └── build-android.yml          # 测试 / Debug APK / Release APK / Tag Release
├── backend/
│   ├── worker.js                      # 完整单文件 Cloudflare Worker（网页版 + 移动端 API）
│   └── wrangler.toml.example          # 可选的 Wrangler 部署配置示例
├── android/                           # Gradle 模块 :android
│   ├── build.gradle.kts               # compileSdk/targetSdk 35、minSdk 26、JDK 17、可选签名
│   ├── proguard-rules.pro
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml    # INTERNET + USE_BIOMETRIC + CAMERA（App 内扫码，不依赖 GMS）
│       │   ├── java/com/muse/vault/
│       │   │   ├── MainActivity.kt    # FLAG_SECURE、BiometricPrompt、生命周期
│       │   │   ├── MuseVaultApp.kt    # Application + 手动 DI 容器
│       │   │   ├── core/
│       │   │   │   ├── ApiService.kt  # Retrofit MobileAuthApi / VaultApi
│       │   │   │   ├── BiometricGate.kt # 敏感动作二次确认（生物识别/设备凭据）
│       │   │   │   ├── ClipboardHelper.kt
│       │   │   │   ├── Format.kt
│       │   │   │   ├── Models.kt      # Kotlinx Serialization DTO 与界面状态
│       │   │   │   ├── Network.kt     # OkHttp、TokenAuthenticator、ServerAddress 校验
│       │   │   │   ├── QrCodeDecoder.kt # CameraX 帧 + 纯 ZXing QR 解码（无 Google 服务依赖）
│       │   │   │   ├── SecureStore.kt # EncryptedSharedPreferences
│       │   │   │   ├── Totp.kt        # RFC 6238 本地预览与服务器时钟校准
│       │   │   │   └── VaultRepository.kt
│       │   │   └── ui/
│       │   │       ├── MuseVaultRoot.kt      # Navigation Compose + 锁屏遮罩 + Toast
│       │   │       ├── VaultViewModel.kt     # 登录/设备/TOTP/备份/设置状态
│       │   │       ├── components/Components.kt
│       │   │       ├── theme/Theme.kt        # 浅色 / 深色 / 跟随系统配色
│       │   │       └── screens/
│       │   │           ├── LoginScreen.kt
│       │   │           ├── VaultScreen.kt
│       │   │           ├── OverviewContent.kt # 默认「账号总览」仪表盘
│       │   │           ├── QrScannerDialog.kt # App 内 CameraX 扫码界面
│       │   │           ├── DrawerContent.kt
│       │   │           ├── AccountRows.kt
│       │   │           ├── AccountDetailSheet.kt
│       │   │           ├── AccountEditorSheet.kt
│       │   │           ├── TagManagerSheet.kt
│       │   │           ├── AppearanceSheet.kt
│       │   │           ├── SecuritySheet.kt
│       │   │           ├── WebLoginApprovalDialog.kt # 扫网页码后的环境摘要确认
│       │   │           ├── BackupSheet.kt
│       │   │           └── TextTransferSheet.kt
│       │   └── res/                   # 自适应图标、主题、network_security_config（禁明文）
│       └── test/java/com/muse/vault/
│           ├── TotpMathTest.kt        # RFC 6238 向量、otpauth 解析、预取窗口
│           └── ServerAddressTest.kt   # HTTPS 强制、地址补全与规范化
├── .dev/                              # 可选：网页端未合并源码与本地校验脚本
│   ├── src/{page.html,style.css,app.js,qrcode.js}
│   ├── build.mjs / check.mjs / run.mjs / verify-backend.mjs
│   └── worker.original.js
├── gradle/wrapper/
│   ├── gradle-wrapper.jar
│   └── gradle-wrapper.properties      # Gradle 8.14.8
├── gradlew
├── gradlew.bat
├── build.gradle.kts                   # AGP 8.13.2 / Kotlin 2.2.21
├── settings.gradle.kts                # include(":android")
├── gradle.properties
├── .gitignore                         # 忽略构建产物、keystore、本地 D1 测试文件
└── README.md
```

## 一、更新 Cloudflare Worker 后端

`backend/worker.js` 是完整单文件产物，网页版继续使用原有 Cookie + CSRF 逻辑；移动端使用独立 Bearer 逻辑。首次请求会自动 `CREATE TABLE IF NOT EXISTS` 三张加密表：`mobile_devices_v2`、`mobile_pair_codes_v2`、`qr_auth_v2`，不会修改或清空 `muse_accounts`、`admin_sessions_v2`、`login_limits_v2`、`vault_meta`。

### 方式 A：Cloudflare Dashboard（最简单）

1. 打开 Cloudflare Dashboard → **Workers & Pages** → 你的现有 Worker → **Edit code**。
2. 用 `backend/worker.js` 的全部内容替换旧代码并 **Deploy**。
3. 在 Worker 的 **Settings → Bindings** 确认 D1 绑定名称为 `DB`。
4. 在 **Settings → Variables and Secrets** 确认已有加密 Secret（不要改成明文 Variables）：
   - `ADMIN_PASSWORD`：至少 6 位，包含大小写字母、数字和特殊字符；建议 16 位以上。
   - `ENCRYPTION_KEY`：至少 32 字节 UTF-8 的高强度随机密钥，必须与现有数据所用密钥一致，否则旧账号无法解密。
5. 打开网页版登录，确认账号列表正常；进入 **安全设置 → 绑定手机** 可生成 60 秒一次性二维码。

### 方式 B：Wrangler CLI

```bash
cp backend/wrangler.toml.example backend/wrangler.toml
# 编辑 backend/wrangler.toml，把 database_id 换成真实 D1 Database ID
npx wrangler deploy --config backend/wrangler.toml

# 仅首次部署或需要更换密钥时执行：
npx wrangler secret put ADMIN_PASSWORD --config backend/wrangler.toml
npx wrangler secret put ENCRYPTION_KEY --config backend/wrangler.toml
```

`backend/wrangler.toml` 含真实数据库 ID，已在 `.gitignore` 中忽略；不要把 Secret 写入 `[vars]` 或提交到仓库。

### 后端新增能力速览

- `POST /api/mobile/login`：`{ password, deviceId, deviceName }`，复用现有 `reserveLoginAttempt` / `recordLoginFailure` 防爆破；成功后返回 15 分钟 Access Token + 60 天滑动 Refresh Token。
- `POST /api/mobile/refresh`：校验 Refresh Token 签名与当前 `refresh_hash`，执行 Refresh Token Rotation；已轮换的旧 Token 被重放时立即删除设备记录并返回 401。
- `POST /api/mobile/logout`、`GET /api/mobile/devices`、`DELETE /api/mobile/devices/:deviceId`：退出当前设备、查看设备、踢出设备。
- `POST /api/mobile/pair/create`：只允许网页端 Cookie 会话 + CSRF；返回 `{ server_url, pair_code, expires_at, expires_in: 60 }`。
- `POST /api/mobile/pair/exchange`：原生 App 专用，`{ pairCode, deviceId, deviceName }`；配对码加密入库、60 秒过期、CAS 保证单次使用，兑换后立刻删除。
- `POST /api/qr-login/create`、`/poll`：网页登录页「手机扫码登录」使用；复用加密 IP 限流计数，90 秒有效、同源校验。`qr_token` 进入二维码，`poll_secret` 仅留在当前网页内存；`poll` 只回传 `pending / scanned / approved / consumed / expired`，不泄露账号信息。
- `POST /api/qr-login/inspect`、`/approve`：只接受已登录 App 的 Bearer。`inspect` 把记录原子置为 `scanned` 并返回浏览器/系统/掩码 IP 摘要；用户确认（支持生物识别）后才调用 `approve`；`poll` 看到 `approved` 后以 CAS 消费唯一一次，并下发标准 `__Host-muse_session` HttpOnly Cookie。
- `GET /api/sessions`、`DELETE /api/sessions/:id`：网页与 App 双端统一查看已登录的浏览器和移动设备，并按会话 ID 逐个清退；当前设备清退会立即清除 Cookie 或本机令牌。
- `GET /api/accounts?limit=40&offset=0&group=...&q=...&sort=...`：App 无感分页入口，只回传当前页与汇总；不带参数时仍返回原来的全量结构，网页端完全兼容。
- `/api/accounts*`、`/api/tags`、`/api/totp`、`/api/backup/*`：原有 Cookie + CSRF 不变；携带合法 `Authorization: Bearer <accessToken>` 时直接放行，仍执行 HTTPS 强制、请求体大小限制和字段校验。
- 修改 `ADMIN_PASSWORD` / `ENCRYPTION_KEY` 或调用 `/api/sessions/revoke-all` 后，所有移动端 Access / Refresh Token 立即失效（Refresh 签名密钥同样绑定这两个 Secret）。

### 可选：从源码重新生成 `backend/worker.js`

`.dev/src/` 是网页端未合并源码，`.dev/build.mjs` 会把 HTML/CSS/JS 合并进 `renderAppPage`。仅修改网页界面时需要：

```bash
node .dev/build.mjs --write
node .dev/check.mjs
node .dev/verify-backend.mjs
```

## 二、推送到 GitHub 私有仓库

仓库已准备好为独立 Android Gradle 工程，根目录直接执行 GitHub Actions 的 `./gradlew` 命令，无需配置 `working-directory`。

```bash
git init -b main
git config user.name "Your Name"
git config user.email "you@example.com"
git add .
git commit -m "feat: mobile bearer auth + native Android app + CI"
git remote add origin https://github.com/<你的用户名>/muse-vault.git
git push -u origin main
```

如果远程仓库已由 GitHub 网页创建为私有仓库（本交付对应：`https://github.com/Tom984484/muse-vault`），只需设置 remote 后推送。认证可使用 GitHub CLI、Git Credential Manager，或带 `repo` + `workflow` 权限的临时 Token；**不要**把 Token 写入 remote URL 并提交到任何文件。

## 三、从 GitHub Actions 下载编译好的 APK

1. 推送到 `main`、推送 `v*` Tag，或在仓库 **Actions → Build Android APK → Run workflow** 手动触发。
2. 打开仓库 **Actions** 页面，进入最新一次 `Build Android APK` 运行。
3. 页面底部 **Artifacts** 下载：
   - `AccountVault-APK-run-<运行号>.zip`
   - 包内固定包含 `AccountVault-<ref>-debug.apk`（可直接安装测试）。
   - 已配置签名 Secrets 时还包含 `AccountVault-<ref>-release.apk`（可安装的正式 Release）；未配置时仍会产出 `-release-unsigned.apk`，但不可直接安装。
4. 推送 `v*` Tag 时，工作流会自动创建 GitHub Release，并在 Release 附件中附带本次生成的 APK：

```bash
git tag v1.2.1
git push origin v1.2.1
```

构建流程：`./gradlew testDebugUnitTest` → `./gradlew assembleDebug` → `./gradlew assembleRelease`。四个签名 Secrets 全部存在时 Release 使用正式密钥签名；未配置时仍会生成未签名 Release 供检查，Debug APK 始终可安装。

## 四、可选：配置 Release 签名 Secrets

1. 在本地生成（或使用已有）JKS 签名文件，切勿提交到仓库：

```bash
keytool -genkeypair -v -keystore release.keystore -alias muse \
  -keyalg RSA -keysize 2048 -validity 10000
```

2. 将 keystore 转为无换行的 Base64：

```bash
# Linux / macOS
base64 -w0 release.keystore > release.keystore.b64
```

```powershell
# Windows PowerShell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("release.keystore")) |
  Set-Content -NoNewline -Encoding ascii release.keystore.b64
```

3. GitHub 仓库 → **Settings → Secrets and variables → Actions → New repository secret**，添加四个 Secret（名称必须完全一致）：

   | Secret 名称 | 内容 |
   |---|---|
   | `ANDROID_KEYSTORE_BASE64` | `release.keystore.b64` 的全部内容 |
   | `KEYSTORE_PASSWORD` | keystore 密码 |
   | `KEY_ALIAS` | 密钥别名（上例为 `muse`） |
   | `KEY_PASSWORD` | 密钥密码（通常与 keystore 密码一致） |

4. 提交任一变更或手动触发工作流。`android/build.gradle.kts` 会读取 `ANDROID_KEYSTORE_PATH` / `KEYSTORE_PASSWORD` / `KEY_ALIAS` / `KEY_PASSWORD` 环境变量并启用 `signingConfigs.release`。四个 Secrets 任一缺失时不会启用签名，流程仍成功。

## 五、Android App 使用说明

- **首次登录方式一**：输入自己的 Worker 根地址（不硬编码任何服务器地址；自动补全 `https://` 并去掉末尾 `/`；显式 `http://` 会被拦截），输入管理员密码。主密码仅在 `POST /api/mobile/login` 请求中使用一次，不写入 SharedPreferences。
- **首次登录方式二（扫码）**：网页端 **安全设置 → 绑定手机** 生成二维码；App 登录页右上角 **扫码登录** 直接在 App 内打开 CameraX 预览并用纯 ZXing 解码，不跳转系统相机或 Google Code Scanner，首次使用会申请一次 CAMERA 运行时权限；无 Google 服务的国产安卓也能扫码，也可手动输入地址与密码。
- **长期免登录**：启动时自动使用 Refresh Token 静默轮换 Access Token；网络暂时不可用时保留本地 Refresh Token，可点“重试自动登录”。Access Token 过期时 OkHttp `Authenticator` 会自动刷新并重试原请求。
- **账号总览**：登录后默认进入「账号总览」，展示运行状态环、全部账号 / 标签分组 / 已启用 2FA / 未分组统计、分组账号分布与最近 6 条快速入口；不会一打开就把所有账号铺满屏幕。「全部账号」及各标签仍可从侧边抽屉进入。
- **无感分页**：App 首屏仅请求 40 条，距离底部剩 5 条时静默追加下一页，不显示分页条；服务端完成分组/搜索/排序，并用 generation 丢弃迟到的旧响应。几千个账号也不会一次性解密传输或占用前端内存。
- **界面**：`ModalNavigationDrawer` 分组导航；紧凑双层列表 + 实时 TOTP 胶囊（点击复制，Toast 提示）；卡片视图、搜索、排序、下拉更多菜单；账号详情底部抽屉按需调用 `/api/accounts/:id/reveal` 才显示明文。
- **TOTP**：批量 `GET /api/totp?windows=4&ids=...`，使用 `serverNow` 与服务端返回窗口做本地时钟校准；每秒刷新，最后 5 秒标红；退到后台由生命周期暂停定时器。
- **标签 / 文本导入导出 / 加密备份**：在新增/编辑账号里点「添加」会直接调用与标签管理相同的 `POST /api/tags`，成功后立刻出现在候选区并自动勾选；标签管理与常用平台快捷添加；文本导入导出只在具体标签或“未分组”出现；导出需二次验证管理员密码；加密 JSON 备份支持跳过 / 另存 / 覆盖三种冲突策略。
- **扫一扫登录网页 / 双端设备管理**：App 侧边抽屉提供「扫一扫登录网页」；扫码后先展示浏览器、系统、掩码 IP 与有效期，确认时支持生物识别/设备凭据，再以 Bearer 调用 `/api/qr-login/approve`。网页登录页新增「手机扫码登录」Tab，90 秒二维码与 `poll_secret` 分离，确认后自动进入账号保险箱。两端的安全设置都可查看并逐个清退浏览器和手机登录态。
- **安全设置**：启动生物识别锁（指纹/面容/设备凭据）、禁止截屏（`FLAG_SECURE`，默认开启）、剪贴板自动清空（15/30/60 秒/关闭，清空前核对内容未被覆盖）、查看并踢出已登录设备。

### 构建环境

- 语言 / UI：Kotlin 2.2.21、Jetpack Compose（BOM 2025.05.01）、Material 3、Navigation Compose
- 网络：OkHttp 4.12.0 + Retrofit 2.11.0 + Kotlinx Serialization 1.9.0
- 存储：AndroidX Security Crypto `EncryptedSharedPreferences` + Android Keystore
- 扫码：App 内 CameraX `1.4.2`（core/camera2/lifecycle/view）+ ZXing core `3.5.3`，不依赖 Google Play 服务；CAMERA 权限按运行时申请
- `minSdk 26`、`targetSdk 35`、`compileSdk 35`、JDK 17、Gradle 8.14.8、AGP 8.13.2
- 手动 DI 容器（不引入 Hilt/KAPT，保持编译链简单可控）

## 六、安全注意事项

- 请使用 HTTPS 自定义域或 `*.workers.dev` 地址；App 已关闭明文流量（`usesCleartextTraffic=false` + `network_security_config`）。
- `ENCRYPTION_KEY` 一旦变更旧密文将无法解密；`ADMIN_PASSWORD` / `ENCRYPTION_KEY` 变更会立即让所有移动端令牌失效，这是预期安全行为。
- pairing 二维码等同于 60 秒短期登录凭证：仅在自己的设备上扫描，不要截图或转发；后端会在使用或过期后立即删除配对码记录。
- `.gitignore` 已排除 `*.jks`、`*.keystore`、`keystore.properties`、本地 D1 测试库与构建产物；请始终确认 `git status` 中没有密钥或签名文件。
