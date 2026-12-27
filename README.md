# 账号保险箱（AccountVault）

账号保险箱（AccountVault）是一个自托管的账号与 2FA 管理工具：后端是部署在 Cloudflare Workers 上的单文件 Worker，使用 D1（SQLite）保存数据，同时提供网页端界面与移动端 API；客户端是使用 Kotlin + Jetpack Compose 编写的原生 Android App（应用名「账号保险箱（AccountVault）」）。

- 账号、密码、2FA 种子、会话、登录限流、移动设备记录与扫码配对码都以加密记录写入 D1。
- 管理员密码不保存在任何客户端或数据库中，只在登录、导出等操作中作为请求参数使用一次。
- Android App 不内置服务器地址，由使用者在登录页填写自己的 Worker 根地址。

## 功能

- **账号管理**：新增、编辑、删除账号；保存账号名、邮箱、密码、2FA 种子（支持 `otpauth://` 链接或 Base32 种子）与多个标签。
- **标签分组**：自定义标签的创建、重命名、删除；标签随账号列表一起返回。
- **2FA / TOTP**：支持 SHA-1、SHA-256、SHA-512，6 位或 8 位验证码，15–300 秒周期；由服务端按服务器时间批量生成并预取多个时间窗口，客户端据此校准并每秒倒计时。
- **账号总览**：展示运行状态、账号总数、启用 2FA 数、标签分布与最近使用的账号；列表支持搜索、排序、列表/卡片视图。
- **无感分页（App）**：首屏按页读取，接近底部时自动追加下一页，筛选、搜索与排序都在服务端完成。
- **批量文本导入 / 导出**：按标签（或未分组）导入 `账号----密码----2FA种子` 格式文本；导入文件按原始字节限长 2 MiB；导出前需再次验证管理员密码。
- **加密 JSON 备份**：导出前验证管理员密码；导入前校验格式、HMAC 与解密结果，校验失败不会修改现有数据；密钥轮换期间可用 `ENCRYPTION_KEY_OLD` 解密旧备份并以当前主密钥重新加密入库；冲突策略支持跳过、另存为新记录、覆盖。备份文件按原始字节限长 2 MiB。
- **双端登录态**：
  - 网页端：管理员密码登录，HttpOnly Cookie 会话（8 小时绝对有效期、30 分钟空闲超时），写操作需要 CSRF Token。
  - App：管理员密码登录或网页端生成一次性二维码扫码绑定；15 分钟 Access Token + 60 天滑动 Refresh Token，刷新时轮换 Refresh Token，检测到旧令牌重放会吊销该设备会话。
- **手机扫码登录网页**：网页登录页生成 90 秒有效二维码，App 扫码后先展示浏览器、系统与掩码 IP 摘要，确认（与 Android Keystore `CryptoObject` 绑定的强生物识别/设备凭据；不可用或校验失败时改为输入应用内管理员密码，由服务器验证）后网页获得登录态。
- **设备与会话管理**：网页与 App 都能查看已登录的浏览器会话与移动设备，并逐个清退或撤销全部会话。
- **App 内扫码**：使用 CameraX 相机预览 + 纯 ZXing 解码，不依赖 Google Play 服务；首次使用申请 CAMERA 运行时权限。
- **App 本机保护**：应用启动锁使用与 Android Keystore 绑定的生物识别/设备凭据（`CryptoObject`），不可用或校验失败时改为输入应用内管理员密码；禁止截屏（`FLAG_SECURE`，默认开启）；剪贴板到期清除（尽力而为，可选关闭/15/30/60 秒），Android 13 及以上复制的内容会标记为敏感；深色/浅色/跟随系统外观。

## 技术栈

| 部分 | 技术 |
|---|---|
| 后端 | Cloudflare Workers（ES Module，单文件 `backend/worker.js`）、Cloudflare D1、Web Crypto（AES-256-GCM、HKDF-SHA256、HMAC） |
| 网页端 | 原生 HTML / CSS / JavaScript（无构建框架，DOM API 渲染，Nonce CSP） |
| Android | Kotlin 2.2.21、Jetpack Compose（BOM 2025.05.01）、Material 3、Navigation Compose、ViewModel + StateFlow |
| 网络 | OkHttp 4.12.0、Retrofit 2.11.0、Kotlinx Serialization 1.9.0 |
| 存储 | AndroidX Security Crypto `EncryptedSharedPreferences` + Android Keystore |
| 扫码 | CameraX 1.4.2（core / camera2 / lifecycle / view）+ ZXing core 3.5.3 |
| 构建 | Gradle 8.14.8、Android Gradle Plugin 8.13.2、JDK 17、`minSdk 26`、`targetSdk 35`、`compileSdk 35` |
| CI | GitHub Actions（Android Lint、单元测试、Debug APK、仅签名 Release APK、Tag 自动发布） |

## 目录结构

```text
.
├── .dev/                          # 网页前端模板源与本地校验脚本（不参与部署）
│   ├── src/
│   │   ├── page.html              # 网页 HTML 模板
│   │   ├── style.css              # 网页样式
│   │   ├── app.js                 # 网页交互逻辑
│   │   └── qrcode.js              # qrcode-generator（MIT，离线生成二维码 SVG）
│   ├── build.mjs                  # 合成 renderAppPage（--write）或校验一致性（--check）
│   ├── check.mjs                  # 静态自检 id / class / 内联事件（含 qrcode.js）
│   └── run.mjs                    # 基于 node:sqlite 的本地 Worker 运行器
├── .github/workflows/
│   └── build-android.yml          # Lint / 单元测试 / Debug APK / 签名 Release APK / Tag Release
├── android/
│   ├── build.gradle.kts           # 模块配置、依赖与可选 Release 签名
│   ├── proguard-rules.pro         # Release 混淆/保留规则
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml
│       │   ├── java/com/muse/vault/
│       │   │   ├── MainActivity.kt        # 入口、应用锁、FLAG_SECURE
│       │   │   ├── MuseVaultApp.kt        # Application 与手动依赖容器
│       │   │   ├── core/                  # 网络、存储、TOTP、扫码解码、模型
│       │   │   └── ui/                    # Compose 根、ViewModel、主题、各页面/弹层
│       │   └── res/                       # 图标、颜色、主题、网络安全配置
│       └── test/java/com/muse/vault/      # JVM 单元测试
├── backend/
│   ├── worker.js                  # 完整单文件 Worker（网页端 + API + 后台任务逻辑）
│   └── wrangler.toml.example      # Wrangler 部署配置示例
├── docs/
│   ├── API.md                     # HTTP API 说明与示例
│   └── DEVELOPMENT.md             # 开发、构建、发布流程
├── gradle/wrapper/                # Gradle Wrapper（8.14.8，发行包 SHA-256 校验）
├── build.gradle.kts               # 根工程插件版本
├── settings.gradle.kts            # 工程名与 :android 模块
├── gradle.properties
├── gradlew / gradlew.bat
├── .gitignore / .gitattributes
├── LICENSE                        # MIT 许可证全文
└── README.md
```

## 部署

### 前置条件

- 一个 Cloudflare 账号，已启用 Workers 与 D1。
- 一个 D1 数据库（Cloudflare Dashboard → **Storage & Databases → D1** 创建）。
- 构建 Android App 需要 GitHub 仓库（使用 Actions）或本地 JDK 17 与 Android SDK 35。

### 1. 绑定 D1 数据库

在 Worker 的 **Settings → Bindings** 添加 D1 数据库绑定，变量名必须为 `DB`。

首次请求会由 Worker 自动创建所需表（`muse_accounts`、`admin_sessions_v2`、`login_limits_v2`、`vault_meta`、`mobile_devices_v2`、`mobile_pair_codes_v2`、`qr_auth_v2`），并幂等执行历史明文表的迁移；不需要手工建表。

### 2. 配置变量与 Secret

在 Worker 的 **Settings → Variables and Secrets** 配置以下内容。密钥请使用 **Secret**，不要写成明文变量或提交到仓库。

| 名称 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `DB` | D1 绑定 | 是 | D1 数据库绑定，变量名必须为 `DB` |
| `ADMIN_PASSWORD` | Secret | 是 | 管理员密码，网页端与 App 共用。至少 6 位，且包含大写字母、小写字母、数字、特殊字符；建议 16 位以上随机密码 |
| `ENCRYPTION_KEY` | Secret | 是 | 数据加密主密钥，UTF-8 字节长度至少 32 字节的高强度随机字符串。用于加密所有新写入的数据与备份；须与当前数据所用主密钥一致，或在受控轮换期间配合 `ENCRYPTION_KEY_OLD` 读取旧数据，否则旧数据无法解密 |
| `ENCRYPTION_KEY_OLD` | Secret | 否 | 仅在受控密钥轮换期间设置：记录、登录态等旧密文用当前主密钥解密失败时只读回退到该密钥；恢复旧备份时会先用旧密钥验 HMAC 再解密，并以当前 `ENCRYPTION_KEY` 重新加密入库。全部数据升级并验证后应移除 |
| `ALLOW_INSECURE_LOCAL_DEV` | 变量 | 否 | 仅本地开发用；值为 `true` 且请求主机为回环地址（`localhost`、`127.0.0.1`、`::1`）时才跳过 HTTPS 强制并允许非 Secure Cookie，其他主机即使设置也仍强制 HTTPS。**不要在生产环境设置** |

修改 `ADMIN_PASSWORD` 或 `ENCRYPTION_KEY` 会使所有网页会话、移动端 Access/Refresh Token 立即失效。

### 3. 部署 Worker

#### 方式 A：Cloudflare Dashboard

1. 打开 Cloudflare Dashboard → **Workers & Pages** → 目标 Worker → **Edit code**。
2. 用 `backend/worker.js` 的全部内容替换并 **Deploy**。
3. 确认第 1、2 步的 D1 绑定和 Secret 已配置并保存（修改后需要 Deploy）。
4. 打开 `https://<你的 Worker 域名>/`，使用 `ADMIN_PASSWORD` 登录。

#### 方式 B：Wrangler CLI

```bash
cp backend/wrangler.toml.example backend/wrangler.toml
# 编辑 backend/wrangler.toml：把 database_id 换成真实 D1 Database ID
npx wrangler deploy --config backend/wrangler.toml

# 首次部署或轮换 Secret 时执行：
npx wrangler secret put ADMIN_PASSWORD --config backend/wrangler.toml
npx wrangler secret put ENCRYPTION_KEY --config backend/wrangler.toml
```

`backend/wrangler.toml` 已在 `.gitignore` 中忽略，不要提交真实数据库 ID 或任何 Secret。

### 4. 构建 Android App

#### GitHub Actions

工作流 `.github/workflows/build-android.yml` 在以下情况运行：推送到 `main`、推送 `v*` Tag、在 Actions 页面手动触发。每次运行都会执行 Android Lint（`lintDebug`）与 JVM 单元测试（`testDebugUnitTest`）。

1. 将仓库推送到 GitHub（私有或公开均可）。
2. 推送到 `main` 或手动触发后，在仓库 **Actions → Build Android APK** 查看运行结果，在运行页面底部的 **Artifacts** 下载：
   - `AccountVault-debug-APK`：非 Tag 运行始终上传，内含 `AccountVault-<ref>-debug.apk`（可直接安装）。
   - `AccountVault-release-APK`：仅当四个签名 Secret 全部配置时上传，内含 `AccountVault-<ref>-release.apk`（已签名的 Release APK）。
   - 未配置签名 Secret 时不构建 Release，也不会上传未签名 Release 包。
3. 推送 `v*` Tag 即发布正式版本。Tag 运行要求四个签名 Secret 全部存在，缺少任意一个时工作流会在构建前明确报错退出，不产出 APK，也不会创建 GitHub Release。签名齐全时：

   ```bash
   git tag v1.3.0
   git push origin v1.3.0
   ```

   - 该次运行只构建并上传已签名的 Release APK，Artifact `AccountVault-release-APK` 只包含 `AccountVault-<ref>-release.apk`。
   - 独立的发布 Job 只下载该 Artifact，自动创建 GitHub Release 并仅附带这一个签名 APK；Tag 运行不构建、不上传 Debug 或未签名包。

`<ref>` 为 `GITHUB_REF_NAME`（分支名或 Tag 名，`/` 替换为 `-`）。未签名 Release 不进入 Tag Artifact 或 GitHub Release。

#### 本地构建

```bash
./gradlew lintDebug
./gradlew testDebugUnitTest
./gradlew assembleDebug
./gradlew assembleRelease
```

要求 JDK 17 与 Android SDK 35 / Build Tools 35.0.0。Debug APK 的 `applicationId` 带 `.debug` 后缀；Release 默认由 R8 混淆并压缩资源，Android Lint 错误会阻断构建。本地 `assembleRelease` 未设置签名环境变量时生成的是未签名 Release APK，仅供本机检查，不能直接安装或对外发布；GitHub Actions 不构建、不上传未签名 Release。Release 签名、Lint 与 CI 细节见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

### 5. 配置 Release 签名

对 `main` 推送与手动触发，签名配置是可选的：四个 Secret 全部存在时额外产出已签名 Release APK；未配置时只产出 Debug APK。对 `v*` Tag，四个 Secret 全部为必填，缺少任意一个都会在构建前失败，不会产出或发布任何 Release。

在 GitHub 仓库 **Settings → Secrets and variables → Actions** 添加以下四个 Repository Secret：

| Secret 名称 | 内容 |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | Release keystore 文件的无换行 Base64 |
| `KEYSTORE_PASSWORD` | keystore 密码 |
| `KEY_ALIAS` | 密钥别名 |
| `KEY_PASSWORD` | 密钥密码 |

CI 仅在四个 Secret 全部存在时把 keystore 解码到运行器的临时目录 `$RUNNER_TEMP/release.keystore`，并通过 `ANDROID_KEYSTORE_PATH` 传给 `android/build.gradle.kts`。签名的 Release APK 经 `apksigner` 校验通过后才会作为 `AccountVault-release-APK` 上传；该 Job 结束时无论成功或失败都会删除临时 keystore。本地生成 keystore、编码方式与签名变量说明见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#release-签名)。

## 使用方法

### 网页端

1. 打开 Worker 根地址，输入 `ADMIN_PASSWORD` 登录。
2. 通过侧栏在「全部账号」「未分组」与自定义标签之间切换；支持搜索、排序、列表/卡片视图与分页。
3. 右上角「新增账号」填写账号、邮箱、密码、2FA 种子（可直接粘贴 `otpauth://` 链接）和标签；标签可在新增时直接创建。
4. 在设置中可以：
   - 生成绑定手机的 60 秒一次性二维码（**安全设置 → 绑定手机**）；
   - 使用「手机扫码登录」登录页 Tab；
   - 查看并清退已登录的浏览器与手机；
   - 设置空闲自动锁定时长、主题、剪贴板清除等偏好；
   - 导出/导入加密 JSON 备份、按标签导入导出文本、查看是否有记录仍是 v1 密文并提供「升级密文」。
5. 主动退出会等待服务端确认撤销；服务端未确认或网络失败时不会切换为已退出界面，而是提示重试（撤销失败时服务端仍会清除浏览器 Cookie，但响应为非 2xx）。退出成功、会话失效或空闲超时会清除网页中的敏感缓存并返回登录页；若此前复制过敏感内容且启用了剪贴板清除，还会在能确认剪贴板内容未被改动时尝试清空。

### Android App

1. **登录方式一（服务器地址 + 密码）**：输入 Worker 根地址（例如 `https://vault.example.com`；可省略 `https://` 自动补全）。只接受公网 HTTPS 根地址：`http://`、路径、查询串、片段、用户名密码，以及本机回环、私有/链路本地/保留 IP、单标签主机、`localhost`/`.local`/`.internal`/`.example` 等本地保留域和常见 DNS 重绑定通配域名都会被拒绝（按主机名字面量判断，不解析 DNS）。输入管理员密码登录。
2. **登录方式二（扫码绑定）**：在网页端「安全设置 → 绑定手机」生成二维码，在 App 登录页点右上角「扫码登录」，在 App 内相机预览中扫描。首次使用会申请相机权限。二维码中的服务器地址同样必须是合格的公网 HTTPS 根地址；解析成功后 App 会先弹出确认框，展示规范化后的目标主机名与完整源站，只有手动点「确认并绑定」才会向该服务器发送配对请求并保存为当前服务器，取消不会发起请求，也不会更改当前服务器地址。扫码结果格式不符或地址无效会给出提示。
3. **默认页「账号总览」**：展示状态环、账号总数、启用 2FA 数、未分组数与标签分布；从侧边抽屉进入全部账号或某个标签。
4. **账号列表**：下拉到底部自动加载下一页；支持搜索、排序、列表/卡片切换、展开详情。密码与 2FA 种子默认打码，点击「显示」才向服务端读取明文；「隐藏」或离开页面/退到后台会清空内存中的明文。
5. **2FA 验证码**：列表内每秒刷新，点击可复制；窗口切换前自动预取下一批验证码。
6. **「扫一扫登录网页」**：抽屉中打开扫码界面，扫描网页登录页的二维码；确认页会显示浏览器、系统、掩码 IP 与时间信息。确认使用与 Android Keystore `CryptoObject` 绑定的强生物识别/设备凭据；设备不支持、Keystore 挑战不可用或校验失败时，改为在应用内输入管理员密码，由服务器通过 `POST /api/mobile/reauth` 仅验证密码后完成批准。
7. **标签、文本导入导出、加密备份**：在对应入口按标签操作；导出与备份都需要再次输入管理员密码。
8. **安全设置**：应用启动锁（与 Keystore 绑定的强生物识别/设备凭据；不可用或校验失败时以应用内管理员密码解锁）、禁止截屏、剪贴板自动清除时长、已登录设备列表与退出当前设备。

### 文本导入格式

每行一条：

```text
账号----密码----2FA种子
账号----密码
账号----邮箱----密码----2FA种子
```

- 分隔符为四个连字符 `----`。
- 2FA 种子可留空，可以是 Base32 或 `otpauth://totp/...` 链接。
- 同一批或与已有账号重复时按「账号 / 邮箱」匹配：密码用新行；没写种子或邮箱的行保留已有的种子与邮箱。
- 单次最多 500 行；要移除 2FA 请在编辑界面使用「清除 2FA」。
- 文本导入只作用于当前标签或「未分组」。
- 新填或修改的账号名、邮箱、密码不得包含 `----` 或换行符（会破坏文本导出格式）；含有这些字符的凭据请使用加密 JSON 备份保存，历史已有的此类记录仍可原样读取。
- 批量文本导出遇到账号名（账号为空时取邮箱）、密码或 2FA 种子含 `----` 或换行符的旧记录会跳过该条，并在响应中返回 `unsafeCount` 与 `warning`；需要完整导出时请使用加密 JSON 备份。

### 加密备份

- 备份是包含所有账号（含标签与 2FA 配置）的加密 JSON，使用导出时的 `ENCRYPTION_KEY` 与备份内随机 salt 派生密钥并带完整性 HMAC。
- 导出前验证管理员密码；导入时先验证管理员密码，再校验格式、HMAC 并全部解密成功，所有记录通过校验后才会写入，任一步失败都不会改动现有数据。
- 密钥轮换期间，若当前 `ENCRYPTION_KEY` 无法验证旧备份的 HMAC，且配置了不同的 `ENCRYPTION_KEY_OLD`，会先用旧密钥验 HMAC 并解密，再以当前 `ENCRYPTION_KEY` 将记录重新加密入库。`ENCRYPTION_KEY_OLD` 只用于读取旧数据，新写入一律使用当前主密钥。
- 冲突策略：`skip`（跳过，保留现有记录）、`merge-new`（保留现有记录，把备份记录另存为新记录）、`overwrite`（用备份覆盖现有记录）。
- 批量导入、恢复与升级按不超过 100 条分片写入并逐条核对影响行数；并发修改导致版本冲突时不会覆盖对方的新数据，会返回冲突明细或部分成功结果，不会静默计为成功。
- 网页端与 Android 端导入文本文件或加密备份文件时，均按原始字节限长 2 MiB（2,097,152 字节）：网页端在读取前检查 `File.size`，Android 端按 8 KB 分块流式读取并在超限时立即中止。超过上限的文件不会上传或写入，并会提示文件过大。服务端 JSON 请求体上限同为 2 MiB；文件接近上限时 JSON 转义膨胀可能触发服务端 413 明确报错，不会导致页面或应用卡死。

## API 示例

完整的接口清单、认证方式与字段说明见 [docs/API.md](docs/API.md)。所有接口根地址为 Worker 根地址，请求体必须是 `Content-Type: application/json`，生产环境强制 HTTPS。

### 网页端会话（Cookie + CSRF）

```bash
BASE="https://vault.example.com"

# 登录：响应返回 csrfToken，并通过 Set-Cookie 下发 __Host-muse_session
curl -sS -c cookies.txt \
  -H "Content-Type: application/json" \
  -H "Origin: $BASE" \
  -d '{"password":"<ADMIN_PASSWORD>"}' \
  "$BASE/api/login"

# 读取账号（GET 不需要 CSRF）
curl -sS -b cookies.txt "$BASE/api/accounts?limit=40&offset=0"

# 写操作需要在 Origin 之外再带 X-CSRF-Token
curl -sS -b cookies.txt \
  -H "Content-Type: application/json" \
  -H "Origin: $BASE" \
  -H "X-CSRF-Token: <csrfToken>" \
  -d '{"account":"demo@example.com","email":"demo@example.com","password":"<PASSWORD>","totp_secret":"JBSWY3DPEHPK3PXP","tags":["Demo"]}' \
  "$BASE/api/accounts"
```

### 移动端 Bearer 会话

```bash
# 登录：deviceId 需匹配 ^[A-Za-z0-9_-]{16,128}$
curl -sS \
  -H "Content-Type: application/json" \
  -d '{"password":"<ADMIN_PASSWORD>","deviceId":"android-demo-device-0001","deviceName":"Demo Phone"}' \
  "$BASE/api/mobile/login"

# 之后每个请求带 Access Token
curl -sS -H "Authorization: Bearer <accessToken>" \
  "$BASE/api/accounts?limit=40&offset=0&group=__ALL__&sort=updated"

# Access Token 过期后轮换 Refresh Token（旧 Refresh Token 会立即失效）
curl -sS \
  -H "Content-Type: application/json" \
  -d '{"deviceId":"android-demo-device-0001","refreshToken":"<refreshToken>"}' \
  "$BASE/api/mobile/refresh"
```

移动端认证接口（`/api/mobile/login`、`/api/mobile/refresh`、`/api/mobile/pair/exchange`）拒绝任何带 `Origin` / `Referer` / `Sec-Fetch-*` 的浏览器来源请求。

### 管理员密码二次确认（Bearer）

应用内管理员密码回退与其他二次验密使用 `POST /api/mobile/reauth`：只接受已登录的移动端 Bearer，请求体 `{ "password": "<ADMIN_PASSWORD>" }`。成功仅返回 `{ "ok": true }`，不返回新令牌、不轮换或延长当前 Access/Refresh Token；密码错误返回 401（`code: invalid_password`），限流时返回 429 与 `Retry-After` / `retryAfterSeconds`。

```bash
curl -sS -X POST \
  -H "Authorization: Bearer <accessToken>" \
  -H "Content-Type: application/json" \
  -d '{"password":"<ADMIN_PASSWORD>"}' \
  "$BASE/api/mobile/reauth"
```

### 登出与撤销的失败语义

- `POST /api/logout`：D1 撤销会话失败返回 HTTP 500、`code: logout_failed`，响应仍下发过期 Cookie 清除浏览器凭证；会话已不存在视为成功。网页主动退出仅在服务端确认成功（或 401 已失效）后切换为已退出界面，否则提示重试。
- `POST /api/sessions/revoke-all`：依次撤销网页会话、移动设备、尚未使用的配对码与扫码登录状态；任一步失败（抛错、D1 返回 `success: false` 或缺少数值 `meta.changes`）返回 HTTP 500、`code: revoke_all_failed` 且不清 Cookie，四条删除全部确认成功才清 Cookie。
- `DELETE /api/sessions/:id` 与 `DELETE /api/mobile/devices/:deviceId` 删除失败分别返回 HTTP 500、`code: session_delete_failed` / `device_delete_failed`；移动端 `POST /api/mobile/logout` 失败返回 HTTP 500、`code: logout_failed`。不存在的单会话或设备返回 404。

## 配置说明

### Worker 端

- `backend/wrangler.toml.example`：Wrangler 配置模板；复制为 `backend/wrangler.toml` 后填写真实 `database_id`。`compatibility_date = "2026-01-01"`。
- 变量与 Secret 见「部署 → 2. 配置变量与 Secret」。
- 限流参数（写在 `backend/worker.js` 顶部常量中）：网页与移动端密码登录共用单 IP 限流，15 分钟窗口内最多 5 次尝试，超过后锁定并指数退避（60 秒起、最长 1 小时）；全站窗口内失败超过 12 次后仅对失败响应增加延迟（上限 2 秒）。限流状态写入发生并发冲突且重试耗尽时按失败关闭处理，直接拒绝并给出至少 3 秒的保底等待。
- 二次验密使用与主登录隔离的独立限流命名空间：按「网页会话或移动设备 + 客户端 IP」计数，15 分钟窗口内最多 5 次尝试，超限后同样指数退避（60 秒起、最长 1 小时）；成功后只清零该命名空间。适用接口为 `POST /api/mobile/reauth`、批量文本导出、备份导出、备份导入与 v1 密文升级。成功或失败均不会重置主登录计数。
- 未认证辅助端点另有按 IP 的宽松固定窗口限流（每分钟）：移动端刷新 60 次、配对码兑换 30 次、扫码登录轮询 120 次；登录二维码创建为每 IP 15 分钟 20 个，均与主登录、二次验密计数隔离。
- 过期限流、网页会话、移动设备、配对码与扫码登录记录由后台粗粒度维护清理：只通过 `ctx.waitUntil` 调度，每个 isolate 最多每 5 分钟触发一次，按 ≤100 条分片条件删除；请求热路径只校验当前单条记录是否过期，不在每次请求中全表清理。
- 会话时长：网页会话 8 小时绝对有效期 / 30 分钟空闲超时；移动端 Access Token 15 分钟、Refresh Token 60 天滑动有效期；手机绑定配对码 60 秒；网页扫码登录二维码 90 秒、轮询间隔 2 秒。

### Android 端

- 服务器地址由登录页输入或由绑定二维码提供并规范化：自动补 `https://`、去掉末尾 `/`、拒绝 `http://` 与带路径/查询串/用户信息/片段的地址，只接受公网 HTTPS 根地址（回环、私有、链路本地、组播、文档/保留网段、单标签主机、本地保留域及常见 DNS 重绑定通配域名均拒绝）。
- 应用设置与设备凭证保存在 Android Keystore 主密钥保护的 `EncryptedSharedPreferences` 中：主题、应用启动锁、禁止截屏、剪贴板清除秒数（`0/15/30/60`）。应用启动锁在具备强生物识别/设备凭据时优先使用 Keystore 绑定的系统认证；没有可用生物识别的设备也可启用，此时每次解锁改为输入管理员密码并由服务器验证。服务器令牌写入使用同步 `commit()`；Keystore 主密钥失效或加密存储损坏时只清理本应用的加密首选项与对应主密钥别名后重建，不降级为明文，重建后旧令牌失效并要求重新登录。
- 版本信息位于 `android/build.gradle.kts` 的 `versionCode` / `versionName`。

### 网页端模板

`backend/worker.js` 中的 `renderAppPage` 可由 `.dev/src/` 重新生成；其余部分（加解密、TOTP、数据库、认证、业务 API 等）直接以 `backend/worker.js` 为准。流程见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

## 已知限制

- 单管理员模型：只有一个 `ADMIN_PASSWORD` 共享口令，没有多用户、角色或按账号的权限隔离。
- 丢失 `ENCRYPTION_KEY`（或 `ADMIN_PASSWORD` 被重置且没有备份）时无法恢复加密数据；本项目不提供密钥托管或找回机制。
- `ENCRYPTION_KEY` 变更后，旧记录密文需要临时配置 `ENCRYPTION_KEY_OLD` 才能读取，并在网页端执行「升级密文」完成重加密后再移除旧密钥；旧备份也可在该轮换期间用 `ENCRYPTION_KEY_OLD` 恢复并以新主密钥重新加密。`ENCRYPTION_KEY_OLD` 仅用于读取，不能替代当前主密钥。
- 生产环境强制 HTTPS（只以 Worker 实际收到的请求协议为准，不信任 `X-Forwarded-Proto`）；HTTP 仅在本地开发标志 `ALLOW_INSECURE_LOCAL_DEV=true` 且请求主机为回环地址时可用，该模式不安全且只应在本机使用。
- 网页端与 App 的剪贴板清除均受浏览器/Android 系统限制，只能尽力而为，不保证 100% 清空。
- App 扫码只支持使用设备相机实时扫描，不提供从相册选择图片识别。
- Android 最低支持 Android 8.0（API 26）；Release 签名需自行保管 keystore，丢失后无法向同一应用升级。
- 网页前端与 Worker 同处一个文件；修改 `.dev/src` 后必须重新生成 `renderAppPage`，否则部署的仍是旧模板。
- 文本导入单次最多 500 行；账号名 128 字符、邮箱 254 字符、密码 512 字符、标签 32 字符、每条账号最多 20 个标签。
- 自定义标签不能使用系统保留名称：`未分组`、`全部账号`、`__overview__`、`__all__`、`__untagged__`（内部标记大小写不敏感）；新填或修改的账号名、邮箱、密码不能包含 `----` 或换行符。
- `.dev/run.mjs` 需要本机 Node.js 22.5 或更高版本（使用内置 `node:sqlite`）；`.dev/build.mjs`、`.dev/check.mjs` 也需要 Node.js。这些脚本不属于部署依赖。

## License

本项目**原创代码**以 **MIT License** 授权，完整条款见 [LICENSE](LICENSE)。

Copyright (c) 2026 账号保险箱（AccountVault） contributors

第三方组件不适用原创代码的 MIT 授权，仍遵循各自许可证。完整归属声明与许可证副本见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和 [licenses](licenses/)：

- Android 通过 Maven 依赖使用 **ZXing Core 3.5.3**（Apache-2.0），未复制或修改其源码；随附上游 [LICENSE](licenses/ZXing-LICENSE.txt)、[NOTICE](licenses/ZXing-NOTICE.txt) 与标准 [Apache-2.0 全文](licenses/Apache-2.0.txt)。
- 网页端内嵌的 **qrcode-generator**（Copyright (c) 2009 Kazuhiko Arase）采用 MIT，许可副本见 [licenses/qrcode-generator-MIT.txt](licenses/qrcode-generator-MIT.txt)。
- 其他 AndroidX、Kotlin/kotlinx、OkHttp、Retrofit、Tink 等第三方依赖的许可与归属见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 免责声明

本项目按「现状」提供，不附带任何明示或暗示的担保，包括但不限于适销性、特定用途适用性与不侵权。使用者应自行评估网络服务、数据存储与安全配置的风险，并自行备份数据、`ENCRYPTION_KEY` 与签名密钥。因配置错误、密钥丢失、云服务变更或使用不当造成的损失由使用者自行承担。

## 致谢

- [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) — Kazuhiko Arase（MIT）
- [ZXing](https://github.com/zxing/zxing) — The ZXing Authors（Apache-2.0）
