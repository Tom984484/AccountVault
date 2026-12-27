# 账号保险箱（AccountVault）开发与构建指南

本文面向需要修改、构建或发布本项目的开发者。部署步骤与使用说明见根目录 [README.md](../README.md)。

## 开发环境

| 工具 | 版本 / 要求 |
|---|---|
| JDK | 17（CI 使用 Temurin 17） |
| Android SDK | `compileSdk 35`、`buildToolsVersion 35.0.0`、`minSdk 26`、`targetSdk 35` |
| Gradle | 通过 Wrapper 使用 8.14.8，`gradle-wrapper.properties` 配置发行包 `distributionSha256Sum` 校验 |
| Android Gradle Plugin | 8.13.2 |
| Kotlin | 2.2.21 |
| Node.js | 仅在修改网页模板或本地运行 Worker 时需要；`.dev/run.mjs` 要求 Node.js 22.5 或更高版本（内置 `node:sqlite`） |
| Cloudflare 工具 | 可选；使用 Wrangler 部署时需要 `npx wrangler` |

本地构建 Android 前请配置 `ANDROID_HOME`（或 `ANDROID_SDK_ROOT`）并安装对应 SDK 平台与 Build Tools。

## 仓库结构总览

- `backend/worker.js`：完整的 Cloudflare Worker 单文件，包含所有后端逻辑、网页端模板和静态图标。部署时只需要这个文件。
- `.dev/src/`：网页端模板源文件（HTML、CSS、JavaScript、二维码编码库）。只有 `renderAppPage` 这一段由它们生成。
- `.dev/*.mjs`：开发期辅助脚本，不参与部署。
- `android/`：独立的 Android Gradle 模块。
- `.github/workflows/build-android.yml`：CI 工作流。
- `docs/`：本文件与 API 文档。

## 后端：`backend/worker.js`

### 模块划分

`worker.js` 是单文件 ES Module，按 `/* ==================== MODULE: ... ==================== */` 注释分为若干逻辑段：

| 逻辑段 | 职责 |
|---|---|
| `src/crypto.js` | AES-256-GCM 加解密、HKDF-SHA256 密钥派生、HMAC 密钥派生、基于密钥的索引（`keyedIndexId`）、AAD 构造、记录密文 v1/v2 兼容读取 |
| `src/totp.js` | 纯 JavaScript RFC 6238 TOTP：Base32 解码、`otpauth://` 解析、SHA-1/256/512、6/8 位、15–300 秒周期、多窗口预取 |
| `src/database.js` | D1 表结构自动初始化、历史明文表迁移、保留标签清理、账号原始行读写、元数据读写 |
| `src/security.js` | 环境变量与密钥强度校验、HTTPS 强制、安全响应头与 Nonce CSP、请求体校验、Origin/CSRF 校验、D1 持久化登录限流 |
| `src/auth.js` | 网页端 Cookie 会话（签名、创建、验证、撤销）；移动端 Bearer 会话（Access/Refresh 令牌、轮换与重放检测）；配对码；网页扫码登录状态机；双端会话列表与清退 |
| `src/accounts.js` | 账号 CRUD、标签管理、TOTP 计算、明文按需读取、文本批量导入导出 |
| `src/backup.js` | 加密备份导出/导入、v1 密文批量升级为 v2 |
| `src/frontend.js` | 网页端 HTML/CSS/JS 模板（`renderAppPage`）与配置错误页（`renderConfigErrorPage`） |
| `src/worker.js` | `export default { fetch }` 入口与路由分发 |

模块标记仅用于组织代码；除 `renderAppPage` 外，其余代码没有外部源文件，修改时直接编辑 `backend/worker.js`。

### 数据表

`initSchema` 在每次请求前通过 `ensureDatabaseSchema` 惰性执行（同一 isolate 内只初始化一次），全部为 `CREATE TABLE IF NOT EXISTS`：

| 表 | 用途 |
|---|---|
| `muse_accounts` | 账号主表：`id`、`payload`（v2 密文）、`version`（乐观锁）；`created_at` / `updated_at` 列固定写 0，真实时间戳保存在密文内 |
| `admin_sessions_v2` | 网页端可撤销会话，`id` 为会话 sid 的密钥索引，`payload` 为密文 |
| `login_limits_v2` | 登录、二次验密、扫码登录与未认证端点宽松限流的持久化状态（密文；过期行按 ≤100 条分片惰性清理） |
| `vault_meta` | 加密元数据（自定义标签、迁移标记等） |
| `mobile_devices_v2` | 移动端长期设备会话（密文） |
| `mobile_pair_codes_v2` | 网页端生成的一次性手机绑定配对码（密文，60 秒过期） |
| `qr_auth_v2` | 手机扫码登录网页的状态记录（密文状态机） |

`initSchema` 还会幂等执行 `migrateLegacyPlaintextTables`（将历史明文表内容迁移或清理，并写入 `storage_v2_migrated` 标记）与 `cleanupReservedInternalTags`（清理历史误写入的 `__overview__` 等保留标签）。这些迁移逻辑属于既有数据兼容，不应删除。

### 加密格式

- 记录密文：`v2.<iv>.<ciphertext>`。`iv` 为 12 字节随机 IV，密文为 AES-256-GCM 输出，AAD 为 `muse_accounts|v2|<记录ID>`。
- 密钥派生：HKDF-SHA256。salt/info 常量位于 `crypto.js` 与 `auth.js` 中；改变它们会使既有密文或令牌无法解密/验签。
- `decryptRecord` 在第一条密钥失败时，若配置了 `ENCRYPTION_KEY_OLD` 会尝试旧密钥；返回的 `usedFallbackKey` 会用于引导重新加密。
- 会话、设备、限流、配对码、二维码状态等都以 `keyedIndexId(env, domain, value)` 的返回值作为主键，密文里保存实际数据。
- 每个 isolate 内对派生密钥和 TOTP HMAC 密钥做了 Map 缓存，仅缓存当前 isolate 生命周期内的派生结果。

### 认证与关键流程

- **网页会话**：`POST /api/login` 成功后写入 `admin_sessions_v2` 并下发 `__Host-muse_session`（本地开发模式为 `muse_session`）Cookie。`verifySession` 校验签名、绝对有效期（8 小时）与空闲超时（30 分钟），并节流更新活跃时间。写操作需要同时满足 `validateOrigin` 与 `X-CSRF-Token`。
- **登出与撤销语义**：`POST /api/logout` 撤销 D1 会话失败时返回 HTTP 500、`code: logout_failed`，响应仍下发过期 Cookie；会话已不存在（`changes === 0`）按成功处理。`POST /api/sessions/revoke-all` 依次撤销网页会话、移动设备、配对码与扫码登录状态，并逐条校验每次 D1 删除的返回值；抛错、`success: false` 或缺少数值 `meta.changes` 均视为失败，返回 HTTP 500、`code: revoke_all_failed` 且不清 Cookie；四条删除全部确认成功才清 Cookie。`DELETE /api/sessions/:id` 删除失败返回 HTTP 500、`code: session_delete_failed`；`DELETE /api/mobile/devices/:deviceId` 失败返回 HTTP 500、`code: device_delete_failed`；移动端 `POST /api/mobile/logout` 失败返回 HTTP 500、`code: logout_failed`。不存在的单会话/设备返回 404。网页主动退出会等待服务端确认，非 2xx（401 视为会话已失效）时不切换为已退出界面并提示重试。
- **移动端 Bearer**：`POST /api/mobile/login` 用管理员密码和设备信息创建 `mobile_devices_v2` 记录，返回 15 分钟 Access Token 与 60 天滑动 Refresh Token。Refresh Token 格式为 `m1.<generation>.<nonce>.<mac>`，数据库只存当前令牌的 HMAC 哈希与代次；`POST /api/mobile/refresh` 校验后轮换代次并以 CAS 更新，旧代次重放会删除设备记录并返回 401。
- **管理员密码二次验证**：`POST /api/mobile/reauth` 只接受移动端 Bearer，请求体 `{ password }`；通过后仅返回 `{ ok: true }`，不返回、轮换或延长任何令牌。批量文本导出（`handleBatchTextExport`）、备份导出（`handleExportBackup`）、备份导入（`handleImportBackup`）与 v1 密文升级（`handleUpgradeV1Records`）同样先经 `verifyAdminPasswordForReauth` 校验管理员密码。
- **手机绑定**：网页端 `POST /api/mobile/pair/create`（仅 Cookie 会话）生成 60 秒一次性 `pair_code`；App `POST /api/mobile/pair/exchange` 用 `pair_code`、`deviceId`、`deviceName` 换成移动端令牌，兑换使用 CAS 保证单次有效并随即删除记录。
- **手机扫码登录网页**：状态机为 `pending → scanned → approved → consumed`，记录位于 `qr_auth_v2`。`/api/qr-login/create` 与 `/poll` 由网页调用（同源 + IP 限流）；`/inspect`、`/approve` 只接受移动端 Bearer；`poll` 只在状态为 `approved` 时以 CAS 消费并下发网页 Cookie。`poll_secret` 只返回给网页内存，不进入二维码。
- **扫码登录会话**：`poll` 消费成功后、签发新网页会话前，会先撤销本次请求携带的旧 Cookie 会话，避免会话固定或残留；会话绑定依赖 HttpOnly 签名 Cookie 与服务端可撤销记录，不保存从未校验的 `ua_hash`。
- **敏感字段按需读取**：`POST /api/accounts/:id/reveal` 才返回密码/2FA 种子；`POST /api/accounts/reveal-all` 用于「全部显示明文」。
- **账号更新**：携带 `version` 做乐观锁；版本不匹配返回冲突。冻结记录（解密失败）不会被覆盖。
- **备份**：格式 `muse-vault-encrypted-backup`，版本 2；导出时由当前 `ENCRYPTION_KEY` 与备份内随机 salt 派生密钥，带 HMAC 完整性校验与 AAD。恢复时先对当前 `ENCRYPTION_KEY` 验 HMAC 并解密；失败且配置了非空且不同的 `ENCRYPTION_KEY_OLD` 时，才对旧密钥重新执行完整的 HMAC 验签与 AES-GCM 解密。解密出的记录一律使用当前 `ENCRYPTION_KEY` 重新加密为 v2 密文入库，响应中的 `usedOldKey` 表示本次读取使用了旧密钥。
- **TOTP 链接解析**：`otpauth://totp/...` 的标签路径含非法百分号编码（如 `%E0%A4%A`）时返回结构化 400 字段错误「otpauth:// 链接的标签编码无效」，不会抛出 `URIError` 变成 500；种子、算法、位数、周期等校验失败同样以字段错误返回。

### 批量写入与响应语义

- 批量文本导入、标签重命名/删除、备份恢复与 v1 密文升级按 ≤100 条分片写入，并逐条校验 `meta.changes`；并发冲突或写入中断时返回非 2xx、`ok: false`，用 `partial` 表示是否有部分写入已生效，未生效的写入不计入 `imported`、`updated`、`attached`、`overwritten` 或 `upgraded`。
- 冲突明细：`conflictCount` 为未生效写入数，`conflicts` 最多 50 条，按接口为冲突记录 ID 或 `{ id, action, reason }`。
- 批量文本导入响应含 `imported`、`updated`、`attached`（仅追加/关联标签的数量）等计数；部分成功、自定义标签元数据保存失败、写入中断或并发冲突时返回 409/500，并带 `partial`、`conflictCount` 及必要的 `conflicts`。标签重命名/删除冲突时还返回 `updatedAccounts`，自定义标签元数据保持不变。
- 批量文本导出遇到账号名（账号为空时取邮箱）、密码或 2FA 种子含 `----` 或换行符的旧记录会跳过，并在响应中返回 `unsafeCount` 与 `warning`（无跳过时为 `0` / 空串），提示改用加密 JSON 备份；`count` 只计实际导出的行数。
- 备份恢复响应含 `usedOldKey`；中断时返回 HTTP 500 及 `partial`、`conflictCount`，并发冲突时返回 HTTP 409 及 `partial`、`conflictCount`、`conflicts`。v1 升级冲突时返回 HTTP 409 及 `partial`、`conflictCount`、`conflicts`，中断时返回 HTTP 500 及 `partial`、`upgraded`、`conflictCount`。完整字段与 HTTP 状态见 `docs/API.md`。

### 限流与安全约束

- 登录限流同时覆盖网页登录与移动端密码登录：按客户端 IP 原子预占名额，15 分钟窗口内最多 5 次尝试，超过阈值后指数退避锁定（60 秒起、最高 1 小时）；全站失败计数只增加失败响应延迟（上限 2 秒），不整体锁定管理员。限流状态 CAS 重试耗尽或无法确认写入时按失败关闭处理，直接拒绝并给出至少 3 秒的保底等待。
- 二次验密限流与主登录隔离：`verifyAdminPasswordForReauth` 按「网页会话 sid 或移动设备 storeId + 客户端 IP」在 `login_limits_v2` 中独立计数，15 分钟窗口内最多 5 次尝试，超限后指数退避（60 秒起、最高 1 小时）；先预占、失败记录、成功只清零该命名空间，状态不可写时 fail-closed。
- 未认证端点的宽松 IP 限流同样使用独立命名空间（每分钟固定窗口）：移动端刷新 60 次/IP、配对码兑换 30 次/IP、扫码登录轮询 120 次/IP，超限返回 429 与 `Retry-After`，状态不可写时 fail-closed。
- 登录二维码创建使用独立限流命名空间（每 IP 15 分钟 20 个），避免刷新二维码耗尽密码登录名额。
- `login_limits_v2` 中各命名空间彼此隔离：主登录为 `ip:<ip>` 与 `global:admin`，二次验密为 `reauth:<网页会话或移动设备>|ip:<ip>`，宽松限流为 `loose:<bucket>|ip:<ip>`，登录二维码创建单独计数；各命名空间的成功/失败不会重置或清除其他命名空间的计数。
- 生产环境强制 HTTPS：`enforceHttps` 只检查 Worker 实际收到的 `request.url` 协议，不信任客户端可伪造的 `X-Forwarded-Proto`。`ALLOW_INSECURE_LOCAL_DEV=true` 只有在请求主机为回环地址（`localhost`、`127.0.0.1`、`::1`）时才生效，此时才跳过 HTTPS 强制、放宽 Cookie 的 `Secure` 属性并使用非 `__Host-` 前缀的 Cookie 名；非回环主机即使设置该变量也仍强制 HTTPS。
- 客户端 IP 在 Cloudflare 生产环境只取边缘写入的 `CF-Connecting-IP`，不读取 `X-Forwarded-For`；仅本地运行器在回环地址且开启 `ALLOW_INSECURE_LOCAL_DEV` 时回退取 `X-Forwarded-For` 首项，其余情况归入 `unknown` 桶。
- 粗粒度维护只通过 `ctx.waitUntil` 在后台调用 `runCoarseMaintenance`，每个 isolate 最多每 5 分钟触发一次，依次清理过期登录限流、网页会话、移动设备、配对码与扫码登录记录；清理与批量写入按 ≤100 条分片并使用条件删除。普通请求热路径只校验或拒绝当前单条记录是否过期，不在每次请求中全表清理。
- 管理员密码强度要求至少 6 位，且同时包含大写字母、小写字母、数字与特殊字符；`ADMIN_PASSWORD` 或 `ENCRYPTION_KEY` 配置不合格时 Worker 以 503 拒绝服务，且不向访问者回显实际密钥长度。
- 安全响应头与 CSP 由 `buildSecurityHeaders` 生成：脚本/样式只允许带 Nonce 的内联，禁止 `unsafe-inline` / `unsafe-eval`。
- 修改 `ADMIN_PASSWORD` 或 `ENCRYPTION_KEY` 会使签名会话与移动端令牌全部失效，这是预期行为。

## 网页端模板工作流

`backend/worker.js` 的 `renderAppPage(isAuthenticated, cspNonce)` 函数体由 `.dev/build.mjs` 生成。需要修改网页界面时：

1. 修改 `.dev/src/page.html`、`.dev/src/style.css`、`.dev/src/app.js`（通常无需改 `.dev/src/qrcode.js`）。
2. 在仓库根目录执行：

```bash
node .dev/check.mjs            # 静态自检（id / class / 禁止的写法）
node .dev/build.mjs            # 试运行，报告将生成的字符数，不写入
node .dev/build.mjs --check    # 只校验 renderAppPage 是否与 .dev/src 一致，不写文件；不一致退出码 1
node .dev/build.mjs --write    # 把新模板写回 backend/worker.js 的 renderAppPage
```

约束与易错点：

- 三个脚本都以当前工作目录为仓库根（`path.resolve('.')` 或 `.dev/src` 相对路径），必须在仓库根目录执行。
- `build.mjs` 的三种模式：不带参数只试运行（dry-run）并报告生成字符数；`--write` 写回 `worker.js`；`--check` 只校验现有 `renderAppPage` 是否与 `.dev/src` 的生成结果一致，不写文件，一致时退出码 0、不一致时退出码 1 并提示运行 `--write`。`--write` 与 `--check` 互斥，同时传入会直接报错。
- `build.mjs` 只替换从 `function renderAppPage(isAuthenticated, cspNonce) {` 到 `/* ==================== MODULE: src/worker.js ==================== */` 之间的内容，其他代码不受影响。
- 模板会整体嵌入 JavaScript 模板字符串，脚本会自动转义反斜杠、反引号与 `${`；若源码中出现 `</script` 或 `</style`，`build.mjs` 会直接报错。
- CSP 不允许内联事件属性（`onclick=` 等）与 `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write`；`check.mjs` 会检查这些写法。任意内联事件扫描覆盖 `page.html`、`app.js` 与 `qrcode.js`，按不区分大小写的 `on[a-z]+\s*=` 匹配，第三方库没有豁免。
- `check.mjs` 会检查 `$('id')` 引用的 id 在 `page.html` 中存在，以及 JS/HTML 用到的 class 在 `style.css` 中有定义；缺失时以非零码退出。未使用的 id 只提示不算错误。
- 修改 `.dev/src` 后不要只提交源文件而忘记执行 `build.mjs --write`，否则部署的 `worker.js` 仍包含旧模板。
- `qrcode.js` 是 MIT 许可的第三方 `qrcode-generator`（Kazuhiko Arase）；保留其许可证头部。网页端用它离线生成 SVG data URI 二维码，受 CSP `img-src 'self' data:` 允许。

## 本地运行与校验 Worker

`.dev/run.mjs` 用 Node.js 内置 `node:sqlite`（要求 Node.js 22.5 或更高版本）模拟 D1，并通过本地 HTTP 服务加载 `backend/worker.js`，用于手动验证接口与页面。它不参与部署。

```bash
# 在仓库根目录执行；下面两个变量未设置时会使用脚本内的本地测试默认值
ADMIN_PASSWORD='<本地测试密码>' ENCRYPTION_KEY='<至少 32 字节的本地测试密钥>' node .dev/run.mjs
```

可选环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `PORT` | `8787` | 本地监听端口（仅绑定 `127.0.0.1`） |
| `WORKER_PATH` | `backend/worker.js` | 被加载的 Worker 文件 |
| `DB_FILE` | `.dev/.local-d1.sqlite` | 本地 SQLite 文件 |
| `ADMIN_PASSWORD` | 脚本内测试默认值 | 本地管理员密码 |
| `ENCRYPTION_KEY` | 脚本内测试默认值 | 本地加密密钥 |

运行器会把 Worker 复制为 `.dev/.worker-under-test.mjs` 后再 `import`，并以 `ALLOW_INSECURE_LOCAL_DEV=true` 调用 `fetch`，因此可直接通过 `http://127.0.0.1:<PORT>/` 访问。上述 SQLite 文件、`.worker-under-test.mjs` 与测试日志都在 `.gitignore` 中，不要提交。测试完成后删除本地数据库文件可回到干净状态。

## Android 工程

### 源码结构

| 路径 | 职责 |
|---|---|
| `MainActivity.kt` | 入口 Activity：应用启动锁（强生物识别/设备凭据 + Keystore `CryptoObject`，不可用时管理员密码回退）、`FLAG_SECURE`、前后台生命周期切换 |
| `MuseVaultApp.kt` | `Application` 与手动依赖容器 `AppContainer`（`SecureStore`、`ClipboardHelper`、`SessionManager`、`NetworkHub`、`VaultRepository`） |
| `core/Models.kt` | 所有请求/响应 DTO 与界面状态模型（Kotlinx Serialization），含 `AdminReauthRequest`、`PairQrConfirmation` 等 |
| `core/ApiService.kt` | Retrofit 接口：`MobileAuthApi`（无 Authorization 的认证请求，含 `POST api/mobile/reauth`）与 `VaultApi`（Bearer 业务请求） |
| `core/Network.kt` | `AppJson`、`ApiException`、`ServerAddress`（仅公网 HTTPS 根地址校验）、`SessionManager`、`TokenRefresher`、`AuthInterceptor`、`TokenAuthenticator`、`NetworkHub`、`apiCall`；所有 OkHttp 客户端禁用自动重定向 |
| `core/SecureStore.kt` | `EncryptedSharedPreferences` 封装：服务器地址、deviceId、设备名、令牌与设置；令牌同步 `commit()`，Keystore/密文损坏时仅清理重建并标记需重新登录，不降级明文 |
| `core/VaultRepository.kt` | 对 `VaultApi` 的统一封装，所有调用经 `apiCall` 转换为可读错误 |
| `core/Totp.kt` | 纯 Kotlin RFC 6238 实现、`otpauth://` 解析、服务端时钟校准与预取窗口解析（`LiveTotp.resolve`） |
| `core/QrCodeDecoder.kt` | CameraX `ImageProxy` Y 平面提取 + 旋转 + 纯 ZXing 解码、`QrCodeAnalyzer` |
| `core/ClipboardHelper.kt` | 剪贴板写入与到期/退出时尽力清除；Android 13+ 为复制内容标记 `EXTRA_IS_SENSITIVE` |
| `core/AuthCrypto.kt` | Android Keystore 认证绑定挑战：为应用解锁与网页登录批准分别生成 AES-256-GCM 加密 Cipher，与 `CryptoObject`、用途及业务上下文（二维码令牌）绑定 |
| `core/BiometricGate.kt` | 批准网页登录前的一次性强生物识别/设备凭据确认（`CryptoObject`）；不可用或失败时回调管理员密码回退 |
| `core/BoundedTextReader.kt` | 导入文本/备份文件的按 8 KB 分块限长 UTF-8 读取（原始字节上限 2 MiB） |
| `core/Format.kt` | 日期时间与文件名时间戳格式化 |
| `ui/VaultViewModel.kt` | 单一 ViewModel：登录、账号分页、TOTP 预取与倒计时、标签、备份、扫码登录、设备、设置 |
| `ui/components/SensitiveStateGuard.kt` | 页面进入后台（`ON_STOP`，含切后台/锁屏）时清理界面敏感状态与一次性文件写入载荷 |
| `ui/MuseVaultRoot.kt` | 根 Composable：启动页、登录页/保险箱切换、应用锁遮罩、Toast 事件 |
| `ui/screens/*.kt` | 登录、保险箱主界面、账号总览、抽屉、各 BottomSheet/Dialog、扫码界面 |
| `ui/components/Components.kt`、`ui/theme/Theme.kt` | 复用组件与浅色/深色配色 |
| `src/test/**` | JVM 单元测试（`TotpMathTest`、`ServerAddressTest`、`BoundedTextReaderTest`） |

### 依赖与构建配置

- 根 `build.gradle.kts` 只声明插件版本；`settings.gradle.kts` 的 `rootProject.name = "AccountVault"`，并 `include(":android")`。
- `android/build.gradle.kts` 配置 `namespace` / `applicationId = "com.muse.vault"`、版本号、Compose、打包排除项、单测选项、Lint 选项与全部依赖版本。
- `lint` 配置 `abortOnError = true` 与 `checkReleaseBuilds = true`：CI 的 `lintDebug` 步骤和 Release 构建都会执行 Android Lint，存在错误时阻断构建。
- Debug 构建启用 `applicationIdSuffix = ".debug"` 与 `versionNameSuffix = "-debug"`；Release 开启 `isMinifyEnabled` 与 `isShrinkResources`，使用 `proguard-rules.pro`。
- `proguard-rules.pro` 保留 Kotlinx Serialization 生成的 `$$serializer` 与 `serializer()` 访问器；`Companion` 字段仅对标注 `@Serializable` 的 DTO 保留。Retrofit / OkHttp / Tink 的保留与忽略规则保持必要范围。
- Gradle Wrapper 固定使用 8.14.8；`gradle/wrapper/gradle-wrapper.properties` 的 `distributionSha256Sum` 用于 Wrapper 下载发行包时的 SHA-256 校验。不要修改 `gradle-wrapper.jar`；升级 Gradle 时同步更新发行版 URL 与对应的官方校验值。
- `android/src/main/res/xml/network_security_config.xml` 禁止明文流量；`AndroidManifest.xml` 声明 `INTERNET`、`USE_BIOMETRIC`、`ACCESS_NETWORK_STATE`、`CAMERA` 权限（相机 feature 为非必需）。
- `gradle.properties` 设置 JVM 参数、并行与缓存开关。

### 构建与测试命令

在仓库根目录执行：

```bash
./gradlew lintDebug                # Android Lint（错误阻断构建）
./gradlew testDebugUnitTest        # JVM 单元测试
./gradlew assembleDebug            # 生成可安装 Debug APK
./gradlew assembleRelease          # 生成 Release APK（有签名环境变量时签名，否则未签名）
```

输出位置：

- `android/build/outputs/apk/debug/`
- `android/build/outputs/apk/release/`

Windows 下使用 `gradlew.bat`。`testDebugUnitTest` 只运行 `android/src/test` 下的 JVM 单元测试，不依赖真机或模拟器。`assembleRelease` 在本机未设置签名环境变量时生成未签名 APK，仅供本机检查，不能直接安装；CI 只在签名齐全时构建 Release，未签名包不会被上传或发布。

### 单元测试覆盖

- `TotpMathTest`：RFC 6238 SHA-1 向量、6 位截断、`otpauth://` 解析、带空格/小写的 Base32、非法种子与参数、`LiveTotp.resolve` 的时钟校准与窗口切换。
- `ServerAddressTest`：`https://` 补全、末尾斜杠与空白处理、大小写协议，拒绝 `http://`、路径、用户信息、查询串、片段与非 http(s) 协议；仅允许公网 HTTPS 主机，拒绝回环、私有、链路本地、保留 IPv4/IPv6、单标签主机、本地保留域与常见重绑定域名；只按字面量分类，不做 DNS 解析。
- `BoundedTextReaderTest`：原始字节上限恰好接受、超 1 字节拒绝、按原始 UTF-8 字节而非字符计数、跨 8 KB 分块的 UTF-8 多字节字符正确解码、超过上限的块读完后立即停止读取、空流。

## Release 签名

`android/build.gradle.kts` 在以下四个环境变量都存在且 `ANDROID_KEYSTORE_PATH` 指向的 keystore 文件存在时创建 `signingConfigs.release` 并用于 Release 构建：

| 变量 | 内容 |
|---|---|
| `ANDROID_KEYSTORE_PATH` | keystore 文件路径 |
| `KEYSTORE_PASSWORD` | keystore 密码 |
| `KEY_ALIAS` | 密钥别名 |
| `KEY_PASSWORD` | 密钥密码 |

本地生成 keystore 示例（不要提交到仓库）：

```bash
keytool -genkeypair -v -keystore release.keystore -alias muse \
  -keyalg RSA -keysize 2048 -validity 10000
```

转成无换行 Base64：

```bash
# Linux / macOS
base64 -w0 release.keystore > release.keystore.b64
```

```powershell
# Windows PowerShell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("release.keystore")) |
  Set-Content -NoNewline -Encoding ascii release.keystore.b64
```

GitHub Actions 使用四个 Repository Secret：`ANDROID_KEYSTORE_BASE64`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD`。四个 Secret 全部非空时 `HAS_SIGNING` 为 `'true'`，工作流才把 Base64 解码到 `$RUNNER_TEMP/release.keystore`（先删除旧文件、收紧权限、不输出内容），再把路径与其余三个值通过环境变量传给 Gradle，并在 `assembleRelease` 后用 `apksigner verify --verbose` 校验签名。临时 keystore 由构建 Job 末尾的 `if: always()` 步骤在所有上传动作之后删除，成功、失败或取消都会执行。

四个 Secret 非空且内容可正确解码、签名密码匹配时才会产出签名 APK；任一步失败都会使工作流失败，不会静默产出或上传未签名包。`main` 推送与手动触发缺少 Secret 时只构建 Debug APK，不构建 Release；`v*` Tag 运行缺少任意 Secret 时在构建前的签名门禁直接失败，不产出 APK 也不创建 GitHub Release。

## GitHub Actions 工作流

文件：`.github/workflows/build-android.yml`（名称 `Build Android APK`）。

### 触发、权限与供应链固定

- 触发条件：推送到 `main`、推送 `v*` Tag、手动 `workflow_dispatch`。
- 权限：工作流顶层 `permissions: contents: read`；`build` Job 显式 `contents: read`；只有 `release` Job 声明 `contents: write`，且该 Job 不检出源码、不接触签名 Secret。
- 并发组为 `android-${{ github.ref }}`，同 ref 的新运行会取消进行中的运行。
- 运行环境：`ubuntu-latest`、Temurin JDK 17。
- 所有 `uses` 都固定到上游发布 Tag 对应的完整 40 位 Commit SHA（注释记录原始发布版本，annotated tag 使用解引用后的 Commit）。升级 Action 时必须同时替换 SHA 与注释：

| Action | 发布版本 | Commit SHA |
|---|---|---|
| `actions/checkout` | `v4.4.0` | `11d5960a326750d5838078e36cf38b85af677262` |
| `actions/setup-java` | `v4.9.1` | `cf277c60eb25467037889841efdb72551f06f6c3` |
| `gradle/actions/setup-gradle` | `v4.4.4` | `748248ddd2a24f49513d8f472f81c3a07d4d50e1` |
| `actions/upload-artifact` | `v4.6.2` | `ea165f8d65b6e75b540449e92b4886f43607fa02` |
| `actions/download-artifact` | `v4.3.0` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` |
| `softprops/action-gh-release` | `v2.6.2` | `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65` |

`HAS_SIGNING` 是 `build` Job 的环境变量，由四个签名 Secret 是否全部非空计算出的布尔字符串（`'true'` / `'false'`）；工作流不输出 Secret 内容。

### `build` Job

1. **Tag 签名门禁**：仅 `v*` Tag 运行；`HAS_SIGNING != 'true'` 时输出 `::error::` 并以非零码退出，这一步发生在检出与构建之前。
2. **检出与工具链**：`actions/checkout` 设置 `persist-credentials: false`；`actions/setup-java` 安装 Temurin 17；`gradle/actions/setup-gradle` 启用依赖与构建缓存；随后 `chmod +x ./gradlew`。
3. `./gradlew lintDebug --no-daemon --console=plain`
4. `./gradlew testDebugUnitTest --no-daemon --console=plain`
5. 非 Tag 运行执行 `./gradlew assembleDebug --no-daemon --console=plain`。
6. `HAS_SIGNING == 'true'` 时依次执行：
   - 将 `ANDROID_KEYSTORE_BASE64` 解码到 `$RUNNER_TEMP/release.keystore`：先 `rm -f` 旧文件、`umask 077`，`base64 --decode` 后断言文件非空；不打印其内容。
   - 以 `ANDROID_KEYSTORE_PATH`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD` 环境变量运行 `./gradlew assembleRelease --no-daemon --console=plain`。
   - 用 SDK 中的 `apksigner verify --verbose` 校验 Release APK 的签名。
7. 收集到 `dist/`（`<ref>` 为 `GITHUB_REF_NAME` 把 `/` 替换为 `-`）：
   - 非 Tag：`dist/debug/AccountVault-<ref>-debug.apk`。
   - `HAS_SIGNING == 'true'`：`dist/release/AccountVault-<ref>-release.apk`。
8. 上传 Artifact（均为 `if-no-files-found: error`、`retention-days: 30`）：
   - `AccountVault-debug-APK`：仅非 Tag 运行，内容只有 Debug APK。
   - `AccountVault-release-APK`：仅 `HAS_SIGNING == 'true'`，内容只有已签名 Release APK。
   - 不满足条件的步骤直接跳过，不会因为没有未签名 Release 而失败。
9. **清理**：最后一步 `Remove temporary release keystore` 使用 `if: always()` 执行 `rm -f "$RUNNER_TEMP/release.keystore"`，位于全部上传动作之后；成功、失败或取消都会运行。

### `release` Job

- `needs: build`，`if: startsWith(github.ref, 'refs/tags/v')`，`permissions: contents: write`；不检出源码，除 `GITHUB_TOKEN` 外不读取任何 Secret。
- `actions/download-artifact` 只按名称 `AccountVault-release-APK` 下载到 `dist/`。
- Shell 校验 `dist/*.apk` 恰好只有一个文件，且文件名匹配 `AccountVault-*-release.apk`。
- `softprops/action-gh-release` 使用 `GITHUB_TOKEN` 创建 GitHub Release、自动生成发布说明，只上传 `dist/AccountVault-*-release.apk` 并设置 `fail_on_unmatched_files: true`。

### 触发行为

| 触发 | 签名 Secret | 产物与发布 |
|---|---|---|
| `main` / 手动 | 不全 | Lint、单测、Debug APK；仅上传 `AccountVault-debug-APK` |
| `main` / 手动 | 全部 | 额外构建并上传签名的 `AccountVault-release-APK`；不创建 GitHub Release |
| `v*` Tag | 不全 | Tag 签名门禁失败；无 APK、无 GitHub Release |
| `v*` Tag | 全部 | 只构建签名 Release APK；只上传 `AccountVault-release-APK`；GitHub Release 只附带 `AccountVault-<ref>-release.apk` |

## 修改指引

- **新增/修改后端 API**：在 `backend/worker.js` 的对应模块中增加处理函数，再在文件末尾 `export default.fetch` 的路由分发中添加匹配分支。受保护的路由放在 `if (isApi)` 分支内；状态修改请求在 Cookie 模式下会自动执行 `validateCsrf`。保持单文件结构，不要拆出运行时依赖。
- **新增 Android 接口**：在 `core/ApiService.kt` 声明 Retrofit 方法，在 `core/Models.kt` 增加 DTO，在 `core/VaultRepository.kt` 封装，再在 `ui/VaultViewModel.kt` 调用。所有 Retrofit 错误都应经 `apiCall` 转换。
- **新增页面/弹层**：在 `ui/screens/` 添加 Composable，通过 `VaultViewModel` 读写状态；不要直接访问网络或持久化存储。
- **修改网页界面**：改 `.dev/src/` 并执行 `build.mjs --write`，不要直接改 `worker.js` 中 `renderAppPage` 的函数体（下次生成会被覆盖）。
- **修改注释或文档**：以当前代码行为为准；不提交密钥、签名文件、真实仓库地址或本地测试数据库。
- **修改工作流**：保持工作流顶层与 `build` Job 只读（`contents: read`），仅 `release` Job 可声明 `contents: write`；新增 Action 必须固定到完整 Commit SHA；不要在日志中输出签名 Secret 或 keystore 内容。
