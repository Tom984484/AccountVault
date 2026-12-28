# 账号保险箱（AccountVault）

> 零知识端到端加密的个人账号与 2FA 保险箱：一个单文件 Cloudflare Worker + D1，同时提供内嵌 Web 管理端与原生 Android 客户端。
>
> 当前版本：**2.0.0**（Android `versionName` 2.0.0、`versionCode` 10）

## 1. 项目简介

**账号保险箱（AccountVault）** 是一个自己部署、自己掌控密钥的私人账号与 2FA 管理工具。后端只有一个单文件 Cloudflare Worker（`backend/worker.js`）和一个 D1 数据库，同一份 Worker 同时提供网页端与移动端 API；客户端是 Kotlin + Jetpack Compose 编写的原生 Android 应用。

核心特点：

- **零知识端到端加密**：账号、密码、TOTP 种子、标签与加密备份都只在浏览器或手机本机加解密；服务端只保存密文与必要的版本元数据，无法读取你的任何明文。
- **最小化部署**：一个 Worker、一个 D1 数据库、两个 Secret，不依赖 Durable Objects、WASM、KV、R2 或外部 CDN。
- **零 CLI 可部署**：按本文「快速部署」在 Cloudflare 网页控制台即可完成，无需安装命令行工具或本地 Node.js。
- **双客户端一致体验**：响应式 Web 管理端与原生 Android 应用（`minSdk 26`）共用同一套零知识协议与数据格式。
- **开放源码**：原创代码以 MIT License 授权。

适合这些场景：

- 想把自己的账号密码、2FA 种子放在自己控制的 Cloudflare 资源里，而不是交给第三方密码管理器；
- 需要电脑浏览器与 Android 手机同时使用，并且希望手机在没有网络时也能只读查看；
- 不熟悉命令行，只想在 Cloudflare 网页控制台粘贴一个文件完成部署。

## 2. 核心功能

- **零知识端到端加密**：
  - 用户密钥在本机经 PBKDF2-HMAC-SHA256（600,000 次）与 HKDF-SHA256 派生出包装密钥，用于解封随机生成的 `VaultKey`；
  - 账号、标签与备份使用 `VaultKey` 以 AES-256-GCM 加密，每次写入使用新的随机 IV，AAD 绑定记录 ID 或用途；
  - 服务端不派生密钥、不解包、不解密；忘记用户密钥后无法找回数据。
- **TOTP / 2FA**：
  - 每条账号可保存 TOTP 种子，客户端按 RFC 6238 在本地实时计算 6/8 位验证码，不依赖网络时间服务；
  - Web 与 Android 均支持，Android 离线只读时同样可用。
- **Web 单文件管理端**：
  - 由 Worker 直接托管的内嵌响应式页面（桌面与手机浏览器均可），部署时不需要额外的前端托管；
  - 支持账号增删改查、搜索、排序、标签管理、TOTP、文本导入导出、加密 JSON 备份恢复、会话与设备管理。
- **Android 原生客户端与纯离线只读模式**：
  - 原生 Material 3 界面，支持生物识别应用锁、App 内扫码、剪贴板定时清除等；
  - 提供**在线 / 离线严格二选一**的单一模式开关——在线模式不留本地快照，离线模式零云端请求，仅以 Android Keystore 加密的本机快照只读访问；
  - 切回在线时先联网校验状态与密钥包、刷新云端数据，确认成功后才删除本机离线快照；硬件封装 `VaultKey` 独立于离线模式，两种模式下均可用。
- **加密备份与扫码登录**：
  - 可导出带独立「备份口令」的自包含加密 JSON 备份（Web 与 Android 可互相恢复），备份口令永不上传；
  - 手机扫码登录网页使用临时 ECDH P-256 密钥把 `VaultKey` 封装后经服务器一次性中转，服务端拿不到密钥；也支持扫码绑定手机。

## 3. 架构概览

```text
Web 浏览器 / Android App（本机）
  ├─ 用户密钥 --PBKDF2/HKDF--> KEK --解封--> VaultKey（只存在于本机内存）
  └─ 账号 / 标签 / 备份 --AES-256-GCM(VaultKey)--> 密文
                  │  HTTPS
                  ▼
Cloudflare Worker（backend/worker.js：API + 内嵌 Web + 零知识盲存储 / 迁移）
                  │  D1 binding: DB
                  ▼
D1：muse_accounts（加密账号记录）、vault_meta（密钥包 / 标签密文 / 状态）、zk_changes（ID 与游标元数据）
```

| 层次 | 职责 |
|---|---|
| Web / Android 客户端 | 用户密钥派生、`VaultKey` 解封、全部业务数据的加解密、本地搜索与冲突合并 |
| Cloudflare Worker | 登录与会话、权限校验、限流、零知识盲存储、乐观锁与版本仲裁、内嵌 Web 页面 |
| D1 | 只保存密文、KDF 参数、随机数、版本号、更新时间、变更序号等元数据 |

- 客户端负责全部密钥派生、加解密与冲突合并；Worker 只做鉴权、盲存储、乐观锁与版本仲裁。
- 服务端只存密文：它能看到记录数、ID、版本、密文长度、更新时间与标签目录版本等元数据，但看不到用户密钥、`VaultKey`、账号、密码、TOTP 种子、标签明文或备份明文。
- 身份认证与传输：网页使用 `HttpOnly` Cookie（8 小时绝对有效期、30 分钟空闲超时）与 CSRF 令牌；Android 使用短时 Access Token + 滑动 Refresh Token；生产环境强制 HTTPS，响应带严格 CSP 与安全头。
- 同一份 Worker 通过 `applicationId`、数据表名与密钥信封格式保持 Web / Android 互通；完整协议见 [docs/ZK_PROTOCOL.md](docs/ZK_PROTOCOL.md)。

## 4. 快速部署

**准备**：一个 Cloudflare 账号、一个 D1 数据库、一个 Worker，以及两个 Secret。

**方式 A：Cloudflare 网页控制台（推荐，零 CLI）**

1. **创建 D1 数据库**：Dashboard → **Storage & Databases → D1** → Create，记下数据库名称。
2. **创建 Worker**：**Workers & Pages** → Create Worker（或打开已有 Worker）→ **Edit code**，用仓库中 `backend/worker.js` 的**全部内容**替换编辑器代码并 **Deploy**。该单文件已包含全部后端逻辑与内嵌网页端。
3. **绑定 D1**：Worker → **Settings → Bindings** → Add → D1 database，变量名必须为 **`DB`**，选择第 1 步的数据库，保存并按提示重新部署。
4. **配置 Secret**：Worker → **Settings → Variables and Secrets** → Add，两项都选择 **Secret** 类型（不要写成明文 Variables）：
   - `ADMIN_PASSWORD`：登录管理员密码。**至少 6 位，且同时包含大写字母、小写字母、数字与特殊字符**；生产环境强烈建议使用 ≥12 位随机密码。
   - `ENCRYPTION_KEY`：至少 32 个 UTF-8 字节的高熵随机密钥（例如 `openssl rand -base64 48`），不要与管理员密码复用。
5. **首次验证**：打开 Worker 的 HTTPS 地址，用 `ADMIN_PASSWORD` 登录。Worker 首次请求会自动建表/补列，不会清空已有数据；确认页面、账号列表与安全设置正常即可开始使用。

| 环境变量 | 必需 | 说明 |
|---|---|---|
| `ADMIN_PASSWORD` | 是 | 管理员登录密码。至少 6 位且含大小写字母、数字、特殊字符；6 位下限仅为兼容策略。 |
| `ENCRYPTION_KEY` | 是 | 至少 32 字节的高熵随机密钥，用于旧版数据、会话/令牌签名与内部索引；已有数据的环境升级时不可更改。 |
| `ENCRYPTION_KEY_OLD` | 否 | 仅密钥轮换期间临时设置的只读回退密钥；轮换完成后应移除。 |
| `ALLOW_INSECURE_LOCAL_DEV` | 否 | 仅供本地回环 Node 运行器使用；生产切勿设置。 |

> 环境变量/Secret 修改后需重新部署生效；修改 `ADMIN_PASSWORD` 或 `ENCRYPTION_KEY` 会使现有网页会话与移动端令牌失效。详细说明见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

部署完成后建议依次确认：

- 用 `ADMIN_PASSWORD` 能登录网页端，账号列表与安全设置页面可正常打开；
- 在安全设置中可以查看并清退已登录设备；
- Android 可以登录、绑定手机并解锁保险箱；
- 导出的加密备份能在另一台设备或另一浏览器中恢复；
- 如从旧版数据升级，先按 [docs/MIGRATION.md](docs/MIGRATION.md) 完成备份与迁移，再检查 Web 与 Android 均能读取数据。

**方式 B：Wrangler CLI（可选）**：复制 `backend/wrangler.toml.example` 为 `backend/wrangler.toml` 并填入 D1 `database_id`，执行 `npx wrangler deploy --config backend/wrangler.toml`；完整步骤与 Secret 设置见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

**从旧版数据升级**：请先阅读 [docs/MIGRATION.md](docs/MIGRATION.md)，备份数据后再执行迁移；升级不可逆。

## 5. 文档导航与许可

| 文档 | 内容 |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | 网页控制台零 CLI 部署、环境变量、Wrangler 可选流程、升级与首次验证 |
| [docs/ANDROID.md](docs/ANDROID.md) | Android 下载/构建、使用说明、离线只读模式、Release 签名 Secrets 与已知限制 |
| [docs/API.md](docs/API.md) | HTTP API、认证方式、请求/响应字段、错误码与限流 |
| [docs/SECURITY.md](docs/SECURITY.md) | 安全模型、密钥生命周期、会话与访问控制、Android 本机保护、运维清单 |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | 仓库结构、工具链、本地运行与自检命令、模板工作流、测试与 CI |
| [docs/ZK_PROTOCOL.md](docs/ZK_PROTOCOL.md) | 零知识协议字节级规范、密文信封、迁移状态机、离线快照与备份格式 |
| [docs/MIGRATION.md](docs/MIGRATION.md) | 旧版数据迁移到零知识加密、兼容性说明与内部协议版本号 |
| [docs/ZK_TEST_VECTORS.json](docs/ZK_TEST_VECTORS.json) | 固定随机数的公开互操作测试向量（仅用于测试） |

- **Android APK 下载**：<https://github.com/Tom984484/AccountVault/releases>（正式签名 Release APK 由 `v*` Tag 的 GitHub Actions 工作流发布）；开发构建可在仓库 **Actions → Build Android APK → Artifacts** 获取 Debug/CI APK。仓库本身不提交 APK、keystore 或签名口令。
- **源码仓库**：<https://github.com/Tom984484/AccountVault>。

**许可**：本项目**原创代码**以 **MIT License** 授权，完整条款见 [LICENSE](LICENSE)。Copyright (c) 2026 账号保险箱（AccountVault） contributors。

第三方组件不适用原创代码的 MIT 授权，仍遵循各自许可证：Android 使用 ZXing Core（Apache-2.0）；网页端内嵌 qrcode-generator（MIT）；其他依赖见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [licenses/](licenses/)。
