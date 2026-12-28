# 账号保险箱（AccountVault）HTTP API

`backend/worker.js` 同时提供网页端页面与 JSON API（当前对外版本 v2.0.0，Android `versionCode` 10）。本文按当前实现整理接口、认证方式与字段；字段名以代码中的 JSON 键名为准。v3 零知识协议的字节级定义（KDF 参数、AAD、密文信封、备份信封）见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md)，本文不重复推导，只描述 HTTP 层的请求、响应与错误。

## 约定

- **Base URL**：你的 Worker 根地址（例如 `https://vault.example.com`），所有路径都相对于根。
- **HTTPS**：生产环境强制 HTTPS，只以 Worker 实际收到的 URL 协议（`https:`）为准，不信任客户端可伪造的 `X-Forwarded-Proto`。HTTP 仅在 `ALLOW_INSECURE_LOCAL_DEV=true` 且请求主机名是回环地址（`localhost` / `127.0.0.1` / `::1`）时可用；该标志对非回环主机无效。只有 HTTPS 响应才输出 `Strict-Transport-Security`，本地 HTTP 开发响应不带 HSTS。
- **运行时配置校验**：每次请求先校验 `DB` 绑定、`ADMIN_PASSWORD` 强度与 `ENCRYPTION_KEY` 长度（≥32 UTF-8 字节）。不合格时所有 API 返回 `503 { error, details }`，不回显密钥实际长度；页面返回配置错误页。
- **请求体**：读取 JSON 请求体的 `POST` / `PUT` / `DELETE` 请求必须带 `Content-Type: application/json`（允许带 `; charset=utf-8`），请求体为 JSON 对象，否则返回 `415`；空体、非对象或非法 JSON 返回 `400`。不读取请求体的无体 `POST`（如 `/api/logout`、`/api/sessions/revoke-all`、`/api/mobile/logout`、`/api/mobile/pair/create`、`/api/accounts/reveal-all`）不校验 `Content-Type`；`/api/qr-login/create` 仅在 `Content-Type` 为 `application/json` 时读取可选请求体。
- **请求体上限**：普通 API 与 `/api/zk/records`、`/api/zk/tags`、`/api/zk/migration/start` 为 **64 KiB**；`POST /api/accounts/batch-import`、`POST /api/backup/import`、`POST /api/zk/migration/chunk`、`POST /api/zk/migration/finalize` 为 **2 MiB（2,097,152 字节）**。超限返回 `413`。
- **响应**：JSON；错误一般为 `{ "error": "说明" }`，部分接口附带 `code`、`details`、`retryAfterSeconds`、`conflictCount`、`conflicts`、`partial`、`min_version` 等字段。字段名以下文各接口为准。
- **未登录/失效**：受保护接口返回 `401 { "error": "未登录或会话已失效，请重新登录" }`；Bearer 无效时带 `code`（见「移动端令牌错误码」）。
- **未知路径**：未知的 `/api/*` 返回 `404 { "error": "接口不存在" }`；未知的 `/api/zk/*` 返回 `404 { error, code: "zk_endpoint_not_found" }`；未知非 API 路径返回纯文本 `Not Found`，同样附带安全头。
- **页面**：`GET /`、`GET /login` 返回内嵌的网页应用；`GET /favicon.svg`、`GET /favicon.ico` 返回站点图标。

### 安全响应头

所有响应（含 API 错误、favicon、未知路径）都通过统一构造器附带：

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
- `Cache-Control: no-store, no-cache, must-revalidate, private` 与 `Pragma: no-cache`
- HTML 页面：`Content-Security-Policy` 仅允许带当次 Nonce 的内联脚本/样式（`default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`），禁止 `unsafe-inline` / `unsafe-eval`。
- 非 HTML 响应：`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`。
- 仅当本次请求为 HTTPS 时附带 `Strict-Transport-Security: max-age=31536000; includeSubDomains`。

不提供 CORS 跨域头；网页端只与同源 Worker 通信。

## 认证方式

### 1. 网页端 Cookie 会话

1. `POST /api/login` 成功后响应头下发 `Set-Cookie: __Host-muse_session=...; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=...`，响应体包含 `csrfToken`。仅在回环主机名的本地开发模式下使用非 `__Host-` 前缀、无 `Secure` 的 `muse_session` Cookie。
2. 后续请求携带该 Cookie。
3. **所有状态修改请求**（`POST` / `PUT` / `DELETE` / `PATCH`）还必须满足：
   - 请求头 `Origin` 与 Worker 同源（或同源 `Referer`；`Sec-Fetch-Site` 只能是 `same-origin` / `none`）；
   - 请求头 `X-CSRF-Token` 等于登录/会话接口返回的 `csrfToken`。

   不满足时返回 `403 { error }`（无 `code`）。`GET` 不需要 CSRF。
4. 会话参数：绝对有效期 8 小时，空闲超时 30 分钟，活跃时间每 60 秒最多更新一次。通过 `/api/qr-login/poll` 以 `approved` 换发新 Cookie 之前，会先撤销请求携带的旧 Cookie 会话；旧会话撤销失败是尽力而为清理，不影响已成功的新会话。会话密文不保存未校验的 `ua_hash`。

**登录与会话字段**

`POST /api/login`（公开，同源 + 限流；请求 `{ password }`）：

```json
{ "ok": true, "csrfToken": "...", "serverNow": 0, "expiresAt": 0, "idleTimeoutSeconds": 1800 }
```

`GET /api/session`（公开，Always 200）根据 Cookie 是否有效返回：

```json
{ "authenticated": false, "serverNow": 0, "zk_enabled": false, "zk_state": "legacy" }
```

```json
{ "authenticated": true, "csrfToken": "...", "serverNow": 0, "expiresAt": 0, "idleTimeoutSeconds": 1800, "zk_enabled": false, "zk_state": "legacy" }
```

`zk_enabled`、`zk_state` 是 v1.4.0 新增的零知识状态：稳定取值为 `legacy` / `migrating` / `active`（启用标记为真时恒为 `active`；没有 v3 元数据的旧实例为 `legacy`）。在 `POST /api/zk/migration/start` 执行初始化的短暂窗口内，状态查询可能返回过渡值 `starting`（表示另一个 start 正持有初始化租约；`zk_enabled:false`、`keyBundle:null`，尚未启用）；它不是可用的迁移态，客户端应按“未启用/稍后重试”处理，待 start 请求完成或租约过期（约 30 秒）后重新查询。未认证时也会返回这两个字段。登录响应本身不包含它们，客户端登录后需调用 `GET /api/zk/status` 或 `GET /api/session` 判断模式。

`POST /api/logout`（可选 Cookie；带 Cookie 时校验 CSRF）：撤销当前网页会话并清除 Cookie，成功 `{ ok: true }`。仅带 `Authorization: Bearer`（无 Cookie 会话）时返回 `403 { error, code: "use_mobile_logout" }`，引导改用 `/api/mobile/logout`。D1 撤销失败返回 `500 { error, code: "logout_failed" }`（仍附带清除 Cookie 作为纵深防御）。

`POST /api/sessions/revoke-all`（任一认证）：在**同一个 D1 batch** 中删除所有网页会话、移动设备会话、未使用配对码与扫码登录记录，并清除 Cookie；成功 `{ ok: true, message }`。任何删除失败整组回滚并返回 `500 { error, code: "revoke_all_failed" }`，此时不清 Cookie、不返回成功。

`GET /api/sessions`（任一认证）：双端会话列表 `{ ok: true, sessions: SessionDto[], serverNow }`。`SessionDto`：

```json
{
  "id": "session:...",            // 或 "mdev:..."
  "type": "web",                  // web | mobile
  "deviceName": "Chrome · Windows",
  "browser": "Chrome",
  "os": "Windows",
  "ipMasked": "203.0.113.x",
  "createdAt": 0,
  "lastActiveAt": 0,
  "expiresAt": 0,
  "current": true
}
```

`DELETE /api/sessions/:id`（任一认证）：按会话 ID 清退单个网页或移动设备；`id` 形如 `session:<43位>` 或 `mdev:<43位>`，格式不符返回 `400`；返回 `{ ok, id, current, message }`，清退当前网页会话时同时清除 Cookie；不存在返回 `404`，D1 撤销失败返回 `500 { error, code: "session_delete_failed" }`。

### 2. 移动端 Bearer 会话

1. `POST /api/mobile/login`（密码）或 `POST /api/mobile/pair/exchange`（扫码配对）返回 `accessToken` 与 `refreshToken`。
2. 后续请求带 `Authorization: Bearer <accessToken>`。
3. Bearer 请求不需要 CSRF Token；但若携带浏览器来源头，`Origin` 必须与 Worker 同源且 `Sec-Fetch-Site` 不能是跨站值。`/api/mobile/login`、`/api/mobile/refresh`、`/api/mobile/pair/exchange` 会拒绝任何带 `Origin`、`Referer`、`Sec-Fetch-Site`、`Sec-Fetch-Mode`、`Sec-Fetch-Dest` 的请求（`403 { error, code: "cross_site_blocked" }`）。
4. Access Token 有效期 15 分钟；过期后用 `POST /api/mobile/refresh` 轮换。Refresh Token 有效期 60 天（滑动）；形如 `m1.<generation>.<nonce>.<mac>`，服务端只保存当前令牌的 HMAC 哈希与代次；每次刷新生成新令牌并废止旧令牌，旧代次再次出现会吊销该设备会话并返回 `401`（`code: "refresh_replayed"`）。
5. 无生物识别设备回退验密：`POST /api/mobile/reauth`（仅 Bearer）只校验管理员密码并返回 `{ ok: true }`，不返回任何令牌、不轮换或吊销 Refresh Token、不延长现有会话过期时间。

**刷新并发与良性 CAS 竞争**：移动端每个 Bearer 请求会按节流间隔以 payload CAS 更新 `mobile_devices_v2.payload` 中的 `last_active_at`，因此可能与同一设备的刷新同时写同一行。`POST /api/mobile/refresh` 的轮换用 `UPDATE … WHERE id=? AND payload=<旧 payload>` 做 CAS；CAS 失败时服务端**回读当前行**再判断，而不是直接把失败当重放：

- 回读记录的 `refresh_generation` 仍等于本次请求的代次、且 `refresh_hash` 仍等于本次提交的 Refresh Token 哈希（说明只有 `last_active_at` 等非凭据字段被 Bearer 活跃时间更新改写）：以最新 payload 重新计算并重试 CAS（最多 5 次尝试），成功后正常轮换并返回新令牌，**不删除设备、不报重放**。
- 回读发现 generation 已前进或 `refresh_hash` 已变化：说明同一旧 Refresh Token 被真正并发使用/重放，删除设备记录并返回 `401 { error, code: "refresh_replayed" }`。
- 连续 5 次都是良性并发改写、仍未能写入：不吊销设备、不签发新令牌，返回 `409 { error: "设备会话正被并发更新，请稍后重试", code: "refresh_conflict" }`；客户端可稍后用同一个 Refresh Token 重试。
- 请求携带的代次小于当前代次（真正的旧令牌重放）立即删除设备并 `401 refresh_replayed`；代次大于当前代次或同代但哈希不符为 `401 invalid_refresh`（不吊销）。

**移动端令牌错误码**（`401`，响应 `{ error, code }`）：`invalid_token`、`token_expired`、`device_revoked`、`device_expired`、`device_unreadable`、`invalid_refresh`、`refresh_replayed` 等；仅 Cookie 调用要求 Bearer 的接口返回 `401 { error, code: "bearer_required" }`。`refresh_conflict` 是 `409`（见上），不是会话失效，不得据此擦除离线包或清空本机令牌。

**路由分发规则**：请求带 `Authorization` 头时只按 Bearer 校验（即使同时有 Cookie），否则按 Cookie 会话校验。所有 `/api/zk/*` 与旧业务接口都在认证之后；未认证请求在到达具体处理器前即 `401`。

**移动端令牌响应字段**（`/api/mobile/login`、`/api/mobile/refresh`、`/api/mobile/pair/exchange`）：

```json
{
  "ok": true,
  "tokenType": "Bearer",
  "accessToken": "<accessToken>",
  "accessExpiresAt": 0,
  "expiresIn": 900,
  "refreshToken": "<refreshToken>",
  "refreshExpiresAt": 0,
  "serverNow": 0,
  "deviceId": "android-demo-device-0001",
  "deviceName": "Demo Phone",
  "refreshGeneration": 1
}
```

配对兑换响应额外带 `"paired": true`。移动端登录**不因服务器处于 v3 而改变**：旧 App 仍可换取令牌，但其后续旧业务请求会被 `426` 拦截（见「旧版 v2 业务接口与 v3 门禁」）。

### 3. 管理员密码二次验密（与登录限流隔离）

`POST /api/accounts/text-export`、`POST /api/backup/export`、`POST /api/backup/import`、`POST /api/maintenance/upgrade-v1`、`POST /api/mobile/reauth` 以及 v3 的 `POST /api/zk/migration/start` 都要求请求体中的 `password` 等于 `ADMIN_PASSWORD`，并共用同一套二次验密限流：

- 命名空间 1（客户端 IP 跨会话/设备兜底）：`reauth-ip:<ip>`，只按客户端 IP 计数；15 分钟窗口内 15 次额度，超限后指数退避锁定（60 秒起，最长 3600 秒）。即使攻击者不断新建设备或会话，同一 IP 的二次验密尝试总数仍受限。
- 命名空间 2（会话/设备 + IP）：`reauth:<principal>|ip:<ip>`，`principal` 为网页 `session:<sid>` 或移动设备 `mdev:<storeId>`；15 分钟窗口内 5 次额度，超限后指数退避锁定（60 秒起，最长 3600 秒）。
- 命名空间 3（宽松兜底，跨 IP）：`reauth-principal:<principal>`，同一会话/设备跨多个 IP 轮换时的总失败额度，15 分钟窗口内 30 次。三个桶同时生效、取较严者；成功时清除本次的 IP 桶、主体 + IP 桶与该 principal 桶。
- 空密码/非字符串在进入限流前直接返回 `400 { error: "请输入管理员密码", code: "password_required" }`，不消耗额度；`/api/mobile/reauth` 同样如此。
- 密码错误：`401`，带 `code: "invalid_password"`（各接口保留自己的 `error` 文案）；本次失败刚好触发锁定时直接返回 `429`。锁定期间即使密码正确也返回 `429`。
- 限流：`429 { error, code: "too_many_attempts", retryAfterSeconds }`，响应头 `Retry-After: <秒>`。限流状态 CAS 重试耗尽或无法确认写入时按 fail-closed 返回 `429`（保底等待 ≥3 秒）。
- 与主登录的 `ip:<ip>` / `global:admin` 计数完全隔离，互不重置；`/api/zk/migration/start` 复用本闸门，不能用于绕过二次验密防爆破。
- **预占顺序（v1.4.1 起）**：`verifyAdminPasswordForReauth` 依次预占 `reauth-ip:<ip>`（15 次/15 分钟）→ `reauth:<principal>|ip:<ip>`（5 次/15 分钟）→ `reauth-principal:<principal>`（30 次/15 分钟）→ 验密。任一前置桶已锁（`gate.blocked`）即直接返回 `429 { error, code: "too_many_attempts", retryAfterSeconds }` + `Retry-After`，不再预占或消耗后续桶；避免已封禁 IP 或已锁的「主体 + IP」桶污染其他合法使用者额度。三个桶同时生效、取较严者，锁定与 fail-closed 语义不弱化。

## 接口清单

认证列含义：`公开` = 无需登录；`Cookie` = 仅网页 Cookie 会话（且不得携带 `Authorization`）；`Bearer` = 仅移动端 Bearer；`任一` = Cookie 或 Bearer 均可。带「CSRF」的 Cookie 写请求必须满足上一节的状态修改校验。

### 登录、会话与页面

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `GET` | `/`、`/login` | 公开 | 网页应用页面（已登录时直接进入保险箱界面或 v3 解锁页） |
| `GET` | `/favicon.svg`、`/favicon.ico` | 公开 | 站点图标 |
| `POST` | `/api/login` | 公开（同源 + 限流） | 网页管理员密码登录；CSRF 不适用于登录本身，但必须同源；字段见上 |
| `GET` | `/api/session` | 公开 | 查询 Cookie 会话状态与 `zk_enabled` / `zk_state` |
| `POST` | `/api/logout` | 可选 Cookie（带 Cookie 时 CSRF） | 撤销当前网页会话并清除 Cookie |
| `POST` | `/api/sessions/revoke-all` | 任一（Cookie 时 CSRF） | 原子撤销全部网页会话、移动设备、配对码与扫码登录记录，并清 Cookie |
| `GET` | `/api/sessions` | 任一 | 双端会话列表 |
| `DELETE` | `/api/sessions/:id` | 任一（Cookie 时 CSRF） | 按会话 ID 清退网页或移动设备 |

### 移动端登录与设备

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `POST` | `/api/mobile/login` | 公开（仅原生客户端） | 请求 `{ password, deviceId, deviceName }`；`deviceId` 匹配 `^[A-Za-z0-9_-]{16,128}$`；返回移动端令牌响应 |
| `POST` | `/api/mobile/refresh` | 公开（仅原生客户端 + IP 宽松限流） | 请求 `{ deviceId, refreshToken }`；返回新的移动端令牌响应。payload CAS 失败会回读：仅 `last_active_at` 等非凭据字段变化时在最新 payload 上重试成功（不误删设备）；真正的旧代次/同代哈希变化吊销设备并 `401 refresh_replayed`；多次良性竞争仍未写入返回 `409 { code: "refresh_conflict" }`（不吊销，可重试）。每 IP 每分钟最多 60 次，超限 `429`（`Retry-After`、`code: "rate_limited"`、`retryAfterSeconds`） |
| `POST` | `/api/mobile/logout` | Bearer（仅原生客户端） | 撤销当前设备长期会话；成功 `{ ok: true, message }`；D1 撤销失败 `500 { error, code: "logout_failed" }` |
| `POST` | `/api/mobile/reauth` | Bearer | 请求 `{ password }`；成功仅 `200 { ok: true }`；密码错误 `401 { error: "管理员密码错误", code: "invalid_password" }`；限流 `429 { error, code: "too_many_attempts", retryAfterSeconds }`；仅 Cookie 返回 `401 { error, code: "bearer_required" }`；缺少 `password` 返回 `400 { code: "password_required" }` |
| `GET` | `/api/mobile/devices` | 任一 | `{ devices: [{ deviceId, deviceName, createdAt, lastActiveAt, expiresAt, current }], serverNow }` |
| `DELETE` | `/api/mobile/devices/:deviceId` | 任一（Cookie 时 CSRF） | 撤销指定设备；`{ ok, deviceId, currentDevice, message }`；不存在 `404`；D1 失败 `500 { error, code: "device_delete_failed" }` |
| `POST` | `/api/mobile/pair/create` | Cookie（CSRF） | 生成 60 秒一次性手机绑定码：`{ ok, server_url, pair_code, expires_at, expires_in: 60 }`；每 IP 15 分钟最多 10 个，超限 `429 { error, code: "rate_limited", retryAfterSeconds }` + `Retry-After`；不允许 Bearer 调用 |
| `POST` | `/api/mobile/pair/exchange` | 公开（仅原生客户端 + IP 宽松限流） | 请求 `{ pairCode, deviceId, deviceName }`；成功返回移动端令牌响应（含 `paired: true`）；每 IP 每分钟最多 30 次，超限 `429 { code: "rate_limited" }`；无效/过期/已用的配对码返回 `401 { error, code: "pair_invalid" }` |

`/api/mobile/devices/:deviceId` 等设备接口在 v3 下不受门禁影响；已登录设备仍可查看并清退。修改 `ADMIN_PASSWORD` / `ENCRYPTION_KEY` 后这些令牌全部验签失败，属于预期。

### 手机扫码登录网页

状态机：`pending → scanned → approved → consumed`（或过期）。记录加密存于 `qr_auth_v2`；`poll` 内部只在看到 `approved` 时以 CAS 消费，因此对外返回的 `status` 只有 `pending` / `scanned` / `expired` / `consumed`。

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `POST` | `/api/qr-login/create` | 公开（同源 + IP 限流） | 生成登录二维码；90 秒有效；同 IP 15 分钟最多 20 个 |
| `POST` | `/api/qr-login/poll` | 公开（同源 + IP 宽松限流） | 网页轮询；每 IP 每分钟最多 120 次 |
| `POST` | `/api/qr-login/inspect` | Bearer | App 扫码后读取环境摘要并把 `pending` 原子置为 `scanned` |
| `POST` | `/api/qr-login/approve` | Bearer | 仅扫描该二维码的同一设备可确认；v3 需提交 `zk_sealed_key` |

**`POST /api/qr-login/create`**

请求体可为空或省略；若带 `Content-Type: application/json`，可提交：

```json
{ "zk_public_key": "<65 字节未压缩 P-256 公钥（0x04||X||Y）的无填充 Base64URL>" }
```

- `legacy`：`zk_public_key` 可省略；若提交合法公钥，该二维码按零知识审批处理（`zk_required: true`）。
- `migrating` 或 start 的 `starting` 租约窗口：直接返回 `409 { error, code: "migration_in_progress" }`，不创建二维码。
- `active`：**必须**提交 `zk_public_key`；缺失返回 `400 { error, code: "zk_public_key_required" }`；不是 65 字节未压缩点或不在 P-256 曲线上返回 `400 { error, code: "invalid_zk_public_key" }`。

成功 `201`：

```json
{
  "ok": true,
  "qr_token": "...",
  "poll_secret": "...",
  "expires_at": 0,
  "expires_in": 90,
  "poll_interval_ms": 2000,
  "zk_required": true
}
```

`poll_secret` 只返回给网页内存，不进入二维码；`qr_token` 进入二维码。`zk_required` 仅在提交了合法 `zk_public_key` 时为 `true`（legacy 下为 `false`）。另有 `403`（来源校验失败）、`429`（限流，带 `retryAfterSeconds` 与 `Retry-After`；此接口的 429 体不含 `code`）。

**`POST /api/qr-login/inspect`**（Bearer）

请求 `{ qr_token }`。成功 `200`：

```json
{
  "ok": true,
  "state": "scanned",
  "browser": "Chrome 120",
  "os": "Windows",
  "ip_masked": "203.0.113.x",
  "created_at": 0,
  "scanned_at": 0,
  "expires_at": 0,
  "device_name": "Demo Phone",
  "zk_required": true,
  "zk_public_key": "<65 字节未压缩 P-256 公钥的 Base64URL，或 null>"
}
```

首次扫描把记录从 `pending` 置为 `scanned`；同一设备再次 `inspect` 也返回 `200`（同一 `zk_required` / `zk_public_key`）。错误：`404 qr_invalid`（不存在）、`401 qr_invalid`（环境绑定不符，记录被删）、`410 qr_expired`（过期/已消费）、`409 qr_already_approved`、`409 qr_already_scanned`（被其他设备扫描）、`409 qr_conflict`（并发状态变化）。

**`POST /api/qr-login/approve`**（Bearer）

请求：

```json
{ "qr_token": "...", "confirm": true, "zk_sealed_key": "{\"v\":1,\"epk\":\"...\",\"iv\":\"...\",\"ciphertext\":\"...\"}" }
```

- `confirm` 必须为 `true`，否则 `400 { code: "confirm_required" }`。
- `zk_sealed_key` 是 **JSON 字符串**（不是嵌套对象）：`v` 必须为 `1`；`epk` 为 65 字节未压缩 P-256 临时公钥 Base64URL；`iv` 为 12 字节 Base64URL；`ciphertext` 为 48 字节（32 字节 `VaultKey` + 16 字节 GCM 标签）Base64URL；原始字符串长度 1–4096。服务端校验 JSON 形状、长度**以及 `epk` 确实是 P-256 曲线上的点**（v1.4.1 起与 `zk_public_key` 复用同一 `isValidZkP256PublicKey`；`parseZkSealedKey` 为 async 且调用点 `await`），校验通过后规范化为 `{"v":1,"epk":"…","iv":"…","ciphertext":"…"}` 存入二维码记录。`epk` 长度/前缀错误或 off-curve 均使整个 `zk_sealed_key` 无效，返回 `400 invalid_zk_sealed_key`。
- 若该二维码带 `zk_public_key`（v3 二维码）：缺少或空 `zk_sealed_key` 返回 `426 { error, code: "client_upgrade_required", min_version: "1.4.0" }`；格式无效返回 `400 { error, code: "invalid_zk_sealed_key" }`。
- 若记录不带 `zk_public_key` 但服务器已启用 v3：返回 `426 { error, code: "client_upgrade_required", min_version: "1.4.0" }`（旧二维码/旧客户端不能完成 v3 登录）。
- 成功 `200 { ok: true, status: "approved", expires_at }`。
- 其它错误：`404 qr_invalid`、`401 qr_invalid`、`410 qr_expired`、`409 qr_already_approved`、`409 qr_not_scanned`（尚未扫描）、`403 qr_wrong_device`（非扫描该码的设备）、`409 qr_conflict`。

`zk_sealed_key` 的密码学定义（ECDH P-256 → HKDF-SHA256 → AES-256-GCM，AAD 绑定 `qr_token`）见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 第 3.4 节。服务端无法解出 `VaultKey`。

**`POST /api/qr-login/poll`**

请求 `{ qr_token, poll_secret }`。错误：`400 qr_invalid`（缺少令牌或密钥）、`401 qr_invalid`（记录不存在、绑定不符或轮询密钥不符）、`409 qr_consumed`（记录已不在可消费状态或 CAS 失败）。

轮询中的 `200` 响应：

```json
{ "ok": true, "status": "pending", "expires_at": 0, "server_now": 0 }
```

`status` 为 `pending` / `scanned`；过期时先删除记录并返回 `{ "ok": true, "status": "expired", "expires_at": 0, "server_now": 0 }`（仍为 `200`）。

当记录为 `approved` 且是 v3 二维码但缺少已封装的密钥时：`409 { ok: false, error, code: "zk_sealed_key_missing" }`，不消费记录。否则 `poll` 以 CAS 消费（只有一个轮询请求成功），撤销旧 Cookie 会话（尽力而为），创建新网页会话并返回 `200` + `Set-Cookie`：

```json
{
  "ok": true,
  "status": "consumed",
  "authenticated": true,
  "csrfToken": "...",
  "serverNow": 0,
  "expiresAt": 0,
  "idleTimeoutSeconds": 1800,
  "zk_required": true,
  "zk_sealed_key": "{\"v\":1,\"epk\":\"...\",\"iv\":\"...\",\"ciphertext\":\"...\"}"
}
```

`zk_sealed_key` 只在本次 `consumed` 响应中下发一次，随后记录已删除；legacy 二维码为 `zk_required: false`、`zk_sealed_key: null`。网页用仅在页面内存中的临时 ECDH 私钥解封得到 `VaultKey`，并必须重算比对其 `keyCheck`（不能用与 `VaultKey` 无关的用户口令 `verifier` 代替）；不匹配立即丢弃并拒绝进入，不上线并提示重新扫码。

## v3 零知识接口

所有 `/api/zk/*` 路由位于认证之后：未登录先得到通用 `401`；配置错误先得到 `503`；HTTP 非本地开发先得到 `403`。**服务端只校验密文信封形状与长度，不派生 `KEK`、不解包 `VaultKey`、不解密、不检查也不改写明文语义。**

密文信封 `v3.` 的校验规则（记录与标签相同）：UTF-8 总长度 ≤ 24 KiB；以 `v3.` 开头、恰有两段点分；IV 段为 12 字节无填充 Base64URL；密文段为无填充 Base64URL 且解码后 ≥ 18 字节（最小明文 `{}` 的 2 字节 + 16 字节 GCM 标签）。记录 ID 匹配 `^[a-zA-Z0-9-]{8,64}$`。AAD、明文 JSON 与标签密文格式见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 第 2 节。

认证与 CSRF：

- `GET /api/zk/status`、`GET /api/zk/records`、`GET /api/zk/migration/source`：任一已认证会话（迁移接口必须为 Cookie，见下）；`GET` 不要求 CSRF。
- `POST/PUT/DELETE /api/zk/*`：Bearer 会话不需要 CSRF；Cookie 会话必须通过同源 Origin 与 `X-CSRF-Token` 校验（通用 `403 { error }`）。
- `/api/zk/migration/*` **只接受已登录的 Web Cookie 会话**：Bearer 或仅带 Bearer 的请求返回 `403 { error, code: "web_session_required" }`。带 `Authorization` 头时只按 Bearer 校验，因此迁移请求不得携带 `Authorization`。
- 除 `start`（复用二次验密限流）外，`/api/zk/*` 没有额外的专用限流桶；请遵守会话过期与请求体上限。

### 状态查询

**`GET /api/zk/status`**（任一认证）

```json
{ "ok": true, "zk_enabled": false, "zk_state": "legacy", "keyBundle": null, "serverNow": 0 }
```

- `zk_state`：稳定值为 `legacy` / `migrating` / `active`；`zk_enabled` 仅在最终启用标记写入 `true` 后为 `true`。迁移 start 的初始化窗口内可能短暂返回 `starting`（库内为带租约的内部 `starting:…` 值，读取时归一为 `starting`；`zk_enabled:false`、`keyBundle:null`），按未启用处理并稍后重试即可；finalize 的 `migrating:…` owner token 只在单个 D1 batch 内存在，读取时归一为 `migrating`。
- `keyBundle`：`migrating` 或 `active` 时为解析后的密钥包对象（结构见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 第 1 节）；`legacy` 时为 `null`。
- `serverNow`：服务器毫秒时间，供客户端校准 TOTP 时钟。
- 旧实例没有 v3 元数据时返回 `legacy`；查询本身不创建任何 v3 元数据。

迁移错误响应统一为 `{ error, code, ...extra }`。JSON 解析/`Content-Type`/大小错误（`400`/`413`/`415`）沿用通用 `{ error }`，不带 `code`。

### 迁移（仅 Web Cookie 会话）

#### `POST /api/zk/migration/start`

请求（64 KiB 上限；Cookie 会话 + CSRF）：

```json
{ "password": "<ADMIN_PASSWORD>", "key_bundle": { "version": 3, "kdf": {}, "keyWrap": {}, "verifier": "...", "keyCheck": "..." } }
```

- `password` 必填；空/缺失返回 `400 { error: "请输入管理员密码", code: "password_required" }`；错误返回 `401 { error: "管理员密码验证失败，无法开始迁移", code: "invalid_password" }`；限流返回 `429 { error, code: "too_many_attempts", retryAfterSeconds }` + `Retry-After`（与其它二次验密共用计数）。
- `key_bundle` 可为对象或其 JSON 字符串；服务端严格规范化：`version` 必须为 `3`；`kdf.name` 必须为 `PBKDF2-HMAC-SHA256` 且 `kdf.iterations` 必须为 `600000`；`kdf.salt` 为 32 字节 Base64URL；`keyWrap.alg` 必须为 `AES-256-GCM`；`keyWrap.iv` 为 12 字节；`keyWrap.ciphertext` 为 48 字节；`verifier` 为 32 字节；`keyCheck` 为 32 字节（`Base64URL(SHA-256(UTF8("accountvault-v3:vault-key-check|") ‖ rawVaultKey))`，`VaultKey` 的承诺值）；全部无填充 Base64URL。不合法返回 `400 { error, code: "invalid_key_bundle" }`（例如缺少 `keyCheck` 时 `error` 为 `key_bundle.keyCheck 必须为 32 字节 Base64URL（VaultKey 承诺值）`）。服务端只验证/保存 `keyCheck` 的编码与长度，无法据此恢复 `VaultKey`；客户端在普通解锁、扫码解封、生物识别/离线解封后都必须重算并常量时间比对它，不匹配即丢弃。规范化后的对象（含 `keyCheck`）保存到 `vault_meta.zk_key_bundle`。

状态行为：

| 服务器状态 | 结果 |
|---|---|
| `legacy`（或缺失） | 先原子认领一个带租约的 `starting` 初始化状态（库内保存为约 30 秒的 `starting:<token>:<到期毫秒>`，API 读取时归一为 `starting`；使存储层触发器立即冻结对旧数据的写入），再读取冻结后的 `muse_accounts` 全部 ID 计算清单 `{count, digest}`（`digest = base64url(SHA-256(UTF8(ids.join("\n"))))`，ID 按升序），并发布密钥包/清单，`zk_state=migrating`。首次成功返回 `201`（见下）。 |
| `starting`（另一 start 正在初始化） | 租约未过期：`409 { error, code: "migration_start_in_progress", retryAfterSeconds }`（值为距租约到期的秒数，≥1），不读取/不修改清单；客户端稍后重试。租约已过期（初始化进程崩溃）：下一次 start 以 CAS 原子接管该租约并继续。 |
| `migrating` | 不覆盖已有密钥包，返回 `200`：`{ ok, zk_enabled:false, zk_state:"migrating", keyBundle, serverNow, resumed: true, manifest }`；若缺少密钥包返回 `409 { code: "zk_state_corrupt" }`。 |
| `active` 或 `zk_enabled === true` | `409 { error, code: "zk_already_enabled" }`，永久拒绝。 |
| 其它 | `409 { error, code: "zk_state_invalid" }`。 |

并发与失败语义：

- 两个并发 start 只有一个能认领 `starting` 初始化租约。落败者若此时赢家尚未发布完成，得到 `409 migration_start_in_progress`（带 `retryAfterSeconds`）；稍后重试时若赢家已发布，则得到 `200 resumed:true` 与**赢家的**密钥包/清单，绝不会用第二个请求的密钥包覆盖。若落败请求恰好在发布完成后到达，也直接得到 `200 resumed:true`。因此并发下可能是 `201` + `200`，也可能是 `201` + `409`（稍后重试收敛为 `200`）。
- 清单是在认领租约之后读取的：认领后 `zk_state` 已非 `legacy`，存储层触发器会拒绝旧格式的账号 INSERT/UPDATE/DELETE，因此清单不可能被旧写请求撕裂。所有发布语句都带 `WHERE zk_state = <本次租约 token>` 的条件，只允许租约持有者写入 `zk_key_bundle`、`zk_migration_manifest` 并切换到 `migrating`。
- 发布 batch 抛错时会尽力把仍属于本次 token 的 `zk_state` 回滚到 `legacy`，返回 `500 { error, code: "migration_start_failed" }`；若进程崩溃未回滚，租约到期后可由下一次 start 接管。发布 batch 结果异常但重读已处于 `migrating` 且有密钥包时返回 `200 resumed:true`；否则 `409 { error, code: "migration_start_conflict" }`（重新读取状态后重试）。发布后复核发现状态不是 `migrating` 或保存的密钥包与提交不一致，也返回 `409 migration_start_conflict`。
- `migration_start_in_progress` 是“稍后重试”的临时冲突，不代表迁移已开始；只有 `migrating` 状态（或 `resumed:true` 响应）才可继续 `source`/`chunk`。
- **v1.4.1 预检与坏数据回滚**：持有 `starting` 租约后、正式发布 bundle/manifest 并切 `migrating` 前，先只读预检 `muse_accounts`（合法 `v3.` 行跳过解密但仍校验信封；损坏的 `v3.` 信封或旧记录解密失败均算坏）与 `custom_tags`（`loadSavedCustomTagsResult`）全部可读。任一坏则用单个 D1 batch，**仅当 `zk_state` 仍严格等于本请求 `claimToken`** 时才删除可能遗留的 `zk_key_bundle`/`zk_migration_manifest` 并回滚 `legacy`，返回 `422 migration_record_unreadable`（附 `recordId`、`brokenCount`）或 `tag_metadata_unreadable`（仅固定文案，不返回/记录明文）。回滚未生效（租约已被接管、赢家已 `migrating` 或已 `active`）时按当前状态返回 `200 resumed`、`409 zk_already_enabled` 或 `409 migration_start_in_progress`，不覆盖赢家。回滚生效后才返回 422；修复密钥/备份后可重试 start。

首次认领成功 `201`：

```json
{
  "ok": true,
  "resumed": false,
  "zk_enabled": false,
  "zk_state": "migrating",
  "keyBundle": { "version": 3, "kdf": {}, "keyWrap": {}, "verifier": "...", "keyCheck": "..." },
  "manifest": { "count": 0, "digest": "..." },
  "serverNow": 0
}
```

写入失败 `500 { error, code: "migration_start_failed" }`；认领后状态被并发改变 `409 { error, code: "migration_start_conflict" }`（重新读取状态后重试）。

#### `GET /api/zk/migration/source`

仅 Cookie 会话，`migrating` 时可用。成功 `200`：

```json
{
  "ok": true,
  "records": [ { "id": "…", "version": 1, "data": { "account": "", "email": "", "password": "", "totp_secret": "", "totp_algorithm": "SHA1", "totp_digits": 6, "totp_period": 30, "tags": [], "created_at": 0, "updated_at": 0 } } ],
  "convertedCount": 0,
  "totalCount": 0,
  "customTags": ["工作"],
  "manifest": { "count": 0, "digest": "..." },
  "serverNow": 0
}
```

- `records` 只含**尚未转换**的旧记录（`v2.`/`v1.`），`data` 为服务端用当前 `ENCRYPTION_KEY`（或只读回退 `ENCRYPTION_KEY_OLD`）解密并校验后的逻辑字段；`version` 为当前行版本。
- 已是合法 `v3.` 的行只计入 `convertedCount`，不在 `records` 中返回；`totalCount` 为当前表总行数。
- `customTags` 为旧版 `vault_meta.custom_tags` 解密后的自定义标签数组（没有该记录时为 `[]`），供客户端迁移到 v3 标签密文。若该元数据存在但无法用当前/回退密钥解密，返回 `422 { error: "旧自定义标签元数据无法解密，已停止迁移且未修改；请先备份并确认 ENCRYPTION_KEY", code: "tag_metadata_unreadable" }`，不返回 `records`、不修改任何数据；请先排查密钥或备份。
- `manifest` 为开始时冻结的 `{count,digest}`，客户端必须核对其与本地记录集合一致。
- `active`：`409 { code: "zk_already_enabled" }`；未处于 `migrating` 或缺少密钥包/清单：`409 { code: "migration_not_started" }`。
- 发现无法通过信封校验的 `v3.` 行：`409 { error, code: "zk_state_corrupt", recordId }`，不修改数据。
- 任一条旧记录无法用当前/回退密钥解密：`422 { error, code: "migration_record_unreadable", recordId, brokenCount }`，停止并保留全部原密文，绝不跳过或覆盖。请先恢复正确的 `ENCRYPTION_KEY`/`ENCRYPTION_KEY_OLD` 或从备份处理。

#### `POST /api/zk/migration/chunk`

Cookie 会话 + CSRF；2 MiB 上限。请求：

```json
{
  "records": [
    { "id": "…", "ciphertext": "v3.<iv>.<ciphertext||tag>", "version": 1 }
  ]
}
```

- `records` 长度必须为 1–20，否则 `400 { error, code: "invalid_migration_chunk" }`。
- 每条：`id` 合法、`version` 为正整数、`ciphertext` 为合法 `v3.` 信封（≤24 KiB），否则 `400 { error, code: "invalid_migration_record" }`；同一批重复 ID 返回 `400 { error, code: "duplicate_migration_record" }`。
- 每条转换由两条 SQL 组成一个原子组（同一 `db.batch` 内）：插入 `zk_changes(record_id, kind='upsert', changed_at)` 与 `UPDATE muse_accounts SET payload=?, version=version+1, updated_at=? WHERE id=? AND version=? AND payload NOT LIKE 'v3.%'`。两组语句都要求 `meta.changes === 1` 才算成功；旧版本或已转换的行不会写入，也绝不会覆盖已转换的 `v3.` 行。
- 多组按顺序累积到单个 D1 batch（最多 100 条语句）；中途批次异常会停止后续批次。未出现异常时，冲突项不影响其余项。

成功（包括部分冲突）`200`：

```json
{
  "ok": true,
  "results": [ { "id": "…", "ok": true, "version": 2 }, { "id": "…", "ok": false, "reason": "version_conflict" } ],
  "appliedCount": 1,
  "conflictCount": 1,
  "serverNow": 0
}
```

`ok` 仅当 `results` 全部成功时为 `true`；`results[].version` 是成功后的新版本（请求版本 + 1）；冲突项只有 `{ id, ok:false, reason:"version_conflict" }`，客户端应重新 `GET source` 后再提交。HTTP 状态仍为 `200`。

- 批次写入失败（数据库异常/返回异常）：`500 { error, code: "migration_chunk_failed", failed, applied }`；`failed` 为失败明细（含 `message`、`code`，可能含 `startIndex`/`unitIndex`/`details`），`applied` 为此前已确认生效的条目元数据数组。未确认的记录请重新拉取 `source` 后重试（已转换的行不会重复返回）。
- `active`：`409 zk_already_enabled`；未处于 `migrating`：`409 migration_not_started`。

#### `POST /api/zk/migration/finalize`

Cookie 会话 + CSRF；2 MiB 上限。请求：

```json
{ "tags_ciphertext": "v3.<iv>.<ciphertext||tag>" }
```

**首次 finalize（`migrating` → `active`）必须提交 `tags_ciphertext`**：它必须是合法的 `v3.` 标签密文（即客户端用 `VaultKey` 加密的标签列表，空标签列表也必须提交对应的 `{"tags":[]}` 密文，不能为空或 `null`）；缺失、`null` 或不是合法信封返回 `400 { error: "finalize 必须提交合法的 tags_ciphertext v3 密文", code: "invalid_tags_ciphertext" }`，状态保持 `migrating`。仅在**已经 `active` 的幂等重放**分支中，服务端不读取请求体、可省略 `tags_ciphertext` 并直接返回 `already:true`。客户端应先自行解密全部 v3 记录并核对条数、ID 清单与每条字段可完整解析，核对失败时不要调用本接口。

服务端校验（在写入前）：`muse_accounts` 的每一行 `payload` 都是合法 `v3.` 密文；行数等于冻结 `manifest.count`；按升序 ID 计算的 `digest` 等于冻结 `manifest.digest`。任一不满足返回：

```json
{
  "error": "全量核对未通过：仍存在旧密文、条数或 ID 清单不一致，迁移保持未启用",
  "code": "migration_incomplete",
  "remainingLegacyCount": 0,
  "expectedCount": 0,
  "actualCount": 0,
  "digestMatches": true
}
```

状态 `409`，不修改任何元数据，仍保持 `migrating` 可续传。

通过后用一个带一次性 owner token 的 D1 batch 原子执行以下写入（**v1.4.1 顺序**）：把 `zk_state` 从 `migrating` 认领为一次性 owner token；仅当带 owner 条件的 `EXISTS (SELECT 1 FROM vault_meta WHERE key='zk_state' AND payload=?)` 仍成立（`results[0].meta.changes === 1`）才写入 `zk_tags`（客户端提交的 `tags_ciphertext`，并把其 `updated_at` 初始化为 **1** 作为标签目录初始 `tagsVersion`）、删除旧版 `vault_meta.custom_tags`、写 `zk_enabled=true`；随后**在切 `active` 之前**删除 `zk_migration_manifest`，该 DELETE 同样带 owner 条件——只有仍持有租约的赢家能清理自己的 manifest，并发败者的本语句与后续条件写均为假、不会误删赢家的 manifest（正常路径仍会清理）；**最后**把 `zk_state` 切为 `active`。旧 `custom_tags`（服务端可解的自定义标签元数据）与启用标记在同一原子提交中消失，正常迁移完成后不留明文等价标签；整批由 D1 事务提交/回滚。最终切 `active` 的结果索引为 `results[5]`，其 `meta.changes !== 1` 或写后复核未启用返回 `500 migration_finalize_unverified`；`results[0].meta.changes !== 1` 为未认领，重读后已 `active` 则 `200 {already:true}`，否则 `409 migration_finalize_conflict`。成功 `200`：

```json
{ "ok": true, "already": false, "zk_enabled": true, "zk_state": "active", "keyBundle": { }, "tagsCiphertext": "v3.…", "tagsVersion": 1, "serverNow": 0 }
```

- 首次成功后标签目录 `tagsVersion` 从 1 开始（此后每次成功的 `PUT /api/zk/tags` 使它加 1）。`tagsVersion` 的读取见 `GET /api/zk/records`。
- 若此前已是 `active`（幂等重放）：`200 { ok: true, already: true, zk_enabled: true, zk_state: "active", serverNow }`——此幂等分支不读取请求体，响应**不含** `keyBundle`/`tagsCiphertext`/`tagsVersion`，需要时自行 `GET /api/zk/records` 取当前目录与版本；此后 `start` 永远 `409 zk_already_enabled`。
- 并发 finalize：只有一个请求能以 owner token 认领并写入标签；在请求体读取期间被另一 finalize 抢先启用时，迟到的请求**不会覆盖**已写入的 `zk_tags`，而是返回 `200 { ok:true, already:true, ... }`；若认领失败且重新读取后仍不是 `active`，返回 `409 { error, code: "migration_finalize_conflict" }`（重新读取状态后重试）。已启用后客户端再调用 `PUT /api/zk/tags` 写入的新标签，不会被迟到的 finalize 回滚。
- 未处于 `migrating` 或缺少密钥包/清单：`409 { code: "migration_not_started" }`。
- batch 失败：`500 { error, code: "migration_finalize_failed" }`；认领/状态写入未生效或写后复核未启用：`500 { error, code: "migration_finalize_unverified" }`（可重试 finalize）。
- `POST /api/zk/migration/{start,source,chunk,finalize}` 的不支持方法：`405 { error, code: "method_not_allowed" }`（`source` 仅 GET，其余仅 POST）。

### 已启用后的盲存储（`zk_state=active`）

以下 `POST`/`PUT`/`DELETE` 在 Cookie 会话下均需 CSRF；Bearer 会话不需要。所有请求体上限 64 KiB（`DELETE` 无体）。迁移中 `GET /api/zk/records` 另有一个只读核对视图（见下）。

#### `GET /api/zk/records?since=SEQ`

查询参数 `since`：可选，非负整数；缺省、`0` 或空视为全量；非整数/负数返回 `400 { error, code: "invalid_since" }`。`legacy`（或缺失的未启用状态）返回 `409 { error, code: "zk_not_enabled" }`。

**全量**（无 `since` 或 `since=0`，已启用）`200`：

```json
{
  "ok": true,
  "zk_enabled": true,
  "full": true,
  "records": [
    { "id": "…", "ciphertext": "v3.…", "version": 1, "createdAt": 0, "updatedAt": 0 }
  ],
  "deletedIds": [],
  "tagsCiphertext": "v3.…",
  "tagsVersion": 1,
  "cursor": 0,
  "hasMore": false,
  "serverNow": 0
}
```

- `records` 是全部当前行，按 `updated_at ASC, id ASC` 排序；`version` 最小为 1；`createdAt`/`updatedAt` 为服务器写入的毫秒时间列（盲同步元数据）。`cursor` 为当前 `MAX(zk_changes.seq)`（没有变更时为 0）。全量响应 `hasMore:false`、`deletedIds:[]`。
- `tagsCiphertext` 与 `tagsVersion` 是当前标签目录的快照：`tagsVersion` 为整数，存放在 `vault_meta.zk_tags.updated_at`。迁移 finalize 成功写入目录后初始为 **1**，每次成功的 `PUT /api/zk/tags` 使其加 1；未迁移/迁移中的只读核对视图为 0。正常启用后 `tagsCiphertext` 不应为 `null`（finalize 必须写入合法标签密文）；仅异常缺目录时两者为 `null`/`0`，此时客户端可以 `version=0` 做首次创建。客户端保存目录时必须同时保存 `tagsVersion`，后续写标签以它做 CAS；收到 `409 tags_version_conflict` 时不得重试旧版本盲写，必须按 `PUT /api/zk/tags` 的冲突流程解密合并后重试。
- 若全量读取发现存在非 `v3.` 行或损坏信封：`409 { error, code: "zk_state_corrupt" }`，拒绝下发混合快照。读取失败：`500 { error, code: "zk_read_failed" }`。

**增量**（`since>0`）：返回日志中 `seq > since` 的变更页（每页最多 300 个日志事件）。

```json
{
  "ok": true,
  "zk_enabled": true,
  "full": false,
  "records": [ { "id": "…", "ciphertext": "v3.…", "version": 2, "createdAt": 0, "updatedAt": 0 } ],
  "deletedIds": ["…"],
  "tagsCiphertext": "v3.…",
  "tagsVersion": 2,
  "cursor": 310,
  "hasMore": true,
  "serverNow": 0
}
```

- `records`：本页事件涉及的 ID 中仍存在的当前行（同一 ID 多事件只出现一次，按首次出现的顺序）；`deletedIds`：已不存在的 ID。调用方以 `records` 覆盖/新增、以 `deletedIds` 删除，并始终用本次 `tagsCiphertext` 与 `tagsVersion` 更新本地标签目录基线（标签版本是独立的 CAS，不随记录 `cursor` 推进；本地若有待写入的标签修改，应基于该最新目录重新应用后再 CAS 提交）。
- `cursor`：本页已消费的最大 `seq`；本页无事件时等于请求的 `since`。`hasMore:true` 时以返回的 `cursor` 作为下一次 `since` 继续拉取，直至 `hasMore:false`。客户端应持久化 `cursor`（Android 离线快照内），联网重连先拉差异。
- **游标失效回退**：若 `since` 大于当前日志最大 `seq`（例如日志被重建/落后），服务端直接返回与全量相同的 `full:true` 响应（`records` 全量、`full:true`、`cursor=MAX(seq)`、`hasMore:false`），不会假装已同步。若增量日志指向的当前行不是合法 `v3.` 密文：`409 { error, code: "zk_state_corrupt" }`。
- 增量总会下发当前 `tagsCiphertext` 与 `tagsVersion`（无目录时分别为 `null` 与 `0`）；即使本页没有记录变更也如此。

**迁移中的只读核对视图**：`zk_state=migrating` 时 `GET /api/zk/records` 仍会校验 `since` 的合法性（非法仍 `400 invalid_since`），但忽略其值，返回 `200`：

```json
{ "ok": true, "zk_enabled": false, "migrating": true, "full": true, "records": [ /* 仅已转换的合法 v3 行 */ ], "deletedIds": [], "tagsCiphertext": null, "tagsVersion": 0, "cursor": 0, "hasMore": false, "serverNow": 0 }
```

只包含已转换的合法 `v3.` 行（按 `id ASC` 返回）；`v2.` 行永不经此接口下发；标签目录尚未启用（`tagsCiphertext:null`、`tagsVersion:0`）。`POST`/`PUT`/`DELETE` 在 `migrating` 下均返回 `409 { error, code: "zk_not_enabled" }`。

#### `POST /api/zk/records`

请求：

```json
{ "id": "可选；缺省由服务端生成 crypto.randomUUID()", "ciphertext": "v3.<iv>.<ciphertext||tag>" }
```

成功 `201`：

```json
{ "ok": true, "record": { "id": "…", "version": 1, "createdAt": 0, "updatedAt": 0 } }
```

服务端在同一个 D1 batch 中插入记录行（`version=1`，`created_at=updated_at=now`）并写一条 `kind='upsert'` 的 `zk_changes`。错误：`409 zk_not_enabled`；`400 { code: "invalid_record_id" }`；`400 { code: "invalid_ciphertext" }`；ID 已存在 `409 { error, code: "record_exists" }`；其它写入失败 `500 { error, code: "zk_write_failed" }`。

#### `PUT /api/zk/records/:id`

请求（`:id` 为记录 ID）：

```json
{ "ciphertext": "v3.<iv>.<ciphertext||tag>", "version": 1 }
```

- 乐观锁：`version` 必须为正整数，否则 `400 { error, code: "invalid_version" }`；记录不存在 `404 { error, code: "record_not_found" }`；记录存在但版本不匹配（或不是 `v3.` 行）`409 { error, code: "version_conflict", currentVersion }`，不写入任何内容。
- 成功 `200`：`{ "ok": true, "record": { "id": "…", "version": 2, "updatedAt": 0 } }`。更新语句为 `SET payload=?, version=version+1, updated_at=? WHERE id=? AND version=? AND payload LIKE 'v3.%'`，并与一条 `zk_changes(kind='upsert')` 插入同批原子提交；两条的 `meta.changes` 都必须为 1。
- 其它错误：`409 zk_not_enabled`、`400 invalid_record_id`、`400 invalid_ciphertext`、`500 { code: "zk_write_failed" }`。

#### `DELETE /api/zk/records/:id?version=N`

查询参数 `version` 必填且为正整数（否则 `400 invalid_version`）。成功 `200`：

```json
{ "ok": true, "id": "…", "version": 2, "deletedAt": 0 }
```

在同一 D1 batch 中：插入 `zk_changes(kind='delete')`（条件 `id=? AND version=? AND payload LIKE 'v3.%'`）并 `DELETE FROM muse_accounts WHERE id=? AND version=? AND payload LIKE 'v3.%'`，两条 `meta.changes` 都必须为 1；删除事件的 `record_id` 成为之后增量同步的 `deletedIds`。错误：`409 zk_not_enabled`、`400 invalid_record_id`、`400 invalid_version`、`404 record_not_found`、`409 { error, code: "version_conflict", currentVersion }`、`500 { code: "zk_write_failed" }`。返回的 `version` 为删除前版本 + 1（墓碑版本仅作语义延续，行已不存在）。

**客户端写入三态与待确认（R-M1，服务端不提供幂等保证）**：上述 POST/PUT/DELETE 各自独立，服务端没有跨记录事务、幂等键或跨进程去重日志，以下为客户端处理约定，不改变服务端响应。明确 HTTP 4xx 且排除 `408`/`409`/`425`/`429` 才是确定拒绝（Web 的 409 属于确定拒绝；Android 因 OkHttp 透明重放可能已提交，将 409 也视为不确定）；无 status/status 0、408、425、429、任意 5xx、超时断连、响应不可核验、2xx 缺坏 `record` 均为不确定，客户端不得据此断言未写入或自动重试。Web `zkCreateAccountRecord` 覆盖全部创建点：发送前固定 UUID+密文，不确定时强制全量回源按 id+ciphertext 解密核验，同 id+密文一致才计确认成功（不再 POST），不同为冲突，未见/失败为 `pending`（仅内存 id+密文，不伪造本地记录、不换 UUID、不自动重试），刷新见到同 id+密文自动清 pending。Web 创建遇明确 `409 record_exists` 也走该回源：同 id+密文一致→confirmed，不同→rejected/冲突，回源失败→pending；其余明确 4xx 拒绝为确定失败。Android `createPlain` 的不确定同样先登记内存 `PendingCreate(id,ciphertext)` 再回源：一致→确认成功，不同→`409 write_conflict` 不重试，未见/失败→Pending（`pendingCreates`/`pendingCreateIds`、导入 `pending`、`ok=false`、不计成功），刷新/同步确认后清 pending。多标签 detach 不确定时两端都先回源、**即使暂见旧状态也不删除新副本**：只有回源确认源 version 前进且已剥离、新副本完整才计成功，否则保留新旧两副本并报待确认、不计成功；只有明确 4xx 拒绝才补偿 DELETE 新副本（Android 的 409 不在此列）。迟到提交真正落库后刷新可见旧剥离且新副本仍在。pending 仅为页面/进程内存态，锁定/清零不删服务端数据，整页重载后旧提示不保留、记录下次回源出现；用户忽略提示手动再提交可能作为新操作产生重复，无跨进程幂等日志。

#### `PUT /api/zk/tags`

标签目录（自定义标签列表）使用独立的乐观锁版本 `tagsVersion`，与记录 `cursor`、记录行 `version` 都无关。请求：

```json
{ "ciphertext": "v3.<iv>.<ciphertext||tag>", "version": 1 }
```

- `ciphertext` 为 `VaultKey` 加密的标签列表（AAD 与明文结构见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 第 2 节），仅做信封校验；不合法返回 `400 { error: "标签密文不是合法的 v3 信封或超过大小上限", code: "invalid_ciphertext" }`。
- `version` **必填**，是客户端当前持有的 `tagsVersion`（来自 `GET /api/zk/records`、finalize 或上一次成功 PUT）。缺失、非整数或负数返回 `400 { error: "更新标签目录必须携带当前整数 version", code: "tags_version_required" }`。（记录接口的 `invalid_version` 不用于标签目录。）
- **成功** `200`：`{ "ok": true, "tagsCiphertext": "v3.…", "tagsVersion": 2 }`，其中 `tagsVersion = 请求 version + 1`。`version=0` 只用于“目录尚不存在”时的首次创建：`INSERT … VALUES('zk_tags', ciphertext, 1) ON CONFLICT DO NOTHING`，成功即成为版本 1；正常迁移启用后目录初始已是 1，不需要也不应再用 0 创建。
- `version>0` 的写入是 CAS：`UPDATE vault_meta SET payload=?, updated_at=updated_at+1 WHERE key='zk_tags' AND updated_at=?`，只有 `meta.changes === 1` 才成功。
- **版本不匹配**（过期版本、目录已被其他设备更新；或 `version=0` 但目录已存在）：`409`，不修改当前标签目录：

```json
{
  "error": "标签目录已被其他设备更新，请刷新后合并重试",
  "code": "tags_version_conflict",
  "currentVersion": 2,
  "tagsCiphertext": "v3.…"
}
```

  客户端**不得静默覆盖**：必须用 `currentVersion` 与 `tagsCiphertext`（必要时重新 `GET /api/zk/records`）解密出服务器最新标签，在本地合并本次变更后，以 `currentVersion` 作为 `version` 重试；对不能安全自动合并的操作（如重命名/删除的冲突）应明确提示用户并刷新，而不是丢失其他设备的修改。响应中的 `tagsCiphertext` 为服务器当前目录密文（异常无目录时可为 `null`，`currentVersion` 为 0）。客户端容量约定：目录仍限 20；Web 正常新增/保存/导入严格 >20 报 `TAGS_CAPACITY_CONFLICT`、0 PUT，Android 普通 `pushTags` 不驱逐服务器已有标签、不满足即 `409 tag_limit_conflict` 客户端本地拒绝、0 PUT。**备份恢复是显式例外**：Web 把完整并集+`allowPartialCapacity:true` 传给 `zkPersistTags`，Android 由 `mergeRestoredTags` 判定；目录不足时只保留优先级前 20，记录及 record.tags 仍导入，以 `droppedTags`/`capacityWarning`/`tagsWarning` 或 `tagWarning`/`warnings`、`ok=false` 告警“记录已写入，标签目录未完整同步”，不报普通成功，需清理标签后重试收敛。
- 其它错误：`409 { error, code: "zk_not_enabled" }`（未启用/迁移中）；`version=0` 首次创建写入失败且仍无目录时 `500 { error: "标签密文保存失败", code: "zk_tags_write_failed" }`。

#### v3 路由补充

- `PUT /api/zk/records/:id` 与 `DELETE /api/zk/records/:id` 之外的 `/api/zk/records/:id` 方法：`405 { error, code: "method_not_allowed" }`。
- 其余未匹配的 `/api/zk/*` 路径或方法：`404 { error, code: "zk_endpoint_not_found" }`（包括 `POST /api/zk/status`）。
- 路径中的记录 ID 会做 URL 解码后再校验；非法转义 `400 invalid_record_id`。

## 旧版 v2 业务接口与 v3 门禁

以下接口属于 **legacy v2 业务面**：`/api/accounts`、`/api/accounts/*`、`/api/tags`、`/api/totp`、`/api/backup/*`、`/api/maintenance/upgrade-v1`。它们在 `zk_state=legacy` 时按原有行为工作（Cookie 或 Bearer，Cookie 写请求需 CSRF）；一旦 `zk_state` 为 `starting` 或 `migrating`、或 `zk_enabled === true`，在进入具体处理器之前统一返回 **`426 Upgrade Required`**（v1.4.1：`starting` 租约窗口与 `migrating` 同归 `migration_in_progress`，仅 `active` 为 `client_upgrade_required`）：

```json
{
  "error": "服务端已启用零知识加密（v3），请升级到 AccountVault 1.4.0 或更高版本；旧版无法读取 v3 密文",
  "code": "client_upgrade_required",
  "min_version": "1.4.0",
  "zk_enabled": true,
  "zk_state": "active"
}
```

迁移中（含 start 的 `starting` 租约窗口）为 `code: "migration_in_progress"`、`zk_enabled: false`、`zk_state` 为 `"migrating"` 或 `"starting"`，`error` 为“服务端正在升级到零知识加密 v3，请稍后使用新版 AccountVault 客户端”；仅 `active` 返回 `client_upgrade_required`。v1.4.0 及以上客户端在 v3 模式下只调用 `/api/zk/*`，不会回退到这些旧接口。

**存储层门禁（防 TOCTOU）**：路由门禁之外，D1 中还安装有触发器 `trg_zk_guard_account_insert` / `trg_zk_guard_account_update` / `trg_zk_guard_account_delete` / `trg_zk_guard_legacy_tag_insert` / `trg_zk_guard_legacy_tag_update`：当 `vault_meta.zk_state` 不再是 `legacy`（包括 start 认领的短暂 `starting:…` 租约与 finalize 的 `migrating:…` owner token）时，任何向 `muse_accounts` 写入非 `v3.` 新 payload、删除非 `v3.` 行，或向 `vault_meta` 写入非 `v3.` 的 `custom_tags` 的操作，都会被 `RAISE(ABORT, 'zk_legacy_write_blocked')` 拒绝。因此旧写请求即使在迁移开始前已通过路由检查、卡在读取请求体期间迁移完成，最终也不会落库，而是由顶层统一映射为 `426 { error: "服务端已启用零知识加密（v3）或正在迁移，旧客户端写入已拒绝，请升级到 AccountVault 1.4.0 或更高版本", code: "client_upgrade_required", min_version: "1.4.0" }`（无论当时状态是 `migrating` 还是 `active`，此存储层映射的 `code` 都是 `client_upgrade_required`）。旧删除语句只匹配 `payload NOT LIKE 'v3.%'` 的行，慢删除不会删掉已转换的 v3 行；旧 `DELETE /api/accounts/:id` 命中 0 行且状态非 `legacy` 时也会返回带 `migration_in_progress` 或 `client_upgrade_required` 的 `426`。迁移把 v2 行改为 v3 的更新不受该门禁影响。

以下各节的字段与错误码仅适用于 legacy 模式，v1.4.1 保持其行为不变。

### 账号

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `GET` | `/api/accounts` | 任一 | 账号元数据列表。带 `limit`、`offset`、`group`、`q` 任一参数时进入分页模式；`sort` 仅在分页模式下生效 |
| `POST` | `/api/accounts` | 任一 | 新增账号，返回 `{ account: AccountMeta }`（`201`） |
| `PUT` | `/api/accounts/:id` | 任一 | 更新账号；请求体**必须**带正整数 `version` 做乐观锁（缺失/非正整数 `400`；版本不匹配 `409`）；返回 `{ account }` |
| `DELETE` | `/api/accounts/:id` | 任一 | 删除账号；返回 `{ ok: true, id }` |
| `POST` | `/api/accounts/:id/reveal` | 任一 | 按需读取敏感字段：请求 `{ fields?: ["password","totp_secret"] }`；返回 `{ id, password?, totp_secret? }` |
| `POST` | `/api/accounts/reveal-all` | 任一 | 批量读取所有明文：`{ secrets: { "<id>": { password, totp_secret } } }`；解密失败的记录被跳过 |
| `GET` | `/api/totp` | 任一 | 计算 TOTP：查询 `ids`（可选，逗号分隔，最多 300 个）与 `windows`（1–10，默认 2）；返回 `{ serverNow, codes: { "<id>": { window, period, digits, algorithm, codes, code, nextCode } } }`，解密失败为 `{ error: true }` |
| `POST` | `/api/accounts/batch-import` | 任一 | 请求 `{ tag, text }`：文本导入指定标签或 `__UNTAGGED__`（文本上限 2 MiB）；`tag` 不能是保留标签名，也不能超过 32 字符（`400`） |
| `POST` | `/api/accounts/text-export` | 任一（二次验密） | 请求 `{ password, tag }`（必须为具体标签或 `__UNTAGGED__`）；验证管理员密码后返回导出的文本与计数 |

`GET /api/accounts` 查询参数：

| 参数 | 说明 |
|---|---|
| `limit` | 每页条数，1–100，默认 40 |
| `offset` | 偏移量，默认 0 |
| `group` | `__ALL__` / `全部账号`、`__UNTAGGED__` / `未分组`，或自定义标签名（大小写不敏感）；不传为全部 |
| `q` | 按账号名、邮箱或标签名做不区分大小写的子串搜索，最长 128 字符 |
| `sort` | `updated`（默认）、`created`、`account_asc` / `name`、`account_desc` |

非分页模式响应（网页端使用）：`{ "accounts": [], "tags": [], "decryptFailedCount": 0, "legacyV1Count": 0, "serverNow": 0 }`。

分页模式响应（App 使用）另含 `total`、`hasMore`、`nextOffset` 与 `summary: { total, withTotp, untagged, tagCounts: [{ name, count }] }`。

`AccountMeta` 主要字段：`id`、`account`、`email`、`tags`、`has_password`、`password_length`、`has_totp`、`totp_secret_length`、`totp_algorithm`、`totp_digits`、`totp_period`、`encryption_version`（`v1` / `v2` / `unknown`）、`used_fallback_key`、`version`、`created_at`、`updated_at`、`broken`。

新增/更新账号请求体字段：`account`、`email`、`password`、`totp_secret`（Base32 或 `otpauth://`）、`totp_algorithm`、`totp_digits`、`totp_period`、`tags`、`clear_totp`、`version`。账号与邮箱至少填一项，密码必填（更新时可省略以保留原密码）。长度限制见 README「已知限制」。

文本安全校验：普通新增/更新时，`account`、`email`、`password` 的新值（或发生改动的值）不能包含 `----` 或 CR/LF 换行符，否则 `400`——这些字符会破坏文本结构，此类内容请使用加密 JSON 备份。更新时原样保留历史上已存在的这类字段不视为新输入。`tags` 中出现 `__overview__`、`__all__`、`__untagged__`、`未分组`、`全部账号` 等系统保留标签时，普通新增/更新直接 `400`。加密 JSON 备份恢复为兼容历史数据，可保留含 `----`/换行符的字段，并对保留标签沿用过滤。

**`POST /api/accounts/batch-import`** 返回 `{ ok, tag, total, imported, updated, attached, dedupedInBatch, failedCount, errors, conflictCount }`：`total` 为解析出的文本行数；`imported` 为新增条数；`updated` 为更新已有条数；`attached` 为多标签账号剥离当前标签后复制到目标分组的新插入副本数；`dedupedInBatch` 为批内去重数；`errors` 为前 20 条解析/校验错误；`conflictCount` 在成功时为 0。部分成功或冲突时以非 2xx 返回：

- 并发/逻辑组冲突：`409 { ok:false, partial, error, tag, total, imported, updated, attached, dedupedInBatch, failedCount, errors, conflictCount, conflicts, writeResult: { failed, applied, conflicts } }`。`conflicts` 为最多 50 条 `{ id, action, reason }`；`writeResult.failed` 含 `code`（如 `unit_conflict`、`unit_too_large`、`batch_error`、`result_count_mismatch`）、`message` 等，`applied` 为已生效写入语句数。每个逻辑原子组（如多标签剥离的 detach + attach）永不跨 `db.batch` 分片，冲突时不会只执行 attach 产生重复账号。
- 写入中断：`500`，结构同上（`writeResult.failed.code` 非 `unit_conflict`）。
- 账号写入已生效但自定义标签元数据保存失败：`500 { ok:false, partial:true, error, …, tagMetaError }`，如实保留已生效计数与失败原因。
- 标签元数据失败或任何非 2xx 都会带 `partial` 表示是否已有部分写入生效；未成功部分不计入成功数，请刷新后重试。

**`POST /api/accounts/text-export`**（二次验密）：成功 `200 { ok:true, tag, count, dedupedCount, brokenCount, unsafeCount, warning, text }`。`count` 只计实际导出的行数；历史记录中账号（为空时取邮箱）、密码或 2FA 种子含 `----` 或换行符时无法无损写入文本格式，该记录被跳过并计入 `unsafeCount`，`warning` 提示改用加密 JSON 备份导出。缺少或空白 `tag` 返回 `400 { error, code: "tag_required" }`；任意保留标签名（含大小写变体，如 `__overview__`、`__all__`、`全部账号`）在解密前返回 `400 { error: "reserved_tag_name", code: "reserved_tag_name" }`。此接口只导出具体标签或 `__UNTAGGED__`，不支持整库导出。

### 标签

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `GET` | `/api/tags` | 任一 | 返回 `{ tags: string[] }` |
| `POST` | `/api/tags` | 任一 | 请求 `{ name }`；返回 `{ ok: true, tags }`（`201`）；同名（不区分大小写）`409` |
| `PUT` | `/api/tags` | 任一 | 请求 `{ oldName, newName }`；同步改名关联账号上的标签；返回 `{ ok: true, tags, updatedAccounts }` |
| `DELETE` | `/api/tags` | 任一 | 请求体 `{ name }`（客户端用带 body 的 DELETE 声明）；从关联账号移除该标签；返回 `{ ok: true, tags, updatedAccounts }` |

标签名上限 32 字符；`未分组`、`全部账号` 以及内部哨兵 `__overview__`、`__all__`、`__untagged__` 为保留标签，不能创建、改名为它们或指向它们导入。

**标签元数据损坏时的保护**：若 `vault_meta.custom_tags` 存在但无法用当前 `ENCRYPTION_KEY`（或 `ENCRYPTION_KEY_OLD`）解密，服务端无法得知原有自定义标签，写入会丢失它们。此时以下路径返回 `422 { error: "自定义标签元数据无法解密；为保护原有标签，已拒绝任何覆盖写入", code: "tag_metadata_unreadable" }` 且不修改原密文：`GET/POST/PUT/DELETE /api/tags`；新增或更新带自定义标签的账号（`tags` 非空）；`POST /api/accounts/batch-import` 且目标为自定义标签（目标为 `__UNTAGGED__` 时不读写 `custom_tags`，不受此预检影响）。请先恢复正确密钥或从备份修复元数据。

`PUT /api/tags`（重命名）与 `DELETE /api/tags`（删除）先按乐观锁更新所有关联账号（每批 ≤100 条，逐条校验 `meta.changes`），全部账号成功后再写 `vault_meta.custom_tags`。部分账号因并发修改冲突在重试后仍未更新时返回 `409 { ok:false, partial, error, updatedAccounts, conflictCount, conflicts }`，此时自定义标签保持不变、可重试收敛；数据库写入失败返回 `500 { ok:false, partial, error, updatedAccounts, conflictCount }`。成功 `updatedAccounts` 为实际成功更新的账号数。

### 备份与维护（仅 legacy）

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `POST` | `/api/backup/export` | 任一（二次验密） | 请求 `{ password }`；返回 `{ backup: {...} }`。备份为服务端加密 JSON（`format: "muse-vault-encrypted-backup"`，`version: 2`） |
| `POST` | `/api/backup/import` | 任一（二次验密） | 请求 `{ password, conflictMode, backup }`（上限 2 MiB）；`conflictMode` 为 `skip` / `merge-new` / `overwrite`；成功返回 `{ ok: true, totalInBackup, imported, skipped, overwritten, conflictCount, usedOldKey }` |
| `POST` | `/api/maintenance/upgrade-v1` | 任一（二次验密） | 请求 `{ password, dryRun? }`；把 v1 密文或使用 `ENCRYPTION_KEY_OLD` 解开的账号重新加密为当前主密钥的 v2 密文；存在无法解密的记录时整体中止（`422`）；返回 `{ ok, dryRun, pendingCount }` 或 `{ ok, dryRun: false, upgraded }` |

- 备份导入的 **conflictMode**：`skip` 跳过已存在记录；`merge-new` 保留已有并导入新记录；`overwrite` 覆盖匹配记录。`overwrite` 遇到并发版本冲突时返回 `409 { ok:false, partial, error, …, conflictCount, conflicts }`（冲突记录未改动、不计入 `overwritten`）；分片写入中途失败返回 `500 { ok:false, partial, error, … }`。
- `POST /api/maintenance/upgrade-v1` 并发版本冲突返回 `409 { ok:false, dryRun:false, partial, upgraded, conflictCount, conflicts }`，冲突记录保持原样可重试；中断返回 `500 { ok:false, partial, upgraded, conflictCount }`。
- **`ENCRYPTION_KEY_OLD` 回退**：导入备份时先按 Encrypt-then-MAC 校验备份 HMAC，再 AES-GCM 解密。当前 `ENCRYPTION_KEY` 验签失败且配置了不同的只读回退密钥 `ENCRYPTION_KEY_OLD` 时，才用旧密钥验签并解密该旧备份；只有 HMAC 验签通过的密钥才会进入解密（当前主密钥 HMAC 验签成功但 GCM 认证失败时直接报错，不会改用旧密钥）。恢复落库的记录一律用当前 `ENCRYPTION_KEY` 重新加密为 v2，响应中的 `usedOldKey` 表示本次是否使用了旧密钥读取；导出备份的 `notice` 字段亦说明此行为。旧密钥只用于读取，全部数据升级并验证后应移除。
- 备份记录校验：路由解密后统一复用 `validateAndNormalizeAccount`——邮箱正则、账号 ≤128、邮箱 ≤254、密码 ≤512、TOTP 参数范围/位数/算法与种子长度（8–256 个 Base32 字符）全部按普通写入规则校验，超长不再静默截断；`account`/`email`/`password`/`totp_secret`/`totp_algorithm` 必须为字符串，`totp_digits`/`totp_period` 必须为数字，`tags` 必须为字符串数组，否则 `400`。加密 JSON 备份允许保留含 `----`/换行符的历史字段，并过滤保留标签。非法 `otpauth://` 百分号编码返回结构化 `400` 字段错误（不会抛异常变 `500`）。

## 示例

### 网页端会话（legacy）

```bash
BASE="https://vault.example.com"

# 登录
curl -sS -c cookies.txt \
  -H "Content-Type: application/json" \
  -H "Origin: $BASE" \
  -d '{"password":"<ADMIN_PASSWORD>"}' \
  "$BASE/api/login"

# 读取列表（GET 无需 CSRF）
curl -sS -b cookies.txt "$BASE/api/accounts?limit=40&offset=0"

# 写操作（legacy）
curl -sS -b cookies.txt \
  -H "Content-Type: application/json" \
  -H "Origin: $BASE" \
  -H "X-CSRF-Token: <csrfToken>" \
  -d '{"account":"demo@example.com","email":"demo@example.com","password":"<PASSWORD>","totp_secret":"JBSWY3DPEHPK3PXP","tags":["Demo"]}' \
  "$BASE/api/accounts"
```

### 移动端 Bearer 与 v3 盲存储

```bash
BASE="https://vault.example.com"

# 密码登录（Android）
curl -sS -H "Content-Type: application/json" \
  -d '{"password":"<ADMIN_PASSWORD>","deviceId":"android-demo-device-0001","deviceName":"Demo Phone"}' \
  "$BASE/api/mobile/login"

# 查询零知识状态
curl -sS -H "Authorization: Bearer <accessToken>" "$BASE/api/zk/status"

# 全量拉取 v3 密文（since 缺省为全量）
curl -sS -H "Authorization: Bearer <accessToken>" "$BASE/api/zk/records"

# 新建记录（ciphertext 由客户端用 VaultKey 生成，服务端不解密）
curl -sS -X POST -H "Authorization: Bearer <accessToken>" \
  -H "Content-Type: application/json" \
  -d '{"id":"11111111-1111-4111-8111-111111111111","ciphertext":"v3.<iv>.<ciphertext||tag>"}' \
  "$BASE/api/zk/records"

# 乐观锁更新（version 必须等于当前版本）
curl -sS -X PUT -H "Authorization: Bearer <accessToken>" \
  -H "Content-Type: application/json" \
  -d '{"ciphertext":"v3.<new-iv>.<ciphertext||tag>","version":1}' \
  "$BASE/api/zk/records/11111111-1111-4111-8111-111111111111"

# 带版本删除
curl -sS -X DELETE -H "Authorization: Bearer <accessToken>" \
  "$BASE/api/zk/records/11111111-1111-4111-8111-111111111111?version=2"

# 增量拉取（保存上次 cursor；响应同时给出最新的 tagsCiphertext 与 tagsVersion）
curl -sS -H "Authorization: Bearer <accessToken>" "$BASE/api/zk/records?since=310"

# 更新标签目录：version 必须等于 GET 得到的当前 tagsVersion；409 tags_version_conflict 时先解密合并再重试
curl -sS -X PUT -H "Authorization: Bearer <accessToken>" \
  -H "Content-Type: application/json" \
  -d '{"ciphertext":"v3.<new-iv>.<ciphertext||tag>","version":1}' \
  "$BASE/api/zk/tags"
```

Cookie 会话调用 v3 写接口时，把 `Authorization` 头换成 `-b cookies.txt`，并加上 `-H "Origin: $BASE" -H "X-CSRF-Token: <csrfToken>"`。`<iv>` / `<ciphertext||tag>` 为无填充 Base64URL 占位符，真实值必须由客户端密码学模块生成。

### 扫码登录（curl 分步演示，v3）

```bash
BASE="https://vault.example.com"

# 1. 网页创建二维码：提交本页内存中临时 P-256 公钥的未压缩点（65 字节 Base64URL）
curl -sS -H "Content-Type: application/json" -H "Origin: $BASE" \
  -d '{"zk_public_key":"<65-byte-uncompressed-p256-public-key>"}' "$BASE/api/qr-login/create"
# → 保存 qr_token 与仅留在网页内存的 poll_secret；zk_required 应为 true

# 2. App 扫码后 inspect（Bearer）：响应含 zk_required 与 zk_public_key
curl -sS -H "Content-Type: application/json" -H "Authorization: Bearer <accessToken>" \
  -d '{"qr_token":"<qr_token>"}' "$BASE/api/qr-login/inspect"

# 3. App 解锁保险箱并确认后 approve（Bearer）：zk_sealed_key 为 JSON 字符串
curl -sS -H "Content-Type: application/json" -H "Authorization: Bearer <accessToken>" \
  -d '{"qr_token":"<qr_token>","confirm":true,"zk_sealed_key":"{\"v\":1,\"epk\":\"<epk>\",\"iv\":\"<iv>\",\"ciphertext\":\"<ct>\"}"}' \
  "$BASE/api/qr-login/approve"

# 4. 网页轮询：首次 pending/scanned 后再次请求，consumed 响应带 Set-Cookie 与一次性 zk_sealed_key
curl -sS -c qr-cookies.txt -H "Content-Type: application/json" -H "Origin: $BASE" \
  -d '{"qr_token":"<qr_token>","poll_secret":"<poll_secret>"}' "$BASE/api/qr-login/poll"
```

legacy 模式下第 1 步可提交 `{}`，第 3 步省略 `zk_sealed_key`；`consumed` 响应中 `zk_required:false`、`zk_sealed_key:null`。

### 迁移启动（仅示意字段；真实迁移由 Web 端完成）

```bash
# Cookie 会话 + CSRF；password 为管理员密码；key_bundle 必须符合协议固定参数
curl -sS -b cookies.txt -H "Content-Type: application/json" -H "Origin: $BASE" \
  -H "X-CSRF-Token: <csrfToken>" \
  -d '{"password":"<ADMIN_PASSWORD>","key_bundle":{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"<32B-b64url>"},"keyWrap":{"alg":"AES-256-GCM","iv":"<12B-b64url>","ciphertext":"<48B-b64url>"},"verifier":"<32B-b64url>","keyCheck":"<32B-b64url>"}}' \
  "$BASE/api/zk/migration/start"
```

随后按 `source → chunk → finalize` 调用，字段与错误码见上文。

## 限流与状态码

### 限流一览

| 场景 | 维度 | 额度 | 超限响应 |
|---|---|---|---|
| 主登录（`POST /api/login`、`/api/mobile/login`） | `ip:<ip>` 与 `global:admin` | 单 IP 15 分钟 5 次尝试；成功后只清当前 IP 计数；全局失败累计超阈值只给失败响应增延迟（最多 2 秒） | `429 { error, retryAfterSeconds }` + `Retry-After`（此接口无 `code`） |
| 二次验密（4 个旧接口、`/api/mobile/reauth`、`/api/zk/migration/start`） | `reauth-ip:<ip>`；`reauth:<principal>\|ip:<ip>`；`reauth-principal:<principal>` | 每 IP 跨会话/设备 15 分钟 15 次；每「会话/设备 + IP」15 分钟 5 次；同一 principal 全 IP 合计 30 次；三个桶同时生效取较严者，指数退避 60s 起、最长 3600s | `429 { error, code: "too_many_attempts", retryAfterSeconds }` + `Retry-After` |
| 登录二维码创建（`POST /api/qr-login/create`） | 独立 IP 桶 | 每 IP 15 分钟 20 个 | `429 { error, retryAfterSeconds }` + `Retry-After` |
| 扫码轮询（`POST /api/qr-login/poll`） | `loose:qr-login-poll\|ip:<ip>` | 每 IP 每分钟 120 次 | `429 { error, code: "rate_limited", retryAfterSeconds }` + `Retry-After` |
| 移动端刷新（`POST /api/mobile/refresh`） | `loose:…` 独立桶 | 每 IP 每分钟 60 次 | 同上 |
| 配对码兑换（`POST /api/mobile/pair/exchange`） | `loose:…` 独立桶 | 每 IP 每分钟 30 次 | 同上 |
| 配对码创建（`POST /api/mobile/pair/create`） | `loose:mobile-pair-create\|ip:<ip>` | 每 IP 15 分钟最多 10 个（15 分钟窗口） | `429 { error, code: "rate_limited", retryAfterSeconds }` + `Retry-After` |

- 限流状态以 v2 密文持久化在 `login_limits_v2`，`payload` 内的 `exp` 与明文索引列 `exp` 标记到期；主登录/二次验密的 15 分钟桶与 `loose:*` 桶（1 分钟；`mobile-pair-create` 为 15 分钟）按各自 `exp` 清理。过期状态由 `ctx.waitUntil` 的粗粒度后台维护清理（每个 isolate 最多 5 分钟触发一次，覆盖 `login_limits_v2`、`admin_sessions_v2`、`mobile_devices_v2`、`mobile_pair_codes_v2`、`qr_auth_v2`）；清理与批量写入按 ≤100 条分片。
- 限流状态 CAS 冲突耗尽或无法确认写入时 fail-closed：主登录仍按 `429` 拒绝，二次验密/宽松限流返回 `429` 且保底等待 ≥3 秒。
- **跨窗口锁定保留**：所有 15 分钟桶在重置计数窗口之前先判断活跃锁定期（`l > nowMs`）：即使已跨过计数窗口边界，未到期的退避锁定仍直接拒绝，不会被窗口重置提前清空。锁定到期后若距锁结束未静默满一整个窗口，则保留退避等级 `lv` 开启下一轮（下一次锁定更久）；`exp` 取 `max(w + 15 分钟, l + 15 分钟)`，防止后台清理提前删除尚未结束的锁定或 `lv`。
- **客户端 IP**：生产只信任边缘写入的 `CF-Connecting-IP`，忽略 `X-Forwarded-For`；缺失时归入 `unknown` 桶。仅当 `ALLOW_INSECURE_LOCAL_DEV=true` 且请求主机为回环地址时，本地 Node 运行器才允许回退到 `X-Forwarded-For` 首项（否则 `127.0.0.1`）。
- 各命名空间彼此隔离：成功/失败不会重置或清除其他命名空间的计数；限流状态与登录会话均加密存放。
- 除上表外，`/api/zk/*` 没有专用限流桶；`/api/zk/records*` 等仍受认证、CSRF（Cookie 写）、请求体上限与 Worker/D1 自身配额约束。

### HTTP 状态码

- `400`：请求体/字段格式错误；v3 的 `password_required`、`invalid_key_bundle`、`invalid_migration_chunk`、`invalid_migration_record`、`duplicate_migration_record`、`invalid_ciphertext`、`invalid_tags_ciphertext`、`invalid_record_id`、`invalid_version`、`tags_version_required`、`invalid_since`、`confirm_required`、`qr_invalid`（缺少令牌/密钥）；legacy 的禁止字符、保留标签、`tag_required`、`reserved_tag_name`、非法 `otpauth://` 编码、备份字段类型/范围不合法等。
- `401`：未登录、会话失效；Bearer 无效/过期/被吊销/刷新重放；二次验密或登录密码错误（`invalid_password`）；`qr_invalid`（二维码不存在、绑定或轮询密钥不符）；`bearer_required`（仅 Cookie 调用要求 Bearer 的接口）。
- `403`：来源/CSRF 校验失败；移动端接口被浏览器来源调用（`cross_site_blocked`）；权限不符（如 `use_mobile_logout`、`qr_wrong_device`、迁移接口 `web_session_required`、非 Cookie/仅 Bearer 调 `inspect`/`approve`/`pair/create`）。
- `404`：资源不存在或未知 API 路径；`record_not_found`、`zk_endpoint_not_found`；二维码 `qr_invalid`（不存在）。
- `405`：迁移接口或 `/api/zk/records/:id` 使用了不支持的方法（`method_not_allowed`）。
- `409`：状态冲突。v3：`version_conflict`、`record_exists`、`tags_version_conflict`、`zk_not_enabled`、`zk_already_enabled`、`migration_not_started`、`migration_incomplete`、`migration_start_conflict`、`migration_start_in_progress`、`migration_finalize_conflict`、`zk_state_invalid`、`zk_state_corrupt`、`qr_consumed`、`zk_sealed_key_missing`；移动端 `refresh_conflict`（良性并发 CAS 多次未写入，不吊销）。legacy：标签重名；二维码状态变化（`qr_already_approved`、`qr_already_scanned`、`qr_not_scanned`、`qr_conflict`）；批量标签改名/删除、备份覆盖恢复、文本批量导入、v1 升级遇到并发版本冲突时返回 `{ ok:false, partial, …, conflictCount, conflicts }`，已生效条数如实计入，冲突/未成功部分不计入成功数。
- `410`：登录二维码已过期（`qr_expired`；`inspect` 对已消费记录也按过期处理）。
- `413`：请求体过大（普通 API 与 v3 单记录/标签/迁移 start 64 KiB；文本批量导入、备份导入、v3 migration chunk/finalize 2 MiB）。
- `415`：`Content-Type` 不是 `application/json`（或空体解析失败为 `400`）。
- `422`：legacy 记录解密失败或数据完整性预检未通过；`tag_metadata_unreadable`（旧 `vault_meta.custom_tags` 无法解密：legacy 写路径、`migration/source` 或 v1.4.1 `migration/start` 预检；`start` 会回滚自己的租约）；v3 `migration_record_unreadable`（迁移源记录无法解密：`source` 或 v1.4.1 `start` 预检发现坏旧记录/损坏 `v3.` 信封时回滚租约后返回，附 `recordId`、`brokenCount`）。
- `426`：`client_upgrade_required`（仅 `active` 后旧业务接口或旧扫码审批）或 `migration_in_progress`（`starting`/`migrating` 期间调用旧业务接口，或 `starting`/`migrating` 创建扫码登录；v1.4.1 起 `starting` 窗口旧业务接口也归此类）；带 `min_version: "1.4.0"`、`zk_enabled`、`zk_state`。
- `429`：登录/二次验密/二维码创建/未认证端点宽松限流；响应带 `Retry-After`；二次验密与宽松限流另带 `code` 与 `retryAfterSeconds`；限流 CAS 冲突耗尽同样 fail-closed。
- `500`：内部错误；以及明确的撤销/部分写入/迁移失败：`logout_failed`、`session_delete_failed`、`device_delete_failed`、`revoke_all_failed`、`migration_start_failed`、`migration_chunk_failed`、`migration_finalize_failed`、`migration_finalize_unverified`、`zk_write_failed`、`zk_read_failed`、`zk_tags_write_failed`，或 `{ ok:false, partial, error, … }` 的部分写入结果。服务端撤销失败不会返回 2xx；`POST /api/logout` 失败时仍附带清除 Cookie 作为纵深防御。
- `503`：运行时配置校验未通过（缺少 `DB`、`ADMIN_PASSWORD` 强度不足、`ENCRYPTION_KEY` 长度不足等），`details` 只说明规则，不回显实际字节数/字符长度。

### v3 错误码速查

| `code` | HTTP | 出现位置与含义 |
|---|---|---|
| `web_session_required` | 403 | 非 Cookie 会话调用 `/api/zk/migration/*` |
| `zk_not_enabled` | 409 | `legacy` 下调用盲存储读写；`migrating` 下写入记录/标签 |
| `zk_already_enabled` | 409 | 已启用后调用 `migration/start`、`migration/chunk`、`migration/source` 等迁移入口 |
| `migration_not_started` | 409 | 不在 `migrating` 状态时调用 `source`/`chunk`/`finalize` |
| `migration_in_progress` | 409 / 426 | `starting`/`migrating` 期间创建扫码登录（409）；`starting`/`migrating` 期间调用旧业务接口（426；v1.4.1 起包含 `starting` 租约窗口） |
| `client_upgrade_required` | 426 | 仅已启用 v3（`active`）时旧业务接口或旧版扫码审批；body 含 `min_version: "1.4.0"` |
| `zk_public_key_required` | 400 | 已启用 v3 时创建二维码未提交 `zk_public_key` |
| `invalid_zk_public_key` | 400 | `zk_public_key` 不是 65 字节未压缩 P-256 点或不在曲线上 |
| `invalid_zk_sealed_key` | 400 | v3 扫码审批的 `zk_sealed_key` 信封无效，或 `epk` 不是 65 字节未压缩且位于 P-256 曲线上的点（v1.4.1 与 `zk_public_key` 同一曲线校验）；仅长度/前缀正确不够 |
| `zk_sealed_key_missing` | 409 | `poll` 时记录已 `approved` 但缺少已封装的密钥（不消费，可重新扫码） |
| `invalid_key_bundle` | 400 | 迁移 start 的 `key_bundle` 不符合固定参数/长度 |
| `migration_start_failed` | 500 | 迁移首次认领批写入失败 |
| `migration_start_conflict` | 409 | 认领发布阶段状态被并发改变或复核不一致，重读状态后重试 |
| `migration_start_in_progress` | 409 | 另一个 start 正持有短暂初始化租约（状态为 `starting`）；附 `retryAfterSeconds`，稍后重试 |
| `zk_state_invalid` | 409 | 状态既非 `legacy` 也非 `migrating/active`，不允许开始迁移 |
| `migration_record_unreadable` | 422 | `source` 发现旧记录无法解密，或 v1.4.1 `start` 发布前预检发现坏旧记录/损坏 `v3.` 信封（仅当仍持有 `starting` 租约时回滚并清理迁移元数据）；附 `recordId`、`brokenCount`；原密文保留，错误仅含 ID/计数/固定文案 |
| `zk_state_corrupt` | 409 | 迁移/读取时发现损坏的 v3 信封或缺少关键元数据；可能附 `recordId` |
| `invalid_migration_chunk` | 400 | `chunk.records` 不是 1–20 条的数组 |
| `invalid_migration_record` | 400 | 批内记录 ID/版本/密文无效 |
| `duplicate_migration_record` | 400 | 同批出现重复 ID |
| `migration_chunk_failed` | 500 | 批次写入异常；附 `failed`、`applied` |
| `invalid_tags_ciphertext` | 400 | finalize 的 `tags_ciphertext` 不是合法 v3 信封 |
| `migration_incomplete` | 409 | finalize 全量核对未通过；附 `remainingLegacyCount`、`expectedCount`、`actualCount`、`digestMatches` |
| `migration_finalize_failed` | 500 | finalize 元数据批写入失败，未启用，可重试 |
| `migration_finalize_unverified` | 500 | finalize 的 owner 认领或状态写入未生效，或写后复核仍未启用，可重试 |
| `migration_finalize_conflict` | 409 | 另一个 finalize 正在处理、认领失败且重读后仍非 `active`；重新读取状态后重试 |
| `tag_metadata_unreadable` | 422 | 旧 `vault_meta.custom_tags` 无法解密：`migration/source`、v1.4.1 `migration/start` 预检（回滚自己的租约后）返回迁移停止；legacy 标签/带标签账号/batch-import 写路径拒绝覆盖写入 |
| `invalid_since` | 400 | `since` 不是非负整数 |
| `invalid_record_id` | 400 | 记录 ID 不符合 `^[a-zA-Z0-9-]{8,64}$` |
| `invalid_ciphertext` | 400 | 记录/标签密文不是合法 `v3.` 信封或超过 24 KiB |
| `invalid_version` | 400 | 记录 PUT 的 `version` 或 DELETE 的 `?version=` 不是正整数（标签目录用 `tags_version_required`） |
| `tags_version_required` | 400 | `PUT /api/zk/tags` 缺少 `version`，或它不是 ≥0 的整数（`version=0` 仅用于目录尚不存在时的首次创建） |
| `tags_version_conflict` | 409 | 标签目录 CAS 版本不匹配或 `version=0` 时目录已存在；附 `currentVersion` 与服务器当前 `tagsCiphertext`；客户端须解密合并后以 `currentVersion` 重试，不静默覆盖 |
| `record_exists` | 409 | POST 指定的 ID 已存在（此时不会新增记录，也不会写变更日志） |
| `record_not_found` | 404 | PUT/DELETE 的目标记录不存在 |
| `version_conflict` | 409 | PUT/DELETE 的乐观锁版本不匹配；附 `currentVersion` |
| `zk_read_failed` | 500 | 全量快照读取的 D1 batch 返回异常 |
| `zk_write_failed` | 500 | 记录创建/更新/删除写入失败（包括插入后的异常） |
| `zk_tags_write_failed` | 500 | `version=0` 首次创建标签目录写入失败且仍无目录时 |
| `method_not_allowed` | 405 | `/api/zk/migration/*` 或 `/api/zk/records/:id` 的方法不支持 |
| `zk_endpoint_not_found` | 404 | 未匹配的 `/api/zk/*` 路径或方法 |

**移动端刷新相关错误码**（非 v3 专属，见「移动端 Bearer 会话」）：`refresh_replayed`（`401`，旧代次真实重放或同代哈希变化 → 删除设备）、`invalid_refresh`（`401`，签名/代次超前/哈希不匹配 → 不删除设备）、`refresh_conflict`（`409`，多次良性 payload CAS 竞争仍未写入 → 不吊销、不签发，可用同一 Refresh Token 重试）。
