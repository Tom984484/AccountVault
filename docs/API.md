# 账号保险箱（AccountVault）HTTP API

`backend/worker.js` 同时提供网页端页面与 JSON API。本文按当前实现整理接口、认证方式与主要字段；字段名以代码中的 JSON 键名为准。

## 约定

- **Base URL**：你的 Worker 根地址（例如 `https://vault.example.com`），所有路径都相对于根。
- **HTTPS**：生产环境强制 HTTPS，只以 Worker 实际收到的 URL 协议（`https:`）为准，不信任客户端可伪造的 `X-Forwarded-Proto`。HTTP 仅在 `ALLOW_INSECURE_LOCAL_DEV=true` 且请求主机名是回环地址（`localhost` / `127.0.0.1` / `::1`）时可用；该标志对非回环主机无效。只有 HTTPS 响应才输出 `Strict-Transport-Security`，本地 HTTP 开发响应不带 HSTS。
- **请求体**：读取 JSON 请求体的 `POST` / `PUT` / `DELETE` 请求必须带 `Content-Type: application/json`，请求体为 JSON 对象，否则返回 415。不读取请求体的无体 `POST`（如 `/api/logout`、`/api/sessions/revoke-all`、`/api/mobile/logout`、`/api/qr-login/create`、`/api/mobile/pair/create`、`/api/accounts/reveal-all`）不校验 `Content-Type`。普通 API 请求体上限 64 KB；`POST /api/accounts/batch-import` 文本导入与 `POST /api/backup/import` 备份导入上限均为 2 MiB（2,097,152 字节），超限返回 413。
- **响应**：JSON；错误为 `{ "error": "说明" }`，部分接口附带 `code`（例如 `qr_invalid`、`refresh_replayed`、`invalid_password`、`too_many_attempts`、`logout_failed`）或 `details` / `retryAfterSeconds` / `conflictCount` / `conflicts` / `partial`。`favicon` 与未知非 API 路径的 404 响应同样携带 CSP、`X-Content-Type-Options`、`X-Frame-Options` 等安全头。
- **未登录/失效**：受保护接口返回 `401 { "error": "未登录或会话已失效，请重新登录" }`。
- **未知路径**：`404 { "error": "接口不存在" }`（`/api/*`）或纯文本 `Not Found`。
- **页面**：`GET /`、`GET /login` 返回内嵌的网页应用；`GET /favicon.svg`、`GET /favicon.ico` 返回站点图标。

## 认证方式

### 1. 网页端 Cookie 会话

1. `POST /api/login` 成功后响应头下发 `Set-Cookie: __Host-muse_session=...; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=...`，响应体包含 `csrfToken`。仅在回环主机名的本地开发模式下使用非 `__Host-` 前缀、无 `Secure` 的 `muse_session` Cookie。
2. 后续请求携带该 Cookie。
3. **所有状态修改请求**（`POST` / `PUT` / `DELETE` / `PATCH`）还必须满足：
   - 请求头 `Origin` 与 Worker 同源（或同源 `Referer`）；
   - 请求头 `X-CSRF-Token` 等于登录/会话接口返回的 `csrfToken`。

会话参数：绝对有效期 8 小时，空闲超时 30 分钟，活跃时间每 60 秒最多更新一次。会话密文不再保存从未校验的 `ua_hash`。通过扫码登录（`/api/qr-login/poll` 消费 `approved`）换发新 Cookie 前，会先撤销请求携带的旧 Cookie 会话。

### 2. 移动端 Bearer 会话

1. `POST /api/mobile/login`（密码）或 `POST /api/mobile/pair/exchange`（扫码配对）返回 `accessToken` 与 `refreshToken`。
2. 后续请求带 `Authorization: Bearer <accessToken>`。
3. Bearer 请求不需要 CSRF Token；但若请求带浏览器来源头，`Origin` 必须与 Worker 同源且 `Sec-Fetch-Site` 不能是跨站值。
4. Access Token 有效期 15 分钟；过期后用 `POST /api/mobile/refresh` 轮换。Refresh Token 有效期 60 天（滑动）；每次刷新都会生成新令牌并废止旧令牌，旧令牌再次出现会吊销该设备会话。
5. 无生物识别设备回退验密：`POST /api/mobile/reauth`（仅 Bearer）只校验管理员密码并返回 `{ ok: true }`，不返回任何令牌、不轮换或吊销 Refresh Token、不延长现有会话过期时间。

路由分发规则：请求带 `Authorization` 头时只按 Bearer 校验，否则按 Cookie 会话校验。

## 接口清单

认证列含义：`公开` = 无需登录；`Cookie` = 仅网页 Cookie 会话；`Bearer` = 仅移动端 Bearer；`任一` = Cookie 或 Bearer 均可。

### 登录、会话与页面

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `GET` | `/`、`/login` | 公开 | 网页应用页面（已登录时直接进入保险箱界面） |
| `GET` | `/favicon.svg`、`/favicon.ico` | 公开 | 站点图标 |
| `POST` | `/api/login` | 公开（同源 + 限流） | 网页端管理员密码登录；请求 `{ password }`，返回 `ok`、`csrfToken`、`serverNow`、`expiresAt`、`idleTimeoutSeconds`，并设置会话 Cookie |
| `GET` | `/api/session` | 公开 | 查询 Cookie 会话状态：`{ authenticated, csrfToken?, serverNow, expiresAt?, idleTimeoutSeconds? }` |
| `POST` | `/api/logout` | 可选 Cookie | 撤销当前网页会话并清除 Cookie（带 Cookie 时校验 CSRF）；成功返回 `{ ok: true }`。仅带 `Authorization: Bearer`（无 Cookie 会话）时返回 `403 { error, code: "use_mobile_logout" }`，引导改用 `/api/mobile/logout`。D1 撤销失败返回 `500 { error, code: "logout_failed" }`（不会返回 2xx；仍附带清除 Cookie 作为纵深防御） |
| `POST` | `/api/sessions/revoke-all` | 任一 | 删除所有网页会话、移动设备会话、未使用配对码与扫码登录记录，并清除 Cookie；任一删除失败返回 `500 { error, code: "revoke_all_failed" }`（不返回成功） |
| `GET` | `/api/sessions` | 任一 | 双端会话列表：`{ ok, sessions: SessionDto[], serverNow }`；`SessionDto` 字段见下 |
| `DELETE` | `/api/sessions/:id` | 任一 | 按会话 ID 清退单个网页或移动设备；`id` 形如 `session:<43位>` 或 `mdev:<43位>`；返回 `{ ok, id, current, message }`，清退当前网页会话时同时清除 Cookie；不存在返回 404，D1 撤销失败返回 `500 { error, code: "session_delete_failed" }` |

`SessionDto`：

```json
{
  "id": "session:...",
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

### 移动端登录与设备

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `POST` | `/api/mobile/login` | 公开（仅原生客户端） | 请求 `{ password, deviceId, deviceName }`；`deviceId` 需匹配 `^[A-Za-z0-9_-]{16,128}$`；返回移动端令牌响应 |
| `POST` | `/api/mobile/refresh` | 公开（仅原生客户端 + IP 宽松限流） | 请求 `{ deviceId, refreshToken }`；返回新的移动端令牌响应；旧 Refresh Token 重放/并发使用返回 401 并吊销设备；每 IP 每分钟最多 60 次，超限返回 429（`Retry-After`、`code: "rate_limited"`、`retryAfterSeconds`） |
| `POST` | `/api/mobile/logout` | Bearer | 撤销当前设备的长期会话；成功返回 `{ ok: true, message }`；D1 撤销失败返回 `500 { error, code: "logout_failed" }` |
| `POST` | `/api/mobile/reauth` | Bearer（仅原生客户端业务令牌） | H-2 回退验密：请求 `{ password }`（`application/json`）。成功仅返回 `200 { ok: true }`：不返回任何令牌、不轮换或吊销 Refresh Token、不延长现有会话。密码错误返回 `401 { error: "管理员密码错误", code: "invalid_password" }`；触发限流/锁定返回 `429 { error, code: "too_many_attempts", retryAfterSeconds }` 且响应头带 `Retry-After`。缺少/无效/过期 Bearer 走通用 401（`code` 为 `invalid_token` / `token_expired` / `device_revoked` / `device_expired` 等）；仅 Cookie 无 Bearer 返回 `401 { error, code: "bearer_required" }`；非 JSON 415，缺少 `password` 400（`code: "password_required"`） |
| `GET` | `/api/mobile/devices` | 任一 | 移动设备列表：`{ devices: [{ deviceId, deviceName, createdAt, lastActiveAt, expiresAt, current }], serverNow }` |
| `DELETE` | `/api/mobile/devices/:deviceId` | 任一 | 撤销指定设备；返回 `{ ok, deviceId, currentDevice, message }` |
| `POST` | `/api/mobile/pair/create` | Cookie | 生成手机绑定二维码内容：`{ ok, server_url, pair_code, expires_at, expires_in: 60 }`；不允许 Bearer 调用 |
| `POST` | `/api/mobile/pair/exchange` | 公开（仅原生客户端 + IP 宽松限流） | 请求 `{ pairCode, deviceId, deviceName }`；兑换成功返回移动端令牌响应（含 `paired: true`）；每 IP 每分钟最多尝试 30 次，超限返回 429（`Retry-After`、`code: "rate_limited"`） |

`/api/mobile/login`、`/api/mobile/refresh`、`/api/mobile/pair/exchange` 会拒绝任何带 `Origin`、`Referer`、`Sec-Fetch-Site`、`Sec-Fetch-Mode`、`Sec-Fetch-Dest` 的请求（403）。

移动端令牌响应字段：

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

配对兑换接口在上述字段之外额外返回 `"paired": true`。Access Token 为自包含 HMAC 签名令牌；Refresh Token 形如 `m1.<generation>.<nonce>.<mac>`，服务端只保存其哈希与当前代次。

### 手机扫码登录网页

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `POST` | `/api/qr-login/create` | 公开（同源 + IP 限流） | 网页生成登录二维码：`{ ok, qr_token, poll_secret, expires_at, expires_in: 90, poll_interval_ms: 2000 }`（201）。`poll_secret` 只保留在网页内存，不进入二维码 |
| `POST` | `/api/qr-login/poll` | 公开（同源 + IP 宽松限流） | 网页轮询：请求 `{ qr_token, poll_secret }`；返回 `{ ok, status, expires_at, server_now }`，`status` 为 `pending` / `scanned` / `expired` / `consumed`；`approved` 时以 CAS 消费、先撤销请求携带的旧 Cookie 会话，再下发新网页会话 Cookie，响应体同网页登录（`csrfToken` 等）。每 IP 每分钟最多 120 次，超限返回 429（`Retry-After`、`code: "rate_limited"`） |
| `POST` | `/api/qr-login/inspect` | Bearer | App 扫码后调用：请求 `{ qr_token }`；把记录从 `pending` 置为 `scanned`，返回 `{ ok, state: "scanned", browser, os, ip_masked, created_at, scanned_at, expires_at, device_name }` |
| `POST` | `/api/qr-login/approve` | Bearer | App 确认登录：请求 `{ qr_token, confirm: true }`；只能由扫描该二维码的同一设备确认；返回 `{ ok: true, status: "approved", expires_at }` |

错误码示例：`qr_invalid`（404/401）、`qr_expired`（410）、`qr_already_approved`（409）、`qr_already_scanned`（409）、`qr_wrong_device`（403）、`qr_not_scanned`（409）、`qr_conflict`（409）、`qr_consumed`（409）、`confirm_required`（400）。二维码有效期 90 秒；每 IP 15 分钟最多生成 20 个登录二维码。

### 账号

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `GET` | `/api/accounts` | 任一 | 账号元数据列表。带 `limit`、`offset`、`group`、`q` 任一参数时进入分页模式；`sort` 仅在分页模式下生效 |
| `POST` | `/api/accounts` | 任一 | 新增账号，返回 `{ account: AccountMeta }`（201） |
| `PUT` | `/api/accounts/:id` | 任一 | 更新账号；请求体**必须**带正整数 `version` 做乐观锁（缺失/非正整数返回 400；版本不匹配返回 409）；返回 `{ account }` |
| `DELETE` | `/api/accounts/:id` | 任一 | 删除账号；返回 `{ ok: true, id }` |
| `POST` | `/api/accounts/:id/reveal` | 任一 | 按需读取敏感字段：请求 `{ fields?: ["password","totp_secret"] }`；返回 `{ id, password?, totp_secret? }` |
| `POST` | `/api/accounts/reveal-all` | 任一 | 批量读取所有明文：`{ secrets: { "<id>": { password, totp_secret } } }`；解密失败的记录被跳过 |
| `GET` | `/api/totp` | 任一 | 计算 TOTP：查询 `ids`（可选，逗号分隔，最多 300 个）与 `windows`（1–10，默认 2）；返回 `{ serverNow, codes: { "<id>": { window, period, digits, algorithm, codes, code, nextCode } } }`，解密失败为 `{ error: true }` |
| `POST` | `/api/accounts/batch-import` | 任一 | 请求 `{ tag, text }`：把文本导入指定标签或 `__UNTAGGED__`（文本上限 2 MiB）；`tag` 不能是 `__overview__` / `__all__` / `__untagged__` / `未分组` / `全部账号` 等保留标签，也不能超过 32 字符（400）。返回 `{ ok, tag, total, imported, updated, attached, dedupedInBatch, failedCount, errors }`。`attached` 是「多标签账号剥离当前标签后复制到目标分组」新插入的副本数。并发版本冲突返回 `409 { ok: false, partial, error, ..., conflictCount, conflicts }`；批次写入失败返回 `500 { ok: false, partial, error, ... }`；`partial` 表示已有部分写入生效，未成功部分不计入成功数，请刷新后重试 |
| `POST` | `/api/accounts/text-export` | 任一 | 请求 `{ password, tag }`（必须为具体标签或 `__UNTAGGED__`）；验证管理员密码（独立限流，见下）后返回 `{ ok, tag, count, dedupedCount, brokenCount, unsafeCount, warning, text }`。历史记录中账号/密码/2FA 种子含 `----` 或换行符时无法无损写入文本格式：该记录被跳过并计入 `unsafeCount`（`warning` 提示改用加密 JSON 备份导出），其他记录正常导出 |

`GET /api/accounts` 查询参数：

| 参数 | 说明 |
|---|---|
| `limit` | 每页条数，1–100，默认 40 |
| `offset` | 偏移量，默认 0 |
| `group` | `__ALL__` / `全部账号`、`__UNTAGGED__` / `未分组`，或自定义标签名（大小写不敏感）；不传为全部 |
| `q` | 按账号名、邮箱或标签名做不区分大小写的子串搜索，最长 128 字符 |
| `sort` | `updated`（默认）、`created`、`account_asc` / `name`、`account_desc` |

非分页模式响应（网页端使用）：

```json
{ "accounts": [], "tags": [], "decryptFailedCount": 0, "legacyV1Count": 0, "serverNow": 0 }
```

分页模式响应（App 使用）另含：

```json
{
  "total": 0,
  "hasMore": false,
  "nextOffset": 0,
  "summary": {
    "total": 0,
    "withTotp": 0,
    "untagged": 0,
    "tagCounts": [{ "name": "Demo", "count": 0 }]
  }
}
```

`AccountMeta` 主要字段：`id`、`account`、`email`、`tags`、`has_password`、`password_length`、`has_totp`、`totp_secret_length`、`totp_algorithm`、`totp_digits`、`totp_period`、`encryption_version`（`v1` / `v2` / `unknown`）、`used_fallback_key`、`version`、`created_at`、`updated_at`、`broken`。

新增/更新账号请求体字段：`account`、`email`、`password`、`totp_secret`（Base32 或 `otpauth://`）、`totp_algorithm`、`totp_digits`、`totp_period`、`tags`、`clear_totp`、`version`。账号与邮箱至少填一项，密码必填（更新时可省略以保留原密码）；长度限制见 README「已知限制」。

文本安全校验（L-3）：普通新增/更新时，`account`、`email`、`password` 的新值（或发生改动的值）不能包含 `----` 或 CR/LF 换行符，否则返回 400——这些字符会破坏「账号----密码----2fa」批量文本结构，此类内容请使用加密 JSON 备份保存/恢复。更新时原样保留历史上已存在的这类字段不视为新输入，可继续编辑其他字段。`tags` 数组中若出现 `__overview__`、`__all__`、`__untagged__`、`未分组`、`全部账号` 等系统保留标签，普通新增/更新直接返回 400（不再静默过滤）。加密 JSON 备份恢复为兼容历史数据，可保留含 `----`/换行符的字段，并对保留标签沿用过滤。

### 标签

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `GET` | `/api/tags` | 任一 | 返回 `{ tags: string[] }` |
| `POST` | `/api/tags` | 任一 | 请求 `{ name }`；返回 `{ ok: true, tags }`（201）；同名（不区分大小写）返回 409 |
| `PUT` | `/api/tags` | 任一 | 请求 `{ oldName, newName }`；同步改名关联账号上的标签；返回 `{ ok: true, tags, updatedAccounts }` |
| `DELETE` | `/api/tags` | 任一 | 请求体 `{ name }`（需 `@HTTP(method="DELETE", hasBody=true)`）；从关联账号移除该标签；返回 `{ ok: true, tags, updatedAccounts }` |

标签名上限 32 字符；`未分组`、`全部账号` 以及内部哨兵 `__overview__`、`__all__`、`__untagged__` 为保留标签，不能创建、改名为它们或指向它们导入。

`PUT /api/tags`（重命名）与 `DELETE /api/tags`（删除）的写入顺序固定为：先按乐观锁更新所有关联账号（每批 ≤100 条，逐条校验 `meta.changes`），全部账号成功后再写 `vault_meta` 的自定义标签列表。若部分账号因并发修改冲突在重试后仍未更新，返回 `409 { ok: false, partial, error, updatedAccounts, conflictCount, conflicts }`，此时自定义标签保持不变、可重试收敛；数据库写入失败返回 `500 { ok: false, partial, error, updatedAccounts, conflictCount }`。成功时返回 `{ ok: true, tags, updatedAccounts }`，`updatedAccounts` 为实际成功更新的账号数。

### 备份与维护

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| `POST` | `/api/backup/export` | 任一（二次验密） | 请求 `{ password }`；验证管理员密码后返回 `{ backup: {...} }`。备份为加密 JSON（`format: muse-vault-encrypted-backup`，`version: 2`） |
| `POST` | `/api/backup/import` | 任一（二次验密） | 请求 `{ password, conflictMode, backup }`（上限 2 MiB）；`conflictMode` 为 `skip` / `merge-new` / `overwrite`；成功返回 `{ ok: true, totalInBackup, imported, skipped, overwritten, conflictCount, usedOldKey }`。`overwrite` 遇到并发版本冲突时返回 `409 { ok: false, partial, error, ..., conflictCount, conflicts }`（冲突记录未改动、不计入 `overwritten`）；分片写入中途失败返回 `500 { ok: false, partial, error, ... }` |
| `POST` | `/api/maintenance/upgrade-v1` | 任一（二次验密） | 请求 `{ password, dryRun? }`；把 v1 密文或使用 `ENCRYPTION_KEY_OLD` 解开的账号重新加密为当前主密钥的 v2 密文；存在无法解密的记录时整体中止（422）；返回 `{ ok, dryRun, pendingCount }` 或 `{ ok, dryRun: false, upgraded }`。并发版本冲突返回 `409 { ok: false, dryRun: false, partial, upgraded, conflictCount, conflicts }`，冲突记录保持原样可重试 |

**二次验密接口（H-2）**：`POST /api/accounts/text-export`、`POST /api/backup/export`、`POST /api/backup/import`、`POST /api/maintenance/upgrade-v1` 每次都要求请求体中的 `password` 等于 `ADMIN_PASSWORD`。它们与 `POST /api/mobile/reauth` 共用同一套独立限流：

- 命名空间：网页会话 `session:<sid>` 或移动设备 `mdev:<storeId>`，再加客户端 IP，即 `reauth:<principal>|ip:<ip>`；与主登录的 `ip:<ip>` / `global:admin` 完全隔离，**成功/失败都不会重置或清除主登录计数**。
- 每次请求先原子预占 1 次额度，再验密；15 分钟窗口内允许 5 次，超过后指数退避锁定（60s 起，最长 3600s）。
- 密码错误：`401`，附带 `code: "invalid_password"`（各接口保留原 `error` 文案）；本次失败刚好触发锁定时直接返回 `429`。锁定期间即使密码正确也返回 `429`。
- 触发限流：`429`，响应头 `Retry-After: <秒>`，响应体 `{ error, code: "too_many_attempts", retryAfterSeconds }`。
- 成功：清除本命名空间计数。限流状态写入的 CAS 冲突耗尽时按 fail-closed 返回 `429`（保底等待 ≥3 秒），不会放行。

**备份恢复与 `ENCRYPTION_KEY_OLD`（M-4）**：`POST /api/backup/import` 先按 Encrypt-then-MAC 校验备份 HMAC，再 AES-GCM 解密。当前 `ENCRYPTION_KEY` 验签失败且配置了不同的只读回退密钥 `ENCRYPTION_KEY_OLD` 时，才用旧密钥验签并解密该旧备份；只有 HMAC 验签通过的密钥才会进入解密（当前主密钥 HMAC 验签成功但 GCM 认证失败时直接报错，不会改用旧密钥）。恢复落库的记录一律用当前 `ENCRYPTION_KEY` 重新加密为 v2，响应中的 `usedOldKey` 表示本次是否使用了旧密钥读取。导出备份的 `notice` 字段亦说明此行为。

备份记录校验（L-4）：路由解密后统一复用 `validateAndNormalizeAccount`——邮箱正则、账号 ≤128、邮箱 ≤254、密码 ≤512、TOTP 参数范围/位数/算法与种子长度（8–256 个 Base32 字符）全部按普通写入规则校验，超长不再静默截断；`account`/`email`/`password`/`totp_secret`/`totp_algorithm` 必须为字符串，`totp_digits`/`totp_period` 必须为数字，`tags` 必须为字符串数组，否则 400。加密 JSON 备份允许保留含 `----`/换行符的历史字段，并过滤保留标签。非法 `otpauth://` 百分号编码返回结构化 400 字段错误（不会抛异常变 500）。

## 示例

### 网页端会话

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

# 写操作
curl -sS -b cookies.txt \
  -H "Content-Type: application/json" \
  -H "Origin: $BASE" \
  -H "X-CSRF-Token: <csrfToken>" \
  -d '{"account":"demo@example.com","email":"demo@example.com","password":"<PASSWORD>","totp_secret":"JBSWY3DPEHPK3PXP","tags":["Demo"]}' \
  "$BASE/api/accounts"
```

### 移动端 Bearer 会话

```bash
BASE="https://vault.example.com"

# 密码登录
curl -sS \
  -H "Content-Type: application/json" \
  -d '{"password":"<ADMIN_PASSWORD>","deviceId":"android-demo-device-0001","deviceName":"Demo Phone"}' \
  "$BASE/api/mobile/login"

# 读取账号
curl -sS -H "Authorization: Bearer <accessToken>" \
  "$BASE/api/accounts?limit=40&offset=0"

# 刷新（轮换 Refresh Token）
curl -sS \
  -H "Content-Type: application/json" \
  -d '{"deviceId":"android-demo-device-0001","refreshToken":"<refreshToken>"}' \
  "$BASE/api/mobile/refresh"
```

### 网页扫码登录（curl 分步演示）

```bash
BASE="https://vault.example.com"

# 1. 网页创建二维码：保存 qr_token 与仅在网页内存使用的 poll_secret
curl -sS -H "Content-Type: application/json" -H "Origin: $BASE" \
  -d '{}' "$BASE/api/qr-login/create"

# 2. App 扫码后 inspect（Bearer）
curl -sS -H "Content-Type: application/json" -H "Authorization: Bearer <accessToken>" \
  -d '{"qr_token":"<qr_token>"}' "$BASE/api/qr-login/inspect"

# 3. App 用户确认后 approve（Bearer）
curl -sS -H "Content-Type: application/json" -H "Authorization: Bearer <accessToken>" \
  -d '{"qr_token":"<qr_token>","confirm":true}' "$BASE/api/qr-login/approve"

# 4. 网页轮询，status=consumed 时响应会 Set-Cookie 登录态
curl -sS -c qr-cookies.txt -H "Content-Type: application/json" -H "Origin: $BASE" \
  -d '{"qr_token":"<qr_token>","poll_secret":"<poll_secret>"}' "$BASE/api/qr-login/poll"
```

## 限流与状态码

- `400`：请求体/字段格式错误（含禁止的 `----`/换行符、系统保留标签、非法 `otpauth://` 编码、备份记录字段类型/范围不合法）。
- `401`：未登录、会话失效、令牌无效或重放；二次验密密码错误为 `401 { code: "invalid_password" }`。
- `403`：来源/CSRF 校验失败、权限不符（如 Bearer 调用仅网页接口）；仅带 Bearer 的 `POST /api/logout` 返回 `code: "use_mobile_logout"`。
- `404`：资源不存在或未知 API 路径。
- `409`：状态冲突（标签重名、二维码状态变化等）；批量标签改名/删除、备份覆盖恢复、文本批量导入、v1 升级遇到并发版本冲突时返回 `{ ok: false, partial, ..., conflictCount, conflicts }`，已生效条数如实计入，冲突/未成功部分不计入成功数。
- `410`：登录二维码已过期。
- `413`：请求体过大（普通 API 64 KB；文本批量导入、备份导入 2 MiB）。
- `415`：`Content-Type` 不是 `application/json`。
- `422`：记录解密失败或数据完整性预检未通过。
- `429`：触发登录 / 二次验密 / 二维码创建 / 未认证端点宽松限流，响应带 `Retry-After` 与 `retryAfterSeconds`（二次验密与宽松限流另带 `code`）；限流状态 CAS 冲突耗尽也 fail-closed 返回 429（保底等待 ≥3 秒）。
- `500`：内部错误；以及明确的撤销/部分写入失败：`code` 为 `logout_failed`、`session_delete_failed`、`device_delete_failed`、`revoke_all_failed`，或 `{ ok: false, partial, error, ... }` 的部分写入结果。服务端会话撤销失败不会返回 2xx；`POST /api/logout` 失败时仍会附带清除 Cookie 作为纵深防御。
- `503`：运行时配置校验未通过（缺少 `DB`、`ADMIN_PASSWORD` 强度不足、`ENCRYPTION_KEY` 长度不足等），`details` 只说明规则（例如 `ENCRYPTION_KEY 长度不足，必须至少为 32 字节（UTF-8）…`），不回显实际字节数/字符长度。

### 限流一览

- **主登录**（`POST /api/login`、`POST /api/mobile/login`）：单 IP 15 分钟窗口内 5 次尝试额度，超出后锁定并指数退避（60s 起，最长 3600 秒）；全站失败累计超过阈值后仅对失败响应增加延迟；网页密码登录与移动端密码登录共享同一套 `ip:<ip>` 计数。成功登录只清除当前 IP 的主登录失败计数。
- **二次验密**（4 个既有接口 + `POST /api/mobile/reauth`）：每个「会话或设备 + IP」独立 15 分钟窗口 5 次额度，指数退避同上；与主登录计数互不影响。`reauth` 成功后只清本命名空间。
- **二维码创建**（`POST /api/qr-login/create`）：每 IP 15 分钟最多 20 次，独立命名空间。
- **未认证端点宽松限流（L-1，固定 1 分钟窗口、按 IP）**：`/api/qr-login/poll` 120 次/分钟；`/api/mobile/refresh` 60 次/分钟；`/api/mobile/pair/exchange` 30 次/分钟。超限返回 `429 { error, code: "rate_limited", retryAfterSeconds }` + `Retry-After`。均为 `loose:<bucket>|ip:<ip>` 独立命名空间，不消耗也不清除主登录计数。
- **客户端 IP（L-5）**：Cloudflare 生产只信任边缘写入的 `CF-Connecting-IP`，忽略 `X-Forwarded-For`；缺失时全部归入 `unknown` 桶。仅当 `ALLOW_INSECURE_LOCAL_DEV=true` 且请求主机为回环地址时，本地 Node 运行器才允许回退到 `X-Forwarded-For` 首项（否则 `127.0.0.1`），便于本地测试多 IP。
- **限流状态存储与清理（M-3）**：主登录、二次验密、宽松限流、二维码创建设置均以 v2 密文存放在 `login_limits_v2`，更新使用 payload CAS。过期状态由 `ctx.waitUntil` 的粗粒度后台维护清理（每个 isolate 最多 5 分钟触发一次，覆盖 `login_limits_v2`、`admin_sessions_v2`、`mobile_devices_v2`、`mobile_pair_codes_v2`、`qr_auth_v2`）；所有清理/批量写入按 ≤100 条分片。创建会话/设备/配对码/二维码及设备列表等热路径不再每次请求同步全表扫描解密；单条会话是否过期仍在验证时精确判定。
