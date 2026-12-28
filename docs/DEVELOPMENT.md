# 账号保险箱（AccountVault）开发与构建指南

本文面向需要修改、构建、测试或发布 AccountVault 的开发者，对应版本 **v2.0.0（Android `versionCode` 10，首个公开正式版）**。此前的 v1.4.x 为内部迭代记录，旧版迁移说明见 [MIGRATION.md](MIGRATION.md)。部署步骤与使用说明见根目录 [README.md](../README.md)，协议见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md)，接口见 [API.md](API.md)，安全模型见 [SECURITY.md](SECURITY.md)。

## 工具链

| 工具 | 版本 / 要求 |
|---|---|
| JDK | CI 使用 Temurin **17**；本地亦可用较新的 JDK（例如 Temurin 21）运行 Gradle，Java/Kotlin 编译目标以 `android/build.gradle.kts` 的 `JavaVersion.VERSION_17` / `JVM_17` 为准；如遇工具链问题以 `./gradlew --version` 与构建输出为准 |
| Android SDK | `compileSdk 35`、`buildToolsVersion 35.0.0`、`minSdk 26`、`targetSdk 35` |
| Gradle | 通过 Wrapper 使用 **8.14.9**，`gradle/wrapper/gradle-wrapper.properties` 配置发行包 `distributionSha256Sum`（`validateDistributionUrl=true`） |
| Android Gradle Plugin | **8.13.2** |
| Kotlin | **2.2.21**（Android、Compose、Serialization 插件同版本） |
| Compose | BOM `2025.05.01`（Material 3、Material Icons Extended、Navigation Compose 2.8.9） |
| 网络 / 序列化 | OkHttp 4.12.0、Retrofit 2.11.0（Kotlinx Serialization converter）、kotlinx-serialization-json 1.9.0 |
| 安全 / 扫码 | AndroidX Security Crypto `1.1.0-alpha06`、Biometric `1.1.0`、CameraX `1.4.2`（core/camera2/lifecycle/view）、ZXing core `3.5.3` |
| Node.js | 仅修改网页模板或本地运行/校验 Worker 时需要；`.dev/run.mjs`、`.dev/verify-zk.mjs` 依赖内置 `node:sqlite`，要求 **Node.js ≥ 22.5**（本文命令使用通用 `node`） |
| Cloudflare 工具 | 可选；仅在偏好 Wrangler 部署时使用 `npx wrangler`，网页控制台部署不需要 |

本地构建 Android 前请配置 `ANDROID_HOME`（或 `ANDROID_SDK_ROOT`）并安装对应 SDK 平台与 Build Tools。`.gradle/`、`android/build/` 等为本地生成物，已在 `.gitignore` 中忽略。

## 仓库结构

```text
.
├── backend/
│   ├── worker.js                 # 唯一部署产物：ES Module 单文件 Worker（后端 + 内嵌网页端）
│   └── wrangler.toml.example     # 可选 Wrangler 配置示例
├── .dev/
│   ├── src/{page.html,style.css,app.js,zk.js,qrcode.js}  # 网页端模板/脚本源码
│   ├── build.mjs                 # 生成/校验 worker.js 的 renderAppPage
│   ├── check.mjs                 # 网页源码静态自检
│   ├── run.mjs                   # 本地 HTTP 运行器 + node:sqlite D1 模拟（可导入 makeD1/makeStatement）
│   ├── verify-backend.mjs        # 安全不变量校验
│   ├── verify-zk.mjs             # v3 协议/迁移/盲存储/扫码与关键回归的动态校验
│   ├── verify-zk-web.mjs         # Web v3 一键校验：静态/纯函数向量/D1 batch/build --check/真实 Edge E2E
│   ├── generate-zk-vectors.mjs   # 生成 docs/ZK_TEST_VECTORS.json
│   ├── tests/zk-core.test.mjs    # Web v3 纯函数与跨端向量（node --test）
│   ├── tests/d1-batch.test.mjs   # 本地 D1 模拟 batch() 事务/meta.changes 回归（node --test）
│   ├── tests/zk-e2e.mjs          # 真实 headless Edge E2E 主线
│   ├── tests/zk-e2e-hardening.mjs # 加固 E2E 主入口
│   ├── tests/zk-android-sim.mjs  # 测试夹具：Node 模拟 Android 端零知识扫码封装
│   ├── tests/cdp.mjs             # E2E 的 CDP 浏览器辅助
│   ├── tests/android-audit-batch3.test.mjs、android-audit-batch4.test.mjs  # Android 审计回归
│   ├── tests/android-offline-and-wrap.test.mjs  # 在线/离线严格二选一与硬件封装回归
│   ├── tests/audit-web-fixes.test.mjs、audit-worker-fixes.test.mjs  # Web/Worker 审计修复回归
│   └── .worker-under-test.mjs / .local-d1.sqlite   # 运行脚本生成的本地临时文件（已忽略）
├── android/
│   ├── build.gradle.kts / proguard-rules.pro
│   └── src/{main,test}/…
├── docs/{ANDROID,DEPLOYMENT,API,DEVELOPMENT,MIGRATION,SECURITY,ZK_PROTOCOL}.md、ZK_TEST_VECTORS.json
├── .github/workflows/build-android.yml
├── gradle/wrapper/、gradlew、gradlew.bat
├── build.gradle.kts、settings.gradle.kts、gradle.properties
├── licenses/、LICENSE、THIRD_PARTY_NOTICES.md、README.md
```

## 后端：`backend/worker.js`

### 模块划分

`worker.js` 是单文件 ES Module，除 `renderAppPage` 外均由人工维护。源码以 `/* ==================== MODULE: <名称> ==================== */` 标记逻辑段；这些标记只用于组织与校验，没有构建期拆包。

| 逻辑段 | 职责 |
|---|---|
| `src/crypto.js` | AES-256-GCM、HKDF、HMAC 密钥派生、`keyedIndexId`、v1/v2 记录密文与 AAD 构造、备份加密原语 |
| `src/totp.js` | 纯 JS RFC 6238 TOTP（仅 legacy 服务端计算使用）：Base32、`otpauth://` 解析、SHA-1/256/512、6/8 位、15–300 秒周期、多窗口 |
| `src/database.js` | D1 表结构懒初始化与补列、历史明文表迁移、保留标签清理、账号原始行读取、`runCheckedWriteBatch` 原子逻辑组写入 |
| `src/security.js` | 环境变量校验、HTTPS 强制、安全响应头与 Nonce CSP、请求体校验、Origin/CSRF、D1 持久化限流、二次验密限流 |
| `src/auth.js` | 网页 Cookie 会话、移动端 Access/Refresh 令牌、配对码、扫码登录状态机（含 v3 `zk_public_key`/`zk_sealed_key` 中转）、会话列表与清退 |
| `src/accounts.js` | 账号 CRUD、标签管理、明文字段按需读取、文本批量导入导出（均仅 legacy 可用） |
| `src/backup.js` | 服务端加密备份导出/导入与 v1 → v2 密文升级（仅 legacy 可用） |
| `src/zk-v3.js` | **v3 零知识**：`/api/zk/status`、Web 专属迁移 start/source/chunk/finalize、盲存储 records/tags、信封与密钥包校验、旧接口 426 判定依赖的状态读取 |
| `src/frontend.js` | 网页端模板 `renderAppPage`（由 `.dev/build.mjs` 生成）与配置错误页 `renderConfigErrorPage`；v3 解锁/迁移/离线等 UI 也在内嵌模板中 |
| `src/worker.js` | `export default { fetch }` 入口、路由分发、旧 v2 业务接口的 `426` 门禁、传输安全头封装 |

修改后端时直接编辑 `backend/worker.js` 中对应模块；唯一例外是 `renderAppPage`（见「网页端模板工作流」）。

### 数据表

`initSchema` 通过 `ensureDatabaseSchema` 在每次请求前惰性执行（同一 isolate 内一次），全部 `CREATE TABLE IF NOT EXISTS`，并对旧表做幂等补列：

| 表 | 结构与用途 |
|---|---|
| `muse_accounts` | `id TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 1`。v2 行 `payload` 为 `v2.…`（兼容读取 v1），`created_at/updated_at` 明文列固定写 0，真实时间在密文；v3 行为 `v3.…` 密文，`version` 作为统一乐观锁，`created_at/updated_at` 用作盲同步的时间元数据。**v2 与 v3 按行共存**，迁移逐行转换。 |
| `zk_changes` | `seq INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL, kind TEXT NOT NULL, changed_at INTEGER NOT NULL`；`kind` 为 `upsert` / `delete`；索引 `idx_zk_changes_record(record_id)`。只含 ID、序号、类型、时间，不含任何业务字段；是 v3 增量同步游标的来源。 |
| `admin_sessions_v2` | 网页可撤销会话：`id` 为 sid 的密钥索引，`payload` 为 v2 密文（含 CSRF token、有效期等）。 |
| `login_limits_v2` | 加密限流状态；主登录、二次验密（含 `reauth-principal:*` 兜底桶）、宽松限流、扫码创建共用。**新增明文索引列 `exp`**（`ALTER TABLE … ADD COLUMN exp INTEGER NOT NULL DEFAULT 0`，旧表自动补列）：写入时记录到期毫秒，清理时先 `WHERE exp = 0 OR exp < ?` 过滤再解密；宽松限流桶按自身窗口写 `exp`（`loose:*` 通常 1 分钟；`mobile-pair-create` 为 15 分钟）。 |
| `vault_meta` | `key TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at INTEGER NOT NULL`。一般键的 `updated_at` 固定 0；**仅 `zk_tags` 把 `updated_at` 用作标签目录的 CAS 版本 `tagsVersion`**（0 表示无目录，finalize 写入时初始化为 1，每次成功 `PUT /api/zk/tags` 加 1）。键：`custom_tags`（legacy 自定义标签列表的 v2 密文，AAD `vault-meta-custom-tags`；finalize 的原子 batch 会将其删除，此后标签只以 `zk_tags` 密文存在）；`storage_v2_migrated`、`internal_tag_cleanup_v1`（一次性迁移标记）；v3 的 `zk_state`、`zk_enabled`、`zk_key_bundle`、`zk_migration_manifest`、`zk_tags`。 |
| `mobile_devices_v2` | 移动端长期设备会话（密文：Refresh 哈希/代次、设备名、有效期等），`id = keyedIndexId(env,'mdev',deviceId)`。 |
| `mobile_pair_codes_v2` | 网页生成的一次性手机绑定配对码（密文，60 秒过期）。 |
| `qr_auth_v2` | 扫码登录状态机记录（密文）：环境绑定、`poll_hash`、浏览器/系统/掩码 IP、状态时间、`zk_public_key`、`zk_sealed_key`。 |

`vault_meta` 的 v3 键含义：

| 键 | 值 |
|---|---|
| `zk_state` | `'legacy'` / `'migrating'` / `'active'`，以及两个只在迁移过程中短暂出现的内部值：`starting:<随机token>:<租约到期毫秒>`（start 的初始化认领，约 30 秒租约，期间 `zk_enabled` 仍未设置）与 `migrating:<随机owner>`（finalize 的单 batch 认领 token）。`readZkVaultState` 把 `migrating:…` 归一为 `migrating`、把 `starting:…` 归一为 `starting`，并在返回对象里保留 `rawState` 供 start 识别租约与到期时间；因此 `/api/session`、`/api/zk/status` 只会看到 `starting`，不会看到随机 token。缺省按 `legacy` 处理 |
| `zk_enabled` | 仅 finalize 成功后写 `'true'`；读取时 `enabled === true` 会把 `state` 归一为 `active` |
| `zk_key_bundle` | 规范化后的密钥包 JSON（`version/kdf/keyWrap/verifier/keyCheck`）；由 start 认领时写入，resume 不覆盖 |
| `zk_migration_manifest` | `{"count":N,"digest":"<base64url(SHA-256(UTF8(ids.join('\\n'))))>"}`，ID 升序；finalize 成功后删除 |
| `zk_tags` | 标签列表的 `v3.` 密文 + `updated_at` 作为 `tagsVersion`：最终启用时由 finalize 必填的 `tags_ciphertext` 原子写入且 `updated_at` 初始化为 **1**；之后 `PUT /api/zk/tags` 必须携带当前 `version`，以 `UPDATE … SET payload=?, updated_at=updated_at+1 WHERE key='zk_tags' AND updated_at=?` 做 CAS（成功版本 +1），冲突返回服务器当前 `currentVersion`/`tagsCiphertext` |

**存储层 v3 写门禁（D1 触发器）**：`initSchema` 还会 `CREATE TRIGGER IF NOT EXISTS` 五个触发器：`trg_zk_guard_account_insert`、`trg_zk_guard_account_update`（`BEFORE UPDATE OF payload`）、`trg_zk_guard_account_delete`、`trg_zk_guard_legacy_tag_insert`、`trg_zk_guard_legacy_tag_update`。当 `zk_state` 不是 `legacy` 时，任何 `muse_accounts` 的非 `v3.` 新 payload 写入/删除，或 `vault_meta.key='custom_tags'` 的非 `v3.` 写入，都会 `RAISE(ABORT, 'zk_legacy_write_blocked')`；`runCheckedWriteBatch` 遇到该错误会原样抛出，顶层把它映射为 `426 client_upgrade_required`（error 含“旧客户端写入已拒绝”），其他写入错误才进入普通的 `failed`/`500` 路径。`deleteRawAccountById` 只删除 `payload NOT LIKE 'v3.%'` 的行，`handleDeleteAccount` 在删除 0 行且状态非 `legacy` 时也返回 `426`。这防止旧写请求在路由门禁通过后、等待请求体期间迁移完成所造成的 TOCTOU；迁移中把 v2 行条件更新为 v3 的新 payload 不受影响。新增任何旧业务写路径时应保持经过这些触发器可覆盖的 DML，并补充 `verify-zk.mjs` 的慢请求/绕过回归。

`initSchema` 还会幂等执行 `migrateLegacyPlaintextTables`（把旧明文会话搬入加密表并删旧表、清理旧限流表、把账号时间戳挪进密文、写入 `storage_v2_migrated`）与 `cleanupReservedInternalTags`（清理历史误写入的保留标签，写入 `internal_tag_cleanup_v1`）。若已有 `zk_state` 且其值不是 `legacy`，`migrateLegacyPlaintextTables` 会直接跳过旧的明文列清零/重写，避免触碰 v3 数据。这些是既有数据兼容逻辑，不应删除。

### 加密格式与密钥

- **v2 记录密文**：`v2.<iv>.<ciphertext>`；AES-256-GCM，AAD 绑定表/上下文与记录 ID（`muse_accounts|v2|<id>` 等）；密钥由 `ENCRYPTION_KEY` 经 HKDF-SHA256 派生。`decryptRecord` 在当前密钥失败且配置 `ENCRYPTION_KEY_OLD` 时回退旧密钥并标记 `usedFallbackKey`，用于引导重新加密。v1 旧密文只读兼容。
- **v3 记录/标签密文**：`v3.<iv>.<ciphertext||tag>`，`VaultKey` 直接做 AES-256-GCM；AAD 与信封见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) §1–2。服务端只做 `isValidZkCiphertext` 形状校验（长度 ≤24 KiB、IV 12 字节、密文 ≥18 字节、无填充 Base64URL），**不得**尝试用服务器密钥解密 v3。
- **密钥包**：`normalizeZkKeyBundle` 只接受固定参数（`version=3`、PBKDF2-HMAC-SHA256 600000、salt 32 字节、AES-256-GCM、IV 12 字节、包装密文 48 字节、`verifier` 32 字节、`keyCheck` 32 字节）；任何偏差 `400 invalid_key_bundle`。防止服务端被当作弱 KDF 或超长数据的存储中转。`keyCheck = Base64URL(SHA-256(UTF8("accountvault-v3:vault-key-check|") ‖ rawVaultKey))` 是随机 `VaultKey` 的承诺值：Web `verifyKeyCheck` 与 Android `ZkCrypto.verifyVaultKeyCheck` 在普通解锁、扫码解封、生物识别/离线解封得到 `VaultKey` 后都必须常量时间比对它（`ZkVaultEngine.adoptVaultKey`/`copyVaultKeyForWrap` 亦会拒绝不匹配的密钥）；`verifier` 只用于判断用户口令，二者不可互相替代。
- **会话/设备/限流/配对/二维码**：v2 密文入库；主键多为 `keyedIndexId`（HMAC，绑定 `ENCRYPTION_KEY` 与 domain）。令牌签名材料绑定 `ENCRYPTION_KEY` 与 `ADMIN_PASSWORD`；改任一项会使已有令牌失效。
- **服务端备份**（legacy）：`muse-vault-encrypted-backup` v2，Encrypt-then-MAC（HMAC 先验签再 AES-GCM），导出/导入需二次验密；支持 `ENCRYPTION_KEY_OLD` 只读回退，写入一律用当前密钥。v3 不使用该备份格式，改由客户端独立备份口令加密。
- 每个 isolate 内对派生密钥与 TOTP HMAC 密钥做 Map 缓存，仅缓存当前 isolate 生命周期的结果。

### v3 迁移与盲存储实现要点

- **状态读取**：`readZkVaultState` 一次读取 `vault_meta` 五个 v3 键的 `payload, updated_at`；`zk_enabled === 'true'` 时把 `state` 归一为 `active`，否则取 `zk_state` 或 `legacy`，并把 `zk_tags.updated_at` 读出为 `tagsVersion`（无目录为 0）。`/api/zk/status` 返回 `{ok, zk_enabled, zk_state, keyBundle, serverNow}`（**不含** `tagsVersion`），只有 `migrating/active` 才下发 `keyBundle`；标签版本只随 `GET /api/zk/records`、`PUT /api/zk/tags` 与 finalize 首次成功响应返回。
- **start**：先二次验密（`verifyAdminPasswordForReauth`，与旧敏感接口共用限流），再校验状态与 `key_bundle`（含 `verifier` 与 `keyCheck`）。为防止“先读清单、后冻结旧写”的竞态，认领与清单读取分两步：① 若状态为 `legacy`/缺失，用单条 `INSERT … ON CONFLICT DO UPDATE … WHERE payload='legacy'` 原子写入 `zk_state='starting:<token>:<now+30s>'`；若已是 `starting:…`，租约未过期则 `409 migration_start_in_progress`（`retryAfterSeconds`），已过期则用 `UPDATE … WHERE payload=<旧token>` CAS 接管。认领后 `zk_state` 已非 `legacy`，触发器冻结旧写；② 此时 `SELECT id FROM muse_accounts ORDER BY id ASC` 计算 manifest，再用带 `WHERE EXISTS(zk_state=<本次token>)` 条件的 3 语句 batch 写入 `zk_key_bundle`、`zk_migration_manifest` 并把 `zk_state` 从 token 改为 `'migrating'`。batch 抛错时尽力把仍属于本次 token 的状态回滚为 `legacy` 并返回 `500 migration_start_failed`；结果异常时重读：已是 `migrating` 且有密钥包则 `200 resumed:true`，否则 `409 migration_start_conflict`。发布后复核状态/密钥包不一致也返回 `409 migration_start_conflict`。赢家返回 `201 {resumed:false,…}`；看到已有 `migrating` 的请求返回 `200 {resumed:true, keyBundle: 服务器已有, manifest}`，绝不覆盖已有密钥包；仍在别人的 `starting` 租约内则得到 `409 migration_start_in_progress`，稍后重试收敛。`readZkVaultState` 把 `migrating:…` 归一为 `migrating`、把 `starting:…` 归一为 `starting`（`rawState` 保留 `starting:<token>:<到期>` 供 start 判断租约与接管）；`zkStatusPayload` 只在状态为 `migrating`/`active` 时下发 `keyBundle`，所以 `starting` 窗口内状态为 `zk_enabled:false`、`keyBundle:null`，客户端应稍后重试。**v1.4.1 预检**：在持有 `starting` 租约、正式发布 bundle/manifest 并切 `migrating` 之前，先在仍属于本请求的租约内只读预检 `muse_accounts`（合法 `v3.` 行跳过解密但校验信封；损坏信封或旧行解密失败均算坏）与 `custom_tags`（`loadSavedCustomTagsResult`）全部可读。任一坏时只用一个 D1 batch：仅当 `zk_state` 仍等于本请求 `claimToken` 时删除可能遗留的 `zk_key_bundle`/`zk_migration_manifest` 并回滚 `legacy`，返回 `422 migration_record_unreadable`（仅 `recordId`/`brokenCount`）或 `tag_metadata_unreadable`（仅固定文案），不泄明文；若租约已被接管、赢家已 `migrating` 或已 `active`，按当前状态返回 `409 migration_start_in_progress`/`200 resumed`/`409 zk_already_enabled`，不覆盖赢家。
- **source**：只读；合法 `v3.` 行计入 `convertedCount`；`v2.`/`v1.` 行用 `decryptRecord`（含 `ENCRYPTION_KEY_OLD` 回退）解密后返回；损坏 v3 → `409 zk_state_corrupt`；任一旧行解密失败 → `422 migration_record_unreadable`（附 `recordId`、`brokenCount`）；旧 `custom_tags` 无法解密 → `422 tag_metadata_unreadable`。后两者均在返回任何记录前停止、不修改数据。
- **chunk**：要求 1–20 条、同批 ID 不重复、每条 `id` 合法且密文合法。每条构造一个 2 语句 unit：`INSERT INTO zk_changes … SELECT id,'upsert',? FROM muse_accounts WHERE id=? AND version=? AND payload NOT LIKE 'v3.%'` 与 `UPDATE muse_accounts SET payload=?, version=version+1, updated_at=? WHERE id=? AND version=? AND payload NOT LIKE 'v3.%'`；两语句均须 `meta.changes===1`。`runCheckedWriteBatch` 在这里不启用 `stopOnConflict`，逐批最多 100 条语句；批次异常返回 `500 migration_chunk_failed` 并附 `failed`/`applied`。HTTP `200` 的 `results` 按请求顺序给出每条 `ok/version` 或 `version_conflict`，`ok` 为全成功；冲突后客户端重拉 `source`。
- **finalize**：`tags_ciphertext` 必填且必须是合法 `v3.` 信封（`400 invalid_tags_ciphertext`）；读取请求体后重新读取状态以规避并发窗口。先校验所有行都是合法 `v3.`、行数等于 manifest.count、升序 ID 摘要等于 manifest.digest，否则 `409 migration_incomplete`。通过后用一次性 `owner = "migrating:" + random` token 构造 batch：`UPDATE zk_state SET payload=owner WHERE payload='migrating'`（唯一认领）→ 仅当 `EXISTS(zk_state=owner)` 才写 `zk_tags`（`payload=tags_ciphertext`，`updated_at=1` 作为初始 `tagsVersion`）、删除 `custom_tags`、写 `zk_enabled='true'` → 仅当同一 `EXISTS(zk_state=owner)` 仍成立且**在切 active 之前**删除 `zk_migration_manifest` → 最后 `UPDATE zk_state SET payload='active' WHERE payload=owner`（v1.4.1：manifest 清理由 owner 守卫；只有仍持有租约的赢家能删除，并发败者的该 DELETE 与后续写入均为假，不会误删赢家的 manifest；正常路径仍清理）。`results[0].meta.changes===1` 才是认领者；失败时重读：已 `active` 则幂等 `200 {already:true}`（迟到的 finalize 不覆盖并发赢家已写入的新标签），否则 `409 migration_finalize_conflict`；最终切 `active` 的结果（v1.4.1 调整后的索引为 `results[5]`）`meta.changes!==1` 或写后复核未启用则 `500 migration_finalize_unverified`。已 `active` 时入口直接返回 `already:true`，不读取请求体，也不含 `keyBundle`/`tagsCiphertext`/`tagsVersion`。首次成功响应包含 `keyBundle`、`tagsCiphertext` 与 `tagsVersion`（此时应为 1）。成功后旧 `custom_tags` 已随同批删除，标签只存在于 `zk_tags`。
- **盲存储**：`GET /api/zk/records` 全量读 `muse_accounts`（`updated_at ASC, id ASC`）+ `MAX(zk_changes.seq)` + `zk_tags`（`payload, updated_at`）的三语句 batch，且拒绝非 `v3.` 行；响应带 `tagsCiphertext` 与 `tagsVersion = Number(zk_tags.updated_at) || 0`。增量取 `seq > since ORDER BY seq ASC LIMIT 301`，按首次出现的 `record_id` 去重，再用 `listRawAccountsByIds`（每 50 个绑定参数一批）取当前行，缺失的进 `deletedIds`；`since > MAX(seq)` 回退调用全量（同样带 `tagsVersion`）。`migrating` 只返回已转换的合法 `v3.` 行且 `tagsCiphertext:null`、`tagsVersion:0`、`cursor:0`。`POST`/`PUT`/`DELETE` 各自把 `zk_changes` 事件与行写入放进一个 batch，并校验 `meta.changes`（PUT/DELETE），冲突返回 `409 version_conflict` 与 `currentVersion`。
- **标签目录 CAS**：`PUT /api/zk/tags` 请求 `{ciphertext, version}`。`version` 必须是 ≥0 的整数，否则 `400 tags_version_required`（当前实现中缺失、非整数、负数统一为该错误码；`invalid_version` 仅用于记录接口）。`version=0`：仅执行 `INSERT INTO vault_meta(key,payload,updated_at) VALUES('zk_tags',?,1) ON CONFLICT(key) DO NOTHING`，即目录不存在时创建为版本 1，若已被并发创建则 0 行变化并进入冲突分支；`version>0`：`UPDATE vault_meta SET payload=?, updated_at=updated_at+1 WHERE key='zk_tags' AND updated_at=?`。`meta.changes===1` 时返回 `200 {ok:true,tagsCiphertext:ciphertext,tagsVersion:version+1}`；否则读取当前行，返回 `409 {error:"标签目录已被其他设备更新，请刷新后合并重试",code:"tags_version_conflict",currentVersion,tagsCiphertext}`（`version=0` 的首次创建失败且仍无目录时为 `500 zk_tags_write_failed`）。Web `app.js` 与 Android `ZkVaultEngine` 均已携带 `tagsVersion`：409 时用响应或回源 `GET /api/zk/records` 的最新密文解密后以 `currentVersion` 重试（Web 最多 4 次、Android 最多 3 次；最新密文无法解密即中止，重命名/删除冲突明确报错刷新，不静默覆盖）。**目录容量上限 20，两端策略不同**：Web 正常 CAS；纯新增/并入遇 409 用 `zkMergeTagsForCapacity(preferred=本端请求, incoming=服务器最新)` 优先保留本端请求，满载时可能取舍服务器其他标签，必须在 toast/tagError 明示 `droppedTags` 与上限警告，不静默；请求标签仍放不下或原始请求超过 20 个抛 `TAGS_CAPACITY_CONFLICT`，0 PUT、`tagsVersion` 不变并报错；账号保存、文本导入触发的并入同样提示容量取舍/失败。**备份恢复是显式例外**：Web `normalizeBackupPayload` 保留归一化前 `tagsAll`/`droppedTags`/`recordDroppedTags`（`normalizeTags` 仍限 20），恢复把完整并集传给 `zkPersistTags(...allowPartialCapacity:true, requestedTags:完整清单)`，目录按「已有目录→备份顶层顺序→记录标签」保留前 20，超出部分进 `droppedTags`/`capacityWarning`/`tagsWarning`；记录及记录内 tags 全部导入，但目录未完整同步时保留弹窗+error toast 告警，不报普通恢复成功。Android `pushTags` 在候选归一化后双重校验：`required` 必须全在，且不得挤掉非本次 `removed` 的服务器已有标签，否则 `409 tag_limit_conflict`、不 PUT 截断目录、不计成功（不采用 Web 的优先取舍）；满 20 时重命名以新名替换有意移除的旧名仍可成功。账号保存后的 `mergeCustomTagsBestEffort` 仍为 best-effort：满载不写截断目录，账号记录保留其标签，目录元数据待腾空后收敛，不回滚账号创建。**Android 备份恢复不再走 best-effort 吞错**：`mergeRestoredTags` 把备份顶层 tags+记录 tags 的完整并集送入容量判定，`tag_limit_conflict`/同步失败返回含缺失数量/名称的 `tagWarning` 并进入 `warnings`；记录及 `record.tags` 仍导入（21 条含第 21 标签均保留），但目录未完整同步时 `BackupImportResponse.ok=false`，UI/错误以告警展示，需清理标签后重试收敛。`tagsVersion` 与记录 `cursor`、记录行 `version` 相互独立，也不随 `zk_changes` 记录；客户端必须把 `tagsVersion` 随离线快照持久化（Android `OfflineSnapshot.tagsVersion`，旧快照缺省 0 仍可读）并在重连同步时更新。所有响应形状见 [API.md](API.md)。

### 认证、会话与限流要点

- **网页会话**：登录写 `admin_sessions_v2` 并下发 `__Host-muse_session`（回环本地开发为 `muse_session`）；绝对 8 小时、空闲 30 分钟、活跃时间节流更新；写请求同时校验 Origin 与 `X-CSRF-Token`。
- **移动 Bearer**：`/api/mobile/login` 创建 `mobile_devices_v2`，发出 15 分钟 Access Token 与 60 天滑动 Refresh Token（`m1.<gen>.<nonce>.<mac>`）。刷新校验签名与当前 `refresh_hash`，以 `UPDATE mobile_devices_v2 SET payload=? WHERE id=? AND payload=?` 的 payload CAS 推进代次。**CAS 失败不得直接判为重放**：Bearer 请求的活跃时间更新（`verifyMobileBearer`，每 60 秒节流一次）也会用 payload CAS 改写同一行的 `last_active_at`，因此刷新 CAS 失败后会回读当前行：① 若回读的 `refresh_generation` 仍等于本次代次且 `refresh_hash` 仍等于本次提交令牌的哈希（只有 `last_active_at` 等非凭据字段变化），则以最新 payload 重新加密并重试 CAS，最多 5 次，成功后正常签发下一代令牌，不删除设备；② 若回读发现 generation 前进或 hash 变化，或请求本身携带的代次小于当前代次，才删除设备并返回 `401 refresh_replayed`；③ 同代但哈希不符或代次超前为 `401 invalid_refresh`（不删除设备）；④ 5 次尝试均因良性并发改写未写入时返回 `409 refresh_conflict`，不吊销、不签发新令牌，客户端可用同一 Refresh Token 重试。刷新/登录/配对兑换拒绝浏览器来源头。`verify-zk.mjs` 用 `beforeFirstRead` 屏障让 Bearer touch 与 refresh 并发命中同一 payload，并断言良性竞争后 refresh 成功、设备仅 1 行；随后再用已轮换的旧令牌重放，断言 `refresh_replayed` 仍会删除设备。
- **二次验密（三桶与预占顺序）**：`verifyAdminPasswordForReauth` 依次预占 `reauth-ip:<ip>`（15 次/15 分钟）、`reauth:<principal>|ip:<ip>`（5 次/15 分钟）、`reauth-principal:<principal>`（30 次/15 分钟），再验密。任一前置桶已锁（`gate.blocked`）直接返回限流拒绝（内部 `reason=rate_limited`；HTTP 为 `429 too_many_attempts`），不再预占后续桶；三桶同时生效、取较严者，失败指数退避、成功清三桶、状态不可写 fail-closed。空密码在计数前拒绝。`/api/zk/migration/start` 复用该闸门。
- **宽松 IP 限流**：`/api/qr-login/poll` 120/分钟、`/api/mobile/refresh` 60/分钟、`/api/mobile/pair/exchange` 30/分钟；`/api/mobile/pair/create` 每 IP 15 分钟 10 个（`mobile-pair-create` 桶）；扫码创建每 IP 15 分钟 20 个。状态存 `login_limits_v2`，宽松桶按自身窗口（1 分钟或 15 分钟）写 `exp`。所有限流读写使用 `mutateLimitState` 的 payload CAS；状态写失败按 fail-closed。**跨窗口锁定保留**：15 分钟桶在重置计数窗口前先判断活跃锁定（`l > nowMs`），跨窗口不会清除未到期锁定；锁定到期后未静默满一个窗口保留 `lv`，`exp` 覆盖 `max(w + 窗口, l + 窗口)`。
- **撤销语义**：`/api/logout`、`/api/mobile/logout`、`DELETE /api/sessions/:id`、`DELETE /api/mobile/devices/:deviceId` 的 D1 撤销失败都返回 `500` 与对应 `code`；`POST /api/sessions/revoke-all` 用单个 `env.DB.batch([...])` 删除四类会话/记录，失败整组回滚并返回 `500 revoke_all_failed`，成功才清 Cookie。单会话不存在返回 `404`。
- **扫码登录**：`pending → scanned → approved → consumed`，记录在 `qr_auth_v2`；`create`/`poll` 需同源与 IP 限流，`inspect`/`approve` 仅 Bearer；`poll` 仅在 `approved` 时以 CAS 消费并签发网页会话，消费前尽力撤销请求携带的旧 Cookie 会话。v3 下 `create` 必须带合法 P-256 `zk_public_key`、`approve` 必须带合法 `zk_sealed_key`，`poll` 成功消费时一次性返回 `zk_sealed_key`；`migrating` 下 `create` 返回 `409`。v1.4.1：`approve` 的 `zk_sealed_key.epk` 由 async `parseZkSealedKey` 复用 `isValidZkP256PublicKey` 做与 `zk_public_key` 相同的 P-256 校验（65 字节未压缩点且在曲线上；off-curve/长度错 → `400 invalid_zk_sealed_key`），调用点已 `await`。`starting` 租约窗口内 `create` 也返回 `409 migration_in_progress`。
- **敏感字段按需读取**（legacy）：`POST /api/accounts/:id/reveal` 与 `/api/accounts/reveal-all` 由服务端解密返回明文；v3 客户端只从内存取值，不调用这些接口。
- **旧 v2 业务接口门禁**：在受保护 API 路由中，`/api/tags`、`/api/accounts*`、`/api/totp`、`/api/backup/*`、`/api/maintenance/upgrade-v1` 在 `zk_state` 为 `starting`、`migrating` 或 `zk_enabled` 为真时，处理器之前即返回 `426`。v1.4.1 的 `starting` 窗口与 `migrating` 一样归 `migration_in_progress`，只有 `active` 归 `client_upgrade_required`（两者均带 `min_version: "1.4.0"`）。`/api/zk/*` 由 `handleZkRequest` 单独处理，迁移路由仅 Cookie；`/api/qr-login/create` 在 `starting`/`migrating` 均 `409 migration_in_progress`。除路由门禁外还有 D1 触发器在存储层拒绝旧格式写入（见「数据表」）。
- **请求体限长**：`readJsonBodySafe` 先检查 `Content-Type` 并以 `Content-Length` 提前拒绝明显超限；随后用 `request.body.getReader()` 流式累计原始字节，一旦超过上限立即 `reader.cancel()` 并返回 `413`，不会先把无 `Content-Length` 的超大请求体完整缓冲。合并后以 `TextDecoder('utf-8', { fatal:true })` 严格解码（非法 UTF-8 → `400`），再解析为 JSON 对象。上限常量 `MAX_API_BODY_BYTES=64 KiB`、`MAX_BACKUP_BODY_BYTES=2 MiB`。
- **标签元数据保护**：`loadSavedCustomTagsResult` 区分「没有记录（空列表）」与「存在但无法解密」；后者在标签 CRUD、带标签账号新增/更新、按自定义标签批量导入的预检以及迁移 `source` 中返回/转为 `422 tag_metadata_unreadable`，绝不当作空列表覆盖原 `custom_tags`。

### 批量写入与响应语义（legacy 与迁移共用 `runCheckedWriteBatch`）

- 入参是逻辑原子组 `units`：每组为一组语句，永不跨 `db.batch()` 分片；单个 unit 超过 100 条直接拒绝（`unit_too_large`）；按顺序累积到 ≤100 条语句后提交。返回 `{ applied, conflicts, failed }`：每条 `meta.changes` 必须等于 `expectChanges`（默认 1）才算 applied；为 0 记 conflict；结果数量不符或 `db.batch` 抛错则停止并保留 `failed`（`batch_error` / `result_count_mismatch` 等）与此前 applied。
- 多标签文本导入的「剥离旧标签（UPDATE）+ 新建目标记录（INSERT…WHERE EXISTS 校验旧行已达剥离版本）」在同一 unit 中；`stopOnConflict:true` 时冲突立即停后续 unit。冲突时不会出现 detach 未生效却 attach 成功导致重复账号。
- 批量文本导入、标签重命名/删除、备份恢复、v1 升级、v3 migration chunk 均使用该工具；部分成功返回 `ok:false`、`partial`、`conflictCount`、`conflicts`（最多 50 条），未生效写入不计入成功数。文本导入失败时还可能带 `writeResult` 与 `tagMetaError`。完整字段见 [API.md](API.md)。

### 本地运行器与 D1 mock 语义

`.dev/run.mjs` 用 Node.js 内置 `node:sqlite` 的 `DatabaseSync` 模拟 D1，并由本地 HTTP 服务把请求转成 `Request` 调用 `backend/worker.js` 的 `fetch`。它是开发辅助，不参与部署。

- `makeStatement(db, sql)` 提供 `bind()/all()/first()/run()`；`all()` 用于读语句，`run()` 返回 `{ success:true, meta:{ changes, last_row_id } }`。
- `makeD1(file).batch(statements)` 在**单个同步事务**内执行：`BEGIN IMMEDIATE` → 逐条 `_execSync()`（读语句返回 `{results}`，写语句走 `stmt.run()` 并返回 `meta.changes`）→ `COMMIT`；任一条抛错（约束冲突、语句无效等）立即 `ROLLBACK` 并原样抛出，与生产 D1 的原子 batch 对齐。批内保持同步，避免并发请求在同一连接上嵌套事务。因此本地可以直接验证乐观锁、`meta.changes` 条件更新、冲突回滚与 `zk_changes` 同批写入等语义。
- 运行器把 Worker 复制为 `.dev/.worker-under-test.mjs` 后 `import`，并以回环 Host 构造 URL、注入 `ALLOW_INSECURE_LOCAL_DEV=true`，使 `http://127.0.0.1:<PORT>/` 可访问。
- `.dev/verify-zk.mjs` 为隔离测试另建内存 D1 mock（每个用例独立 `:memory:`），同样是事务型 batch，并可通过 `beforeBatch` 回调在语句执行前注入并发修改（用于验证首次迁移认领竞争、detach 版本冲突等）；它不依赖运行器进程。
- 两者都只覆盖本地/测试；真实 D1 的约束、配额与错误文本可能不同，最终以生产行为为准。不要把 `.dev/.local-d1.sqlite`、`.dev/.worker-under-test.mjs` 或测试日志提交。

## 网页端模板工作流

`backend/worker.js` 中 `function renderAppPage(isAuthenticated, cspNonce) { … }` 的函数体由 `.dev/build.mjs` 生成，**不要手改这个函数体**（下次 `--write` 会覆盖）；其余后端代码直接改 `worker.js`（或以 `MODULE:` 标记划分的最终源为准）。需要修改网页界面时：

1. 修改 `.dev/src/` 下的文件：
   - `page.html`：页面 DOM 骨架（脚本/样式占位符 `/*__STYLE__*/`、`/*__SCRIPT__*/`，以及 `__LOGIN_HIDDEN__`、`__VAULT_HIDDEN__`、`/*__AUTH__*/ false` 等注入点）；
   - `style.css`：全部样式；
   - `app.js`：业务逻辑、DOM 事件、会话、v2/v3 解锁、迁移、同步、备份、扫码；扫码登录在服务端已签发会话后失败时以 best-effort 调用 `/api/logout` 撤销（含在途轮询迟到 `consumed`）；
   - `zk.js`：v3 客户端密码纯函数（`AVZK`：Base64URL、PBKDF2/HKDF、密钥包、记录/标签加解密、ECDH/QR 封装、备份信封、TOTP、文本格式、校验）；它先于 `app.js` 注入并暴露全局 `AVZK`，同时兼容 CommonJS 供 Node 测试 `require`；
   - `qrcode.js`：第三方 `qrcode-generator`（MIT，保留许可证头），仅用于本地生成二维码 SVG，不依赖外部 CDN。
2. 在仓库**根目录**执行（脚本按当前工作目录解析路径）：

```bash
node .dev/check.mjs            # 静态自检：id/class 引用、禁止写法、内联事件、品牌写法
node .dev/build.mjs            # 试运行：报告将生成的 renderAppPage 字符数，不写入
node .dev/build.mjs --check    # 只校验 worker.js 的 renderAppPage 是否与 .dev/src 一致；不一致退出码 1
node .dev/build.mjs --write    # 把 page.html/style.css/qrcode.js/zk.js/app.js 生成结果写回 backend/worker.js
node .dev/verify-backend.mjs   # 可选：模块差异 + 安全不变量
node .dev/verify-zk.mjs        # 修改了 v3 客户端/服务端行为时建议执行
node --test .dev/tests/zk-core.test.mjs
```

`build.mjs` 规则与约束：

- 三种模式：不带参数为 dry-run；`--write` 写入；`--check` 只比对，不写文件。`--write` 与 `--check` 互斥，同时传入直接报错。
- 生成方式：读取 `style.css`，并按 `qrcode.js + zk.js + app.js` 的顺序拼接脚本，转义反斜杠、反引号和 `${` 后整体嵌入 `renderAppPage` 的模板字符串；源码 JS 中不得出现 `</script`、CSS 中不得出现 `</style`（构建直接报错）。
- 只替换 `function renderAppPage(isAuthenticated, cspNonce) {` 到模块标记 `/* ==================== MODULE: src/worker.js ==================== */` 之间的内容，其他后端代码不受影响。
- 修改 `.dev/src` 后必须运行 `--write` 再提交；`--check` 是防止只改源码未重建的门禁。`worker.js` 与 `.dev/src` 不一致时 `--check` 退出码为 1。
- `check.mjs` 以 `node .dev/check.mjs` 运行：检查 `$('id')` 引用的 id 在 `page.html` 中存在、JS/HTML 使用的 class 在 `style.css` 有定义（缺失即失败，未使用只提示）；禁止 `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`、内联 `style` 属性、缺少 Nonce 的 `<script>`、`eval`/`new Function`、带括号的品牌写法「（AccountVault）」；内联事件检测覆盖 `page.html`、`app.js`、`zk.js`、`qrcode.js`，会在剥离注释/字符串/模板/正则字面量后扫描代码区的 `on…=`（含空白、`/` 分隔、大小写、Tab 等变体），并带有 `<svg/onload=…>` 等检测器自检用例。不要为了绕过检查而改写检测器。
- CSP 禁止内联事件属性与 HTML 字符串拼接；DOM 只允许 `textContent`/`createElement` 等安全写法。
- 改完模板后建议再运行 `node .dev/verify-zk.mjs` 与 `node --test .dev/tests/zk-core.test.mjs`，确认内嵌后的 Worker 与 `AVZK` 行为一致。

## Node 侧校验与 v3 回归

以下脚本都要求 Node.js ≥ 22.5，在仓库根目录用通用 `node` 执行；都不属于生产部署。若本机 Node 不在 `PATH`，请使用你所安装的 Node 22.5+ 可执行文件的完整路径。

| 命令 | 用途 |
|---|---|
| `node .dev/check.mjs` | Web 源码静态自检（见上） |
| `node .dev/build.mjs [--write\|--check]` | 生成/校验 `renderAppPage` |
| `node .dev/run.mjs` | 本地 HTTP 运行器（默认 `http://127.0.0.1:8787`），手动验证页面与接口 |
| `node .dev/verify-backend.mjs` | 对 `backend/worker.js` 断言安全不变量：CSP 仍仅 Nonce、关键安全/加密/v3 函数仍在、明文旧会话/限流表不再被写入、v2 写入不落明文时间、v3 模块不调用服务器解密等。开发根有可选 `.dev/worker.original.js` 时再按模块切分列出新增/改动模块；裁剪发布基线无该快照时仅跳过模块差异对照，安全不变量照常执行 |
| `node .dev/verify-zk.mjs` | v3 动态回归（见下） |
| `node .dev/verify-zk-web.mjs [--no-e2e\|--temp-worker]` | Web v3 一键校验：`check.mjs` + `zk-core` + `d1-batch` + `build --check` + 真实 headless Edge E2E。默认完整校验根 `backend/worker.js`；`--no-e2e` 只跑前置；`--temp-worker` 为开发根快速模式（按当前源码临时合成 Worker、跳过根 Worker 一致性检查，不作为最终结果）；裁剪发布基线无 `zk-temp-build.mjs` 时该参数自动回退默认模式（校验并直接测试根 Worker） |
| `node .dev/generate-zk-vectors.mjs` | 重新生成 [ZK_TEST_VECTORS.json](ZK_TEST_VECTORS.json)（固定随机数，仅互操作测试） |
| `node --test .dev/tests/zk-core.test.mjs` | 用 Node 内置测试运行器测试 `.dev/src/zk.js` 纯函数与向量 |
| `node --test .dev/tests/d1-batch.test.mjs` | 本地 D1 mock 的 `batch()` 单事务、读语句 `results`、写语句 `meta.changes`/`last_row_id` 回归 |
| `node .dev/tests/zk-e2e.mjs` | 真实 headless Edge E2E 主线；**开发根完整运行 77 组**（含最终两轮故障注入及可选的 `zk-e2e-final-hotfix.mjs` 18 组等历史脚本，开发根全跑）；**裁剪发布基线 smoke 43 组**（可选历史脚本缺失时动态 `[skip]`，不得当完整开发套件总数）；无 temp builder 时 E2E 回退根 Worker。`zk-e2e-hardening-only.mjs` 仅开发根迭代定位，不是最终验收、不进裁剪基线 |

### `node .dev/run.mjs` 的环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `PORT` | `8787` | 本地监听端口（仅绑定 `127.0.0.1`） |
| `WORKER_PATH` | `backend/worker.js` | 被加载的 Worker 文件 |
| `DB_FILE` | `.dev/.local-d1.sqlite` | 本地 SQLite 文件 |
| `ADMIN_PASSWORD` | 脚本内本地测试默认值 | 本地管理员密码（仅本地；生产用真正的随机 Secret） |
| `ENCRYPTION_KEY` | 脚本内本地测试默认值 | 本地加密密钥（≥32 字节） |

脚本会把 Worker 复制为 `.dev/.worker-under-test.mjs` 再导入；请在本地实验时自行设置非默认测试密码，生产绝不使用脚本内默认值。测试完成后删除本地 SQLite 文件即可回到干净状态。

### `node .dev/verify-zk.mjs` 的覆盖范围

该脚本把 Worker 复制为 `.dev/.worker-under-test.mjs`（附加导出 `resetSchemaCache` 供多独立测试库使用），以多个 `:memory:` D1 实例运行真实 `fetch` 路由与 WebCrypto 参考实现：

1. **公开向量自检**：[ZK_TEST_VECTORS.json](ZK_TEST_VECTORS.json) 中的 PBKDF2/HKDF 中间值、密钥包、记录/标签密文、备份信封；测试自身的 WebCrypto 参考实现先行核对。
2. **迁移状态机与断点续传**：旧实例保持 `legacy`；二次验密错误/限流；start 校验密钥包（含 `keyCheck`），先原子认领 `starting:…` 租约冻结旧写再读取 manifest；并发 start 只有一个赢家 `201`，另一个得到 `200 resumed:true` 或 `409 migration_start_in_progress` 且重试后拿到赢家密钥包，不覆盖既有密钥包；过期的崩溃租约可被新 start 接管；source 只返回未转换 v2 行与 `customTags`，坏记录/坏标签元数据分别 `422`；chunk 逐条乐观锁、不覆盖已转换行、冲突后重拉；finalize 前客户端全量解密核对、服务端条数/ID 摘要校验；首次 finalize 必须提交合法 `tags_ciphertext`（`null`/缺失 `400` 且保持 `migrating`），成功后旧 `custom_tags` 同批删除；已 `active` 后 `{tags_ciphertext:null}` 或空体 finalize 幂等返回 `already:true`；启用后 start 永久 409；异常输入（坏密文、无权限、Bearer 调迁移等）。
3. **旧客户端门禁**：`migrating` / `active` 下旧业务接口的 `426`（含 `min_version`、`zk_enabled`、`zk_state`），旧 App 的扫码审批 `426`。
4. **盲存储**：`/api/zk/records` 全量/增量、`cursor` 与 `hasMore` 分页、`deletedIds`、tags 下发与 `tagsVersion`（finalize 后初始为 1）、创建/乐观锁更新/删除与 `zk_changes` 墓碑、非法信封/版本/ID 拒绝、`since` 失效回退全量、迁移中只读视图（`tagsVersion:0`）；标签目录 CAS：成功 PUT 返回 `version+1`、旧版本返回 `409 tags_version_conflict` 且带 `currentVersion`/`tagsCiphertext`、缺版本返回 `400 tags_version_required`、全量/增量快照回读更新后的 `tagsVersion`。
5. **扫码密钥中转**：create 的 `zk_public_key` 校验、inspect 的 `zk_required/zk_public_key`、approve 的 `zk_sealed_key` 形状校验与 `426`/`400`、poll 只在成功消费时返回一次封装密钥、`zk_sealed_key_missing` 不消费。
6. **关键安全回归**：`VaultKey keyCheck` 与向量一致；并发首次迁移认领（含 `starting` 租约持有时 `409 migration_start_in_progress` 与重试收敛）；start 认领后、读取 manifest 的窗口内旧 INSERT/DELETE 被触发器以 `zk_legacy_write_blocked` 拒绝且清单保持冻结快照；过期 `starting:` 租约可被接管；暂停在请求体读取阶段的旧创建请求在迁移完成后被存储层触发器拒绝为 `426 client_upgrade_required` 且零 v2 落库，直接绕过插入也被触发器拒绝；暂停的旧 finalize 在另一 finalize 启用且 `PUT /api/zk/tags`（携带 `version:1`）更新为新标签后只能幂等返回 `already:true`、不回滚新标签（更新后的 `tagsVersion` 为 2）；无 `Content-Length` 的超大分块请求体在流式读取时 `413` 且 `reader.cancel()` 被传播、零写入；`custom_tags` 密文损坏时标签 CRUD、带标签账号新增、按自定义标签批量导入全部 `422 tag_metadata_unreadable` 且原密文不被覆盖；Bearer touch 与 refresh 并发争用同一设备 payload 时，仅 `last_active_at` 变化让 refresh 重试成功并轮换，不误删设备（设备仍 1 行），随后用已轮换的旧 Refresh Token 重放仍得到 `401 refresh_replayed` 并删除设备。
7. **其它既有回归**：`login_limits_v2.exp` 写入与清理索引、二次验密按 principal 的宽松兜底桶与空密码不扣额度、文本导出保留标签（含大小写/`__overview__`）统一 `400 reserved_tag_name`、多标签导入 detach+attach 原子单元（注入冲突不产生重复账号）、标签元数据写入失败不掩盖已生效的账号计数（`tagMetaError`）。
8. **v1.4.1 定向回归**：`starting` 租约内、发布前预检全部旧记录/`custom_tags`，坏数据仅由仍持有 `claimToken` 的请求单 batch 清理并回滚 `legacy` 后 `422 migration_record_unreadable`/`tag_metadata_unreadable`（仅记录 ID/计数/固定文案），不覆盖并发赢家；finalize 的 `zk_migration_manifest` DELETE 带 owner 条件且在切 `active` 前执行，正常路径仍清理、败者不误删；`epk` 必须为 65 字节未压缩 P-256 曲线点，off-curve/长度错 → `400 invalid_zk_sealed_key`；IP 范围已锁的二次验密直接 `rate_limited`、不再消耗 `reauth-principal` 兜底桶；`starting`/`migrating` 的旧业务接口返回 `426 migration_in_progress`、仅 `active` 为 `426 client_upgrade_required`。新增断言合计 125 条，总计 **445**。

脚本成功结束时打印 `[verify-zk] ALL PASS (N assertions)`；任一断言失败以非零码退出。它不替代 Android JVM 单测与真机验证。**v1.4.1 最终实测为 `[verify-zk] ALL PASS (445 assertions)`**（原 320 + 新增 125；`verify-backend.mjs` 通过安全不变量、`node --check backend/worker.js` 通过）。v1.4.0 的旧实测（320 assertions、legacy security 12/12、data 9/9）属于历史版本；本次后端有改动，**未重跑该 legacy 全量套件，不将其列作 v1.4.1 实测**。详见下节最终验证记录。

### v1.4.1 定向收尾验证记录（在 v1.4.0 基线上）

v1.4.1 是 v1.4.0 发布后的定向收尾补丁。**未开启新一轮全量独立审计**；仅做了 1 次定向增量复核与受影响范围的最终验证。以下为 v1.4.1 最终实测；v1.4.0 的历史最终数字（`backend/worker.js` 724,456 bytes 及旧 SHA-256、`verify-zk` 320 assertions、E2E 旧耗时、21 suites/196 tests 与旧 APK 校验值等）已由 v1.4.1 数据替代，仅属于 v1.4.0 历史版本，不再作为当前依据。v1.4.0 既有 Release 保持不动；v1.4.1 发布状态以仓库 Actions/Releases 为准。

| 范围 | 命令 | 实测结果 |
|---|---|---|
| 模板一致性 | `node .dev/build.mjs --check` | exit 0：根 `backend/worker.js` **730,015 bytes**，SHA-256 `d98236eb3b22b6e80ab47741f9d818e13b3d70598944f8ef314117e9d24a34c9`，`renderAppPage` **412,676** 字符；最终裁剪发布基线重建后为同一哈希 |
| 后端语法 | `node --check backend/worker.js` | 通过 |
| 后端安全不变量 | `node .dev/verify-backend.mjs` | 通过安全不变量；开发根有可选 `.dev/worker.original.js` 时另做模块差异对照，裁剪基线无该快照时仍做安全检查 |
| v3 动态回归 | `node .dev/verify-zk.mjs` | `[verify-zk] ALL PASS (445 assertions)`（原 320 + 新增 125） |
| Web 静态自检 | `node .dev/check.mjs` | exit 0 |
| Web 纯函数向量 | `node --test .dev/tests/zk-core.test.mjs` | **19/19 通过**（原 15 + 4：解密明文缓冲清零与扫码提示） |
| D1 mock 事务 | `node --test .dev/tests/d1-batch.test.mjs` | 3/3 通过 |
| 开发根真实浏览器 E2E | `node .dev/tests/zk-e2e.mjs`（本机 headless Edge；新后端 + 新 Web，开发根保留可选历史脚本） | **77 组全过，页面 JS 异常 0**；77 是开发根完整套件总数（含可选历史/故障注入脚本） |
| 裁剪发布基线自检 | 在裁剪基线运行 `node .dev/check.mjs`、`node --test .dev/tests/zk-core.test.mjs`、`node --test .dev/tests/d1-batch.test.mjs`、`node .dev/build.mjs --check`、`node .dev/verify-backend.mjs` | 全部 exit 0（`zk-core` 19/19、`d1-batch` 3/3、模板一致、安全不变量通过）；裁剪基线自洽 |
| 裁剪发布基线真实浏览器 smoke | 真实 headless Edge（裁剪基线） | **43 组通过**；仅是裁剪基线保留场景的 smoke 子集，**不是**完整开发套件总数（开发根仍为 77 组） |
| Android（最终唯一一次 clean signed 的完整 Gradle，`versionCode 9` / `versionName 1.4.1`） | 在 ASCII junction `C:\avtest\No15` 执行 `./gradlew :android:clean :android:testDebugUnitTest :android:lintDebug :android:assembleDebug :android:assembleRelease --console=plain --offline --no-build-cache`（Gradle Wrapper 8.14.9 / JDK 21） | **BUILD SUCCESSFUL in 5m3s（wall 304.1s），exit 0**；109 tasks：106 executed / 3 up-to-date，无 FROM-CACHE。JVM 单测 **23 suites / 218 tests / 0 failures / 0 errors / 0 skipped**（`HardwareUnlockPolicyTest` 6、`ZkVaultEngineTest` 34、`OfflineWrapPolicyTest` 6）；Lint **0 errors / 0 fatal，28 warnings + 9 hints**；Debug APK **22,780,113 bytes**，SHA-256 `32089aa5a6572ebff7c356f9057fd6fe82849219c7eeac5267b54bfacf39cb43`；已签名 Release APK **3,132,270 bytes**，SHA-256 `8624a36b375f146b3e1c35d6247d5225a5863e33d3a3322e75bbc07e7c3e65cf`（详见下节 Android 最终验证记录） |

- **后端定向项覆盖**：`verify-zk.mjs` 新增 125 assertions 覆盖 v1.4.1 的迁移 `starting` 预检（坏旧记录/坏标签元数据在发布前中止且回滚自身租约、返回 422，不覆盖并发赢家；合法 v3 行跳过解密）、finalize 的 owner-gated `zk_migration_manifest` 清理顺序（仅赢家删除，败者不误删）、`verifyAdminPasswordForReauth` 的 IP 已锁不预占 principal 兜底桶、`parseZkSealedKey` 对 `epk` 的 P-256 曲线校验、`starting` 租约窗口旧业务接口返回 `426 migration_in_progress` 等分支；总计 `[verify-zk] ALL PASS (445 assertions)`。`verify-backend.mjs` 在开发根做模块差异对照和它自身的安全不变量检查；对裁剪基线则只做安全不变量，不因缺少历史快照而放宽检查。
- **Web 定向项覆盖**：`zk-core.test.mjs` 新增 4 例（共 19 例）：`decryptRecord` 在 utf8Decode 成功/失败后均清零内部明文字节 Uint8Array；`decryptTagsRaw` 同样在成功/失败后清零底层字节且后续再次解密密文不受影响；`decryptEncryptedBackup` 在成功、JSON 解析失败与结构校验失败后均清零底层 plain；以及 `#loginQrPane` 内可见 `warn-text` 提示“扫码确认前请勿切换或最小化当前页面”逐字一致、无内联事件。清零只作用于内部缓冲区，不改变返回字符串/密文与再次解密语义；CSP 未变。`node .dev/check.mjs` exit 0、`d1-batch` 3/3。
- **裁剪基线与回退**：发布基线剔除 `.dev/worker.original.js`、`.dev/tests/zk-temp-build.mjs`、`.dev/tests/zk-e2e-final-hotfix.mjs`、`.dev/tests/zk-e2e-hardening-relay.mjs`、`.dev/tests/zk-e2e-hardening-only.mjs`，且不含根报告、APK、签名材料；开发根保留完整历史脚本与 77 组。`verify-backend.mjs` 对缺失的 `worker.original.js` 仅跳过模块差异对比、安全不变量照常执行；`zk-e2e-hardening.mjs` 对缺失的可选脚本动态 `import` 后记 `[skip]`；`verify-zk-web.mjs --temp-worker` 在没有 `zk-temp-build.mjs` 时回退默认模式（校验并直接测试根 Worker）；`zk-e2e.mjs` 找不到 temp builder 时回退根 `backend/worker.js`。裁剪基线真实 Edge smoke **43 组**，不得写成完整开发套件总数。
- **测试边界**：E2E 是本机 headless Edge 对本地 `run.mjs` + `node:sqlite` D1 模拟，不是 Cloudflare 线上运行时；`77` 只属于开发根完整套件，裁剪基线只跑了 43 组 smoke。**v1.4.1 后端有改动，未重跑 v1.4.0 的 legacy security 12/12、data 9/9 全量套件，不把它列为本次实测**；v1.4.1 口径为上表 445 assertions、`verify-backend` 安全不变量、`node --check` 与相关动态回归。Android 的 Keystore/BiometricPrompt、真实 SAF/`ON_STOP`、真实 DNS、真实 OkHttp 并发等仍未真机验证；`ZkVaultEngineTest` 假 API、JVM 策略与编译/Lint 通过不等同真机。详见下节 Android 记录与 [SECURITY.md](SECURITY.md)。

**仍适用的 v1.4.0 已发布实现边界（v1.4.1 未改动这些语义）**：

- 实现边界：M-4/R-M1 是客户端 create-first + 条件剥离的多请求 saga，不是服务端事务，也没有跨进程持久幂等日志。**Web 最终三态**：`zkWriteFailureCertainty` 只有明确 HTTP 4xx 且非 408/409/425/429（如 400/403/404/409/422）才可证明拒绝；无 status/status 0/408/425/429/任意 5xx/超时断连/响应不可核验/2xx 缺坏 record 均不确定。`zkUpdateAccountRecord` 保留原始异常并标 `updateOutcomeUnknown`；普通编辑/备份覆盖 PUT 只报该不确定，不删除任何一方，不是 pending 化。多标签 detach 不确定时先全量回源，**即使暂见源 version 未前进且仍带目标标签也不再判 `not_applied`、不删除新副本**；只有回源确认源 version 前进且已剥离目标标签、新副本密文及明文可核验才保留新副本计确认成功（`recoveredDetaches`/`updated`）；旧状态/回源失败/不一致一律保留新旧两副本，计入 `pendingDetaches`/`detachFailures`/`failedCount` 且未计入成功，提示“结果待确认…仍可能正在服务器处理中…已保留新副本…请刷新核对”，不称旧记录/标签完整。只有明确 4xx 拒绝才补偿 DELETE 新副本并回源，补偿失败/不确定也如实报告；迟到 PUT 落库后刷新可见旧剥离且新副本仍在。`zkCreateAccountRecord` 三态 `confirmed`/`pending`/`rejected` 覆盖所有 Web 创建点：发送前固定 UUID+密文；不确定失败强制全量回源按 id+ciphertext 解密核验，一致→confirmed（`recoveredCreates`，不第二次 POST），同 id 密文不同→冲突，回源未见/失败→pending，仅存 id+密文于内存 `pendingCreates`、不伪造本地记录、不重试/换 UUID；刷新见同 id+密文自动清 pending。创建遇 409 `record_exists` 也走该回源：一致→confirmed，不同→rejected/冲突，回源失败→pending；其余明确 4xx 拒绝为确定失败。pending 仅页面内存，锁定/退出 wipe 清空；整页重载不展示旧提示，服务器迟到记录下次回源出现；用户忽略提示手动再次保存仍作为新操作新 UUID。**Android 最终三态**：`isAmbiguousCommitFailure` 只有明确 4xx 且排除 408/409/425/429 为确定拒绝，**409 也是不确定**；`createPlain` 返回 Confirmed/Pending，覆盖全部创建调用，不确定先登记内存 `PendingCreate(id,ciphertext)` 再全量回源：同 id+密文一致→确认成功真实 version 入 cache，不同→`409 write_conflict`（不 pending、不重试），未见/回源失败→pending；刷新/`loadFull`/sync 见同 id+密文自动确认清 pending。Android 的 `lock`/`reset` 清内存标记但不删服务端数据，之后回源按真实状态显示；无跨进程幂等日志，用户忽略提示手动再次提交仍可能重复。detach 对 409/0/408/425/429/5xx/3xx/未知/不可核验先登记 `pendingDetaches` 再全量 `loadFull`，仅源 version 前进、密文变化、目标已剥离且新副本 id+密文完整才计成功；否则不 DELETE 不重试不计成功、保留两副本并 pending；仅明确 4xx 拒绝（排 408/409/425/429，如 400/422）才补偿 DELETE。`createVaultCallFactory` 把 `/api/zk/records`、`/api/zk/tags` 的 POST/PUT/DELETE 盲写分流至 `retryOnConnectionFailure(false)` 的客户端，避免 OkHttp 在请求已写出但响应丢失时跨 route 透明重放；请求体保持可重复发送，401 后 `TokenAuthenticator` 完成刷新并重试可正常完成（不使用 `isOneShot()`）；即使仍有外部重放也由引擎的 409 不确定分支兜底。上述 Android 分支由 JVM 假 API/故障注入测试覆盖；**未做真机真实网络验证**。两端容量：非恢复的 Web 正常路径仍在 20 上限内优先本端并警告取舍、放不下 `TAGS_CAPACITY_CONFLICT` 0 PUT；Android 普通 `pushTags` 仍不驱逐服务器标签、`tag_limit_conflict` 不 PUT、`R-L4` 保留。**备份恢复容量 Low 已修**：Web `normalizeBackupPayload` 保留 `tagsAll`/`droppedTags`/`recordDroppedTags`（`normalizeTags` 仍限 20），恢复把归一化前完整并集传给 `zkPersistTags(...allowPartialCapacity:true, requestedTags:完整清单)`，目录按已有目录→备份顶层→记录标签保留前 20 并告警；Android `mergeRestoredTags` 将顶层 tags+记录 tags 完整送入容量判定，不再吞掉 `tag_limit_conflict`/同步失败，返回 `tagWarning`/`warnings`，记录及 record.tags 仍导入（21 条含第 21 标签均保留），目录未完整同步时 `ok=false` 并显示告警；两端均需清理标签重试收敛，不宣称所有恢复目录完整。重命名/删除后写目录仍跨多个独立请求，期间有短暂不一致。B1 良性刷新竞争由后端动态实测与契约审查覆盖，Android 为纯 JVM 策略/登记表测试，真实 OkHttp 并发交错未真机验证。

### 测试向量生成

`node .dev/generate-zk-vectors.mjs` 用固定随机数（顺序字节序列）与固定用户密钥生成所有中间值和信封，写入 `docs/ZK_TEST_VECTORS.json`。该文件覆盖 `kdf`、`keyBundle`、`record`、`tags`、`backup` 等段，是 Web、Android、Worker 互操作的单一事实来源。**仅当协议有意变更时**同时更新 Web/Android 实现与协议文档后重新生成；不要把真实用户密钥、生产 salt 或真实密文写入向量。生成器固定使用 `PBKDF2 600000`、测试口令与固定随机数，绝不能用于真实保险箱。

### `zk-core.test.mjs` 覆盖范围

`node --test .dev/tests/zk-core.test.mjs` 加载 `.dev/src/zk.js`（CommonJS require），对照测试向量覆盖：严格 Base64URL；PBKDF2/HKDF 与 NFKC；密钥包创建/解包/错误密钥/篡改/畸形输入；记录与标签 AES-GCM 加解密及 AAD 绑定、随机 IV、篡改检测；备份信封创建/解密/坏口令/结构校验；QR ECDH 封装/解封与错误令牌；清单摘要；TOTP 解析与生成；文本导入导出与限制；备份 payload 归一化与严格类型校验（含最终热修：`sanitizeTagNames` 保留去重后的完整标签清单，`normalizeBackupPayload` 返回 `tagsAll`/`droppedTags`/`recordDroppedTags` 作为容量告警证据，`tags` 与 `normalizeTags` 仍按 20 上限；记录内 tags 超出部分不进入记录但被明确告警）；`wipe`/常量时间比较等。

## Android 工程

### 源码结构

| 路径 | 职责 |
|---|---|
| `MainActivity.kt` | 入口 Activity：应用启动锁（`CryptoObject` + 管理员密码回退）、`FLAG_SECURE`、前后台生命周期。v1.4.1：应用启动锁在 Active + 已存 `OfflineKeyWrap` + 保险箱仍锁定时走 `OfflineKeyWrap.beginUnwrap` 一次解封并调用 `unlockZkWithVaultKey(raw, viaAppLock=true)`；后台迟到的成功只置“等待回前台”、raw 立即清零、保险箱保持锁定；`AppUnlockPasswordDialog` 回调先查 `disposed` 再写 `busy`/触发后续动作 |
| `MuseVaultApp.kt` | `Application` 与手动 DI 容器 `AppContainer`（`SecureStore`、`ClipboardHelper`、`SessionManager`、`NetworkHub`、`VaultRepository(offlineDir=filesDir/offline_vault)`） |
| `core/Models.kt` | 请求/响应 DTO 与界面状态模型（Kotlinx Serialization），含 `QrLoginInspectResponse.zkRequired/zkPublicKey`、`QrLoginApproveRequest.zkSealedKey`、`ZkStatusResponse`、`ZkRecordsResponse`、`ZkModeUi` 等；R-M1 待确认/告警字段：`BatchImportResponse.pending`、`BackupImportResponse.pending/warnings/tagWarning`（均有默认值，兼容旧响应）；v1.4.1 的 `VaultUiState` 新增 `autoHardwareWrapToken`、`appLockHardwareUnlockInFlight` 等自动封装/应用锁被动解锁状态字段 |
| `core/ApiService.kt` | Retrofit：`MobileAuthApi`（无 Authorization 的登录/刷新/配对兑换）与 `VaultApi`（`reauth`、legacy 业务接口、v3 的 `zkStatus/getZkRecords/createZkRecord/updateZkRecord/deleteZkRecord/putZkTags`、`inspect/approve`） |
| `core/Network.kt` | `AppJson`、`ApiException`（`sessionTag` 从真实 HTTP 错误请求读取）、`ServerAddress`（公网 HTTPS 根地址校验）、`SessionManager`/`SessionEvent`（凭据代际、凭据锁、代际失效与在途调用取消、`expireIfCurrent`、新登录原子保存；`noteTransientFailure`/`consumeTransientFailure` 在凭据锁内委托每请求登记表）、`TokenRefresher`、`AuthInterceptor`、`TokenAuthenticator`、`SessionFailureInterceptor`、`RefreshSessionInterceptor`、`NetworkHub`（`expireSession(error)=session.expireIfCurrent(error.sessionTag)`）、`apiCall`；禁用重定向、安装 `PublicOnlyDns`、刷新客户端。R-M1：`createVaultCallFactory` 把 `/api/zk/records`、`/api/zk/tags` 的 POST/PUT/DELETE 盲写分流至 `retryOnConnectionFailure(false)` 的客户端，避免 OkHttp 跨 route 透明重放；请求体保持可重复发送（不使用 `isOneShot()`），401 后 `TokenAuthenticator` 可刷新并重试。该结论来自 JVM 测试与代码审查，不是真机真实网络验证 |
| `core/PublicDnsPolicy.kt` | `PublicAddressPolicy`（IPv4/IPv6 私有、回环、链路本地、CGNAT、保留、映射/NAT64/6to4 等公网判定）、`PublicDnsPolicy`（所有解析结果必须非空且全部公网）与 `PublicOnlyDns`（生产 OkHttp 自定义 `Dns`；无内网/回环例外） |
| `core/SessionSecurity.kt` | `SessionTag(origin, epoch, requestId)`、`SessionOrigin`（规范化 `scheme://host:port`）、`SessionCredentialPolicy`（跨 origin/旧代际不注入、不刷新、不复用；临时失败只匹配同一请求；提交前再次确认捕获的 origin/epoch）、`TransientFailureDecision`（`Transient`/`NotTransient`/`SessionChanged`）与 `TransientFailureRegistry`（取代单槽，内部锁按完整 tag 保存；`note` 拒绝空 requestId/旧 origin/旧 epoch，`consume` 原子校验当前 tag 且只移除本请求标记，`clear` 只随凭据换代）、`RefreshOutcome`（`Success`/`Revoked`/`Transient`）、`RefreshCommitResult`（`SAVED`/`STALE_SESSION`/`WRITE_FAILED`）与 `RefreshFailurePolicy`（仅刷新端点 HTTP 401 为吊销，403/429/5xx/断网为临时失败） |
| `core/SessionRevocationPolicy.kt` | 业务请求的吊销判定：仅 `401` 且 `code != invalid_password` 表示会话/令牌被吊销；网络错误、`426`、`403`、`409`、`429` 不得误擦离线包（刷新路径的 401 分类见 `core/SessionSecurity.kt`） |
| `core/SecureStore.kt` | `EncryptedSharedPreferences` 封装：服务器地址、deviceId、令牌（同步 `commit()`）、设置、离线封装 IV/密文、离线最近同步时间；损坏时仅清理重建，不降级明文 |
| `core/VaultRepository.kt` | 网络仓库 + 模式路由：`legacyCall` 仅允许 `Legacy` 模式调用旧接口；`active` 时业务全部走 `ZkVaultEngine`；经 `OfflineSnapshotCommitter` 串行化离线快照持久化（existing-only 自动刷新）/启用/删除/吊销擦除并返回逐项 `OfflineCleanupResult`；`sealQrVaultKey` |
| `core/zk/ZkCrypto.kt` | Android 纯 JVM 密码实现：严格 Base64URL、NFKC、PBKDF2、HKDF、AES-GCM、密钥包、记录 AAD、P-256 ECDH 封装/解封 |
| `core/zk/ZkModels.kt` | `ZkRecordPlain`、`ZkCodec`（记录/标签明文编码）、`ZkTextCodec`（`----` 文本）、`ZkBackupCodec`（v3 备份信封） |
| `core/zk/ZkVaultEngine.kt` | 内存保险箱引擎：状态 `LEGACY/MIGRATING/ACTIVE`、解锁/锁定/清零（含 `tagsVersion`）、全量/增量同步、离线快照装载/导出、本地列表/搜索/排序/校准时钟 TOTP、CRUD/标签/文本/备份。`zkCall` 在 401（非 `invalid_password`）时以 `error.sessionTag` 调 `onRevoked`，返回 false 则映射 `409 session_changed` 而不清已换代的新会话；当前真实 401 仍吊销并原样报告。**R-M1 最终**：`isAmbiguousCommitFailure` 只有明确 4xx 且排除 408/409/425/429 才为确定拒绝，0/408/409/425/429/5xx/3xx/未知/响应不可核验均不确定。`CreateOutcome` 为 Confirmed/Pending，`createPlain` 覆盖全部创建调用：发送前固定 UUID+密文；不确定失败先登记内存 `PendingCreate(id,ciphertext)` 再全量回源——同 id+密文一致→确认成功、真实 version 入 cache，不同→`409 write_conflict`（清 pending、不重试），未见/回源失败→Pending；不第二次 POST、不换 UUID。`pendingCreates`/`pendingCreateIds` 为内存态，`lock`/`reset`/wipe 清标记但不删服务端数据；刷新/`loadFull`/sync 见同 id+密文自动确认清 pending。多标签 detach 对不确定（含 409）先登记 `pendingDetaches` 再 `loadFull()`：仅源 version 前进、密文变化、目标标签已剥离且新副本 id+密文完整→确认成功 `updated`/`attached`；旧状态/回源失败/不一致→不 DELETE、不重试、不计成功，保留两副本并返回待确认；只有明确 4xx（如 400/422，排 408/409/425/429）才补偿 DELETE 新副本并回源。`mergeRestoredTags` 把备份顶层 tags+记录 tags 完整送入容量判定，`tag_limit_conflict`/同步失败返回含缺失数量/名称的 `tagWarning` 并进入 `warnings`，记录及 record.tags 仍导入但 `ok=false`。`pushTags` 携带 `tagsVersion`，409 `tags_version_conflict` 时解密最新目录/回退全量、重放语义变换后重试（≤3 次），并在归一化后校验 required 全保留且不驱逐非本次移除的服务器标签，否则 `409 tag_limit_conflict`、不 PUT 截断目录；`mergeCustomTagsBestEffort` 仅用于普通账号保存、满载不回滚账号。v1.4.1：`putExisting` 对服务端返回 `version<=0` 抛 `ApiException(502, "invalid_server_version")`，不按 `expectedVersion+1` 推算、不污染缓存；正数仍严格采用服务端返回值 |
| `core/zk/UnlockEpochGuard.kt` | v3 解锁在途代际与有效性守卫：`begin`/`invalidate`/`isCurrent`/`isValid(token, foreground, appLocked, loggedIn)`，以及 `ownsCleanup(token)` 判断被取消的旧尝试是否仍为最后发起者（已有更新尝试时旧尝试完全静默，不得清掉新密钥或改写其 UI）；ViewModel 在提交 `zkUnlocked` 前据此拒绝迟到结果 |
| `core/offline/OfflineSnapshot.kt` | 离线快照明文 JSON 模型与严格编解码（`accountvault-offline-v3` v1，≤16 MiB；含 `tagsVersion`，缺省 0 兼容旧快照） |
| `core/offline/OfflineSnapshotStore.kt` | 加密 blob 的原子读写：内存加密 → 临时文件 → `fsync` → 原子替换；严格读取/大小上限/损坏不删现场/临时文件清理 |
| `core/offline/KeystoreSnapshotCipher.kt` | 快照包密钥 `av_offline_snapshot_pkg_v1`（AES-256-GCM，非导出，不要求用户认证）与 `AVOF` blob 格式 |
| `core/offline/OfflineKeyWrap.kt` | 独立 auth-per-use Keystore 密钥 `av_offline_vaultkey_wrap_v1`（API 30+ `_v2`）封装/解封 `VaultKey`；`BiometricPrompt(CryptoObject)`；`OfflineWrapPolicy.shouldClearStoredWrap=!isRetryable`：仅永久失败 `KEY_MISSING`/`KEY_INVALIDATED`/`KEY_UNRECOVERABLE`/`AUTH_TAG_MISMATCH`/`WRAP_MALFORMED` 清旧封装/别名，`USER_NOT_AUTHENTICATED`/`CIPHER_MISMATCH`/`CRYPTO_ERROR` 保留原封装并报可重试失败；新增 `WRAP_MALFORMED` 清坏封装，`finishUnwrap` 长度异常按策略分类，`ZkGateDialog` 与启用回调按策略分流。v1.4.1：同一硬件封装密钥同时供首次手动在线解锁后的一次性自动封装（`AutoHardwareWrapEffect`）与 Active 有封装时应用锁一次解封（`MainActivity`）使用；v2 载荷 = `0x02 || SHA-256(UTF8("AccountVault|offline-vault-key-wrap|v2|" + baseUrl))(32B) || rawVaultKey(32B)`（65 字节），单次 `doFinal()` 加密为 81 字节密文（IV 12 字节，不调用 `updateAAD`），解封兼容旧 v1 的 48 字节密文；安全设置「快捷生物识别解锁（零知识）」提供独立于在线/离线模式的开启、重新封装与清除入口 |
| `core/offline/HardwareUnlockPolicy.kt` | **v1.4.1 新增纯策略**：`appLockPlan`（仅 Active + 已存封装 + 仍锁定 → `OFFLINE_WRAP`，否则 `AUTH_CRYPTO`）、`isAppLockPlanReady`、`wrapFailureAction`（复用 `OfflineWrapPolicy.shouldClearStoredWrap`）、`shouldOfferAutoWrap`（仅 Active 在线手动用户密钥解锁、已开生物识别锁、尚无有效封装、已登录）、`canStartAutoWrap`/`canCommitAutoWrap`（令牌/解锁代际/前台/未锁库/已登录/Active 已解锁非离线/生物识别开启/尚无有效封装/origin 校验）；纯 JVM 可测，真机行为未验证 |
| `core/offline/OfflineSnapshotCommitter.kt`、`core/offline/OfflineCleanupResult.kt` | 快照提交与擦除/删除的单一互斥 + 单调 `offlineEpoch`（existing-only、迟到提交拒绝、仅显式启用时在锁内创建包密钥）；清除结果分项记录快照/临时文件/硬件别名/包密钥别名/SecureStore 与 `credentialsCleared`（仅吊销/退出路径要求；纯离线包删除不要求清登录凭证），`complete=false` 时上层明确告警 |
| `core/AuthCrypto.kt`、`core/BiometricGate.kt`、`core/KeystoreAuthPolicy.kt` | 应用锁/网页批准的 Keystore `CryptoObject` 挑战、失败分类、别名策略（API 30+ `_v2`，API 26–29 base）与清理 |
| `core/Totp.kt`、`core/QrCodeDecoder.kt`、`core/ClipboardHelper.kt`、`core/BoundedTextReader.kt` | RFC 6238 本地 TOTP、CameraX + ZXing 解码、剪贴板清除/敏感标记、2 MiB 原始字节限长流式读取 |
| `core/TotpFetchPolicy.kt` | legacy 服务端 TOTP 预取：去重后按每批 40 个 ID（上限 50）切分；`isStillCurrent` 校验分组/分页代际、登录、前台、模式与解锁状态，迟到的分片/合并结果不写回 |
| `core/ExportWriteAuthorizer.kt`、`core/ExportSink.kt` | SAF 导出写盘授权：一次性 token、kind 绑定、2 分钟 TTL、仅声明启动选择器后的首次 `onHostStop` 容忍、`onPickerResult` 一次性取载荷；`ExportSink.writeText` 对系统返回 URI 以 `"wt"` 写入 |
| `core/SafImportAuthorizer.kt` | SAF 导入选择授权（仅 v3）：`SafImportKind`（备份/文本，绑定 MIME）、一次性 `token` 同时绑定 kind、规范服务器 origin、文本目标分组，TTL 3 分钟、`PICKING → READING → READY → takeReady/清槽`；声明启动后的首次 `onHostStop` 容忍，普通后台/未声明/第二次 `onStop`/错 kind/取消/重复结果/过期/错 token 不泄载荷/`cancel` 后均 fail-closed；唯一 READY 槽保存受限读取文本，`readyMeta()` 仅返回非敏感元数据 |
| `core/BrandCopy.kt`、`ui/components/Brand.kt` | 两行品牌文案单一来源（`账号保险箱` / `AccountVault`，无全角括号）与 `BrandTitle` 组件（两行均 `maxLines=1` + 省略，不折第三行） |
| `ui/VaultViewModel.kt` | 单一 ViewModel：登录/配对/扫码、模式与 v3 解锁（用户密钥/硬件解封，`UnlockEpochGuard` 代际 + 前台/应用锁/登录态校验并取消在途任务）、离线启用与同步、账号/标签/备份/文本/TOTP 状态（legacy 分批与代际校验）、SAF 导出授权（`beginSafExport`/`markSafPickerLaunched`/`onSafExportResult`）、SAF 导入接线（`beginSafImport`/`markSafImportPickerLaunched`/`onSafImportPickerResult`/`takePendingSafImport`；受限读取后仅存内存槽，`pendingSafImport` StateFlow 仅非敏感元数据；登出/吊销/无会话/`onCleared` 清槽）、退出时同步清内存 + 异步清理并校验结果、应用锁与设置；离线只读门禁在此层拒绝写入。R-M1/M-5：批量/备份导入结果将 `pending` 单列为“待确认”且不计成功，备份部分结果分列新增/跳过/覆盖/待确认并展示 `warnings`/`tagWarning`，告警不当作普通成功。v1.4.1：自动封装 `beginAutoHardwareWrap`/`completeAutoHardwareWrap`/`abortAutoHardwareWrap` 由 `HardwareUnlockPolicy` 守卫，令牌绑定解锁代际与在途；`unlockZkWithVaultKey(raw, viaAppLock)` 异步装载只显示被动进度、raw 在 `finally` 清零；后台/自锁/登出/吊销/模式切换/新解锁清待办与在途 |
| `ui/MuseVaultRoot.kt`、`ui/screens/*`、`ui/components/*`、`ui/theme/Theme.kt` | 根 Composable、登录/保险箱/总览/抽屉、`ZkGateDialog`（硬件封装失败按策略清或保留重试）、`OfflineModeSheet`、`WebLoginApprovalDialog`（零知识提示）、各 BottomSheet 与主题；`VaultScreen` 根部注册导出 `CreateDocument` 与导入 `OpenDocument` launchers（legacy 仍保留 Sheet 本地选择器），解锁后依非敏感 token 重开 `BackupSheet` 或先恢复文本目标分组再重开 `TextTransferSheet`，由 Sheet 原子取走暂存文本；文件内容不进入 `remember`/Bundle/StateFlow。`TextTransferSheet`/`BackupSheet` 展示“待确认”单列、备份新增/跳过/覆盖/待确认与标签目录告警（`tagWarning`/`warnings`），待确认不计成功。v1.4.1：`AutoHardwareWrapEffect` 负责一次性自动封装提示（本地 attempt 序号/`disposed` 防迟到回调）；`ZkGateDialog` 在 `appLockHardwareUnlockInFlight` 时只显示被动“正在解锁保险箱”；`WebLoginApprovalDialog.approveWithBiometric` 认证回调先查 `disposed` |
| `src/test/java/com/muse/vault/**` | JVM 单元测试（见下） |

### 依赖与构建配置

- 根 `build.gradle.kts` 只声明插件版本（AGP 8.13.2、Kotlin/Compose/Serialization 插件 2.2.21，均 `apply false`）；`settings.gradle.kts` 的 `rootProject.name = "AccountVault"` 并 `include(":android")`；`gradle.properties` 设置 JVM 参数、并行与构建缓存（`org.gradle.configuration-cache=false`）。
- `android/build.gradle.kts`：`namespace` / `applicationId = "com.muse.vault"`、`versionCode = 10`、`versionName = "2.0.0"`、`compileSdk 35`、`buildToolsVersion 35.0.0`、`minSdk 26`、`targetSdk 35`；Java/Kotlin 目标 17；`buildFeatures { compose = true; buildConfig = true }`。
- `lint { abortOnError = true; checkReleaseBuilds = true }`：CI 的 `lintDebug` 与 Release 构建都会执行 Lint，存在错误阻断。
- Debug 启用 `applicationIdSuffix = ".debug"`、`versionNameSuffix = "-debug"`；Release 开启 `isMinifyEnabled`、`isShrinkResources`，使用 `proguard-rules.pro`（保留 Kotlinx Serialization `$$serializer`/`serializer()` 与所需 Retrofit/OkHttp/Tink 规则）。
- 打包排除 `META-INF/{AL2.0,LGPL2.1}`、`DEPENDENCIES`、`INDEX.LIST`；`testOptions.unitTests` 开启 `includeAndroidResources` 与 `returnDefaultValues`。
- `gradle/wrapper/gradle-wrapper.properties`：`gradle-8.14.9-bin.zip` 与 `distributionSha256Sum=a74b0d619ee5e00f660528209c00d653b176ff2bdd98f449573c5817c74cb8ff`、`validateDistributionUrl=true`。不要手改 `gradle-wrapper.jar`；升级 Gradle 时同步更新发行版 URL 与官方 SHA-256，并更新 CI 中的版本断言。
- `AndroidManifest.xml` 声明 `INTERNET`、`USE_BIOMETRIC`、`ACCESS_NETWORK_STATE`、`CAMERA`（camera/autofocus 为非必需 feature）；`allowBackup=false`、`fullBackupContent=false`、`dataExtractionRules=@xml/data_extraction_rules`（云备份与设备迁移均排除全部域）、`usesCleartextTraffic=false`、`networkSecurityConfig` 禁明文；`MainActivity` 单 Activity、`adjustResize`。

### 构建、Lint 与测试命令

在仓库根目录执行（Windows 用 `gradlew.bat`）：

```bash
./gradlew lintDebug                # Android Lint（错误阻断构建）
./gradlew testDebugUnitTest        # JVM 单元测试（不需要设备/模拟器）
./gradlew assembleDebug            # 生成可安装 Debug APK
./gradlew assembleRelease          # Release APK：配置了签名环境变量时签名，否则为未签名包
./gradlew --version                # 确认 Wrapper 实际版本（CI 断言 8.14.9）
```

输出位置：

- `android/build/outputs/apk/debug/`（Debug；`applicationIdSuffix=.debug`）
- `android/build/outputs/apk/release/`（Release；未签名包文件名带 `-unsigned`，不能直接安装，不得对外发布）

`testDebugUnitTest` 只运行 `android/src/test` 下的 JVM 单测。`assembleRelease` 在本机未设置签名环境变量时生成未签名 APK，仅供本机检查；CI 只在签名齐全时构建 Release，未签名包不会被上传或发布。`lintDebug` 成功是提交与发布的必要条件；若新增依赖或 API 触发 Lint 错误，应修复代码或补充有依据的规则，而不是关闭 `abortOnError`。

### 单元测试覆盖（`android/src/test`）

| 测试 | 覆盖 |
|---|---|
| `TotpMathTest` | RFC 6238 SHA-1 向量、6 位截断、`otpauth://` 解析、带空格/小写 Base32、非法种子/参数、`LiveTotp.resolve` 时钟校准与窗口切换 |
| `ServerAddressTest` | `https://` 补全、末尾斜杠/空白/大小写、拒绝 `http://`、路径、用户信息、查询串、片段与非 http(s)；只允许公网 HTTPS 主机，拒绝回环/私有/链路本地/保留 IPv4/IPv6、单标签、本地保留域与常见重绑定域 |
| `PublicDnsPolicyTest` | IPv4/IPv6 公网与保留类别（含 mapped、ULA、link-local、CGNAT、NAT64、组播、未指定、回环）；注入假解析的 `PublicOnlyDns` 全部公网才接受、空或混入私网答案整体拒绝而不返回部分结果；仅公网 IP 字面量保留直连路径；delegate 异常包装为 `UnknownHostException`；`requireAllPublic` 拒绝空结果 |
| `BoundedTextReaderTest` | 原始字节 2 MiB 上限（恰好接受、超 1 字节拒绝）、按原始 UTF-8 字节计数、跨 8 KB 分块的多字节字符、超限立即停止、空流 |
| `KeystoreAuthPolicyTest` | API 30+ `_v2` 别名派生与旧别名清理判定、API 26–29 保持 base；两类认证用途的 base 别名固定且彼此/与旧别名不冲突；六种失败分类、是否删钥、是否可重试、提示文案；只有 `Success` 代表认证通过 |
| `BrandCopyTest` | 两行品牌严格为「账号保险箱」「AccountVault」、主标题不含英文、无全角括号、无障碍文本含两者 |
| `zk/ZkCryptoTest` | 严格 Base64URL；HKDF RFC 5869 向量；PBKDF2 已知向量与 NFKC；密钥包固定向量创建/解包、错误密钥/篡改/畸形结构；`keyCheck` 固定值计算/校验、错误或截断长度、篡改 `keyCheck` 判为错误密钥、规范 JSON 末尾字段顺序；记录/标签固定向量、随机 IV、AAD 绑定、篡改与格式错误；P-256 公钥编码与非法点；QR `zk_sealed_key` 固定向量、Web 参考解封、字段顺序、错误令牌/密钥/篡改、畸形信封；`wipe`/随机数/常量时间比较 |
| `zk/ZkVectorTest` | 读取 `docs/ZK_TEST_VECTORS.json` 做 Android 端跨端互操作逐字节校验：KDF（master/KEK/authDerived）、固定密钥包解包与 `keyCheck`、固定记录/标签密文解密与按固定 IV 重加密逐字节一致、固定备份信封往返、`ZkRecordPlain`/`ZkCodec` 往返 |
| `zk/ZkVaultEngineTest` | **34 个用例**：用动态代理伪造 `VaultApi` 的纯 JVM 引擎测试：`active` 时只调用 `/api/zk/*` 盲存储方法、绝不触碰旧业务接口；本地搜索/排序/分组/TOTP/reveal；`POST/PUT/DELETE` 乐观锁与本地加解密；仅 `401` 且非 `invalid_password` 触发 `onRevoked`，`AV-B01` 迟到 401 映射 `session_changed` 且不清新会话；标签 CAS 冲突以响应/回源合并重试、耗尽/不可解密不虚报，`R-L4` 满载新增拒绝且 0 次截断 PUT、满 20 重命名替换仍成功；`R-M1` 创建丢响应按同 UUID+密文回源（确认落盘不重发；回源暂未见保持待确认、不得断言不存在、不重试），多标签剥离不确定时回源确认成功、暂见旧状态/回源失败保留两副本报待确认，仅明确 422 拒绝才补偿。**最终新增 9 个用例**（8 个 `R_M1_audit_*` + `M5_backupRestoreOverTagCatalogCapacity…`）：透明重放 detach PUT 409（首次已提交）回源确认成功且不删除、409 未被观察为已提交时保留两副本待确认、旧状态回源后迟到 detach 落库不误删新副本且刷新可见旧记录已剥离、创建 POST 409 `record_exists` 同 id+密文回源确认不重发、同 id 密文不同报 `write_conflict` 且不 pending 不重试、批量新增回源不可用保持 pending 不计 imported 且迟到记录刷新可认领、多标签创建未确认保持 pending 不进入 detach 且迟到落库刷新可见、备份恢复未确认创建保持 pending 且刷新可认领；`M5_backupRestoreOverTagCatalogCapacity…` 验证备份恢复记录导入但目录缺标签时告警且非普通成功；`lock()` 清零密钥与缓存并清除 pending 标记；v1.4.1 新增 `putExisting` 对服务端返回 `version<=0` 的用例：抛 `502 invalid_server_version`，不按 `expectedVersion+1` 推算、不把未知版本写进缓存，正数仍严格采用返回值 |
| `zk/UnlockEpochGuardTest` | 仅最新解锁尝试为当前、token 单调递增；提交要求登录/前台/未锁等全部安全条件而非仅代际；后台失效使在途 token 过期但保留清理权；新尝试取代被取消的旧尝试，旧结果不得清零新密钥或覆盖 UI |
| `SessionRevocationPolicyTest` | 仅 `401` 且 `code != invalid_password` 判定为吊销；管理员密码二次验证失败永不当作保险箱吊销；网络失败（status 0）、超时、`426`、`403`、`429` 等状态不得误擦离线副本 |
| `SessionSecurityTest` | **9 个用例**：origin 规范化（含默认端口/大小写）；仅精确当前 origin 注入 Bearer；`SessionTag` 要求 origin/epoch 双匹配且拒绝旧回调；同代已轮换 token 才可复用；刷新请求发送前 origin/epoch 校验；仅刷新 HTTP 401 为 `Revoked`，403/429/5xx 等为 `Transient` 并保留离线副本；`AV-B01` 解析出的 `ApiException.sessionTag` 保留真实请求 tag 用于受守卫的吊销 |
| `TransientFailureRegistryTest` | **7 个用例，纯 JVM 真多线程**：每个请求 `note` 后只 `consume` 自己的临时失败；不能读取/清除其他请求的标记；`note`/`consume` 交错时两请求仍隔离；多个消费者各自只拿到自己的错误；换代清空且旧 tag 不能跨代写读；切 origin 拒绝旧 origin 写入且绝不返回新 origin 的错误；空 requestId 不能创建共享标记 |
| `TotpFetchPolicyTest` | legacy 批量策略：trim、去重、默认每批 40、上限 50；仅在登录、前台、代际与模式一致时接受结果；Active 还需解锁，Unknown/Migrating 一律拒绝 |
| `OneShotPayloadTest` | 旧的一次性导出辅助类（生产导出路径现已改用 `ExportWriteAuthorizer`；该类与单测仍保留）：`take` 只能消费一次；应用锁定时拒绝写盘且丢弃；5 分钟 TTL 过期丢弃；默认 TTL 不超过 5 分钟；`clear` 立即清除 |
| `ExportWriteAuthorizerTest` | 正常选择器流程只写一次并返回匹配请求；普通后台先于选择器启动、授权期间第二次 `onStop`、错误 kind/URI/取消/空 URI 均不返回载荷；未声明启动拒绝；短 TTL 过期与过期后不可 arm；新 `begin` 替换旧 pending、错误 token 不可 arm、重复 arm/取消后结果安全 |
| `SafImportAuthorizerTest` | **9 个用例**：声明启动的 picker 触发 `onStop` 自锁后可解锁并只取一次文本；文本导入绑定目标分组与预期 origin；未声明启动的普通后台丢弃授权；READY 后再遇 `onStop`/第二次 `onStop` 清 token 与明文；声明启动后系统未回调 `onStop` 的路径仅一次性可用；错 kind/取消/空 URI/错 token 不泄载荷；origin 不符或登出 `cancel` fail-closed 且消费槽；读取失败或取消/替换后的迟到读取结果不复活旧文本；各阶段到期均 fail-closed |
| `offline/OfflineSnapshotStoreTest` | 快照编解码往返与 `keyBundle` 原样保留；非法 UTF-8、宽松/尾随 JSON、缺字段、错误 format/version、非法记录字段与范围；忽略未知字段；写入后磁盘无明文特征；原子替换无残留临时文件；加密失败/非法密文保留旧目标；恰好最大大小接受、空/超限拒绝；删除目标与临时文件、仅清理前缀临时文件；篡改密文/错误密钥/错误 AAD 判为损坏且文件保留；空/超限密文文件判为损坏 |
| `offline/OfflineSnapshotCommitterTest` | 提交成功写入并清零明文缓冲；wipe 后旧 epoch 不能在创建包密钥前写回；wipe 与在途 commit 共用锁并等其结束再清除；加密期间失效/写后校验失败删除刚写文件且不更新元数据；existing-only、首次启用锁内建钥、prepare 失败/缺密钥不写盘、元数据失败不回滚已提交快照等 |
| `offline/OfflineCleanupResultTest` | 仅当快照/临时文件/硬件别名/包密钥别名/SecureStore/登录凭证全部确认成功才 `complete=true`；各失败项均如实出现在 `failureSummary()`；多项失败同时列出；纯离线包删除默认不虚构登录凭证失败 |
| `HardwareUnlockPolicyTest` | **6 个用例（v1.4.1 新增）**：`appLockUsesOfflineWrapOnlyForActiveLockedVaultWithStoredWrap`（仅 Active + 已存储封装 + 仍锁定走 `OFFLINE_WRAP`，其余走 `AUTH_CRYPTO`）、`appLockWaitsForPendingZkStatusButFallsBackAfterStatusError`、`wrapFailureActionUsesExistingOfflineWrapPolicyBoundaries`、`autoWrapOfferOnlyForManualOnlineUnlockWithBiometricLockAndNoWrap`、`autoWrapStartRequiresCurrentOfferForegroundAndUnlockedConditions`、`autoWrapCommitRejectsStaleBackgroundLockedOrReplacedState`；纯 JVM 策略测试，不验证真机 Keystore/BiometricPrompt。 |
| `OfflineWrapPolicyTest` | **6 个用例**：`shouldClearStoredWrap=!isRetryable`，永久失败 `KEY_MISSING`/`KEY_INVALIDATED`/`KEY_UNRECOVERABLE`/`AUTH_TAG_MISMATCH`/`WRAP_MALFORMED` 清旧封装与别名，`USER_NOT_AUTHENTICATED`/`CIPHER_MISMATCH`/`CRYPTO_ERROR` 保留原封装供重试且不标记新封装成功；缺失/失效硬件密钥不可重试，临时密码学错误可重试与提示；`WRAP_MALFORMED` 格式/长度损坏在访问 Keystore 前被拒绝且按策略清理；结果形状符合约定 |

**测试边界**：当前版本（v2.0.0，Android `versionCode` 10）没有设备/模拟器/instrumented 测试，也没有真机真实网络验证。JVM 单测无法覆盖真实 AndroidKeyStore 密钥生成/授权行为、`BiometricPrompt` 的 `CryptoObject` 设备凭据路径、权限弹窗、CameraX 取帧与系统升级后的旧别名迁移，也无法证明 `PublicOnlyDns` 在实际网络/代理下的解析、真实 OkHttp 并发交错与刷新时序、`ActivityResultContracts.CreateDocument`/`OpenDocument` 的真实 `ON_STOP`、返回与解锁重开时序、解锁或同步在途时的前后台切换、Compose 在后台/锁屏时清空管理员密码、剪贴板/截屏行为或特定 OEM ROM 行为。SAF 导入已按代码接线到根部 launcher/Sheet，由 `SafImportAuthorizerTest` 纯 JVM 验证授权状态机，不代表真机通过；`TransientFailureRegistryTest` 使用真多线程覆盖登记表，但环境无 MockWebServer 离线依赖，未验证真实 OkHttp 并发交错（`SessionSecurityTest` 仅覆盖 tag 解析/传递与策略，`ZkVaultEngineTest` 的假 API 覆盖引擎吊销、写入不确定、待确认/容量分支）。`createVaultCallFactory` 的 `retryOnConnectionFailure(false)` 盲写分流结论来自 JVM 测试与代码审查，不证明真机真实网络/代理/并发下已实测；`OfflineWrapPolicyTest` 只验证策略/格式；`HardwareUnlockPolicyTest`（6 个）只验证应用锁选路、失败处置与自动封装起点/提交守卫，不验证真机 Keystore、BiometricPrompt(CryptoObject) 或 OEM onStop 时序。v1.4.1 新增的实际 `BiometricPrompt` 单锁流程、系统确认页触发 `onStop` 后成功回调迟到、后台只等待回前台且保险箱保持锁定等行为仅由纯 JVM 策略、编译/Lint 与代码核对支持，**未真机/instrumented 验证**。这些需要在 API 26–29 与 API 30+ 真机（含系统升级、锁屏/后台、生物识别变更/失效、系统文件选择器往返）上做手工或 instrumentation 验证；v1.4.1 的文档与验证不声称这些项目已在真机通过，在真机验证前不要把编译、Lint、纯逻辑单测或模拟测试通过等同于这些能力已被验证。

### v1.4.1 Android 最终验证记录（唯一 clean signed 的最终 Gradle 构建）

以下为 v1.4.1（`versionCode 9` / `versionName 1.4.1`）最终唯一一次 clean、带 `--no-build-cache` 的完整 signed 构建实测；Debug 与已签名 Release 同批产出，旧版本号功能构建与旧 APK 的大小/SHA-256 已作废。为避开 Windows 非 ASCII 工作区路径对 Gradle/签名工具的影响，通过指向同一工作树的 ASCII junction `C:\avtest\No15` 在仓库根目录执行：

```bash
./gradlew :android:clean :android:testDebugUnitTest :android:lintDebug :android:assembleDebug :android:assembleRelease --console=plain --offline --no-build-cache
```

- **环境与结果**：Gradle Wrapper 8.14.9、JDK 21；**BUILD SUCCESSFUL in 5m3s（wall 304.1s），exit 0**（`clean`、`testDebugUnitTest`、`lintDebug`、`assembleDebug`、`assembleRelease` 均在同一最终运行中完成）；109 tasks：106 executed / 3 up-to-date，无 `FROM-CACHE`。最终日志位于 `%TEMP%\av-v141-final-android.log`。
- **JVM 单测**：**23 suites / 218 tests / 0 failures / 0 errors / 0 skipped**。相关覆盖含 `HardwareUnlockPolicyTest` **6**（v1.4.1 新增：应用锁一次解封选路、失败处置、自动封装 offer/start/commit 守卫）、`ZkVaultEngineTest` **35**（v1.4.1 新增 `putExisting` 的 `invalid_server_version` 用例）、`OfflineWrapPolicyTest` 6，以及 `TransientFailureRegistryTest` 7、`SessionSecurityTest` 9、`SafImportAuthorizerTest` 9 等既有套件。
- **Lint**：**0 errors / 0 fatal，28 warnings + 9 hints**。
- **Debug APK**：`android-debug.apk`，**22,780,113 bytes**，SHA-256 `32089aa5a6572ebff7c356f9057fd6fe82849219c7eeac5267b54bfacf39cb43`（2026-12-28 01:21:35）。
- **已签名 Release APK**（本地验收构建，不随仓库/基线分发，也不等同于 GitHub Release 资产；v1.4.1 本地验收完成，正式发布状态以仓库 Actions/Releases 为准）：`android-release.apk`，**3,132,270 bytes**，SHA-256 `8624a36b375f146b3e1c35d6247d5225a5863e33d3a3322e75bbc07e7c3e65cf`（2026-12-28 01:24:30）；`com.muse.vault` versionCode **9** / versionName **1.4.1**；`apksigner verify` 通过（v2、1 signer）；签名证书 SHA-256 `efc8d2146eb1b1ad02be55046a1df58e1d65b75f88d00d9d465bbbb55ca6c45b`，与本地 Release keystore 一致。清单 `allowBackup=false`、`fullBackupContent=false`、`usesCleartextTraffic=false` 保持。
- **v1.4.1 改动覆盖与边界**：`HardwareUnlockPolicyTest` 6 例覆盖 ① 仅 Active + 已存储 `OfflineKeyWrap` + 仍锁定时 `appLockPlan=OFFLINE_WRAP`，Legacy/Unknown/Migrating/无封装/已解锁为 `AUTH_CRYPTO`，`/api/zk/status` 在途先等待、查询失败回退；② `beginUnwrap`/`finishUnwrap` 的永久失败清封装（复用 `OfflineWrapPolicy.shouldClearStoredWrap`，含 `KEY_UNRECOVERABLE`）与临时失败保留供重试；③ 自动封装 offer 仅限 Active、在线手动用户密钥解锁、已开启生物识别锁、尚无有效封装且已登录；start/commit 还要求当前代际/待办或 in-flight 令牌、前台、未锁库、已登录、Active 已解锁非离线、已开启生物识别锁、尚无有效封装、origin 匹配，后台/锁定/换代/已有封装均拒绝。**未做设备/模拟器/instrumented 测试，也没有真机真实网络验证**：实际 `BiometricPrompt`/`CryptoObject`、AndroidKeyStore 密钥失效/别名行为、OEM 系统确认页导致 `onStop` 后成功回调迟到、应用锁遮挡/后台回调、离线包真实文件/SAF 时序等只经过 JVM 策略/格式单测、最终编译/Lint 与代码核对；`HardwareUnlockPolicyTest` 与 `ZkVaultEngineTest` 不证明真机行为。v1.4.1 新增的 `ZkVaultEngine.putExisting` 无效版本防护只由 JVM 假 API 用例覆盖；实际 `finishUnwrap` raw 清零/`viaAppLock` 被动解锁 UI 仅代码核对，未真机验证。v1.4.0 已发布的 M-4/R-M1/M-5 边界（Web 三态与 detach 待确认、Android one-shot/待确认、目录容量告警等）保持，详见上文与 [SECURITY.md](SECURITY.md)。B1 良性刷新竞争、OkHttp one-shot、SAF 授权等既有边界不变；v1.4.1 不重新做全量独立审计。

### Release 签名

`android/build.gradle.kts` 在四个环境变量都存在且 `ANDROID_KEYSTORE_PATH` 指向的 keystore 文件存在时创建 `signingConfigs.release` 并用于 Release 构建：

| 环境变量 | 内容 |
|---|---|
| `ANDROID_KEYSTORE_PATH` | keystore 文件路径 |
| `KEYSTORE_PASSWORD` | keystore 密码 |
| `KEY_ALIAS` | 密钥别名 |
| `KEY_PASSWORD` | 密钥密码 |

本地生成 keystore 示例（**不要提交到仓库**，不要把真实密码写进任何文件）：

```bash
keytool -genkeypair -v -keystore release.keystore -alias muse \
  -keyalg RSA -keysize 2048 -validity 10000
```

转成无换行 Base64（供 GitHub Secret 使用）：

```bash
# Linux / macOS
base64 -w0 release.keystore > release.keystore.b64
```

```powershell
# Windows PowerShell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("release.keystore")) |
  Set-Content -NoNewline -Encoding ascii release.keystore.b64
```

GitHub Actions 使用四个 Repository Secret：`ANDROID_KEYSTORE_BASE64`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD`。四个 Secret 全部非空时 `HAS_SIGNING` 为 `'true'`；工作流才解码临时 keystore 并执行 `assembleRelease` 与 `apksigner verify --verbose`。临时 keystore 由构建 Job 末尾的 `if: always()` 步骤在所有上传动作之后删除，成功、失败或取消都会执行。

四个 Secret 非空且内容能正确解码、签名密码匹配时才会产出签名 APK；任一步失败都会使工作流失败，不会静默产出或上传未签名包。`main` 推送与手动触发缺少 Secret 时只构建 Debug APK；`v*` Tag 运行缺少任意 Secret 时在构建前的签名门禁直接失败，不产出 APK 也不创建 GitHub Release。签名密钥一旦用于正式发布就必须持续备份并复用：更换签名密钥后旧正式版无法覆盖升级，只能先备份再卸载重装。

## GitHub Actions 工作流

文件：`.github/workflows/build-android.yml`（名称 `Build Android APK`）。当前工作流只覆盖 Android 的 Lint/单测/构建/签名/发布；Web/Worker 的校验由上面的 `.dev` 脚本在本地执行，未纳入此工作流。

### 触发、权限与供应链固定

- 触发：推送到 `main`、推送 `v*` Tag、手动 `workflow_dispatch`。
- 权限：顶层 `permissions: contents: read`；`build` Job 显式 `contents: read`；只有 `release` Job 声明 `contents: write`，且该 Job 不检出源码、不接触签名 Secret。
- 并发组 `android-${{ github.ref }}`，同 ref 的新运行取消进行中的运行。
- 两个 Job 都运行在 **`ubuntu-24.04`**；`build` 使用 `actions/setup-java` 安装 **Temurin JDK 17**，`gradle/actions/setup-gradle` 启用依赖/构建缓存。
- 所有 `uses` 固定到上游发布 Tag 对应的完整 40 位 Commit SHA（注释记录原始发布版本）。升级 Action 时必须同时替换 SHA 与注释：

| Action | 发布版本 | Commit SHA |
|---|---|---|
| `actions/checkout` | `v4.4.0` | `11d5960a326750d5838078e36cf38b85af677262` |
| `actions/setup-java` | `v5.7.0` | `b6effb05e454b25005698d916606bdc6ffcbf961` |
| `gradle/actions/setup-gradle` | `v4.4.4` | `748248ddd2a24f49513d8f472f81c3a07d4d50e1` |
| `actions/upload-artifact` | `v4.6.2` | `ea165f8d65b6e75b540449e92b4886f43607fa02` |
| `actions/download-artifact` | `v4.3.0` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` |
| `softprops/action-gh-release` | `v2.6.2` | `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65` |

`HAS_SIGNING` 是 `build` Job 的环境变量，由四个签名 Secret 是否全部非空计算得到的布尔字符串（`'true'` / `'false'`）；工作流不输出 Secret 内容。

### `build` Job

1. **Tag 签名门禁**（仅 `v*` Tag）：`HAS_SIGNING != 'true'` 时输出 `::error::` 并以非零码退出；发生在检出与构建之前。
2. **检出与工具链**：`actions/checkout` 设置 `persist-credentials: false`；`actions/setup-java@v5.7.0` 安装 Temurin 17；`gradle/actions/setup-gradle@v4.4.4`；`chmod +x ./gradlew`。
3. **Gradle Wrapper 版本断言**：`./gradlew --version --no-daemon --console=plain`，解析 `Gradle <版本>` 并断言等于 `8.14.9`，不符即失败。
4. `./gradlew lintDebug --no-daemon --console=plain`
5. `./gradlew testDebugUnitTest --no-daemon --console=plain`
6. 非 Tag 运行执行 `./gradlew assembleDebug --no-daemon --console=plain`。
7. `HAS_SIGNING == 'true'` 时依次执行：
   - 将 `ANDROID_KEYSTORE_BASE64` 解码到 `$RUNNER_TEMP/release.keystore`：先 `rm -f` 旧文件、`umask 077`、`base64 --decode`、断言文件非空；不打印内容。
   - 以 `ANDROID_KEYSTORE_PATH`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD` 环境变量运行 `./gradlew assembleRelease --no-daemon --console=plain`。
   - 用 SDK 中最新 Build Tools 的 `apksigner verify --verbose` 校验 Release APK 的签名。
8. 收集到 `dist/`（`<ref>` 为 `GITHUB_REF_NAME` 把 `/` 替换为 `-`）：非 Tag 为 `dist/debug/AccountVault-<ref>-debug.apk`；签名成功为 `dist/release/AccountVault-<ref>-release.apk`。
9. 上传 Artifact（均 `if-no-files-found: error`、`retention-days: 30`）：`AccountVault-debug-APK`（仅非 Tag，只有 Debug APK）；`AccountVault-release-APK`（仅 `HAS_SIGNING == 'true'`，只有已签名 Release APK）。不满足条件的步骤跳过，不会生成或上传未签名 Release。
10. **清理**：最后一步 `Remove temporary release keystore` 使用 `if: always()` 执行 `rm -f "$RUNNER_TEMP/release.keystore"`，位于全部上传动作之后；成功、失败或取消都会运行。

### `release` Job

- `needs: build`，`if: startsWith(github.ref, 'refs/tags/v')`，`permissions: contents: write`；不检出源码，除 `GITHUB_TOKEN` 外不读取任何 Secret。
- `actions/download-artifact` 只按名称 `AccountVault-release-APK` 下载到 `dist/`。
- Shell 校验 `dist/*.apk` 恰好只有一个文件且匹配 `AccountVault-*-release.apk`。
- `softprops/action-gh-release` 使用 `GITHUB_TOKEN` 创建 GitHub Release、自动生成发布说明，只上传 `dist/AccountVault-*-release.apk` 并设置 `fail_on_unmatched_files: true`。创建 Release 仅代表 Tag 构建成功，不表示某个版本一定已发布；以仓库 Releases 页面为准。

### 触发行为

| 触发 | 签名 Secret | 产物与发布 |
|---|---|---|
| `main` / 手动 | 不全 | 门禁不要求签名；Lint、单测、Debug APK；仅上传 `AccountVault-debug-APK` |
| `main` / 手动 | 全部 | 额外构建并上传签名 `AccountVault-release-APK`；不创建 GitHub Release |
| `v*` Tag | 不全 | Tag 签名门禁失败；无 APK、无 GitHub Release |
| `v*` Tag | 全部 | 只构建签名 Release APK；只上传 `AccountVault-release-APK`；GitHub Release 只附带 `AccountVault-<ref>-release.apk` |

## 修改指引

- **新增/修改后端 API**：在 `backend/worker.js` 对应模块新增处理函数，在 `handleWorkerRequest` 路由分发中添加匹配分支。受保护路由放在 `if (isApi)` 认证之后；Cookie 模式的状态修改请求已统一执行 `validateCsrf`。新增旧业务接口时需考虑是否纳入 v3 门禁（`isLegacyVaultApi` 列表）——v3 业务数据只能经 `/api/zk/*` 盲存储或客户端本地处理。保持单文件结构，不要新增运行时依赖或把密钥写入日志。
- **修改 v3 协议或密码学**：先更新 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 与测试向量生成器，再同步 Web（`.dev/src/zk.js`、`app.js`）与 Android（`core/zk/*`）两端；重新运行 `generate-zk-vectors.mjs`、`verify-zk.mjs`、`zk-core.test.mjs`、Android `ZkCryptoTest`；评估版本门禁、迁移路径与旧客户端兼容。不要单端修改 KDF 参数、AAD 或信封。
- **修改 v3 服务端路由/迁移**：同步检查 `src/zk-v3.js`、`handleWorkerRequest` 中的 `/api/zk/*` 入口与旧业务 426 门禁、`docs/API.md`；运行 `verify-zk.mjs`，并补充涉及并发/CAS/边界条件的新断言。迁移状态机必须保持原子认领、不可覆盖既有密钥包、finalize 全量核对。
- **新增 Android 接口**：在 `core/ApiService.kt` 声明 Retrofit 方法，在 `core/Models.kt` 增加 DTO，在 `core/VaultRepository.kt` 封装（v3 业务放入 `ZkVaultEngine` 并通过 `zkCall` 处理吊销），再在 `ui/VaultViewModel.kt` 调用；所有 Retrofit 错误经 `apiCall`/`ApiException` 转换。v3 下严禁调用旧业务接口。
- **新增状态/离线行为**：离线只读门禁在 `VaultViewModel`；新增写操作必须在该层检查 `offlineMode` 并在断开时拒绝。快照结构变更需同时更新 `OfflineSnapshot*` 的格式/版本校验与测试；不要在磁盘上写任何明文。
- **新增页面/弹层**：在 `ui/screens/` 添加 Composable，通过 `VaultViewModel` 读写状态；不要直接访问网络或持久化；按现有模式传递 `SecureFlagPolicy`（截屏保护开启时对话框/弹层 `SecureOn`）与清理敏感状态。
- **修改网页界面**：只改 `.dev/src/` 并执行 `node .dev/build.mjs --write`，再 `--check`；不要直接改 `worker.js` 的 `renderAppPage`。新增 `zk.js` 逻辑时保持其纯函数、可在 Node `require` 下运行，不引入仅浏览器可用的 API。
- **修改限流/会话语义**：保留命名空间隔离、先检查 IP 范围是否已锁、仅在未锁时预占 principal 兜底桶（已锁 IP 直接 `rate_limited`、不再消耗 principal 额度）、验密成功后清对应桶、失败指数退避、状态不可写 fail-closed；同步更新 `docs/API.md` 的限流表与 `docs/SECURITY.md`。
- **修改工作流**：保持顶层与 `build` Job 只读，仅 `release` Job 可 `contents: write`；新增 Action 必须固定完整 Commit SHA；不要在日志输出 Secret 或 keystore 内容；Tag 签名门禁必须在构建前失败。
- **修改注释或文档**：以当前代码行为为准；不提交密钥、签名文件、真实数据库 ID、keystore 或本地测试数据库。文档中不得写入真实 `ADMIN_PASSWORD`、`ENCRYPTION_KEY`、用户密钥、备份口令或任何 keystore 密码。

## 版本与数据迁移备忘

- **v1 → v2**：legacy 内由 `POST /api/maintenance/upgrade-v1` 把 v1 密文或使用 `ENCRYPTION_KEY_OLD` 解开的记录重写为当前密钥的 v2；需管理员密码二次验密；`dryRun` 可用于核对；存在无法解密记录时整体中止（422）。
- **v2 → v3**：只能由 Web 端迁移状态机完成（`start → source → chunk → finalize`），Android 不发起迁移。启用后旧 v2 业务接口返回 426，旧 Android 必须升级 1.4.0；v3 数据无回退到 v2 的接口。升级 Android 到 1.4.0 时保留原 v2 功能作为 `legacy` 路径，只有确认服务器 `active` 后才走 v3。
- **Android `versionCode`**：每次发布递增；历史 v1.4.0 为 8、v1.4.1 为 9，当前 2.0.0 为 10（`versionName` 2.0.0）。修改版本号时同步 README、本文与 CI 的 Tag 示例，但不要依据文档假定已有发布产物。
- **`ENCRYPTION_KEY` 轮换**：仅 legacy 的 v2 数据需要按 `ENCRYPTION_KEY_OLD` 流程重写；v3 账号密文不受影响。轮换会使会话、令牌、限流、扫码等状态失效，属预期的 fail-closed 行为；不要在迁移中途轮换。详见 [SECURITY.md](SECURITY.md)。
