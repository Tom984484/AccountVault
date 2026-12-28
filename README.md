# 账号保险箱（AccountVault）v1.4.1（项目还在迭代更新完善中，功能稳定性和安全性上暂时不建议使用）

私人账号与 2FA 管理工具：后端是一个 **单文件 Cloudflare Worker（`backend/worker.js`）+ D1**，同一份 Worker 同时提供内嵌网页端（Web）与移动端 API；客户端是 Kotlin + Jetpack Compose 编写的原生 Android 应用。部署只需要一个 Worker、一个 D1 数据库和两个 Secret，不引入 Durable Objects、WASM、KV、R2 或其他付费组件，也不要求使用命令行。

v1.4.1（Android `versionName` 1.4.1、`versionCode` 9）是已发布 v1.4.0 之后的发布后定向收尾补丁；核心仍是 **v3 端到端零知识加密**：用户密钥只在浏览器或手机本机参与密钥派生，永不上传；后端只保存密文、KDF 参数和必要的版本/时间元数据，无法解密账号、标签或备份。既有的 v2 部署可以继续使用，并可在网页端一次性迁移到 v3；迁移支持断点续传。

> **v1.4.1 状态**：v1.4.0 已作为历史版本发布（原 commit/tag/Release 保持不动）；v1.4.1 是 v1.4.0 之后的**定向收尾**，源码版本号已为 1.4.1（Android `versionCode` 9），只做了 1 次定向增量复核与受影响范围的最终验证，**没有开启新一轮全量独立审计**。v1.4.1 本地验收已完成；正式发布状态、是否已有 v1.4.1 的 GitHub Release 及官方签名 APK，以仓库 Actions/Releases 与维护者的最终验收说明为准；源码版本号、本地验收构建或 Tag 示例本身都不等于已有发布包或已通过独立审计。协议兼容最低客户端仍为 `min_version: "1.4.0"`，旧 App（< 1.4.0）不兼容 v3。

> **管理员密码 ≠ 用户密钥。** `ADMIN_PASSWORD` 只用于登录和访问控制；v3 的账号密文由随机 `VaultKey` 保护，只有持有用户密钥的客户端才能解封。用户密钥不落盘、不上传、没有任何找回通道。启用 v3 前请先备份，并另行妥善保管用户密钥。

## 功能特性

- **两种客户端**：内嵌于 Worker 的响应式 Web 应用（桌面与移动浏览器），以及原生 Android 应用（`minSdk 26`，Material 3，无 Google Play 服务依赖的 App 内扫码）。
- **v3 端到端加密（E2EE）**：账号字段、自定义标签、文本导入导出结果与 v3 加密 JSON 备份均在客户端加解密；服务端只做盲存储与版本仲裁。
- **两层密钥（KEK / DEK）**：用户密钥经 Unicode NFKC → PBKDF2-HMAC-SHA256（600,000 次，32 字节随机 salt）得到 `master`，再经 HKDF-SHA256 分别派生 `KEK`（包装密钥）与仅供客户端校验的 `authDerived`；32 字节随机 `VaultKey`（DEK）由 `KEK` 以 AES-256-GCM 封装。密钥包还保存 `keyCheck = Base64URL(SHA-256("accountvault-v3:vault-key-check|" ‖ VaultKey))`；无论从用户密钥、生物识别还是扫码解封得到 `VaultKey`，客户端都必须在使用前重算并常量时间比对 `keyCheck`，不匹配立即丢弃并拒绝进入（空库时同样不能接受任意 32 字节）。账号与标签使用 `VaultKey` 以 AES-256-GCM 加密，每次写入使用新的 12 字节随机 IV，AAD 绑定记录 ID 或用途。完整字节级定义见 [docs/ZK_PROTOCOL.md](docs/ZK_PROTOCOL.md)。
- **v2 → v3 Web 零知识迁移**：仅网页端可发起；在浏览器内逐条重加密，冻结原始 ID 清单并在启用前全量解密核对，支持断点续传；成功后迁移入口永久消失。迁移进行中或启用后，旧的 v2 业务接口统一返回 `426`，Android 需 1.4.0。详见[零知识迁移](#v2--v3-零知识迁移)。
- **扫码零知识登录**：v3 模式下，手机扫码确认后用临时 ECDH P-256 密钥把 `VaultKey` 封装给当前浏览器（`zk_sealed_key`），服务端只中转，拿不到 `VaultKey`；网页 `poll` 消费后才下发一次网页会话。旧版 App 无法批准 v3 二维码。
- **客户端业务功能**：账号增删改查、搜索、排序、标签创建/重命名/删除、按标签分组、实时 TOTP、`----` 分隔的文本导入导出、带独立备份口令的加密 JSON 备份与恢复；v3 下这些操作全部在已解锁的客户端本地完成。
- **Android 离线只读**：侧边栏「下载与离线模式」把完整 v3 快照（含 `tagsVersion`）用 Android Keystore 非导出密钥加密后原子落盘；离线时可用用户密钥或生物识别/设备凭据解封 `VaultKey` 后查看、搜索、过滤、复制密码与本机计算 TOTP，禁止写入。快照提交与擦除串行化（单调离线代际、自动刷新仅覆盖已存在快照）；仅明确吊销（业务 `401` 非 `invalid_password`，或刷新端点明确 `401`）才擦除离线包与硬件封装密钥，`403`/`409`/`429`/`5xx`/断网不清除；清除结果逐项校验，未完成会提示而不虚报成功。硬件封装仅永久失败（密钥缺失/失效/不可恢复、GCM 校验失败、封装格式损坏）才清旧封装与别名；认证未完成、Cipher 不匹配等可重试失败保留原封装，不标记新封装成功。
- **Android 一次生物识别解锁与自动封装（v1.4.1）**：`active` 且本机已有 `OfflineKeyWrap` 硬件封装、保险箱仍锁定时，应用启动锁直接复用 `OfflineKeyWrap.beginUnwrap` 的 `CryptoObject` 解封 `VaultKey`，一次认证同时解除应用锁并解锁 v3 保险箱；其他情况（legacy/未知或迁移中/无有效封装/已解锁）仍走既有 `AuthCrypto` 应用锁。首次用**用户密钥在线手动解锁**成功且已开启生物识别锁、尚无有效封装时，只提示一次自动封装引导（同一 `BiometricPrompt(CryptoObject)` 语义）；取消/失败不阻塞、不循环、不清 `VaultKey`，下次手动解锁可再次提示。首次离线手动解锁不会自动封装；永久性封装失败清理旧封装后回退用户密钥输入，临时失败保留原封装供重试。实际 `BiometricPrompt`/AndroidKeyStore/OEM `onStop` 时序仅经 JVM 策略测试、编译/Lint 与代码核对，**未真机/instrumented 验证**。
- **会话与设备管理**：Web 使用 `HttpOnly` Cookie（8 小时绝对有效期、30 分钟空闲超时），Android 使用 15 分钟 Access Token + 60 天滑动 Refresh Token（每次刷新轮换；仅回读确认 generation/hash 已前进的真正重放才吊销设备，Bearer 活跃时间更新引起的良性 CAS 竞争会以最新 payload 重试，5 次仍失败返回 `409 refresh_conflict` 且不吊销、不签发新令牌）；两端统一列出并逐个清退浏览器与手机会话，支持扫码绑定手机与扫码登录网页。Android 刷新临时失败按每次请求的 `SessionTag(origin, epoch, requestId)` 独立记账，只由同一请求消费；相邻迟到 `401` 的吊销按 `ApiException.sessionTag` 判定，仅当前会话才清除凭证，已换代则映射 `409 session_changed`。
- **Android 安全设置**：应用启动锁（v1.4.1 起在 Active 且已有离线硬件封装时，一次生物识别/设备凭据同时解除应用锁与保险箱锁定；其余情况沿用 Keystore `CryptoObject` 挑战，不可用时回退应用内验证管理员密码）、禁止截屏与最近任务预览、剪贴板定时清除与敏感内容标记。
- **品牌两行排版**：登录、解锁、侧栏等界面统一使用左对齐两行品牌——主标题「账号保险箱」、副标题「AccountVault」；Android 使用 `BrandTitle` 组件并限制两行均单行省略，不折出第三行；无障碍语义为「账号保险箱 AccountVault」。桌面启动器与应用标签仍为「账号保险箱（AccountVault）」。

## v3 零知识模式

### 服务端看得到什么

| 数据 | 存储形态 |
|---|---|
| 账号记录（`muse_accounts.payload`） | `v3.<base64url(iv)>.<base64url(ciphertext‖tag)>`，由 `VaultKey` 加密；服务端不解密、不校验明文语义 |
| 自定义标签（`vault_meta.zk_tags`） | 同格式的 `v3.` 密文 |
| 密钥包（`vault_meta.zk_key_bundle`） | KDF 参数、被 `KEK` 包装的 `VaultKey`、`authDerived` 口令校验值 `verifier`、`VaultKey` 承诺值 `keyCheck`；不含用户密钥或 `VaultKey` 明文 |
| 迁移清单（`vault_meta.zk_migration_manifest`） | `{count, digest}`，finalize 后删除 |
| 变更日志（`zk_changes`）与记录版本 | 仅记录 ID、序号、类型（`upsert`/`delete`）、时间；不含业务字段 |
| 标签目录版本（`vault_meta.zk_tags.updated_at`） | 整数 `tagsVersion`，仅用于标签目录的 CAS：finalize 首次成功为 1，每次成功 `PUT /api/zk/tags` 加 1；不含标签明文 |
| 记录时间戳、版本、密文长度 | 用于盲同步与乐观锁的元数据 |

服务端也看不到：用户密钥、`KEK`、`VaultKey` 明文、账号名/邮箱/密码、TOTP 种子、标签名称、v3 备份明文。服务端**不派生** `KEK`、**不解包** `VaultKey`、**不解密**任何 `v3.` 密文。

> `authDerived`（密钥包中的 `verifier`）只用于客户端在本地快速判断用户密钥是否正确。它不是加密密钥，也不足以恢复 `KEK` 或 `VaultKey`；但拿到密钥包的人可以离线校验猜测的用户密钥，因此请为**用户密钥**选择高强度、独立且不复用的口令。`ADMIN_PASSWORD` 的强度要求不能替代用户密钥的强度。`keyCheck` 只用于确认解出的 `VaultKey` 正确（它本身是随机 `VaultKey` 的承诺值，不能用来代替 `verifier` 判断用户口令）。

### 解锁与锁定

1. 在 Web 或 Android 上用管理员密码登录，只建立服务器会话。
2. 客户端读取 `/api/zk/status`。状态为 `active` 时，必须输入**用户密钥**：客户端用服务器返回的 `key_bundle` 做 NFKC → PBKDF2 → HKDF，校验 `verifier`，解开被包装的 `VaultKey`，再重算并常量时间比对 `keyCheck`；两者都通过后才全量拉取并解密 `v3.` 记录。在解锁成功之前不加载任何账号数据。
3. 解锁后的 `VaultKey` 与明文只存在于当前页面或应用进程内存。Web 端在切到后台、锁屏、离开或刷新页面时立即丢弃；v3 不把账号元数据写入 `sessionStorage`/`localStorage`。Android 在锁屏、切后台或退出时清零 `VaultKey` 与明文缓存，再次查看需重新输入用户密钥（启用离线包后也可用生物识别/设备凭据解封）。Android 的解锁受代际/前台守卫（`UnlockEpochGuard`）：PBKDF2、下载、硬件解封或离线快照解密在途时切后台/锁屏/退出会递增代际并取消任务，迟到结果一律丢弃并清零，不会重新置为已解锁。
4. v3 下管理员密码只证明“可以访问这个服务器”，不能再解锁或恢复账号内容。忘记用户密钥后，服务器管理员密码、`ENCRYPTION_KEY`、旧版备份、数据库管理员或任何找回流程都无法恢复 v3 数据。

### v2 → v3 零知识迁移

迁移只允许已登录的 **Web Cookie 会话**执行，Android 与 Bearer 令牌无权触发。开始前请先：

1. **备份**：在旧版（v2）模式下导出一次加密 JSON 备份并确认可恢复，或对 D1 做 Cloudflare 侧备份。v3 启用后旧的服务端备份/恢复、文本导入导出、服务端 TOTP 接口统一停用；请使用 v3 客户端加密备份。
2. 记录好要设置的用户密钥，并确认所有还需要访问数据的 Android 设备可升级到 **AccountVault 1.4.0 或更高版本（当前 1.4.1）**。迁移开始后旧客户端无法继续读写业务数据（`426 migration_in_progress` / `426 client_upgrade_required`）。
3. 选择一个不会中断的时间段。迁移会把全部旧记录在浏览器内逐条加密后上传，再全量解密核对条数与 ID 摘要；大量记录会分批进行。

迁移步骤：

1. 以管理员密码登录 Worker 网页端。在「设置 → 零知识加密」或页面底部入口点击「零知识加密」/「启用零知识加密…」打开迁移窗口；如检测到未完成的迁移，会出现「继续迁移」提示。
2. 再次输入**管理员密码**（仅用于二次身份验证，不用于加密）。
3. 设置**用户密钥**并再次输入确认，勾选“已了解用户密钥永不上传、丢失无法找回、已妥善备份”的确认项。
4. 提交后浏览器生成随机 `VaultKey` 与密钥包，逐批（每批最多 20 条）把 v2 明文在本地加密为 `v3.` 密文并提交；遇到并发版本冲突会重新拉取源数据后继续。最终客户端自行解密全部记录、核对条数/ID/字段一致，才调用 finalize。

迁移中的行为与警告：

- 中途刷新、断网或关闭页面**不会丢失已完成的进度**：服务器保持 `migrating` 并保存已有密钥包；重新打开迁移入口后用**同一用户密钥**解包 `VaultKey` 并校验 `keyCheck` 即可续传，已转换的 v3 行不会再次当作 v2 处理。若输入了错误的用户密钥，将无法解包并停止，不会生成新密钥去覆盖服务器上已有的密钥包。
- 迁移期间 `zk_state=migrating`、`zk_enabled=false`：旧 v2 业务接口返回 `426 migration_in_progress`，`/api/accounts*`、`/api/tags`、`/api/totp`、`/api/backup/*`、`/api/maintenance/upgrade-v1` 都被拦截；网页端只展示迁移界面。
- 若旧记录无法用当前 `ENCRYPTION_KEY`（或只读回退 `ENCRYPTION_KEY_OLD`）解密，迁移会以 `422 migration_record_unreadable` 停止并保留原密文；若旧的自定义标签元数据 `vault_meta.custom_tags` 无法解密，则以 `422 tag_metadata_unreadable` 停止。两种情况都不会跳过或覆盖坏数据，请先排查密钥/备份。
- 旧写请求不仅在路由层被 `426` 拦截：D1 触发器会在 `zk_state` 非 `legacy` 时拒绝任何写入 `muse_accounts` 的非 `v3.` 新密文与对 `custom_tags` 的旧格式写入，旧删除也只命中仍为 v2 的行。因此迁移开始前已进入处理器、在读取请求体时才“醒来”的慢写请求同样无法在 v3 启用后写入或删除已转换的记录。
- 若多个迁移窗口几乎同时开始，服务器只允许一个请求认领初始化并冻结数据；另一个可能收到可重试的 `409 migration_start_in_progress`（若发布已完成则直接得到 `200 resumed`）。稍后重试会得到已建立的密钥包并续传，不会生成第二套 `VaultKey`，也不会覆盖先到者的密钥包。
- finalize 要求全部记录均为合法 `v3.` 密文，且条数、ID 清单与开始时冻结的 manifest 完全一致，否则保持未启用。首次 finalize 还必须提交由 `VaultKey` 加密的合法 `tags_ciphertext`（空标签列表也要提交对应的 `{"tags":[]}` 密文）；成功后在一个带 owner token 认领的 D1 batch 中原子写入 `zk_tags`（`updated_at` 初始化为 1，即初始 `tagsVersion`）、删除旧版 `vault_meta.custom_tags`、写入 `zk_enabled=true`、把 `zk_state` 切为 `active` 并删除冻结清单。首次成功响应含 `keyBundle`、`tagsCiphertext` 与 `tagsVersion`；已 `active` 的幂等重放只返回 `already:true`，不含这三个字段，需要时用 `GET /api/zk/records` 重取。迟到的/并发 finalize 不会覆盖启用后写入的新标签。旧 `custom_tags` 是服务端可解的自定义标签元数据，启用后不再保留。
- **迁移成功后入口永久消失**，`POST /api/zk/migration/start` 永远返回 `409 zk_already_enabled`；v3 没有“迁回 v2”的界面或接口。启用前请确认用户密钥已妥善保存在可信的离线位置。
- 迁移完成后 Web 立即进入 v3 解锁状态；Android 1.4.0 及以上（当前 1.4.1）会提示服务器已启用 v3，输入同一用户密钥即可解锁。旧 Android（<1.4.0）访问旧业务接口会收到 `426 client_upgrade_required`（`min_version: "1.4.0"`）。
- 迁移前后都不要修改 `ENCRYPTION_KEY`；它仍是旧 v2 数据的解密密钥，也参与会话、限流、扫码记录等的索引/加密。详见[安全说明](#安全说明)。

### v3 加密 JSON 备份

v3 模式不再调用旧的服务端备份接口。导出时由用户单独输入「备份口令」（可与用户密钥相同，也可不同；不要使用服务器管理员密码作为默认值），客户端以 NFKC → PBKDF2-HMAC-SHA256（600,000 次，32 字节 salt）→ HKDF-SHA256（info=`accountvault-v3:backup-key`）派生备份密钥，再用 AES-256-GCM（随机 12 字节 IV，AAD=`accountvault-v3:backup|1`）加密完整记录与标签列表，输出自包含 JSON 信封（`format: "accountvault-v3-backup"`、`version: 1`）。Web 与 Android 1.4.0 可互相恢复；恢复时先完整解密并校验，再按 `skip` / `merge-new` / `overwrite` 冲突策略在客户端重新加密写入。备份口令丢失同样无法恢复该备份文件。记录与记录内标签按备份恢复（单条记录最多 20 个标签，超出部分见下文容量告警）；标签**目录**仍限 20 个，恢复时目录若装不下全部标签，会保留记录并明确告警“记录已写入，标签目录未完整同步”，不是所有恢复都能让目录完整。格式见 [docs/ZK_PROTOCOL.md](docs/ZK_PROTOCOL.md) 第 5 节。

### 标签目录的并发更新（`tagsVersion`）

v3 的自定义标签列表是 `vault_meta.zk_tags` 中的单个 `v3.` 密文，另以该行 `updated_at` 作为独立的 CAS 版本 `tagsVersion`：

- `GET /api/zk/records` 的全量与增量响应都在顶层返回当前 `tagsCiphertext` 与 `tagsVersion`（`/api/zk/status` 不含）；finalize 首次成功时目录版本为 1，之后每次成功的 `PUT /api/zk/tags` 加 1。`tagsVersion` 与记录游标 `cursor`、记录行 `version` 均无关，也不随 `zk_changes` 推进。
- `PUT /api/zk/tags` 必填整数 `version >= 0`，同时提交重新加密的完整标签列表 `ciphertext`：`version=0` 只在目录不存在时首次创建（`ON CONFLICT DO NOTHING`，不会覆盖并发创建）；`version>0` 以 `WHERE key='zk_tags' AND updated_at=?` 做 CAS，成功返回 `{ok:true, tagsCiphertext, tagsVersion:version+1}`。版本不匹配（或 `version=0` 但目录已存在）返回 `409 {error, code:"tags_version_conflict", currentVersion, tagsCiphertext}`，不修改当前目录。
- 收到 409 的客户端不得用旧版本盲写或静默覆盖：必须用响应或回源 `GET /api/zk/records` 的最新密文，以 `VaultKey` 解密出服务器当前标签，在本地合并或重新施加本次意图后以 `currentVersion` 重试（Web 最多 4 次尝试，Android 最多 3 次尝试）；最新密文无法解密时两端均中止而不覆盖。重命名/删除遇冲突不自动合并，明确报错/提示刷新；`tags_version_conflict` 仍是目录 CAS 的冲突码，容量拒绝见下条。
- **Web 容量（`TAGS_CAPACITY_CONFLICT`）**：正常新增/保存/导入仍严格走 CAS；纯新增/并入遇 409 时用 `zkMergeTagsForCapacity(preferred=本端请求, incoming=服务器最新)`，在 20 个上限内优先保留本端请求的标签，可能取舍服务器上的其他标签，并在 toast/tagError 中列出 `droppedTags` 与容量警告，不静默。请求标签仍放不下，或原始请求本身超过 20 个，报 `TAGS_CAPACITY_CONFLICT`：0 次 PUT、`tagsVersion` 不变、错误提示并保留原目录。**备份恢复是显式例外**（Low 已修）：`normalizeBackupPayload` 保留归一化前的 `tagsAll`/`droppedTags`/`recordDroppedTags`；恢复把「已有目录 + 备份顶层完整 tags + 记录 tags + 记录超限证据」的完整并集送入容量判定并传 `allowPartialCapacity:true`，目录仍限 20，按「已有目录 → 备份顶层顺序 → 记录标签」保留前 20，返回 `droppedTags`/`capacityWarning`/`tagsWarning`。记录及记录内 tags 全部导入，但目录未完整同步时保留弹窗并以 error 错误条+toast 明示“记录已写入，标签目录未完整同步…未能纳入目录的标签…请清理后重试/收敛”，不报普通恢复成功。其他路径不放宽，不能宣称所有恢复目录都完整。
- **Android 容量（`tag_limit_conflict`）**：策略与 Web 不同，不驱逐服务器已有标签。`pushTags` 在候选归一化后双重校验：本次 `required` 标签必须全部保留，且除本次明确 `removed` 的旧名外不得挤掉服务器已有标签；任一不满足返回 `409 tag_limit_conflict`，不 PUT 截断目录、不计成功。目录已满 20 时，重命名用新名替换有意移除的旧名仍可成功。账号保存后的标签目录自动合并仍是 best-effort：满载时不写截断目录，账号记录保留其标签，目录元数据待腾空后收敛，不回滚已成功的账号创建。**备份恢复不再吞掉目录容量失败**：`mergeRestoredTags` 把备份顶层 tags 与记录 tags 的完整并集送入容量判定，`tag_limit_conflict`/同步失败返回 `tagWarning`（含缺失数量与名称）并进入 `warnings`；记录及 `record.tags` 仍导入（21 条含第 21 个标签均保留），但目录未完整同步时 `ok=false`，由 UI/错误显示告警而非普通成功，需清理标签后重试收敛。
- Android 离线快照保存 `tagsVersion`（旧快照缺省 0 仍可读），联网同步时随 `tagsCiphertext` 更新。详见 [docs/ZK_PROTOCOL.md](docs/ZK_PROTOCOL.md) 第 3.3 节与 [docs/API.md](docs/API.md) 的 `PUT /api/zk/tags`。

## 部署（Cloudflare Worker + D1）

### 部署前准备

- 一个 Cloudflare 账号，以及一个已创建的 D1 数据库（已有 v2 部署请继续使用原数据库）。
- 两个 Secret：`ADMIN_PASSWORD`、`ENCRYPTION_KEY`。首次部署请直接生成新的随机值；已有 v2 数据升级时 `ENCRYPTION_KEY` **必须与现有数据所用密钥一致**，否则旧账号无法解密。
- Worker 由 `*.workers.dev` 或自定义域提供 HTTPS 访问。生产环境强制 HTTPS；Android 只接受公网 HTTPS 根地址。

不需要：Durable Objects、WASM、KV、R2、外部 CDN、Node 运行时或强制安装 Wrangler。

### 方式 A：Cloudflare 网页控制台（推荐，无需 CLI）

1. **准备 D1**：Cloudflare Dashboard → **Storage & Databases → D1** → 创建数据库（或使用已有数据库）。记下它的名字。
2. **创建或打开 Worker**：**Workers & Pages** → 创建 Worker 或打开现有 Worker → **Edit code**。用仓库中 `backend/worker.js` 的**全部内容**替换编辑器里的代码并 **Deploy**。这个单文件包含全部后端逻辑、内嵌网页端、图标与 v3 协议实现。
3. **绑定 D1**：Worker → **Settings → Bindings**（或 Bindings → Add → D1 database）添加绑定，**变量名必须为 `DB`**，选择第 1 步的数据库。保存后按提示重新部署。
4. **配置 Secret**：Worker → **Settings → Variables and Secrets** → 添加以下两项，类型选 **Secret**（不要写成明文 Variables，也不要写进代码）：
   - `ADMIN_PASSWORD`：网页/Android 登录用的管理员密码。**最低 6 位、且同时包含大小写字母、数字与特殊字符**是兼容策略；生产环境强烈建议使用 **≥12 位的随机密码**（更长、独立、不复用）。
   - `ENCRYPTION_KEY`：至少 32 字节（UTF-8）的高熵随机密钥，用于旧 v2 密文、会话/令牌签名及内部索引。可用 `openssl rand -base64 48` 等密码学安全随机源生成；**不要**复用管理员密码。
5. **首次打开并验证**：访问 Worker 的 HTTPS 地址，用 `ADMIN_PASSWORD` 登录。Worker 会在首次请求时自动建表/补列（`muse_accounts` 等既有表不会被清空）。新部署默认处于 **legacy（v2）模式**，不会自动开启零知识加密；确认页面、账号列表与安全设置正常后，再按[迁移章节](#v2--v3-零知识迁移)在 Web 端启用 v3。建议在启用 v3 前先确认：Android 密码登录与扫码绑定、手机扫码登录网页、v2 加密备份导出与恢复均正常。
6. **可选**：在 Worker → **Settings → Domains & Routes** 绑定自定义域；或加 Cloudflare Access 等边缘防护（不影响应用自身的登录限流与加密）。

> 环境变量保存后需要重新部署/生效；修改 Secret 后旧会话与令牌立即失效（见[安全说明](#安全说明)）。不要把真实 `ADMIN_PASSWORD`、`ENCRYPTION_KEY`、keystore 或签名密码写进仓库、Issue、截图或聊天记录。

### 环境变量

| 变量 | 必需 | 说明 |
|---|---|---|
| `ADMIN_PASSWORD` | 是 | 管理员密码。至少 6 位且含大写、小写、数字、特殊字符；**6 位下限仅为兼容策略**，生产强烈建议 ≥12 位随机密码。泄露即等同于服务器管理权限。 |
| `ENCRYPTION_KEY` | 是 | 至少 32 个 UTF-8 字节的高熵随机密钥。加密/索引 v2 数据与会话、限流、配对码、扫码记录、移动设备记录等。与现有 v2 数据绑定；升级时不可更改。 |
| `ENCRYPTION_KEY_OLD` | 否 | 仅受控轮换期间临时设置的**只读**回退密钥，用于读取旧 v2 密文/旧备份。不可用于新写入；全部旧数据升级并确认后应移除。 |
| `ALLOW_INSECURE_LOCAL_DEV` | 否 | 仅本地回环 Node 运行器使用。设为 `true` 时只对 `localhost` / `127.0.0.1` / `::1` 放宽 HTTPS 与 Cookie；生产切勿设置。 |

`ADMIN_PASSWORD`、`ENCRYPTION_KEY` 不合格或缺少 `DB` 绑定时，Worker 以 `503` 拒绝服务，所有页面与 API（含 `/api/zk/*`）均不可用；不会向访问者回显密钥长度或内容。

### 从 v2 升级到 v1.4.1（v3 零知识模式）

1. 先在 Cloudflare 侧备份 D1，或在旧版 Web 导出加密备份并验证可恢复。
2. 用 `backend/worker.js` 的全量内容替换旧 Worker 并部署（绑定 `DB` 与两个 Secret 保持不变）。首次请求会自动创建 `zk_changes`、为 `login_limits_v2` 增加 `exp` 列，并按需幂等迁移历史表；不会改动 `muse_accounts` 中已有行。
3. 若只升级 Worker 而不迁移：v2 模式继续按原逻辑工作（Cookie 会话、Bearer、服务端解密、TOTP、备份、文本导入导出）；Android 旧版本仍可使用。
4. 准备好后由管理员在 **Web** 端执行 v2 → v3 迁移；迁移开始后旧业务接口返回 `426`，旧 Android 停止读写。安装或升级 Android 到 1.4.0 或更高版本（当前 1.4.1）后，输入迁移时设置的用户密钥解锁 v3。
5. 确认 Web 与 Android 1.4.0+（当前 1.4.1）均能解锁、读取并完成一次 v3 备份后再投入使用。迁移完成不可回退；如需保留旧模式，请先在迁移前导出备份并确认回滚方案。

### 方式 B：Wrangler CLI（可选）

不使用命令行也完全可以部署；以下仅面向偏好 Wrangler 的维护者：

```bash
cp backend/wrangler.toml.example backend/wrangler.toml
# 编辑 backend/wrangler.toml，将 database_id 换成真实 D1 Database ID（binding 保持 DB）
npx wrangler deploy --config backend/wrangler.toml

# 仅首次部署或需要更换密钥时执行：
npx wrangler secret put ADMIN_PASSWORD --config backend/wrangler.toml
npx wrangler secret put ENCRYPTION_KEY --config backend/wrangler.toml
```

`backend/wrangler.toml` 含真实数据库 ID，已在 `.gitignore` 中忽略；不要把 Secret 写入 `[vars]` 或提交到仓库。示例文件中的说明同样适用于 Dashboard 部署。

### 后端能力与兼容性

- 首次请求会自动建表/补列：`muse_accounts`、`admin_sessions_v2`、`login_limits_v2`、`vault_meta`、`mobile_devices_v2`、`mobile_pair_codes_v2`、`qr_auth_v2`、`zk_changes`；不会清空既有账号。
- 旧 v2 接口（`/api/accounts*`、`/api/tags`、`/api/totp`、`/api/backup/*`、`/api/maintenance/upgrade-v1`）在 `legacy` 下保持 Cookie/Bearer 双认证、CSRF、HTTPS、请求体大小与字段校验；`vault_meta.zk_state` 为 `migrating` 或已启用 v3 后统一返回 `426`。
- 会话、设备、配对码、扫码登录、限流状态均加密存储于 D1；撤销失败不会返回成功。`/api/zk/*` 的路由、字段、错误码、乐观锁与游标语义见 [docs/API.md](docs/API.md)。v3 的记录行使用 `version` 乐观锁、标签目录使用独立 `tagsVersion` CAS（`409 tags_version_conflict` 带 `currentVersion` 与 `tagsCiphertext`）；移动端刷新令牌采用 payload CAS，遇到 Bearer 活跃时间更新的良性竞争会回读重试，多次仍失败返回 `409 refresh_conflict`（不吊销、不签发）。

## 本地运行与网页模板

`.dev/` 是开发期源码与本地校验脚本，不参与部署。运行它们需要 **Node.js 22.5 或更高版本**（`node:sqlite`、WebCrypto）；在仓库根目录执行通用 `node` 命令即可。

```bash
# 本地 HTTP 服务（http://127.0.0.1:8787），用 node:sqlite 模拟 D1
node .dev/run.mjs

# 静态自检与模板重建（仅修改网页界面时需要）
node .dev/check.mjs
node .dev/build.mjs            # 试运行，只报告生成字符数，不写入
node .dev/build.mjs --check    # 只校验 backend/worker.js 的 renderAppPage 与 .dev/src 是否一致
node .dev/build.mjs --write    # 把 .dev/src 生成结果写回 backend/worker.js

# Worker 与 v3 协议的本地校验
node .dev/verify-backend.mjs
node .dev/verify-zk.mjs
node --test .dev/tests/zk-core.test.mjs
node --test .dev/tests/d1-batch.test.mjs

# Web v3 完整校验（默认对根 backend/worker.js；需要本机 headless Edge，完整 E2E 约 2–3 分钟）
node .dev/verify-zk-web.mjs
node .dev/verify-zk-web.mjs --no-e2e       # 只跑静态/向量/D1/build-check
```

- `node .dev/run.mjs` 可用环境变量 `PORT`（默认 `8787`）、`WORKER_PATH`（默认 `backend/worker.js`）、`DB_FILE`（默认 `.dev/.local-d1.sqlite`）、`ADMIN_PASSWORD`、`ENCRYPTION_KEY` 覆盖；未设置时使用脚本内的本地测试默认值。本地 SQLite 文件、`.dev/.worker-under-test.mjs` 均在 `.gitignore` 中。
- **不要直接编辑 `backend/worker.js` 中的 `renderAppPage` 函数体**：它由 `.dev/src/page.html`、`style.css`、`app.js`、`zk.js`、`qrcode.js` 经 `node .dev/build.mjs --write` 生成，下次重建会被覆盖。修改界面后请执行 `--write`，再用 `--check` 确认一致。
- `.dev/verify-zk.mjs` 用内存 D1 验证协议向量、迁移状态机/断点续传、426 门禁、盲存储乐观锁与游标、标签目录 `tagsVersion` CAS（成功 `version+1`、409 冲突字段与回读）、Bearer touch 与 refresh 良性并发（重试成功且设备保留，随后真正重放仍 `refresh_replayed` 并删设备）、扫码密钥中转；`.dev/verify-backend.mjs` 在开发根对照可选的 `.dev/worker.original.js` 列出模块差异，并始终断言安全不变量；裁剪发布基线不含历史快照时只做安全不变量检查，不会跳过安全检查。`.dev/generate-zk-vectors.mjs` 仅在协议有意变更时重新生成 [docs/ZK_TEST_VECTORS.json](docs/ZK_TEST_VECTORS.json)（固定测试随机数，严禁用于真实保险箱）。
- 工具链、目录、数据库表、模板约束、Android 构建/测试/签名与 CI 细节见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

### v1.4.1 定向收尾验证（在 v1.4.0 基线上）

v1.4.1 是 v1.4.0 发布后的定向收尾补丁。**没有开启新一轮全量独立审计**；仅做了 1 次定向增量复核与受影响范围的最终验证。下表是 v1.4.1 的最终实测；v1.4.0 的历史最终数字（`worker.js` 724,456 bytes/旧 SHA-256、`verify-zk` 320 assertions、21 suites/196 tests、旧 APK 校验值等）已被本表替代，仅属于 v1.4.0 历史版本，不再作为当前依据。v1.4.0 的既有 GitHub Release 保持不变；v1.4.1 的发布状态与官方资产以仓库 Actions/Releases 为准。

| 范围 | 命令 | 实测结果 |
|---|---|---|
| 模板一致性 | `node .dev/build.mjs --check` | exit 0：根 `backend/worker.js` **730,015 bytes**，SHA-256 `d98236eb3b22b6e80ab47741f9d818e13b3d70598944f8ef314117e9d24a34c9`，`renderAppPage` **412,676** 字符；最终裁剪发布基线重建后为同一哈希 |
| 后端语法 | `node --check backend/worker.js` | 通过 |
| 后端安全不变量 | `node .dev/verify-backend.mjs` | 通过安全不变量；开发根含可选的 `.dev/worker.original.js` 时额外做模块差异对照，裁剪发布基线无历史快照时仍做安全检查 |
| v3 动态回归 | `node .dev/verify-zk.mjs` | `[verify-zk] ALL PASS (445 assertions)`（原 320 + 新增 125） |
| Web 静态自检 | `node .dev/check.mjs` | exit 0 |
| Web 纯函数向量 | `node --test .dev/tests/zk-core.test.mjs` | **19/19 通过**（原 15 + 4：明文缓冲清零与扫码提示） |
| D1 mock 事务 | `node --test .dev/tests/d1-batch.test.mjs` | 3/3 通过 |
| 开发根真实浏览器 E2E | `node .dev/tests/zk-e2e.mjs`（本机 headless Edge；新后端 + 新 Web，开发根保留可选历史脚本） | **77 组全过，页面 JS 异常 0**；77 是开发根完整套件的总数 |
| 裁剪发布基线自检 | 在发布基线运行 `check.mjs`、`zk-core.test.mjs`、`d1-batch.test.mjs`、`build.mjs --check`、`verify-backend.mjs` | 全部 exit 0（`zk-core` 19/19、`d1-batch` 3/3）；发布基线不含历史快照与一次性脚本，仍自洽 |
| 裁剪发布基线真实浏览器 smoke | 真实 headless Edge（裁剪基线） | **43 组通过**；只是裁剪基线保留场景的 smoke 子集，**不是**完整开发套件总数（开发根全套仍为 77 组） |
| Android（最终唯一一次 clean signed 的完整 Gradle，`versionCode 9` / `versionName 1.4.1`） | 在 ASCII junction `C:\avtest\No15` 执行 `./gradlew :android:clean :android:testDebugUnitTest :android:lintDebug :android:assembleDebug :android:assembleRelease --console=plain --offline --no-build-cache`（Gradle Wrapper 8.14.9 / JDK 21） | **BUILD SUCCESSFUL in 5m3s（wall 304.1s），exit 0**；109 tasks：106 executed / 3 up-to-date，无 FROM-CACHE。JVM 单测 **22 suites / 203 tests / 0 failures / 0 errors / 0 skipped**（`HardwareUnlockPolicyTest` 6、`ZkVaultEngineTest` 34、`OfflineWrapPolicyTest` 6）；Lint **0 errors / 0 fatal，28 warnings + 9 hints**。Debug APK `android-debug.apk` **22,780,113 bytes**，SHA-256 `32089aa5a6572ebff7c356f9057fd6fe82849219c7eeac5267b54bfacf39cb43`（01:21:35）；已签名 Release APK `android-release.apk` **3,132,270 bytes**，SHA-256 `8624a36b375f146b3e1c35d6247d5225a5863e33d3a3322e75bbc07e7c3e65cf`（2026-12-28 01:24:30）；`com.muse.vault` versionCode 9 / versionName 1.4.1；`apksigner verify` 通过（v2、1 signer），签名证书 SHA-256 `efc8d2146eb1b1ad02be55046a1df58e1d65b75f88d00d9d465bbbb55ca6c45b` 与本地 Release keystore 一致；`allowBackup=false`、`fullBackupContent=false`、`usesCleartextTraffic=false`。均为本地验收构建产物，不随仓库/基线分发，也不等同于 GitHub Release 资产 |

说明：`node .dev/verify-zk-web.mjs` 默认完整校验根 `backend/worker.js`；开发根的 `--temp-worker` 只是按当前源码合成临时 Worker 的快速模式。裁剪发布基线不含一次性构建脚本 `zk-temp-build.mjs` 时，`verify-zk-web.mjs --temp-worker` 自动回退为默认模式（校验并直接测试根 Worker），`zk-e2e.mjs` 也回退到根 Worker；裁剪基线的可选加固脚本缺失时动态 `import` 记为 skip，不能把 43 组 smoke 说成完整开发套件。E2E 使用本机 headless Edge + 本地 `.dev/run.mjs` D1 模拟，不等同于真实 Cloudflare Workers/D1 运行时。**v1.4.1 后端有改动，本次未重跑 v1.4.0 的 legacy security 12/12、data 9/9 全量套件，不将其列作本次实测**；v1.4.1 的后端口径为上表的 `verify-zk` 445 assertions、`verify-backend` 安全不变量、`node --check` 以及相关动态回归。Android 数字来自最终唯一一次 v1.4.1 clean signed 的完整 Gradle 运行（`versionCode 9` / `versionName 1.4.1`，带 `--no-build-cache`，无 FROM-CACHE）；Debug 与 Release 同批产出。**v1.4.1 本地验收完成，正式发布以仓库 Actions/Releases 为准（待发布）**；本地验收构建产物不随仓库/基线分发。Android 仍没有设备/模拟器/instrumented 测试与真机真实网络验证：实际 `BiometricPrompt`、`AndroidKeyStore`/OEM `onStop` 时序仅由 JVM 策略测试（`HardwareUnlockPolicyTest` 6 例等）、编译/Lint 与代码审查支持；详见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)「v1.4.1 Android 最终验证记录」与 [docs/SECURITY.md](docs/SECURITY.md) 第 8 节。

**v1.4.1 定向修复与边界**：

- **Android 生物识别与 `OfflineKeyWrap` 单锁合一**：纯策略 `HardwareUnlockPolicy` 与 `AutoHardwareWrapEffect` 驱动两条流程。① **首次手动在线解锁后的自动封装**：仅 Active、用用户密钥在线手动解锁成功、已开启生物识别锁、尚无有效硬件封装、仍已登录且前台、未锁定、非离线时，提供一次性提示/自动引导；`OfflineKeyWrap.beginWrap` 的 `CryptoObject` 提示成功后封装 `VaultKey`，并复用 `enableOfflinePackage` 持久化离线快照与 `SecureStore` 硬件封装。取消/失败不阻塞、不循环、不清 `VaultKey`，下次手动解锁可再次提示；已有封装或硬件解封路径不触发；首次离线手动解锁不自动封装（需在线拉全量写离线包），联网后下次手动解锁可再次引导。待办/在途令牌绑定解锁代际；后台、自锁、登出、吊销、模式切换或新解锁会清除/拒绝旧回调，提交须仍为当前代际、前台、未锁、已登录、Active 已解锁非离线、开启生物识别锁、尚无有效封装且 origin 一致。② **应用锁一次解封**：仅 Active + 已存储硬件封装 + 保险箱仍锁定 → `MainActivity` 用 `OfflineKeyWrap.beginUnwrap` 的 `CryptoObject` 发起 `BiometricPrompt`；认证成功 `finishUnwrap` 得到 raw `VaultKey` 后解除应用锁并调用 `unlockZkWithVaultKey(raw, viaAppLock=true)` 解封保险箱。异步装载时 `ZkGateDialog` 只显示被动“正在解锁”，不弹第二道用户密钥框；raw 由 repository 复制并在 ViewModel `finally` 清零，后台/状态失效回调立即清 raw，绝不在后台提交 `VaultKey`。普通无 `onStop` 设备为完整单次流程；系统确认页导致 `onStop` 且成功回调迟到时，后台只置“等待回前台”，raw 清零、保险箱保持锁定，回前台由门禁重验，不误标成功。Legacy/Unknown/Migrating/Active 无封装/Active 已解锁沿用既有 `AuthCrypto`；`beginUnwrap`/`finishUnwrap` 的永久失败 `KEY_INVALIDATED`/`KEY_MISSING`/`KEY_UNRECOVERABLE`/`AUTH_TAG_MISMATCH`/`WRAP_MALFORMED`（复用 `OfflineWrapPolicy.shouldClearStoredWrap`）先清理持久化封装与别名（`beginUnwrap` 失败经 `discardOfflineHardwareWrap` 清理确认后）再回退手动 `ZkGateDialog`；临时 `USER_NOT_AUTHENTICATED`/`CIPHER_MISMATCH`/`CRYPTO_ERROR` 保留封装可重试。另修复 `WebLoginApprovalDialog` 的 `approveWithBiometric` 与 `MainActivity` 的 `AppUnlockPasswordDialog`：`disposed.get()` 先于 `busy=false`，避免已销毁组合继续写状态或触发后续动作。`ZkVaultEngine.putExisting` 收到服务端返回 `version<=0` 时抛 `ApiException(502, "invalid_server_version")`，**不推算版本、不污染缓存**；正数版本仍严格按返回值更新。**边界**：实际 `BiometricPrompt`、`AndroidKeyStore` 与 OEM `onStop` 时序只经纯 JVM 策略测试（`HardwareUnlockPolicyTest` 6 例、`ZkVaultEngineTest` 34 例）、编译/Lint 与代码审查，**未真机、未 instrumented**。
- **后端定向收尾**：`handleZkMigrationFinalize` 把 `DELETE zk_migration_manifest` 移到切 `active` 之前并加 `AND EXISTS (SELECT 1 FROM vault_meta WHERE key='zk_state' AND payload=?)` 绑定 owner；只有仍持有租约的赢家可以删除 manifest，败者不能误删；正常路径仍清理，最终 `active` 的 `meta.changes` 判定调整到对应索引。`handleZkMigrationStart` 在持有 `starting` 租约、正式冻结为 `migrating` 前，先只读预检 `muse_accounts`（合法 `v3.` 跳过；损坏信封或解密失败均为坏）与 `custom_tags`（`loadSavedCustomTagsResult`）全部可读；任一坏则用单个 batch 仅在 `zk_state` 仍等于本请求 `claimToken` 时删除可能遗留的 `zk_key_bundle`/`zk_migration_manifest` 并回滚 `legacy`，返回 `422 migration_record_unreadable` 或 `tag_metadata_unreadable`（只含记录 ID/计数与固定文案，不泄明文）；若租约已被接管、赢家已迁移或已 active，按当前状态返回 `409`/`200 resumed`，不覆盖赢家。这样坏旧数据不会把迁移卡死或留下半迁移。`parseZkSealedKey` 改为 async，复用 `isValidZkP256PublicKey` 校验 `epk` 确实在 P-256 曲线上（off-curve/长度错 → `400 invalid_zk_sealed_key`），调用点已 `await`。`verifyAdminPasswordForReauth` 先看 IP 预占返回的 `gate.blocked`，已锁直接 `rate_limited`，不再预占 `reauth-principal` 桶；未锁才预占该桶，不消耗跨 IP 的 principal 额度、不弱化限流。旧业务路由门禁将 `starting` 也归为 `migration_in_progress`（仍 `426`）；`active` 仍 `client_upgrade_required`，`migrating` 仍 `migration_in_progress`。
- **Web 明文缓冲清零与扫码提示**：`.dev/src/zk.js` 的 `decryptRecord`、`decryptTagsRaw`、`decryptEncryptedBackup` 在 `utf8Decode` 后的 `finally` 中清零底层明文字节缓冲；成功返回、UTF-8 解码错误、JSON 解析错误与结构校验错误路径均会清零。只清内部 `Uint8Array`，不清返回的字符串或密文，不破坏再次解密；JS 字符串/`CryptoKey` 不能保证物理擦除的既有边界不变。`.dev/src/page.html` 的 `#loginQrPane` 新增可见提示“扫码确认前请勿切换或最小化当前页面”（复用 `warn-text`），没有 inline handler，CSP 未改变。
- **发布/基线卫生**：发布基线剔除历史快照/一次性脚本 `.dev/worker.original.js`、`.dev/tests/zk-temp-build.mjs`、`.dev/tests/zk-e2e-final-hotfix.mjs`、`.dev/tests/zk-e2e-hardening-relay.mjs`、`.dev/tests/zk-e2e-hardening-only.mjs`；开发根仍保留它们及完整 77 组。裁剪基线不包含根目录的审计/验证报告、APK、`signing/`，`verify-backend` 在快照缺失时仍做安全不变量，`zk-e2e-hardening` 对缺失可选脚本动态跳过、无 temp builder 时验证回退根 Worker。**v1.4.1 仅做定向收尾与上述 1 次增量复核，不宣称重新做了全量独立审计。**

**仍需保留的实现边界**：

- **Web 写失败三态与待确认创建（R-M1）**：`zkWriteFailureCertainty` 只有明确 HTTP 4xx 且非 `408`/`409`/`425`/`429`（如 400/403/404/409/422）才算可证明拒绝；无 status/status 0/408/425/429/任意 5xx/超时断连/响应不可核验/2xx 缺坏 record 均为不确定。`zkCreateAccountRecord` 返回 `confirmed`/`pending`/`rejected` 三态，覆盖所有 Web 创建点（多标签 create-first、文本导入新建、普通新增/表单、备份恢复新建）；发送前固定 UUID 与密文，不确定失败强制全量回源按 id+ciphertext 解密核验：一致 → `confirmed`（`recoveredCreates`，绝不第二次 POST）；同 id 密文不同 → 冲突；回源未见或失败 → `pending`，仅把 id+密文存入页面内存 `pendingCreates`，不伪造本地记录、不自动重试或换 UUID，文案“创建结果待确认…仍可能稍后落库…不会自动重试”；后续刷新看到同 id+密文自动清 pending 并按真实状态出现。create-first 遇待确认不进入 detach、不动旧标签；其余明确 4xx 拒绝为确定失败，创建遇 409 `record_exists` 也回源按同 id+密文判定（一致→confirmed，不同→冲突/rejected，回源失败→pending）。边界：pending 是页面内存态，锁定/退出 wipe 时清空；整页重载不再展示旧提示，服务器迟到记录会在下次回源出现；用户忽略提示手动再次保存仍作为新操作使用新 UUID，应用不自动阻止。普通编辑/备份覆盖 PUT 仍报 `updateOutcomeUnknown`、不删除任何一方，不宣称它们已 pending 化。
- **Web 多标签 detach（M-4/R-M1）**：create-first + 条件剥离是多请求 saga，不是服务端事务。剥离结果不确定时先全量回源；**即使回源暂见旧状态也不再判 `not_applied`、不删除新副本**。只有回源确认源 version 前进且已剥离目标标签、新副本密文及明文可核验 → 保留新副本并计确认成功（`recoveredDetaches`/`updated`）；否则（旧状态/回源失败/不一致）→ 保留新旧两副本、`pendingDetaches`/`detachFailures`/`failedCount` 且未计入成功，提示“结果待确认…仍可能正在服务器处理中…已保留新副本…请刷新核对”，不称旧记录/标签完整。迟到的 PUT 实际落库后刷新可见旧记录已剥离且新副本仍在，不丢目标分组新密码。只有明确 4xx 拒绝（排除 408/409/425/429；Web 的 409 属明确拒绝）才补偿 DELETE 新副本并回源，补偿失败/不确定也如实报告；回源两次与最终刷新失败时仍只报待确认。没有服务端原子事务或跨进程幂等日志。
- **Android 写失败与透明重放（R-M1）**：`isAmbiguousCommitFailure` 只有明确 4xx 且排除 `408`/`409`/`425`/`429` 才是确定拒绝；**409 现在也不确定**（OkHttp 透明重放可能已提交）。`BlindWriteNoReplayInterceptor` 对 `/api/zk/records`、`/api/zk/tags` 的 POST/PUT/DELETE 盲写把 `RequestBody.isOneShot=true`，避免 OkHttp 4.12 跨 route 透明重放；401 后的显式认证刷新重试仍由 `Authenticator` 允许，即使仍有重放也由引擎的 409 不确定分支兜底。`createPlain` 返回 Confirmed/Pending，覆盖所有创建调用（`createAccount`、多标签 create-first、文本导入新增、备份恢复新增/overwrite 未匹配新建）；不确定时先登记内存 `PendingCreate(id,ciphertext)` 再全量回源：同 id+密文一致 → 确认成功并把真实 version 入 cache；同 id 密文不同 → `409 write_conflict`（不 pending、不重试）；未见/回源失败 → pending，计入 `pendingCreates`/`pendingCreateIds` 与导入 `pending`，`imported`（及 `updated`/`attached`）不加、`ok=false`，提示“待确认…可能稍后出现…不会自动重试”，不自动换 UUID 重发。刷新/`loadFull`/sync 看到同 id+密文自动确认清 pending，迟到记录按普通记录出现。边界：pending 仅内存，lock/reset 清标记但服务端数据不删，后续回源真实状态；无跨进程幂等日志，用户忽略提示手动重新提交仍可能重复（视为人为新操作）。detach 遇 409/0/408/425/429/5xx/3xx/未知/不可核验 → 不确定，先登记 `pendingDetaches` 再全量 `loadFull`；仅当源 version 前进、密文变化、目标标签已剥离且新副本 id+密文完整 → 确认成功 `updated`/`attached` 并清 pending；旧状态/回源失败/不一致 → 不 DELETE、不重试、不计成功，保留两副本、`pending++`/`ok=false`，提示“待确认…可能仍在服务器处理中…已保留新副本…请刷新核对”，不称旧记录完整。只有明确 4xx 拒绝（排除 408/409/425/429，如 400/422）才补偿 DELETE 新副本并回源；409 绝不当作明确拒绝补偿。普通 `updateAccount`/备份覆盖 PUT 仍按既有抛错处理、不自动删除，未改 pending。
- **备份恢复标签目录容量（M-5 Low 已修，两端相同边界）**：Web 恢复把归一化前完整并集送入 `zkPersistTags(...allowPartialCapacity:true)`，Android 由 `mergeRestoredTags` 把备份顶层 tags 与记录 tags 的完整并集送入容量判定；`tag_limit_conflict`/同步失败不再被 best-effort 吞掉。两端记录及记录内 tags 仍全部导入（Android 21 条含第 21 个标签均保留），目录仍限 20；未纳入目录的标签以缺失数量/名称进入 `droppedTags`/`capacityWarning`/`tagsWarning`/`warnings` 与 `pending` 等模型字段，Web 保留弹窗+error toast、Android `ok=false` 并显示告警，均不报普通成功；需清理标签后重试恢复/收敛，目录可能未完整同步。其余容量规则保留：非恢复的 Web 新增/保存/导入严格 >20 报 `TAGS_CAPACITY_CONFLICT`、0 PUT；Android `pushTags` 普通新增/保存仍不驱逐服务器标签（`R-L4`），`tag_limit_conflict` 不 PUT；账号保存后的目录自动合并仍 best-effort 不回滚账号。重命名/删除仍逐条记录再写目录多个独立请求，期间可能短暂不一致，409 按既有规则合并/拒绝/报错，不静默覆盖或把截断目录当成功。`BatchImportResponse.pending`、`BackupImportResponse.pending/warnings/tagWarning` 默认值兼容旧响应；`VaultViewModel`/`TextTransferSheet`/`BackupSheet` 单列“待确认”不计成功，并展示备份的新增/跳过/覆盖/待确认与标签告警。
- **会话与 SAF**：Android 的每请求临时失败登记表由纯 JVM 真多线程、tag 传递与引擎策略测试覆盖；环境无 MockWebServer 离线依赖，未验证真实 OkHttp 并发交错或真机。SAF 导入已按代码接入根部 `OpenDocument`、由 `SafImportAuthorizer` 约束并重开对应 Sheet 恢复，JVM 授权器测试通过不等同于真机/OEM 时序通过。B1 刷新良性竞争由后端动态实测与 Android JVM 策略测试覆盖，不是服务端事务或真机证据。

## 下载、构建与安装 Android App

- **GitHub Actions 产物**：推送到 `main`、推送 `v*` Tag 或在仓库 **Actions → Build Android APK → Run workflow** 手动触发。每次运行都会执行 Android Lint（`lintDebug`）与 JVM 单元测试（`testDebugUnitTest`）。在运行页底部 **Artifacts** 下载对应 APK；`v*` Tag 且四个签名 Secret 齐全时才会创建 GitHub Release 并仅附带签名 Release APK。
- **v1.4.1 发布状态：以仓库 Actions 运行结果与 Releases 页面为准。** v1.4.0 已发布并保持其原 commit/tag/Release 不变；本次是发布后的定向收尾补丁，源码版本已为 `versionName` 1.4.1、`versionCode` 9，本地验收已完成。是否已有正式 v1.4.1 GitHub Release、官方签名 APK、对应 Tag 指向的提交与构建校验值，以仓库 **Actions 运行结果 / Releases 页面**及维护者交付说明为准。本页上方记录的是本地验收构建；它们不随仓库或基线分发，不应当作 GitHub Release 资产。源码版本号、本地验收构建或发布示例都不等于已有发布包或已通过独立审计；v1.4.1 仅做定向收尾，**未开启新一轮全量独立审计**。
- **仓库不提交构建产物或签名材料**。`signing/` 是用户本地构建用签名材料目录（见 `.gitignore`），不得进入 git、发布基线、zip 包或附件；仓库不附带 APK、keystore 或签名口令，也不交付签名密钥。
- **本机构建**（需要 JDK 17、Android SDK `compileSdk 35`、Build Tools `35.0.0` 与 Gradle Wrapper）：

```bash
./gradlew assembleDebug      # android/build/outputs/apk/debug/，可安装的调试包
./gradlew assembleRelease    # 有签名环境变量时签名；否则为未签名包，仅本机检查，不能安装或发布
```

Windows 使用 `gradlew.bat`。Debug 包 `applicationId` 带 `.debug` 后缀、版本名带 `-debug`，与正式包并存但数据不互通；正式包只能由同一签名密钥的后续版本覆盖升级。改动签名密钥或从 Debug 换到 Release 前请先备份（v3 用加密 JSON 备份，旧版用服务端备份），因为 Android 不允许签名不一致的包直接升级。

### 配置 Release 签名 Secrets

对 `main` 推送与手动触发，签名可选；对 `v*` Tag 发布，四个 Secrets 全部必填，否则工作流在构建前失败，不产出 APK，也不会创建 GitHub Release。

1. 在本地生成（或使用已有）JKS 签名文件，**切勿提交到仓库**：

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

4. 四个 Secrets 全部非空时，工作流才会解码临时 keystore、构建 Release APK，并用 `apksigner verify` 校验签名；临时 keystore 在构建 Job 结束时无条件删除。任一缺失时：`main`/手动触发只构建并上传 Debug APK；`v*` Tag 直接失败。
5. 维护者发布 Tag 的示例（仅在最终验收通过且四个 Secrets 已配置后执行；已推送的版本 Tag 不应移动或覆盖）：

```bash
git tag v1.4.1
git push origin v1.4.1
```

产物名：`main`/手动触发为 `AccountVault-<ref>-debug.apk`（Artifact `AccountVault-debug-APK`）；签名 Release 为 `AccountVault-<ref>-release.apk`（Artifact `AccountVault-release-APK`）。`<ref>` 为分支或 Tag 名（`/` 替换为 `-`）。

> **签名材料归用户本地所有。** `signing/` 被 `.gitignore` 排除，不随仓库、发布基线、zip 包或 Release 附件交付；本文档不记录任何密钥或口令。Release 签名仅能由持有密钥的用户在本机配置签名环境变量（`ANDROID_KEYSTORE_PATH` 等）构建，或在其 GitHub 仓库配置上述四个 Secrets 后由工作流构建。签名密钥丢失后无法再发布可覆盖升级的正式包，请自行离线备份；公网克隆者无法复现同一签名身份。

## Android App 使用说明

- **首次登录方式一（地址 + 管理员密码）**：输入自己的 Worker 根地址（不硬编码服务器；自动补全 `https://` 并去掉末尾 `/`；显式 `http://` 会被拒绝）。只接受**公网 HTTPS 根地址**：回环、私有/链路本地/保留 IP、单标签主机、本地保留域与常见 DNS 重绑定通配域名均拒绝，路径、查询串、片段、用户名密码也不允许。连接时 `PublicOnlyDns` 还会校验系统 DNS 返回的全部 IPv4/IPv6 地址：结果必须非空且每个地址均为公网，任一非公网（回环/私有/链路本地/CGNAT/组播/保留/映射等）即拒绝整次解析，生产不提供内网或回环例外。管理员密码仅在登录请求中使用一次，登录页输入只保存在当前界面内存，提交时立即清空，切后台/锁屏/离开登录页也会清空；不写入本机存储，也不进入 ViewModel 状态或持久化文件。
- **首次登录方式二（扫码绑定）**：网页端 **安全设置 → 绑定手机** 生成 60 秒一次性二维码；App 登录页右上角 **扫码登录** 在 App 内用 CameraX 预览 + 纯 ZXing 解码（不依赖 Google Play 服务，首次申请 CAMERA 权限）。二维码中的服务器地址同样须为合格公网 HTTPS 根地址；扫码后先展示目标主机名与完整源站，手动「确认并绑定」后才兑换并保存该服务器。
- **v3 解锁**：服务器启用零知识加密后，登录或启动会先查询 `/api/zk/status`，然后要求输入**用户密钥**，或（已启用离线包且本机支持时）通过系统生物识别/设备凭据解封 `VaultKey`。服务器正在迁移时，App 会提示在 Web 完成迁移，期间不调用任何旧业务接口，也不会猜测为 legacy。v3 的业务读写全部走 `/api/zk/*` 或本机内存/离线快照。
- **长期免登录与刷新竞争**：启动时自动用 Refresh Token 静默轮换 Access Token；Access Token 过期时 OkHttp `TokenAuthenticator` 自动刷新并重试原请求。刷新结果显式分为 `Success`（重试原请求）、`Revoked`（仅 `/api/mobile/refresh` 明确返回 HTTP `401`，此时清本机凭证并触发离线副本擦除）与 `Transient`（断网/超时、`403`、`409`、`429`、`5xx` 等，保留 Refresh Token 与离线包，可稍后重试；`403` 从不当作吊销）。请求携带进程内 `SessionTag(origin, epoch, requestId)` 绑定服务器 origin、凭据代际与本次请求尝试：切换服务器、退出或重新登录后，旧服务器/旧代际的迟到 `401` 不会刷新、复用或重放新令牌；刷新临时失败只改写回同一请求。Bearer 活跃时间 CAS 与刷新 CAS 良性竞争时，服务端回读后仅在 generation 与哈希仍为本次令牌时以最新 payload 重试（最多 5 次尝试），成功后正常轮换、不删设备；只有真正旧代次或哈希变化才视为重放并删除设备（`401 refresh_replayed`）。5 次仍因良性并发未写入时返回 `409 refresh_conflict`，不吊销、不签发，可用同一 Refresh Token 重试；管理员密码错误的 `401 invalid_password` 不触发刷新。
- **账号总览与列表**：登录后默认进入「账号总览」，展示账号总数、已启用 2FA、未分组等统计与分组分布、最近快速入口；侧边抽屉可进入「全部账号」、各标签与「未分组」。v2 模式下列表由服务端分页/搜索/排序；v3 模式下在客户端对已解密的内存数据做同样的搜索、标签过滤、排序与分页，不向服务器发送搜索词。
- **TOTP**：v3 下由客户端用本机时钟 + 服务器时间校准（`/api/zk/status` 的 `serverNow`）按 RFC 6238 计算，每秒刷新；离线只读时同样可用。v2 legacy 仍由服务端 `/api/totp` 批量计算：每批最多 40 个 ID（上限 50），每个分片前后和合并写回前都校验分组/分页代际、登录、前台、模式（Active 需解锁），任一片失败不写回，迟到响应被丢弃。
- **标签、文本导入导出、加密备份**：v3 下新增/编辑账号、标签重命名/删除、`----` 文本导入导出都在客户端解密 → 修改 → 重新以 `v3.` 密文写回；不调用旧的服务端文本接口。Android 端 v3 文本导出仍会先经 `/api/mobile/reauth` 验证管理员密码（与零知识数据无关），再在本机生成文本。加密备份使用独立「备份口令」，支持 `skip` / `merge-new` / `overwrite` 冲突策略。导入文本/备份文件按原始字节限长 2 MiB（Android 分块流式读取，超限即中止）。Android 标签目录满 20 个时不为本端新增而驱逐服务器已有标签；备份恢复的目录容量告警例外见上文标签规则，详见[标签目录的并发更新](#标签目录的并发更新tagsversion)。**新增/创建结果不确定时两端单列为「待确认」**：Android `BatchImportResponse.pending` 与 `BackupImportResponse.pending/warnings/tagWarning` 由 `VaultViewModel`、`TextTransferSheet`、`BackupSheet` 展示，待确认不计成功，不自动重试或换 UUID；备份部分结果分别显示新增/跳过/覆盖/待确认及标签告警。v3 下的备份/文本导入经根部 `OpenDocument` launcher 与 `SafImportAuthorizer` 接线：系统选择器触发自锁或关闭 Sheet 后，已受限读取的文本只暂存在一次性授权器的内存槽（3 分钟 TTL，不进入 `StateFlow`/Bundle/`remember`），解锁后自动重开对应 Sheet 并恢复目标分组供确认；取消、错类型、错 token、重复结果、普通后台/第二次 `onStop`、登出/吊销、过期或 origin 变化均被拒绝或清槽（错 token 的取走不返回内容）。此流程有 JVM 授权器测试与源码接线核对，真机/OEM SAF 时序尚未实测。
- **扫一扫登录网页**：App 侧边抽屉「扫一扫登录网页」；扫码后展示浏览器、系统、掩码 IP 与有效期，确认时用 Keystore `CryptoObject` 强生物识别/设备凭据（不可用时回退到应用内管理员密码，经 `POST /api/mobile/reauth` 验密）。v3 服务器要求 App 已解锁保险箱：确认时生成临时 P-256 密钥对，用 ECDH + HKDF 派生封装密钥，将 `VaultKey` 以 AES-256-GCM 封装为 `zk_sealed_key` 提交；确认框会提示“请保持保险箱处于解锁状态”。旧版 App 会收到升级提示。
- **下载与离线模式**：侧边抽屉 **「下载与离线模式」**（位于「加密备份与恢复」下方），仅对已完成 v3 迁移的服务器可用。详见下节。
- **安全设置**：应用启动锁；禁止截屏与最近任务预览（`FLAG_SECURE`）；剪贴板定时清空（15/30/60 秒/关闭，清空前核对内容未被覆盖，Android 13+ 标记敏感内容）；查看并踢出已登录设备/会话。

### 下载与离线模式（v3 只读）

1. **下载并启用**：联网并以用户密钥解锁 v3 保险箱后，打开「下载与离线模式」→「下载并启用离线包」。系统会要求强生物识别或设备锁屏凭据（`BiometricPrompt` 绑定 `CryptoObject`）。App 随后拉取完整 v3 密文快照，在内存中用 Android Keystore 非导出 AES-256-GCM **包密钥**加密成单一私密包，写入同目录临时文件、`fsync` 后原子替换到应用私有目录 `filesDir/offline_vault/vault_snapshot.v3`；同时把由独立认证绑定密钥封装的 `VaultKey` 存入 `EncryptedSharedPreferences`（`SecureStore`）。
2. **离线解锁**：没有网络时，可输入用户密钥（用快照内嵌的 `key_bundle` 解包 `VaultKey`），或在已启用硬件封装且本机支持时通过生物识别/设备凭据解封 `VaultKey`；两条路径都必须通过密钥包 `keyCheck` 的常量时间校验，失败即丢弃并拒绝进入。快照内只含 `v3.` 记录密文、`tagsCiphertext`、`tagsVersion`、`key_bundle`、`cursor`；账号明文、`VaultKey`、用户密钥不落盘。
3. **离线能做什么**：解锁后全部明文只在内存；可查看账号、搜索、按标签过滤、复制密码（Android 13+ `EXTRA_SENSITIVE`）与本机时钟计算 TOTP。顶部常驻「离线只读」与上次同步时间提示。
4. **离线不能做什么**：禁止新增、编辑、删除账号及标签，也不提供备份/恢复、文本导入导出；任何写入都被拒绝。恢复联网后点击「同步并恢复在线可编辑」：先拉取 `/api/zk/records?since=cursor` 增量（处理 `hasMore`、删除 ID、标签 `tagsCiphertext` 与 `tagsVersion`，游标失效自动回退全量），成功后原子替换本地快照；网络错误保留旧离线包。
5. **自动更新、串行化与擦除**：每次云端增删改成功后自动刷新并原子替换离线快照（先远端成功，后本地原子替换；本地失败不撤销已成功的云端写入），自动刷新只覆盖已存在的快照。快照写入、擦除与删除经 `OfflineSnapshotCommitter` 的同一互斥锁和单调离线代际串行化：解锁代际失效、切后台、退出或切换服务器后的迟到提交不会写回，包密钥不会在擦除后隐式重建。仅在明确吊销时擦除：业务请求 `401` 且 `code != invalid_password`，或刷新端点 `/api/mobile/refresh` 明确返回 `401`；`403`、`409`（含 `refresh_conflict`、`session_changed`）、`426`、`429`、`5xx`、断网/超时与管理员密码错误均保留离线包。触发后删除离线包与临时文件，清空 `SecureStore` 中的硬件封装 `VaultKey`，删除相应 Android Keystore 别名并清零内存，不保留任何可用离线副本，需重新登录。清除结果对快照、临时文件、硬件别名、包密钥别名与 `SecureStore` 逐项校验，未全部成功时界面会明确警告“离线副本清除未完成”，不虚报成功。网络错误不会擦除离线包。
6. **锁屏/切后台**：立即清零 `VaultKey` 与明文缓存，再次查看需重新解锁。解锁在途（PBKDF2、下载、硬件解封或离线快照解密）时同样无条件锁定：递增解锁代际并取消任务，迟到结果会被拒绝并清零。可在离线模式面板中删除离线包与硬件封装密钥。硬件封装/解封仅在永久失败（`KEY_MISSING`、`KEY_INVALIDATED`、`KEY_UNRECOVERABLE`、`AUTH_TAG_MISMATCH`、`WRAP_MALFORMED`）时清除旧封装与别名；`USER_NOT_AUTHENTICATED`、`CIPHER_MISMATCH`、`CRYPTO_ERROR` 保留原封装并报可重试失败，不标记新封装成功。

> **v1.4.1 生物识别快捷解锁**：已开启生物识别锁且尚无有效硬件封装时，首次用用户密钥**在线手动解锁成功**后会一次性提示“开启生物识别快捷解锁”；确认后同一 `BiometricPrompt(CryptoObject)` 封装 `VaultKey` 并写入/更新离线包与硬件封装（复用启用离线包流程）。取消/失败不影响当前使用、不循环提示，下次手动解锁可再引导；已有硬件封装或硬件解封路径不会重复触发，首次离线手动解锁不提示，联网后下次手动解锁可再引导。此后在 Active 且本机已有有效封装、保险箱仍锁定时，应用启动锁只做**一次**生物识别/设备凭据认证即可同时解除应用锁与 v3 锁定；其他模式/无封装/已解锁仍沿用既有应用锁流程。永久性封装失败会按策略清理旧封装后回退输入用户密钥，临时失败保留封装可重试。实际 `BiometricPrompt`/AndroidKeyStore/OEM `onStop` 时序仅 JVM 策略测试与代码核对，未真机验证。

## Web 使用说明

- 打开 Worker 的 HTTPS 地址，用管理员密码登录；网页端使用 `__Host-muse_session` HttpOnly Cookie（本地回环开发为不带 `__Host-` 的 `muse_session`），写操作还要求同源 `Origin` 与 `X-CSRF-Token`。会话 8 小时绝对过期、30 分钟空闲超时。
- **legacy（v2）模式**：保持原有体验——服务端按需返回密码/2FA 种子（`查看`/`全部显示`），服务端计算 TOTP，文本导出/备份导出/备份恢复等需要再次输入管理员密码；可在「设置 → 零知识加密」开始迁移。
- **v3 模式**：管理员密码登录后进入「零知识加密已启用」解锁页，输入用户密钥，在本页内存解封 `VaultKey`，通过 `verifier` 与 `keyCheck` 校验后进入保险箱。列表、搜索、标签、账号增删改、TOTP、文本导入导出、加密备份都在浏览器本地完成；上传的只有密文。v3 下 Web 的文本导出直接由本地生成，不再要求管理员密码（Android 端文本导出仍先验证管理员密码）。切后台、锁屏、离开页面、刷新/关闭页面会立即锁定并清除内存密钥与明文，需重新登录并输入用户密钥。
- **手机扫码登录**：登录页切换到「手机扫码登录」，生成 90 秒一次性二维码；用已登录的 App「扫一扫登录网页」确认后，网页自动进入保险箱。v3 模式下二维码携带 Web 的临时 P-256 公钥，App 解锁状态下把 `VaultKey` 封装后经服务器一次性中转，浏览器在内存中用临时私钥解封得到 `VaultKey`，并必须重算比对密钥包的 `keyCheck`（不能用与 `VaultKey` 无关的用户口令 `verifier` 代替）；不匹配立即丢弃并拒绝进入。服务器无法解出 `VaultKey`。v3 下未完成迁移时无法生成扫码登录（`409 migration_in_progress`）。
- **安全设置 / 会话**：设置中可查看浏览器与手机会话、逐个清退、撤销全部会话、绑定手机、修改外观与锁定偏好。v3 的“切后台立即锁定”不受普通自动锁定偏好影响。

## 安全说明

完整威胁模型、密钥生命周期与运维清单见 [docs/SECURITY.md](docs/SECURITY.md)。要点：

- **管理员密码策略**：`ADMIN_PASSWORD` 最低 6 位且需包含大小写字母、数字、特殊字符，这是为兼容既有部署保留的策略；**生产环境强烈建议使用至少 12 位的随机密码**并定期审查。它只保护服务器访问与旧 v2 体系，不参与 v3 密钥派生。Android App 登录、扫码绑定、二次验密均受服务端持久化限流保护（单 IP 15 分钟 5 次，超限指数退避 60 秒起、最长 1 小时；二次验密另有按会话/设备与 IP 的独立限流及宽松兜底桶）。Android 不持久化管理员密码：登录页输入只在当前界面内存，提交即清空，切后台/锁屏/离开登录页也清空；网页批准回退、导出/恢复密码框在 `ON_STOP` 清空。
- **`ENCRYPTION_KEY` 轮换是 fail-closed 的破坏性操作**：`ADMIN_PASSWORD` 与 `ENCRYPTION_KEY` 共同参与会话/令牌签名，`ENCRYPTION_KEY` 还用于内部密钥索引（`keyedIndexId`）与加密会话、设备、配对码、扫码记录、限流状态。修改任一项都会使已有 Web 会话与移动端 Access/Refresh Token 立即失效；修改 `ENCRYPTION_KEY` 还会使限流、配对码、扫码登录记录等旧状态不可读而失效，需要重新登录、重新配对/扫码，这是有意的拒绝服务式保护。旧 v2 密文需先用 `ENCRYPTION_KEY_OLD` 只读回退读取并经「升级密文」重写为新密钥下的 v2，全部迁完并验证后移除旧密钥；旧备份也可在轮换期间用旧密钥验签解密后以新密钥重新入库。**v3 的账号与标签密文由 `VaultKey` 保护，不依赖 `ENCRYPTION_KEY`**；但 v3 的会话、扫码中转记录等仍受其影响。
- **v3 的服务端边界**：服务端只校验 `v3.` 信封的形状、Base64URL、长度与前缀，不派生 `KEK`、不解包 `VaultKey`、不解密、不检查也不改写明文语义。数据库管理员或 Worker 运维人员看不到 v3 业务明文，但仍能看到记录数、ID、版本、密文长度、更新时间、变更频率与标签目录版本 `tagsVersion` 等元数据；密钥包 `verifier` 允许对用户密钥做离线猜测校验，因此用户密钥必须高强度。`keyCheck` 是随机 `VaultKey` 的公开承诺值，客户端在普通解锁、扫码解封、生物识别/离线解封后都必须重算比对其（详见 [docs/SECURITY.md](docs/SECURITY.md)）。
- **传输与浏览器**：生产强制 HTTPS，仅信 Worker 实际收到的协议，不信任 `X-Forwarded-Proto`。HTML 响应使用基于 Nonce 的严格 CSP（无 `unsafe-inline`/`unsafe-eval`）；其余响应带 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy` 与 `Cache-Control: no-store` 等头；HSTS 仅 HTTPS 响应输出。客户端 IP 生产只取 `CF-Connecting-IP`。
- **会话与设备**：Bearer 请求不需要 CSRF，但认证头优先级为“带 `Authorization` 即只按 Bearer 校验”；Cookie 写请求必须通过同源 Origin 与 CSRF 校验。移动端登录/刷新/配对兑换拒绝带浏览器来源头的请求。移动端刷新轮换使用 payload CAS：Bearer 活跃时间更新造成的良性竞争会回读并以最新 payload 重试（最多 5 次），只有 generation 前进或哈希变化才按重放删除设备；5 次仍因良性竞争未写入返回 `409 refresh_conflict`（不吊销、不签发，可用同一 Refresh Token 重试）。二维码 90 秒有效且仅由扫码设备确认；`poll_secret` 只留在网页内存、不进入二维码；`poll` 消费时以 CAS 保证一次性并撤销旧 Cookie 会话后再签发新会话。
- **本机保护（Android）**：管理员密码从不写入本机存储（输入框在提交与 `ON_STOP` 时清空）；令牌使用同步 `commit()` 写入 Keystore 保护的 `EncryptedSharedPreferences`，损坏时只清理重建并要求重新登录，不降级明文。认证绑定密钥别名按系统版本派生（API 30+ 为 `*_v2`，API 26–29 沿用 `base`），密钥永久失效或无法恢复时删除别名并在下次挑战时重建。离线快照与封装的 `VaultKey` 由独立的 Keystore 别名保护；`allowBackup=false` 且 `data_extraction_rules.xml` 排除云备份和设备迁移。明文流量被 `usesCleartextTraffic=false` 与 `network_security_config` 禁止。服务器根地址只接受公网 HTTPS；连接时 `PublicOnlyDns` 要求系统 DNS 返回结果非空且每个 IPv4/IPv6 地址均为公网，混入任一私有/回环/链路本地/CGNAT/组播/保留/映射等地址即整体拒绝，生产不提供内网或回环例外。`TokenAuthenticator` 显式区分刷新 `Success` / `Revoked` / `Transient`：只有刷新端点明确 `401` 才清凭证与离线副本，`403` 等临时失败不视为吊销。每个请求的 `SessionTag(origin, epoch, requestId)` 同时绑定凭据注入、刷新与临时失败标记；`TransientFailureRegistry` 在凭据锁内按完整 tag 记录并原子消费，仅移除本请求标记，拒绝空 requestId、旧 origin/旧 epoch，logout/新登录/吊销换代时清空。相邻迟到 `401` 的 `ApiException.sessionTag` 来自真实请求，`zkCall` 经 `onRevoked` → `NetworkHub.expireSession(error)` → `SessionManager.expireIfCurrent(error.sessionTag)`，已换代则不清新会话并映射 `409 session_changed`，当前真实 `401` 仍吊销并原样报告。硬件封装仅永久失败（`KEY_MISSING`/`KEY_INVALIDATED`/`KEY_UNRECOVERABLE`/`AUTH_TAG_MISMATCH`/`WRAP_MALFORMED`）清旧封装与别名；`USER_NOT_AUTHENTICATED`/`CIPHER_MISMATCH`/`CRYPTO_ERROR` 保留原封装并报可重试失败，不标记新封装成功。v3 解锁有代际与前台守卫（`UnlockEpochGuard`：旧尝试清零前先确认 `ownsCleanup`，不会清掉更新尝试的密钥），切后台/锁屏会取消在途解锁并清零。加密备份与文本导出经一次性 `ExportWriteAuthorizer`（2 分钟 TTL、绑定 kind/URI、仅已声明启动的选择器所导致的首次 `onStop` 放行）写盘；v3 备份/文本导入经根部 `OpenDocument` 与 `SafImportAuthorizer`（一次性 token 绑定 kind、规范 origin 与文本目标分组，3 分钟 TTL，`PICKING → READING → READY`，仅声明启动后的首次 `onStop` 容忍），解锁后重开对应 Sheet 恢复供确认，详见 [docs/SECURITY.md](docs/SECURITY.md) 第 8 节。
- **仓库卫生与签名材料**：`.gitignore` 排除 `*.jks`、`*.keystore`、`keystore.properties`、`signing/`、本地 SQLite 与构建产物。`signing/` 是用户本地构建用签名材料，已被忽略，不得进入 git、发布基线、zip 包或附件；仓库与发布包不附带签名私钥、keystore 或口令。请始终确认提交、日志、截图与 Issue 中没有真实密钥、密码或签名材料。

## 已知限制

- **单管理员模型**：只有一个 `ADMIN_PASSWORD`，没有多用户、角色或共享保险箱；所有获得管理员密码的人都能登录服务器（但仍需用户密钥才能解密 v3 数据）。
- **用户密钥不可找回**：当前版本（v1.4.1）不提供用户密钥找回、托管或修改入口；忘记即永久失去 v3 数据。请把用户密钥与备份口令分别存于可信的离线位置，不要与 `ADMIN_PASSWORD` 复用。
- **迁移不可逆且仅 Web**：迁移只能由已登录的网页 Cookie 会话发起；`active` 后入口永久关闭，没有迁回 v2 的功能。迁移中断时需在同一服务器上用同一用户密钥续传；不支持在迁移中修改 `ENCRYPTION_KEY` 或更换 `VaultKey`。
- **旧客户端不兼容 v3**：迁移中或启用后，旧业务接口对旧 App 返回 `426`；扫码审批也要求 1.4.0。Android 1.4.0 及以上（当前 1.4.1）在 `migrating` 状态下只提示到 Web 完成迁移。
- **离线模式的范围**：仅支持 v3 `active` 的服务器；仅只读（不能新增、编辑、删除、改标签、备份/恢复或导入导出）；数据是上次同步的快照。硬件生物解封需要设备支持强生物识别或设备凭据且已启用离线包；不满足时仍可输入用户密钥离线解锁。离线包不会在后台自动定时下载，需联网时启用/更新或由成功的云端写入自动刷新。
- **文本格式的固有限制**：`----` 文本以换行分行、以 `----` 分列；账号、邮箱、密码、2FA 种子中含 `----` 或 CR/LF 的记录无法无损写入文本，会被跳过并提示改用加密 JSON 备份。文本导出仅支持具体标签或「未分组」，不能整体导出。Web 端 v3 文本导出完全在本机生成、不再要求管理员密码；Android 端 v3 文本导出仍先验证管理员密码后在本机生成。单次文本导入最多 500 行；文本导入/备份导入文件最大 2 MiB；普通 API 请求体最大 64 KiB，v3 迁移分批/完成请求最大 2 MiB。
- **字段与容量上限**：账号 ≤128 字符、邮箱 ≤254、密码 ≤512、标签名 ≤32 字符且每个账号最多 20 个标签、TOTP 种子 8–256 个 Base32 字符、周期 15–300 秒、位数 6/8。单条 v3 密文（记录或标签列表）UTF-8 长度 ≤24 KiB；离线快照明文 ≤16 MiB；迁移每批 1–20 条。加密 JSON 备份本身限制 2 MiB。标签目录也可达 20 个：Web 冲突合并优先保留本端请求并提示被取舍的服务器标签，Android 不驱逐服务器已有标签而直接拒绝；备份恢复的完整并集在 20 上限内保留前 20，记录及 record.tags 全部导入但目录可能未完整同步，必须显示 droppedTags/tagWarning 告警，详见上文标签目录规则。
- **v2 legacy 的边界**：v2 由服务器用 `ENCRYPTION_KEY` 派生密钥解密并计算 TOTP、文本导出与备份，服务器可见明文，不具备零知识属性；v2 恢复只适用于旧版 `/api/backup/*`，v3 模式下这些接口返回 `426`。v2 加密备份与 v3 客户端加密备份格式不同，不能互相导入。
- **多请求流程与待确认的边界（M-4/R-M1/M-5）**：两端多标签导入都是客户端 create-first + 条件剥离的多请求流程，不是服务端事务，也没有跨进程持久幂等日志。**最终规则：不确定的 detach 即使回源暂见旧状态也不自动补偿，只有明确 4xx 拒绝（排除 408/409/425/429）才补偿 DELETE 新副本；Android 的 409 也不确定，不补偿。** Web 回源确认源 version 前进且已剥离、新副本可核验才计成功；否则保留新旧两副本、计待确认且不计成功；迟到 PUT 落库后刷新可见旧剥离且新副本仍在。Android `createPlain` 的不确定创建先 pending 再回源，同 id+密文一致才确认，未见/失败保持 pending、不重试不换 UUID；刷新确认清 pending。Android 待确认标记仅在内存，lock/reset 清标记不删服务端数据，之后回源按真实状态显示；用户忽略提示手动重新提交仍可能重复。Web pending 也仅页面内存，锁定/退出 wipe 清空，整页重载后旧提示消失，迟到记录下次回源出现。普通编辑/备份覆盖 PUT 仍按各自原有失败/抛错语义，不自动删除，不是 pending 化。标签重命名/删除先逐条更新记录再写 `zk_tags`，期间其他设备可能看到短暂不一致，遇 409 按上文规则合并/拒绝/明确报错，不静默覆盖。B1 的良性刷新竞争由后端动态实测与 Android JVM 策略测试覆盖；OkHttp one-shot 不重放由纯 JVM 故障注入与字节码审查支持，不代表真机真实网络/并发交错已验证。
- **运行环境**：Android 最低 8.0（API 26）；Web 端需要支持 WebCrypto（`crypto.subtle`）的现代浏览器与安全上下文（HTTPS 或 localhost）。Worker 仍受 Cloudflare D1/Worker 的配额与单次请求限制；大批量导入按 ≤100 条语句分片执行，冲突时返回部分成功明细，需要刷新后重试。
- **发布产物与供应链**：仓库不附带 APK、keystore 或签名口令；v1.4.0 是既有已发布版本，v1.4.1 的正式发布状态、是否存在公开可下载的 Release APK 及其校验值，以仓库 Actions/Releases 与维护者说明为准。签名只能由持有密钥的用户完成，公网克隆者无法复现同一签名身份；签名有效只证明由对应私钥签发，不等于已通过独立审计。工作流已固定第三方 Action 的 Commit SHA，但构建仍依赖维护者控制的仓库、Secrets、Runner 与依赖供应链。本地验收构建的 APK 大小与 SHA-256 见上方验证记录，它们不随基线分发，也不是 GitHub Release 资产。

## 项目目录结构

```text
.
├── backend/
│   ├── worker.js                    # 单文件 Worker：全部后端逻辑 + 内嵌 Web 应用 + v3 盲存储/迁移
│   └── wrangler.toml.example        # 可选 Wrangler 部署示例（复制为 wrangler.toml 后填入 database_id）
├── .dev/
│   ├── src/
│   │   ├── page.html / style.css    # Web 页面骨架与样式
│   │   ├── app.js                   # Web 业务逻辑（v2/v3 解锁、迁移、同步、备份、扫码）
│   │   ├── zk.js                    # v3 客户端密码纯函数（PBKDF2/HKDF/AES-GCM/ECDH/备份信封/TOTP）
│   │   └── qrcode.js                # 第三方 qrcode-generator（MIT）
│   ├── build.mjs / check.mjs        # 模板生成（--write/--check）与前端静态自检
│   ├── run.mjs                      # 本地 HTTP + node:sqlite D1 模拟运行器
│   ├── verify-backend.mjs           # 安全不变量校验；开发根有可选的 worker.original.js 时另做模块差异对照
│   ├── verify-zk.mjs                # v3 协议/迁移/盲存储/扫码与关键回归的动态校验
│   ├── verify-zk-web.mjs            # Web v3 一键校验（静态/纯函数向量/D1 batch/build --check/真实 Edge E2E）
│   ├── generate-zk-vectors.mjs      # 重新生成 docs/ZK_TEST_VECTORS.json
│   ├── tests/zk-core.test.mjs       # Web 端 v3 纯函数与跨端向量测试（node --test；当前 19 例）
│   ├── tests/d1-batch.test.mjs、zk-e2e*.mjs # D1 batch 回归、真实 Edge E2E；开发根保留历史脚本与完整 77 组，裁剪基线只留主线/加固场景（smoke 43 组）
│   ├── tests/zk-android-sim.mjs、cdp.mjs    # E2E 夹具：模拟 Android 零知识扫码封装、CDP 浏览器辅助
│   └── worker.original.js           # 仅开发根保留的历史 v2 差异对照；不进裁剪基线/部署，缺失时 verify-backend 仍校验安全不变量
├── docs/
│   ├── API.md                       # HTTP API（含 /api/zk/*）
│   ├── DEVELOPMENT.md               # 开发、构建、数据库、CI 与签名
│   ├── SECURITY.md                  # 安全模型、密钥生命周期与运维清单
│   ├── ZK_PROTOCOL.md               # v3 零知识协议（字节级规范）
│   └── ZK_TEST_VECTORS.json         # 跨端测试向量（仅测试）
├── android/                         # 原生 Android 模块（Kotlin + Jetpack Compose）
│   ├── build.gradle.kts             # compileSdk/targetSdk 35、minSdk 26、1.4.1 (9)、可选 Release 签名
│   ├── proguard-rules.pro
│   └── src/
│       ├── main/java/com/muse/vault/
│       │   ├── MainActivity.kt / MuseVaultApp.kt / core/…   # 启动锁、DI、网络/会话（DNS 策略、origin/epoch 绑定、刷新分类、每请求临时失败登记）、TOTP 分批、SAF 导出/导入授权、Keystore、加密存储
│       │   ├── core/zk/             # ZkCrypto、ZkModels、ZkVaultEngine（内存保险箱引擎）、UnlockEpochGuard（解锁代际/前台守卫）
│       │   ├── core/offline/        # 离线快照编解码/原子存储、OfflineSnapshotCommitter（提交/擦除串行化）、Keystore 包密钥、硬件封装 VaultKey、HardwareUnlockPolicy（应用锁/自动封装纯策略）
│       │   ├── core/BrandCopy.kt / ui/components/Brand.kt    # 两行品牌文案与组件
│       │   └── ui/                  # ViewModel、屏幕、抽屉、离线模式、零知识门禁、AutoHardwareWrapEffect（一次性引导）、各 BottomSheet
│       └── test/java/com/muse/vault/ # JVM 单测（TOTP/分批策略、地址、DNS 公网策略、导出/导入授权、瞬时失败登记、解锁代际、会话安全、Keystore 策略、品牌、v3、离线快照/提交器、HardwareUnlockPolicy）
├── .github/workflows/build-android.yml # Lint / 单测 / Debug / 条件签名 Release / Tag Release
├── gradle/wrapper/                  # Gradle 8.14.9 Wrapper 与发行包校验和
├── build.gradle.kts / settings.gradle.kts / gradle.properties
├── THIRD_PARTY_NOTICES.md / licenses/ / LICENSE
└── README.md
```

核心代码入口：`backend/worker.js` 以 `MODULE:` 注释分段，v3 协议实现在 `src/zk-v3.js`；Android 的 v3 纯 JVM 引擎在 `core/zk/ZkVaultEngine.kt`，离线子系统在 `core/offline/`。

## 文档与源码

源码仓库：<https://github.com/Tom984484/AccountVault>。

- [docs/API.md](docs/API.md)：全部 HTTP 接口、认证方式、状态码、错误码与限流。
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)：仓库结构、工具链、模板工作流、本地校验、数据库表、Android 构建/测试、签名与 CI。
- [docs/SECURITY.md](docs/SECURITY.md)：安全模型、密钥层次与生命周期、管理员密码策略、轮换语义、迁移门禁、标签目录 CAS、移动端刷新竞争、Android 网络/解锁/导出/离线擦除边界、供应链边界与事件响应。
- [docs/ZK_PROTOCOL.md](docs/ZK_PROTOCOL.md)：v3 零知识协议规范（密钥派生、AAD、密文信封、迁移状态机、标签目录 CAS 与合并策略、扫码封装、离线快照、备份信封）。
- [docs/ZK_TEST_VECTORS.json](docs/ZK_TEST_VECTORS.json)：固定随机数的公开互操作测试向量，仅用于测试。

## 许可

本项目**原创代码**以 **MIT License** 授权，完整条款见 [LICENSE](LICENSE)。Copyright (c) 2026 账号保险箱（AccountVault） contributors。

第三方组件不适用原创代码的 MIT 授权，仍遵循各自许可证；完整归属声明与许可证副本见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和 [licenses](licenses/)。

- Android 通过 Maven 依赖使用 **ZXing Core 3.5.3**（Apache-2.0），未复制或修改其源码；随附上游 LICENSE、NOTICE 与标准 [Apache-2.0 全文](licenses/Apache-2.0.txt)。
- 网页端内嵌的 **qrcode-generator**（Copyright (c) 2009 Kazuhiko Arase）采用 MIT，许可副本见 [licenses/qrcode-generator-MIT.txt](licenses/qrcode-generator-MIT.txt)。
- AndroidX / Jetpack、Kotlin / kotlinx、OkHttp、Retrofit、Google Tink 等运行时与构建依赖的许可证归属见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
