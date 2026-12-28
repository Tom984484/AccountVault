# 账号保险箱（AccountVault）安全模型与运维指南

本文面向部署者、安全评审者与日常运维人员，说明 AccountVault 2.0.0（Android `versionCode` 10，首个公开正式版）的安全目标、信任边界、密钥生命周期、访问控制、v3 迁移门禁以及事故响应。v2.0.0 是首个公开正式版；此前的 v1.4.x 为内部迭代记录，旧版迁移说明见 [MIGRATION.md](MIGRATION.md)。协议字节级定义见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md)；接口与错误码见 [API.md](API.md)；部署与开发说明见 [README.md](../README.md) 与 [DEVELOPMENT.md](DEVELOPMENT.md)。

## 1. 安全目标与非目标

**目标**

- v3 模式下，账号字段（账号、邮箱、密码、TOTP 种子、标签）、自定义标签列表与加密备份内容，对 Cloudflare、D1 数据库管理员以及仅持有服务器配置的人是**不可读**的。
- 拥有服务器完全控制权的攻击者不能仅凭 D1 内容恢复用户密钥、`VaultKey` 或 v3 业务明文。
- 登录、二次验密、扫码、设备会话与迁移状态机在并发、重放、越权调用与配置错误下保持 fail-closed：拒绝服务而不是降级放行。
- 明文本地化：用户密钥与解密后的账号只存在于浏览器页面内存或 Android 应用进程内存；不落盘、不写日志、不进系统备份。

**非目标与边界**

- **不防御被攻陷的终端**：浏览器扩展、恶意软件、已 root/越狱且被完全控制的 Android 设备、键盘记录器、屏幕录制（可被应用内截屏保护缓解，但不能根除）都能在解锁后窃取明文。v3 保护的是静态数据与不受信任的服务端，不是已失陷的客户端。
- **不防御主动篡改下发代码的服务端**：Web 客户端由 Worker 自身提供。能长期篡改 Worker 响应的人可以替换页面脚本并在用户输入时窃取用户密钥。Android 已安装的应用版本不受服务器实时改写，但 Web 端天然依赖所访问站点的完整性。高保证场景请使用 HTTPS、限制 Cloudflare 账号权限与审计、仅在可信网络更新 Worker。
- **不保证可用性与防回滚**：服务端可以看到密文元数据，也可以拒绝服务、删除/重放旧密文或旧快照。AEAD 与版本号能发现篡改和并发写冲突，但不能阻止拥有数据库写权限的人将数据整体回滚到较早的一致快照；客户端也不维护跨设备的防回滚证明。请把 D1 备份与访问控制纳入运维。
- **v2（legacy）不具备零知识**：v2 模式下 Worker 使用 `ENCRYPTION_KEY` 解密记录、计算 TOTP、导出备份与文本；能读取数据库与密钥的人可以看到明文。v3 才是端到端加密模式。
- 无多用户、角色隔离或按账号的访问控制；所有能登录的人共享同一管理员密码与同一个保险箱。

## 2. 资产与信任边界

| 资产 | 位置 | 保护方式 |
|---|---|---|
| 管理员密码 `ADMIN_PASSWORD` | Cloudflare Secret；登录输入 | 只用于服务器认证与管理员操作；服务端常量时间比较；不落盘到应用存储；所有登录/二次验密接口限流 |
| `ENCRYPTION_KEY` | Cloudflare Secret | ≥32 字节高熵随机值；加密/索引 v2 数据、会话、设备、配对码、扫码记录、限流状态，并参与会话/令牌签名 |
| `ENCRYPTION_KEY_OLD` | Cloudflare Secret（可选，临时） | 仅只读回退解密旧 v2 密文/旧备份；全部数据升级后移除 |
| 用户密钥 | 仅用户记忆/密码管理器；输入浏览器或 App | NFKC → PBKDF2-HMAC-SHA256 600,000 次；不传输、不落盘、不记录 |
| `master` / `KEK` / `authDerived` | 客户端瞬时内存 | 由用户密钥与 salt 派生；`authDerived` 作为密钥包 `verifier` 可公开存储 |
| `VaultKey`（DEK） | 客户端内存；以 `KEK` 包装后存 `zk_key_bundle` | 32 字节密码学随机数；AES-256-GCM 包装；解锁后才出现明文于内存 |
| `keyCheck` | `zk_key_bundle`（公开） | `Base64URL(SHA-256(UTF8("accountvault-v3:vault-key-check|") ‖ rawVaultKey))`；`VaultKey` 的承诺值，客户端每次解封后必须常量时间校验 |
| v3 账号/标签密文 | D1 `muse_accounts`、`vault_meta` | `VaultKey` + AES-256-GCM；每次写入随机 12 字节 IV；AAD 绑定记录 ID/用途；服务端只校验信封形状 |
| v3 备份文件 | 用户选择的位置 | 独立备份口令 → PBKDF2 600k → HKDF → AES-256-GCM；自包含 JSON 信封 |
| 管理会话 Cookie | 浏览器 | `__Host-muse_session`：HttpOnly、Secure、SameSite=Strict、Path=/；HMAC 签名并绑定服务端可撤销记录 |
| 移动端令牌 | Android `EncryptedSharedPreferences` | Access/Refresh Token 由 Android Keystore 保护的主密钥加密存储；服务端仅保存 Refresh Token 的 HMAC 哈希与代次 |
| 离线快照 | Android 私有目录 `filesDir/offline_vault/vault_snapshot.v3` | 外层由 Android Keystore 非导出 AES-256-GCM 包密钥加密；仅含 v3 密文、标签密文、标签目录版本 `tagsVersion`、密钥包、cursor |
| 离线硬件封装 `VaultKey` | `SecureStore`（`EncryptedSharedPreferences`） | 由独立 AndroidKeyStore auth-per-use 密钥以 AES-256-GCM 封装；IV 与密文存储，经 `BiometricPrompt(CryptoObject)` 解封 |

**服务端（v3）可见的元数据**：账号记录数量、记录 ID（客户端默认使用随机 UUID）、行版本号、密文长度、写入/更新时间、`zk_changes` 中的 ID 与变更 seq、标签密文长度与标签目录版本 `tagsVersion`、密钥包（内含 `verifier`、`keyCheck` 与包装后的 `VaultKey`）、`cursor` 进度、登录与设备/IP 摘要、操作时间与频率。这些元数据足以推断使用频率与账号数量，但不含账号内容。

**服务端可信职责（v3）**：验证 `v3.` 信封的形状与长度、拒绝非 `v3.` 行混入全量/增量响应、用行版本实现记录乐观锁并用 `tagsVersion` 对标签目录做 CAS、在 finalize 时核对条数与冻结 ID 摘要、保证同一 D1 batch 的原子性、按 HTTP 层约定执行认证/CSRF/限流与会话撤销。服务端**不**派生 `KEK`、**不**解包 `VaultKey`、**不**解密或改写业务密文。唯一会接触旧明文的地方是迁移 `source`：旧 v2 记录本来就由服务器密钥加密，服务端解密后通过已认证的 Cookie 会话交给浏览器现场重加密。

## 3. 密钥层次与生命周期

### 3.1 v3 用户密钥层级

| 名称 | 派生/生成 | 用途 | 生命周期 |
|---|---|---|---|
| 用户密钥 | 用户在迁移时设置并确认 | 唯一的口令输入 | 永不离开客户端；服务器从未收到 |
| `master` | `PBKDF2-HMAC-SHA256(NFKC(userKey), salt, 600000, 32)` | 派生 KEK 与校验值 | 瞬时内存 |
| `KEK` | `HKDF-SHA256(master, salt, "accountvault-v3:kek", 32)` | AES-256-GCM 包装 `VaultKey` | 瞬时内存 |
| `authDerived` | `HKDF-SHA256(master, salt, "accountvault-v3:auth", 32)` | 明文存为密钥包 `verifier`，供本地快速判断用户密钥 | 可公开；不足以恢复 KEK 或 VaultKey |
| `VaultKey` | 32 字节密码学随机数；迁移开始时生成 | 加密所有 v3 账号记录、标签列表 | 仅已解锁客户端内存；包装后存于 `zk_key_bundle` |
| `keyCheck` | `Base64URL(SHA-256(UTF8("accountvault-v3:vault-key-check|") ‖ rawVaultKey))` | 确认解出的 `VaultKey` 正确；与用户口令派生无关 | 存在密钥包中；每次得到 `VaultKey` 后必须重算并常量时间比对 |
| v3 记录密文 | `VaultKey` + AES-256-GCM，随机 12 字节 IV | `muse_accounts.payload` | 持久；每次写入重新随机 IV |
| v3 标签密文 | `VaultKey` + AES-256-GCM，随机 12 字节 IV | `vault_meta.zk_tags` | 同记录；AAD 固定为标签用途；该行 `updated_at` 即标签目录 CAS 版本 `tagsVersion`（初始 1，每次成功写入 +1） |

- **密钥包**：`{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"…"},"keyWrap":{"alg":"AES-256-GCM","iv":"…","ciphertext":"…"},"verifier":"…","keyCheck":"…"}`。`keyWrap.ciphertext` 为 48 字节（32 字节 `VaultKey` + 16 字节标签）；AAD 为 `accountvault-v3:key-bundle|<iterations>|<base64url(salt)>`。服务端只校验字段编码与长度并原样存储/下发 `keyCheck`，无法据其恢复 `VaultKey`。
- **`keyCheck` 承诺校验**：`keyCheck` 是随机 256-bit `VaultKey` 的 SHA-256 承诺值，与用户口令、salt 无关。无论通过用户密钥解包（KEK 解出）、Android 生物识别/设备凭据解封、离线包解封，还是 v3 扫码的 `zk_sealed_key` 解封得到 `VaultKey`，客户端都必须重算并常量时间比对 `keyCheck`；不匹配立即丢弃并拒绝进入。这一步不能由 `verifier` 代替：`verifier` 只验证用户口令是否正确，而扫码/硬件解封路径与用户口令无关；即使保险箱为空、没有任何可用密文兜底，`keyCheck` 也能阻止接受攻击者选择的任意 32 字节。Web 在扫码解封（`AVZK.verifyKeyCheck`）与普通解锁（`unlockKeyBundle`）路径都强制校验；Android 在 `ZkCrypto.unlockKeyBundle`、`ZkVaultEngine.adoptVaultKey` 与 `ZkVaultEngine.copyVaultKeyForWrap` 强制检查，并提供 `ZkCrypto.openQrSealedKeyChecked` 与 Web 的 QR 解封校验保持同一语义（生产环境的 QR 解封发生在 Web 端，Android 只负责封装提交）。
- **记录密文**：`v3.<base64url(iv)>.<base64url(ciphertext‖tag)>`；AAD 为 `accountvault:v3|muse_accounts:account|<recordId>`。AAD 绑定记录 ID，把一条记录的有效密文挪到另一 ID 下会解密失败。
- **标签密文**：同信封格式；AAD 为 `accountvault:v3|vault_meta:tags|zk_tags`。
- **无用户密钥找回**：`verifier` 不是恢复材料；服务器没有用户密钥、`KEK` 或明文 `VaultKey`。丢失用户密钥等同于永久丢失 v3 数据。当前版本不提供用户密钥修改/轮换界面。
- **用户密钥强度由用户负责**：拿到 `zk_key_bundle` 的人可以离线对用户密钥猜测并校验 `verifier`。PBKDF2 600,000 次提高单次猜测成本，但不能补偿弱口令。请使用独立、高熵、非复用的口令，并存放在可信的密码管理器或离线介质中。
- **客户端实现差异**：Web 端（`.dev/src/zk.js`）与 Android 端（`core/zk/ZkCrypto.kt`）必须按 [ZK_TEST_VECTORS.json](ZK_TEST_VECTORS.json) 的固定向量互操作；任何 KDF/AAD/信封变更都需要双端同步修改并升级协议版本。

### 3.2 v3 备份口令

- 用户在导出/恢复时单独输入；Web 与 Android 相同：`NFKC(备份口令)` → PBKDF2-HMAC-SHA256（600,000 次，32 字节 salt）→ `HKDF-SHA256(ikm=master, salt, info="accountvault-v3:backup-key", 32)` → AES-256-GCM（随机 12 字节 IV，AAD=`accountvault-v3:backup|1`）。
- 备份口令独立于用户密钥与管理员密码；服务端不参与 v3 备份的加密、解密或密钥托管。备份文件泄露后，攻击者可离线猜测备份口令，因此同样需要强口令。
- v3 备份与 legacy v2 服务端加密备份（`muse-vault-encrypted-backup`）格式不同，不可互相导入。

### 3.3 扫码登录的临时密钥

- 网页在内存生成临时 ECDH P-256 密钥对，仅把 65 字节未压缩公钥（`0x04||X||Y`）的 Base64URL 作为 `zk_public_key` 提交；私钥不离开页面内存。
- Android 在保险箱已解锁时生成自己的临时 P-256 密钥对：`Z=ECDH(Android私钥, Web公钥)`；`wrapKey=HKDF-SHA256(Z, salt="accountvault-v3-qr-salt", info="accountvault-v3-qr-wrap", 32)`；`AAD="accountvault-v3:qr-wrap|" + qr_token`；以随机 12 字节 IV 用 AES-256-GCM 封装 32 字节 `VaultKey`，提交 `zk_sealed_key`。
- 服务端只校验 `zk_public_key` 是合法的 P-256 未压缩点、`zk_sealed_key` 的形状（65/12/48 字节等），并在 `approved` 后首次 `poll` 时把封装的密钥一次性交还；服务端无法得到共享秘密或 `VaultKey`。`poll` 成功消费一次并删除记录；`qr_token` 与 `poll_secret` 分离，`poll_secret` 不进入二维码。二维码 90 秒有效，由扫码设备独占确认。
- Web 用临时私钥解出 `VaultKey` 后必须重算并常量时间比对其 `keyCheck`，不匹配立即丢弃、不上线并要求重新扫码；不能用与 `VaultKey` 无关的用户口令 `verifier` 代替（否则空库或仅部分记录时可能接受错误的 32 字节 `VaultKey`）。随后浏览器再加载并解密 `v3.` 记录与标签。
- 临时私钥、共享秘密、`wrapKey`、`VaultKey` 临时副本在用后尽力清零；浏览器 JS 字符串/`CryptoKey` 句柄无法保证物理清零，只能丢弃引用，这是 Web 平台的固有限制。

### 3.4 Android Keystore 密钥与别名

| 别名（`base` / 实际） | 用途 | 认证要求 | 存储/备注 |
|---|---|---|---|
| AndroidX MasterKey 默认别名 | 保护 `EncryptedSharedPreferences`（令牌、设置、离线封装密文、同步时间） | 设备解锁后的 Keystore 保护 | `MasterKey` AES-256-GCM；首选项键 AES-256-SIV、值 AES-256-GCM；同步 `commit()` |
| `av_auth_app_unlock_v1`（API 30+ 实际为 `…_v2`） | 应用启动锁的 Keystore 挑战 | auth-per-use；API 30+ 允许强生物识别或设备凭据；API 26–29 仅强生物识别 | 与 `CryptoObject` 绑定的 AES-256-GCM `Cipher`；AAD 含用途与挑战上下文 |
| `av_auth_web_approval_v1`（API 30+ 实际为 `…_v2`） | 网页登录批准时的强认证证明 | 同上 | AAD 绑定用途与该次 `qr_token`；批准失败回退管理员密码经 `/api/mobile/reauth` 验证 |
| `av_offline_vaultkey_wrap_v1`（API 30+ 实际为 `…_v2`） | 离线包启用、首次手动在线解锁后的一次性自动封装均用它封装 `VaultKey`；离线解锁、或 Active 已有封装时的应用启动锁一次解封均用它解封 | `setUserAuthenticationRequired(true)`、auth-per-use（timeout 0）；API 30+ 允许生物识别或设备凭据，API 26–29 仅强生物识别 | IV 与密文存 `SecureStore`；v2 单次 `doFinal()` 认证明文含版本号与 baseUrl 域哈希（不调用 `updateAAD`），兼容旧 v1 的 AAD；仅永久失败（`KEY_MISSING`、`KEY_INVALIDATED`、`KEY_UNRECOVERABLE`、`AUTH_TAG_MISMATCH`、`WRAP_MALFORMED`）清旧封装并删别名；`USER_NOT_AUTHENTICATED`、`CIPHER_MISMATCH`、`CRYPTO_ERROR` 保留原封装与别名供重试，不标记新封装成功 |
| `av_offline_snapshot_pkg_v1` | 加密离线快照 JSON（包密钥） | 不要求用户认证（后台同步可在无交互时原子写入） | 非导出 AES-256-GCM；每次加密随机 IV 由 Keystore 生成；AAD 固定；删除离线包/吊销时删别名 |
| `_androidx_security_master_key_`（AndroidX 常量） | EncryptedSharedPreferences 主密钥 | — | 首选项/密钥损坏时清理本应用加密首选项与该别名后重建，不降级明文 |

- API 30+ 使用带 `_v2` 后缀的新别名并尽力清理旧 base 别名；API 26–29 继续使用 base 别名。这样从 Android 10 及更低版本升级到 Android 11+ 后，旧密钥的认证约束不会与新允许的设备凭据冲突。
- 应用内启动锁/网页批准的应用认证密钥永久失效（`KeyPermanentlyInvalidatedException`）或无法恢复（`UnrecoverableKeyException`）时：删除该用途别名并返回可重试提示，下次挑战重建；其他失败（未完成认证、Cipher 不匹配、密码学错误、挑战已用）保留现有密钥，允许重试或回退管理员密码。**离线封装 `VaultKey` 的别名与 SecureStore 清理另由 `OfflineKeyWrap`/`OfflineWrapPolicy` 决定（见上表与第 8 节）**：除失效/不可恢复外，`KEY_MISSING`、`AUTH_TAG_MISMATCH`、`WRAP_MALFORMED` 也清旧封装与别名；`USER_NOT_AUTHENTICATED`、`CIPHER_MISMATCH`、`CRYPTO_ERROR` 保留供重试。
- 任何挑战只有在 `KeystoreAuthChallenge.verifyAndFinish` 返回成功后才会被当作认证通过；迟到的回调被销毁标记拒绝。v1.4.1 起应用启动锁在 Active 且已有上述 `OfflineKeyWrap` 时的 `CryptoObject` 路径复用 `OfflineKeyWrap.beginUnwrap`/`finishUnwrap`，同样要求返回同一 `Cipher` 实例且 `doFinal` 成功，并再次校验 `keyCheck`（见第 8 节）。
- 上述 Keystore 认证的真实行为只能在 Android 真机上验证，JVM 单测只覆盖别名策略、失败分类与加解密格式。

## 4. 身份认证、会话与访问控制

- **网页会话**：`POST /api/login` 成功下发 `__Host-muse_session`（HttpOnly、Secure、SameSite=Strict、Path=/；仅回环本地开发降级为 `muse_session`）。签名材料同时绑定 `ENCRYPTION_KEY` 与 `ADMIN_PASSWORD`。绝对有效期 8 小时、空闲 30 分钟；活跃时间每 60 秒最多更新一次。Cookie 写请求必须通过同源 `Origin`/`Referer`、`Sec-Fetch-Site` 与 `X-CSRF-Token` 校验。
- **移动端 Bearer**：Access Token 为自包含 HMAC 令牌（15 分钟）；Refresh Token 为 `m1.<generation>.<nonce>.<mac>`（60 天滑动），服务端仅保存当前令牌的 HMAC 哈希与代次。每个 Bearer 请求会按节流间隔以 payload CAS 更新同一设备行的 `last_active_at`，因此刷新轮换的 payload CAS 可能与之良性竞争。刷新在 CAS 失败后回读当前行再判断：若 `refresh_generation` 与 `refresh_hash` 仍等于本次请求（只有 `last_active_at` 等非凭据字段变化），以最新 payload 重新加密并重试，最多 5 次尝试，成功后正常签发下一代令牌，**不删除设备**；若回读发现 generation 已前进或 hash 已变化（或请求代次小于当前代次），才按真正重放删除设备记录并返回 `401 refresh_replayed`；同代哈希不符或代次超前为 `401 invalid_refresh` 且不删除设备；5 次尝试均因良性并发改写未写入时返回 `409 refresh_conflict`，不吊销、不签发新令牌，客户端可用同一 Refresh Token 重试。登录/刷新/配对兑换拒绝任何带浏览器来源头的请求。Bearer 不需要 CSRF，但带浏览器来源头时仍要求同源且非跨站。
- **认证优先级**：请求带 `Authorization` 时只按 Bearer 校验，否则按 Cookie；不存在“Bearer 失败后回退 Cookie”。迁移接口只允许 Cookie 会话，Bearer（或带 `Authorization` 的请求）返回 `403 web_session_required`。
- **管理员密码二次验密**：敏感操作（旧版文本导出、备份导出/导入、v1 升级、Android 管理员密码回退与 Android 文本导出、迁移开始）要求再次提交 `ADMIN_PASSWORD`，使用与主登录隔离的限流：按客户端 IP 跨会话/设备 15 分钟 15 次（`reauth-ip:<ip>`）、按「会话/设备 + IP」15 分钟 5 次（`reauth:<principal>|ip:<ip>`），并按会话/设备跨 IP 15 分钟合计 30 次兜底（`reauth-principal:<principal>`）；三个桶同时生效、取较严者。超限指数退避（60 秒起，最长 1 小时）。空密码在进入计数前被拒绝；限流状态不可写或 CAS 耗尽时 fail-closed（至少等待 3 秒）。
- **二次验密预占顺序**：`verifyAdminPasswordForReauth` 依次预占 `reauth-ip:<ip>`（15 次/15 分钟）→ `reauth:<principal>|ip:<ip>`（5 次/15 分钟）→ `reauth-principal:<principal>`（30 次/15 分钟）→ 验密；任一前置桶已锁（`gate.blocked`）即直接返回 `429 too_many_attempts`（内部 `reason=rate_limited`），不再预占或消耗后续桶。已锁 IP 不会污染其他 IP 或跨 IP principal 的合法使用者额度；三个桶同时生效、取较严者，锁定与 fail-closed 语义不弱化；成功后清除本次三个桶。
- **主登录限流**：Web 与 Android 密码登录共享单 IP 15 分钟 5 次额度，成功后只清当前 IP 的计数；全站失败累计超过阈值只给失败响应增加延迟（最多 2 秒），不锁死管理员。限流状态加密持久化于 D1。所有 15 分钟桶在重置计数窗口前先判断活跃锁定期（`l > nowMs`），跨过计数窗口边界也不会提前解除未到期锁定；锁定到期后若未静默满一整个窗口则保留退避等级 `lv`（下一次锁得更久），`exp = max(w + 15 分钟, l + 15 分钟)` 防止清理提前重置 `lv`。
- **未认证端点宽松限流**：扫码轮询 120 次/分钟/IP、移动端刷新 60 次/分钟/IP、配对码兑换 30 次/分钟/IP；扫码创建每 IP 15 分钟 20 个；移动端配对码创建（`POST /api/mobile/pair/create`）每 IP 15 分钟 10 个。均与主登录隔离；`loose:*` 桶按自身窗口（1 分钟或 15 分钟）写 `exp` 并清理。
- **会话与设备撤销**：`POST /api/sessions/revoke-all` 在同一个 D1 batch 中删除网页会话、移动设备、配对码与扫码记录；失败则整组回滚并返回 `500`，不清 Cookie、不虚报成功。单个会话/设备清退失败同样返回 `500`。撤销全部后所有网页与移动令牌立即失效。
- **扫码登录**：90 秒一次性；`poll_secret` 只在网页内存；`approved` 后 `poll` 以 CAS 消费唯一一次；消费时先撤销请求携带的旧 Cookie 会话（尽力而为），再签发新会话；v3 的 `zk_sealed_key` 只在成功消费的响应中返回一次，记录随后删除。 客户端侧：Web 端扫码登录在服务端已签发会话后若状态核验、密钥解封/校验或数据读取失败，会以 best-effort 调用 `/api/logout` 撤销刚签发的会话；在途轮询在用户已离开或刷新二维码后才返回 `consumed` 时也立即尽力 `POST /api/logout`，不留下已登录但未解锁的会话。
- **扫码密钥的曲线校验（v1.4.1）**：`zk_sealed_key` 的 `epk` 与 Web `zk_public_key` 使用同一 `isValidZkP256PublicKey`：必须为 65 字节未压缩点 `0x04||X||Y` 且能作为 P-256 ECDH 公钥导入；长度/前缀不对或 off-curve 均返回 `400 invalid_zk_sealed_key`，不把任意 65 字节当作合法临时公钥存储或中转。
- **v3 标签目录的并发控制**：`vault_meta.zk_tags.updated_at` 即 `tagsVersion`。finalize 首次成功写入时为 1；`GET /api/zk/records` 的全量与增量响应都在顶层下发当前 `tagsCiphertext` 与 `tagsVersion`（`/api/zk/status` 不含），`PUT /api/zk/tags` 必填整数 `version >= 0`。`version=0` 只能在目录不存在时首次创建（`ON CONFLICT DO NOTHING`，不会覆盖并发创建）；`version>0` 以 `WHERE key='zk_tags' AND updated_at=?` 做 CAS，成功返回 `tagsVersion:version+1`。版本不匹配返回 `409 {error, code:"tags_version_conflict", currentVersion, tagsCiphertext}` 且不修改目录。客户端收到 409 不得用旧版本盲写或静默覆盖：必须用响应或回源 `GET /api/zk/records` 的最新密文解密目录，在本地合并/重放本次意图后以 `currentVersion` 重试（Web 最多 4 次，Android 最多 3 次；最新密文无法解密即中止，重命名/删除冲突不自动覆盖）。目录上限 20，两端容量策略不同：**Web** 纯新增/并入冲突时用 `zkMergeTagsForCapacity(preferred=本端请求, incoming=服务器最新)` 优先保留本端请求，可能取舍服务器原有标签，必须在 toast/tagError 明示 `droppedTags` 与容量警告；请求标签仍放不下或原始请求超过 20 个时抛 `TAGS_CAPACITY_CONFLICT`，0 次 PUT、版本不变、保留原目录并报错。账号保存/导入触发的目录并入同样提示容量取舍或失败，已写入账号不回滚。**备份恢复容量 Low 已修，是显式例外**：Web `normalizeBackupPayload` 保留归一化前 `tagsAll`/`droppedTags`/`recordDroppedTags`（`normalizeTags` 仍限 20），恢复把「已有目录 + 备份顶层完整 tags + 记录 tags + 记录超限证据」的完整并集送入 `zkPersistTags(...allowPartialCapacity:true, requestedTags:完整清单)`，目录仍硬上限 20，按「已有目录 → 备份顶层顺序 → 记录标签」保留前 20，返回 `droppedTags`/`capacityWarning`/`tagsWarning`；记录及记录内 tags 全部导入，但目录未完整同步时保留弹窗+error toast 明示“记录已写入，标签目录未完整同步…未能纳入目录的标签…请清理后重试/收敛”，不报普通恢复成功，不能称所有恢复目录完整。**Android** 的 `pushTags` 在候选归一化后双重校验：`required` 全部保留，且不得挤掉非本次明确 `removed` 的服务器已有标签；任何不满足即 `409 tag_limit_conflict`，不 PUT 截断目录、不计成功，不用 Web 式取舍。满 20 时重命名替换旧名（旧名有意移除）仍可成功；账号保存后的目录自动合并为 best-effort，满载不写截断目录，账号保留标签，目录元数据待腾空后收敛且不回滚账号；但**备份恢复不再吞掉目录失败**：`mergeRestoredTags` 把备份顶层 tags+记录 tags 的完整并集送入容量判定，`tag_limit_conflict`/同步失败返回含缺失数量/名称的 `tagWarning` 并进入 `warnings`，记录及 `record.tags` 仍导入（21 条含第 21 个标签均保留），目录未完整同步时 `BackupImportResponse.ok=false`，UI/错误显示告警而非普通成功，需清理标签后重试收敛。`tagsVersion` 独立于记录 `cursor` 与行 `version`，客户端需将其随离线快照持久化（旧快照缺省 0 仍可读）。详见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 第 3.3 节与 [API.md](API.md) 的 `PUT /api/zk/tags`。
- **客户端 IP**：生产只信任 Cloudflare 边缘写入的 `CF-Connecting-IP`，忽略 `X-Forwarded-For`；缺失归入 `unknown` 桶。只有 `ALLOW_INSECURE_LOCAL_DEV=true` 且回环主机时本地运行器才允许回退到 `X-Forwarded-For`。
- **HTTPS**：只信 Worker 实际收到的 URL 协议，不信任 `X-Forwarded-Proto`；非 HTTPS 生产请求 `403`，缺失/不合法配置 `503`；HSTS 只在 HTTPS 响应输出。

## 5. 管理员密码策略

- **最低 6 位是兼容策略，不是推荐强度**：`validateAdminPasswordStrength` 接受长度 ≥6 且同时含大写字母、小写字母、数字、非字母数字特殊字符的 `ADMIN_PASSWORD`，以兼容既有部署。**生产环境强烈建议使用至少 12 位的随机密码**（更长更佳，使用密码管理器生成），并确保不与其他站点或用户密钥复用。
- `ADMIN_PASSWORD` 是服务器的最终访问凭证：持有它的人可以登录、管理设备会话、在 legacy 模式下读取全部明文，并可在 Web 端发起迁移。在 v3 模式下，仅凭管理员密码不能解密已有 v3 数据（仍需用户密钥），但可以访问服务器管理面、改变部署配置，或（若同时控制 Cloudflare 账号）替换 Worker 代码；`active` 后 API 不允许再次迁移，也不会因此恢复明文。请像保护根密码一样保护它。
- 不要用管理员密码作为 v3 用户密钥或备份口令的默认值；迁移界面明确将二者分开。
- 修改 `ADMIN_PASSWORD` 会改变会话与令牌签名材料：所有现有网页会话和移动端令牌立即失效，需要重新登录。它不会重新包装 `VaultKey`，v3 用户仍用原用户密钥解锁。
- 省略或弱化该策略会使 Worker 以 `503` 拒绝服务；错误页面不会回显密钥实际长度。

## 6. 服务端密钥与轮换语义（fail-closed）

### 6.1 影响范围

| 操作 | v3 账号密文 | v2 账号密文 | 网页会话/移动令牌 | 限流、配对码、扫码记录 |
|---|---|---|---|---|
| 修改 `ADMIN_PASSWORD` | 不变（`VaultKey` 保护） | 不变（`ENCRYPTION_KEY` 保护） | 全部失效（签名材料包含两者） | 索引不变；`reauth` 校验使用新密码；旧会话计数不再可用 |
| 修改 `ENCRYPTION_KEY` | **不变**，仍由 `VaultKey` 保护 | 无法解密，须配置 `ENCRYPTION_KEY_OLD` 回退并重写 | 全部失效（签名材料与 `keyedIndexId` 变化） | 索引/密文失配，全部按失效处理（fail-closed） |
| 修改 `ENCRYPTION_KEY_OLD` | 不影响 | 仅影响旧密钥回退读取 | 不参与 | 不影响 |

- `keyedIndexId(env, domain, value)` 仅绑定 `ENCRYPTION_KEY`；会话/限流/设备/配对码/扫码记录的主键与解密密钥均依赖 `ENCRYPTION_KEY`。轮换后旧记录不可读、不可命中，等价于失效，随后由后台维护清理；不会静默放行或降级到明文。
- **这是有意的 fail-closed 行为**：任何修改 `ADMIN_PASSWORD` / `ENCRYPTION_KEY` 的维护都应安排在维护窗口，并准备让所有用户重新登录、重新绑定手机（如需）、重新生成扫码登录。v3 数据不会因此丢失，但旧 v2 数据在完成重加密前会读不出来。
- **不要在进行 v2 → v3 迁移期间轮换任一项密钥。** 迁移中途更换 `ENCRYPTION_KEY` 会让尚未转换的旧记录无法解密（`422 migration_record_unreadable`）并同样使当前会话失效；请先恢复原密钥或用备份回滚后重试。

### 6.2 v2 密钥轮换步骤（`ENCRYPTION_KEY_OLD`）

仅 legacy 模式需要执行；v3 已启用时旧 `/api/backup/*` 与 `/api/maintenance/upgrade-v1` 均被 `426` 拦截，不存在经这些接口的轮换路径。

1. 备份 D1，并确认当前 `ADMIN_PASSWORD` 可用。
2. 将原密钥临时放入 `ENCRYPTION_KEY_OLD`，把 `ENCRYPTION_KEY` 改为新的 ≥32 字节高熵随机值；重新部署。此时旧会话/令牌失效，需重新登录。
3. 旧记录与自定义标签元数据通过 `ENCRYPTION_KEY_OLD` 只读回退解密；调用 `POST /api/maintenance/upgrade-v1`（`dryRun:true` 先核对 `pendingCount`，再 `dryRun:false`）把 v1/旧密钥/旧上下文的 `muse_accounts` 记录及 `vault_meta.custom_tags` 元数据一并重写为新密钥的 v2 密文。备份恢复同样可借助回退密钥读取旧备份，并以当前新密钥重新入库（`usedOldKey:true`）。
4. 确认没有遗留 `used_fallback_key`/`legacyV1Count`/待升级记录，并验证列表、TOTP、文本导出、备份恢复均正常。
5. **移除 `ENCRYPTION_KEY_OLD`** 并重新部署；再确认旧密钥不再可用。旧备份若仍由旧密钥加密，需先用回退密钥恢复并重新导出为新备份后再移除。

### 6.3 v3 下关于 `ENCRYPTION_KEY` 的说明

账号与标签的 v3 密文由 `VaultKey` 保护，轮换 `ENCRYPTION_KEY` 不会改变它们，也不会使用户密钥失效。但 `ENCRYPTION_KEY` 仍保护/索引会话、设备记录、配对码、扫码记录（含待审批的 `zk_sealed_key`）与限流状态，并参与令牌签名：轮换后所有人需重新登录（`ADMIN_PASSWORD` 不变时可用原密码），未完成的扫码需重新生成，限流计数重新开始。若旧 v2 数据尚未迁移且仍要保留，必须先按 6.2 处理，否则那些旧记录将不可读。

## 7. 迁移与升级门禁

- 状态：`legacy`（缺省，旧实例）→ `starting`（库内为约 30 秒的 `starting:<token>:<expiry>` 初始化租约）→ `migrating` →（库内短暂 `migrating:<owner>` owner token，读取时归一为 `migrating`）→ `active`。`readZkVaultState` 把两种内部值分别归一为 `starting` / `migrating`，不会把随机 token 暴露给 `/api/session`、`/api/zk/status`。`zk_enabled` 只在 finalize 的原子 batch 中写入 `true`；`state` 由 `enabled` 与 `zk_state` 推导，存在“enabled 为真但 state 未更新”的中间态时按 `active` 处理；`starting` 与 `migrating` 都按未启用处理（`zk_enabled:false`，不下发 `keyBundle`）。
- **开始迁移**：需要 Web Cookie 会话 + CSRF + 管理员密码二次验密。为防止清单被旧写撕裂，start 先以单条条件写认领约 30 秒的 `starting` 租约（库内 `starting:<token>:<expiry>`）：认领后存储层立即拒绝旧格式写入，之后才读取并冻结 ID 清单、发布密钥包并切到 `migrating`。并发 start 只有一个赢家（`201`）；其它请求若看到已发布的 `migrating` 则返回赢家的密钥包与 `resumed:true`（`200`），若仍处于对方的 `starting` 租约内则返回 `409 migration_start_in_progress`（`retryAfterSeconds`），稍后重试即收敛到 `200 resumed:true`；初始化进程崩溃时租约到期后可被下一次 start 以 CAS 原子接管，不会永久卡死。`migrating` 状态重放返回既有密钥包，绝不覆盖；`active` 后永远 `409 zk_already_enabled`。旧实例不会被自动迁移。 **v1.4.1 预检与回滚**：在持有 `starting` 租约后、正式切为 `migrating` 冻结之前，先只读预检 `muse_accounts` 与 `custom_tags` 是否全部可读——合法 `v3.` 行跳过解密但仍校验信封，损坏的 `v3.` 信封或旧记录解密失败归 `migration_record_unreadable`（仅含记录 ID/计数），`custom_tags` 经 `loadSavedCustomTagsResult` 无法解密归 `tag_metadata_unreadable`（仅固定文案）。任一坏时只用一个 batch，且仅当 `zk_state` 仍严格等于本请求 `claimToken` 才删除可能遗留的 `zk_key_bundle`/`zk_migration_manifest` 并回滚 `legacy`，随后返回 `422`；租约已被接管、赢家已 `migrating` 或已 `active` 时按当前状态返回 `409` 或 `200 resumed`，绝不覆盖赢家。坏旧数据因此不会把迁移卡死或留下半迁移。另：`starting` 租约窗口内旧业务接口及扫码创建也归 `migration_in_progress`（旧业务接口 `426`、扫码创建 `409`）；`migrating` 仍 `migration_in_progress`，仅 `active` 为 `client_upgrade_required`。
- **迁移中**：`zk_enabled=false`，`zk_state=migrating`；旧 v2 业务接口（`/api/accounts*`、`/api/tags`、`/api/totp`、`/api/backup/*`、`/api/maintenance/upgrade-v1`）对一切客户端返回 `426 migration_in_progress`；`POST /api/qr-login/create` 返回 `409 migration_in_progress`；`/api/zk/records` 只返回已转换的合法 `v3.` 行供核对，`POST/PUT/DELETE` 被 `409 zk_not_enabled` 拒绝；`source` 绝不返回 v2 明文以外的行，遇到无法解密的旧行（`422 migration_record_unreadable`）、无法解密的旧标签元数据 `custom_tags`（`422 tag_metadata_unreadable`）或损坏的 v3 行（`409 zk_state_corrupt`）即停止并保留现场。
- **存储层门禁（防 TOCTOU）**：路由层的 `426` 之外，D1 触发器 `trg_zk_guard_account_insert/update/delete` 与 `trg_zk_guard_legacy_tag_insert/update` 在 `zk_state <> 'legacy'`（包括 `starting:…` 初始化租约与 `migrating:…` owner token）时对任何非 `v3.` 的账号写入/删除或旧 `custom_tags` 写入直接 `ABORT`（`zk_legacy_write_blocked`，API 读取状态时显示为 `starting`/`migrating`），由顶层映射为 `426 client_upgrade_required`。即使旧写请求在迁移开始前已通过路由检查、直到迁移完成后才结束读取请求体，也无法写入 v2 数据或删除已转换的 v3 行；旧删除 SQL 仅匹配 `payload NOT LIKE 'v3.%'`。迁移把 v2 条件更新为 v3 与 start/finalize 自身的条件写不受影响。旧 `vault_meta.custom_tags` 损坏时，所有依赖它的写路径（标签 CRUD、带标签的账号新增/更新、按自定义标签批量导入）在写入前返回 `422 tag_metadata_unreadable` 且不覆盖原密文。
- **分批写入**：每条记录的密文更新与对应 `zk_changes` 日志插入在同一原子组；条件 `version=? AND payload NOT LIKE 'v3.%'` 保证不重复转换、不覆盖并发更新。冲突在 HTTP `200` 的 `results[].ok:false` 中逐条返回，客户端重新拉取 `source` 后继续。
- **完成核对**：服务端在 finalize 前独立验证全部行为合法 `v3.` 信封、行数与冻结清单一致、ID 摘要一致；不通过返回 `409 migration_incomplete` 且不启用。首次 finalize 必须提交合法的加密标签目录 `tags_ciphertext`（空标签列表也要提交空列表的 v3 密文），缺失/非法返回 `400 invalid_tags_ciphertext` 并保持 `migrating`。客户端在调用 finalize 前还会自行解密全部 v3 记录并核对条数、ID 与每条字段可解析，不一致不调用 finalize。成功后用一个带一次性 owner token 的 D1 batch 原子写入 `zk_tags`、删除旧 `vault_meta.custom_tags`、写 `zk_enabled=true`、`zk_state=active` 并删除冻结清单；不存在“部分启用”的窗口，也不留下服务端可解的旧标签元数据。并发/迟到的 finalize 因 owner 条件不匹配而不会覆盖已启用后客户端写入的新 `zk_tags`，只能幂等返回 `already:true`，或在未启用时得到 `409 migration_finalize_conflict`。 **v1.4.1 owner 清理顺序**：batch 调整为「认领 owner → 写 `zk_tags` → 删除 `custom_tags` → 写 `zk_enabled` → 在切 `active` 之前以 `EXISTS (zk_state=owner)` 条件删除 `zk_migration_manifest` → 最后切 `active`」。manifest 只能由仍持有租约的赢家清理；并发败者的后续条件写（含该 DELETE）全为假，不能误删赢家的 manifest。正常路径仍清理；最终 `active` 的 `meta.changes` 判定调整到对应结果索引（第 6 条），并继续以写后重读确认 `active`，否则 `500 migration_finalize_unverified`。
- **不可回退**：`active` 后迁移入口在 Web 永久隐藏，`start` 永久拒绝。要回到 v2 只能在迁移前用备份恢复旧数据库；迁移后的 v3 数据只能由 v3 客户端读取或从 v3 备份恢复。
- **旧客户端**：旧 Android 调用旧业务接口收到 `426 client_upgrade_required`（`min_version: "1.4.0"`）；旧 App 若尝试批准 v3 二维码，缺少 `zk_sealed_key` 同样 `426`；`approve` 还会拒绝服务器已启用 v3 但记录不带 `zk_public_key` 的旧二维码。Android 1.4.0 在 `migrating` 下不调用旧接口，仅提示在 Web 完成迁移。
- **迁移前必须**：备份、确认 `ENCRYPTION_KEY` 可用、设置并离线保存用户密钥、确保需要访问数据的 Android 设备可升级至 1.4.0、选择维护窗口。**迁移中不要**：轮换任一 Secret、删除或改写 D1 行、同时用旧 App 写入（会被门禁拒绝）、关闭浏览器后忘记用户密钥。

## 8. Android 本机安全

- **令牌与设置存储**：`EncryptedSharedPreferences`（AndroidX Security Crypto，AES-256-GCM 主密钥）保存服务器根地址、deviceId、令牌、过期时间、外观/自动锁/截屏保护/生物识别锁设置、离线封装 `VaultKey` 的 IV 与密文、离线最近同步时间。凭据保存使用同步 `commit()`，返回失败时调用方不得进入保险箱。管理员密码、用户密钥、`VaultKey` 明文、账号明文不写入该存储。Keystore/密文损坏时仅清理本应用加密首选项及主密钥别名后重建并要求重新登录，不降级为明文。
- **网络与 DNS 解析策略**：`ServerAddress` 仅接受公网 HTTPS 根地址，拒绝 `http://`、路径/查询串/片段/用户信息、回环/私有/链路本地/CGNAT/组播/文档/保留 IP 字面量、单标签主机、本地保留域名与常见 DNS 重绑定通配域名；OkHttp 禁用重定向（`followRedirects(false)`、`followSslRedirects(false)`）；生产客户端统一安装 `PublicOnlyDns` 自定义 `Dns`：系统解析后要求结果非空且**每一个** IPv4/IPv6 地址均为公网，任一非公网即整体拒绝（`UnknownHostException`，不返回部分结果）。拒绝回环、私有、链路本地、CGNAT、未指定、组播、广播、文档/基准测试/保留段及非全球单播；IPv4-mapped、NAT64、6to4 等按内嵌 IPv4 判定，Teredo、ORCHID/ORCHIDv2、ULA、站点本地、IPv6 文档/discard 等范围亦拒绝。没有面向生产的内网或回环解析例外；`usesCleartextTraffic=false` 与 `network_security_config` 禁止明文。`AppJson` 非宽松解析，错误响应体限长读取。**盲写透明重放防护**：`NetworkHub` 通过 `createVaultCallFactory` 把 `/api/zk/records`、`/api/zk/tags` 的 POST/PUT/DELETE 盲写分流至配置了 `retryOnConnectionFailure(false)` 的客户端，使 OkHttp 在请求已写出但响应丢失时不会跨 route 透明重放同一写请求；同时保留可重复发送的请求体（不使用 `isOneShot()`），确保 Access Token 过期收到 `401` 后 `TokenAuthenticator` 完成刷新并重试能够正常完成。即使外部代理或旧客户端仍触发重放，引擎也把所有 409 等无法确证未应用的失败按不确定处理，绝不自动删除新副本。该防护由 JVM 端到端 OkHttp 401 刷新重试与故障注入单测覆盖。
- **令牌注入、刷新分类与 origin/会话代际绑定**：`AuthInterceptor` 在 `SessionManager` 的凭据锁内同时读取当前 origin、代际与 Access Token，只在请求 origin（规范化为 `scheme://host:port`）与当前已保存服务器 origin 完全相等时注入 Bearer，并给请求打上仅存在于进程内存的 `SessionTag(origin, epoch, requestId)`；不同 origin 的请求带无效代际标记，绝不携带当前令牌。`TokenAuthenticator` 只在请求 origin、标签 origin 均等于当前服务器且标签 `epoch` 等于 `SessionManager` 当前凭据代际时才刷新或复用当前令牌；旧服务器或旧会话代际的迟到 `401` 不刷新、不复用、不重放新 token，由外层改写为可重试的 `409 session_changed`。刷新结果显式为 `RefreshOutcome.Success`（拿到新 Access Token 后重试原请求）、`RefreshOutcome.Revoked`（仅刷新端点明确 HTTP `401`；`SessionManager.expire()` 递增代际、取消在途调用、清凭据并广播 `SessionEvent.Expired`，由 ViewModel 统一擦除离线副本）和 `RefreshOutcome.Transient`（断网/超时、`403`、`409`、`429`、`5xx` 等；保留 Refresh Token 与离线副本，`SessionFailureInterceptor` 把原始 `401` 改写为携带临时错误状态的可重试非 401 错误，且只匹配同一请求尝试（origin、epoch、requestId 均相同），不触发吊销判定）。`403` 从不视为吊销。`/api/mobile/reauth` 的管理员密码错误 `401 invalid_password` 不触发刷新；`409 refresh_conflict` 表示良性并发 CAS 未写入，可用同一 Refresh Token 重试，不擦除离线数据。`SessionManager` 的凭据锁串行化 Bearer 注入、刷新提交、新登录保存与过期清理；刷新请求在发送前、响应落盘前都校验 origin 与代际，logout/切换服务器/新登录后旧刷新结果不会写回新会话，旧代际的刷新 `401` 仅在 `expireIfCurrent` 确认仍是当前会话时才清凭证；新 Refresh Token 通过 `SecureStore` 同步持久化，保存失败时回到登录页。
- **刷新临时失败按请求隔离与相邻迟到 `401`（AV-B01/A03）**：`TransientFailureRegistry` 取代单槽，在 `credentialLock` 内按完整 `SessionTag(origin, epoch, requestId)` 保存刷新临时失败；`note` 拒绝空 requestId、旧 origin 或旧 epoch；`consume` 在同一锁内原子校验当前 tag 并只移除、返回本请求自己的标记，绝不读取或清除其他请求的标记，也不全局清空；logout/切换服务器/新登录/吊销换代统一清空。`ApiException.sessionTag` 从真实发生错误的请求读取。`ZkVaultEngine.zkCall` 对业务 `401`（非 `invalid_password`）调用 `onRevoked(error)`：生产接 `NetworkHub.expireSession(error)=session.expireIfCurrent(error.sessionTag)`，仅当该请求仍属当前 origin+epoch 才吊销并原样报告 `401`；已换代（或 tag 缺失/回调失败）则返回 false、映射 `409 session_changed`，绝不清除新会话。相邻请求的迟到 401 不会取到其他请求的临时失败标记，也不会错误吊销新会话。这些由纯 JVM 真多线程登记表测试、tag 传递/策略测试与假 API 引擎测试覆盖；无 MockWebServer 离线依赖，未做真实 OkHttp 并发交错或真机验证。
- **导出写盘授权（SAF）**：`ActivityResultContracts.CreateDocument` 会让 Activity 进入 `ON_STOP`；v3 仍无条件锁定并清零 `VaultKey`，界面 `remember` 也按敏感状态规则清空。加密备份的「保存 .json 文件」与文本导出的「保存为 .txt」都经由 `ExportWriteAuthorizer` 的一次性授权写盘：待写载荷只保存在 ViewModel 依赖的内存槽位（不进入 StateFlow、Bundle 或 `remember`），TTL 2 分钟；`beginSafExport` 生成不可猜测的 token，根部 launcher 实际启动选择器前必须 `markPickerLaunched(token)` 声明；只有该已声明授权遇到的第一次 `onHostStop` 会保留载荷，普通切后台、未声明启动、或授权期间第二次 onStop 立即清除；`onPickerResult` 只在同一 kind、URI 非空、未过期且未经历超过一次 onStop 时一次性返回载荷并立即清空，随后由 `ExportSink.writeText` 对系统本次返回的 URI 截断写一次；取消、过期、不匹配或写入失败都会提示未保存。两种导出都由根部 `VaultScreen` 的 SAF launcher 发起（`jsonExportLauncher` 对应 kind `backup`，`textExportLauncher` 对应 kind `text`）；系统选择器触发的 `onStop` 仍会锁定保险箱，但不会夺走这一次已授权写盘。`OneShotPayload` 旧辅助类仍保留在源码/单测中，但当前生产导出路径已不再使用。
- **导入选择授权（SAF，M-6/R-M6）**：v3 的备份 JSON 与 `.txt` 导入由根部 `VaultScreen` 的 `OpenDocument` launchers 承接（`backupImportLauncher`、`textImportLauncher`），legacy 仍用 Sheet 内本地选择器。`SafImportAuthorizer` 在点击选择文件时 `begin` 一次性 token，绑定 kind（备份/文本）、规范化服务器 origin 与文本导入目标分组，TTL 3 分钟；状态为 `PICKING → READING → READY → 取走/清槽`。根部实际 `launch` 前必须 `markPickerLaunched(token)`：仅“已声明启动、仍为 PICKING、第一次 `onStop`、未过期”被容忍；该 `onStop` 下 v3 仍自锁并清 `VaultKey`、Sheet 仍关闭。普通后台/未声明启动、第二次 `onStop`、错 kind、取消、重复结果、过期、错 token 不返回载荷、登出/吊销/无会话/`onCleared` 取消、READY 后再遇 `onStop` 等均 fail-closed（清槽或拒绝取走；错 token/错 kind 的 `takeReady` 不读取字段）。受限读取成功后文本只在该授权器内存槽的 `READY` 状态；`StateFlow` 仅非敏感 `token/kind/expectedUrl/targetTag` 元数据，文件名与内容不进入 `StateFlow`、Bundle 或 `remember`。解锁后根部依非敏感元数据重开 `BackupSheet` 恢复备份，或先切回原目标分组再重开 `TextTransferSheet` 恢复文本，由 Sheet 用同一 token/kind 与当前 origin 原子取走并清槽，随后仍由用户在界面确认导入。切换 origin 或取消/过期即丢弃，不跨服务器或会话复用。**该流程已按代码接线并通过纯 JVM 授权器测试，未做真机/OEM SAF 时序验证。**
- **明文的生命周期**：`VaultKey` 与解密后的记录只存在于 `ZkVaultEngine` 内存缓存；`lock()` 清零 `VaultKey` 并清空缓存、标签密文、`tagsVersion` 与 cursor，`resetCompletely()` 连同密钥包与校准时钟一起清理。v3 解锁（用户密钥 PBKDF2、硬件解封、离线快照解密）受 `UnlockEpochGuard` 守护：每次新尝试 `begin()` 递增代际；`ON_STOP`/锁屏/退出/吊销/切换会话 `invalidate()` 并取消 `zkUnlockJob`；异步完成仅在代际仍当前、应用在前台、未被应用锁锁定、仍登录且模式仍 Active 时才提交 `zkUnlocked` 并加载数据；失效的旧尝试只有在仍是最后发起者（`ownsCleanup`）时才清零可能已装载的 `VaultKey`/缓存，若已有更新的解锁尝试则必须完全静默，不能清掉新尝试的密钥或改写其 UI。v3 下任何 `ON_STOP`（包括 PBKDF2/下载/硬件解封在途、`zkBusy`）都无条件锁定；联网同步结果写回界面前也复查同一组条件。`SensitiveStateGuard` 清理界面敏感状态；登录页管理员密码只存在于当前组合的 `remember`（不进入 ViewModel 状态、`StateFlow` 或 Bundle），提交时先清空输入框，切后台/锁屏/离开登录页即清空；网页登录批准回退与导出/恢复密码框同样在 `ON_STOP` 清空。用户密钥输入不进入任何 `StateFlow`，在 `ON_STOP` 时清空。退出时先同步清零内存 `VaultKey`/解密缓存、TOTP/reveal、待导出授权并尽力清剪贴板，再异步清理离线包、Keystore、SecureStore 与凭证并尽力执行服务端撤销；本地清除结果逐项校验，未全部确认时明确提示未完成，不虚报成功。离线只读时由 ViewModel 在调用引擎/仓库前拒绝所有业务写入、备份/恢复与导入导出（返回 `offline_read_only`），离线面板同时禁用相应入口。待确认的创建/剥离尝试只保存于内存（Web `pendingCreates` 仅 id+密文；Android `PendingCreate`/`pendingDetaches` 仅内存标记），lock/wipe/reset 清标记但**不删除服务端数据**，之后回源按真实状态恢复显示；这不是跨进程幂等日志。
- **旧版 TOTP 预取的分批与代际**：legacy 模式服务端 `/api/totp` 由 `TotpFetchPolicy` 按每批 40 个 ID 分批（上限 50），合并全部结果后才一次性写回；每个分片请求前后与最终写回前都校验分页/分组代际（`pageGeneration`）、仍登录、仍在前台、模式未变且（Active 时）仍解锁。任一片失败则整批不写回并保留上一批窗口；切后台、切换分组/搜索/排序、锁定或重新登录后的迟到响应不会覆盖当前状态。v3 的 TOTP 由 `ZkVaultEngine.getTotp` 用本机单调时钟与服务器校准时间本地计算，不请求 `/api/totp`。
- **离线快照的存储与完整性**：快照 JSON 明文结构为 `{"format":"accountvault-offline-v3","version":1,"baseUrl","savedAt","cursor","tagsVersion","keyBundle","tagsCiphertext","records":[{"id","version","createdAt","updatedAt","ciphertext"}]}`，只含密文与元数据，不含明文账号；`tagsVersion` 为标签目录 CAS 版本（旧快照缺省 0 仍可读，出现时必须为非负数值）。`KeystoreSnapshotCipher` 使用别名 `av_offline_snapshot_pkg_v1` 的非导出 AES-256-GCM 密钥；磁盘 blob 为 `AVOF` 魔数 + 版本(1) + IV 长度(12) + 随机 IV + 密文 + 16 字节标签，AAD 固定。`OfflineSnapshotStore.writeAtomic` 先在内存完成加密并校验大小，再写入同目录唯一临时文件、`flush` + `fd.sync()`，最后 `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)`（不支持时退化为同目录替换）；任一步失败都清理临时文件并保留旧目标。读取严格校验大小、魔数、版本、IV 长度与 GCM 标签，失败不改写现场；解码严格校验 UTF-8、JSON 字段类型、`format`/`version`、记录 ID/版本/`v3.` 前缀与 `baseUrl` 一致（跨服务器快照视为不可用并清理）。明文快照上限 16 MiB，密文上限 16 MiB + 4096 字节；临时文件前缀 `vault_snapshot.v3.tmp.`，删除/清理只触碰目标文件与本前缀临时文件。
- **离线快照写入/擦除的串行化（严格二选一与防迟到写回）**：在线模式与离线模式严格二选一——在线模式仅实时同步云端，不保留或自动刷新离线快照（启动兜底清理残留离线包）；仅当用户在「离线模式」显式打开开关（`enableOfflineModeSnapshot`）时才全量下载并落盘快照。`OfflineSnapshotCommitter` 用同一把互斥锁与单调 `offlineEpoch` 串行化快照提交与清除：`enableOfflineModeSnapshot` 在锁内同步完成包密钥准备、`writeAtomic` 落盘与 `offlineLastSyncAt`/`offlineMode=true` 持久化，元数据写入失败时在锁内回滚删除快照并返回失败。关闭开关切回在线模式（`switchToOnlineMode`）先联网核验状态与密钥包并拉取云端实时数据，确认成功后再经 `OfflineSnapshotCommitter.wipe` 删除快照、临时文件与包密钥别名，同时保留独立的 `OfflineKeyWrap` 硬件封装。`clearOfflineStorageOnly`（吊销/退出全清）对快照、临时文件、硬件别名、包密钥别名与 SecureStore 分两轮尽力清除并逐项校验，返回 `OfflineCleanupResult`；`complete=false` 时上层如实提示未完成并请用户重试，不把未确认的清除报告为成功。
- **离线硬件解封**：`OfflineKeyWrap` 独立于应用启动锁/网页批准密钥，auth-per-use（API 30+ 允许 `BIOMETRIC_STRONG | DEVICE_CREDENTIAL`，API 26–29 仅强生物识别，负按钮“使用用户密钥”）。包装与解封都必须把 `Cipher` 原样放入 `BiometricPrompt.CryptoObject`，并且只有返回的是同一 `Cipher` 实例且 `doFinal` 成功才接受；`VaultKey` 的临时副本在 `finally` 清零。解封得到的 32 字节必须再经密钥包 `keyCheck` 常量时间校验（`ZkVaultEngine.adoptVaultKey`），用户密钥离线解锁同样由 `unlockKeyBundle` 校验 `keyCheck`；不匹配即锁定并拒绝进入。**失败清理按 `OfflineWrapPolicy.shouldClearStoredWrap = !isRetryable`**：只有永久失败 `KEY_MISSING`、`KEY_INVALIDATED`、`KEY_UNRECOVERABLE`、`AUTH_TAG_MISMATCH`、`WRAP_MALFORMED` 清 `SecureStore` 旧封装并删除别名（`ZkGateDialog` 与启用封装回调按此分流），再回退用户密钥；`USER_NOT_AUTHENTICATED`、`CIPHER_MISMATCH`、`CRYPTO_ERROR` 保留原封装与别名，报可重试失败，不把本次未完成的封装标记为成功。`WRAP_MALFORMED` 用于封装的 Base64/长度等格式损坏（`beginUnwrap` 在访问 Keystore 前拒绝），`finishUnwrap` 返回的 `Cipher` 长度异常也走同一失败分类/策略；普通 GCM 标签不匹配归 `AUTH_TAG_MISMATCH`。启用/更新离线包时若硬件封装或写入任一步失败，不会留下“已启用”的假象。**v2 载荷**：`0x02 || SHA-256(UTF8("AccountVault|offline-vault-key-wrap|v2|" + baseUrl))(32B) || rawVaultKey(32B)`（65 字节），认证成功后单次 `doFinal()` 加密，密文 81 字节（含 16 字节 GCM 标签）、IV 12 字节；不调用 `updateAAD`，以域哈希常量时间绑定 `baseUrl`；解封兼容旧 v1 的 48 字节密文（认证成功后补 v1 AAD）。安全设置「快捷生物识别解锁（零知识）」提供独立于在线/离线模式的开启、重新封装与清除入口；`beginUnwrap` 只加载已存在密钥，缺失返回 `KEY_MISSING`，绝不隐式新建。**Keystore/BiometricPrompt 真机行为与失败分类仅由 JVM 策略/格式单测覆盖，未真机验证。**
- **应用锁与离线硬件封装单锁合一（v1.4.1）**：纯策略 `HardwareUnlockPolicy.appLockPlan` 仅在 `zkMode=Active`、本机存在已存储 `OfflineKeyWrap` 且保险箱仍锁定时选择 `OFFLINE_WRAP`；`Legacy`/`Unknown`/`Migrating`、Active 尚无有效封装或 Active 已解锁一律沿用既有 `AuthCrypto`。冷启动时 `/api/zk/status` 尚未返回则先不发起生物识别，等模式明确后再选路；查询失败按 `AuthCrypto` 走旧路径，由 `ZkGateDialog` 展示重试。`MainActivity.startHardwareVaultKeyUnlock` 以 `OfflineKeyWrap.beginUnwrap(baseUrl, wrap.iv, wrap.ciphertext)` 生成绑定 `CryptoObject` 的 `BiometricPrompt`；成功回调 `finishUnwrap` 必校验返回的是同一 `Cipher` 实例且 GCM 认证/长度校验通过，才得到 raw `VaultKey`。仅当仍在前台、同一会话/origin、Active 且尚未解锁时，先恢复前台并解除应用锁遮罩，再调用 `unlockZkWithVaultKey(raw, viaAppLock=true)` 在 IO 线程装载；`viaAppLock=true` 期间 `ZkGateDialog` 只显示被动“正在解锁保险箱”，不弹第二道用户密钥输入。raw 不进入 UI 状态：repository 复制后由 ViewModel 协程 `finally` 清零，状态失效/后台回调立即清零且绝不在后台提交；同一 `VaultKey` 还要通过 `adoptVaultKey` 的 `keyCheck` 校验。普通无 `onStop` 设备为完整单次流程；若系统确认页导致 Activity `onStop` 且成功回调迟到，后台只清 raw 并置 `authSucceededAwaitingForeground`，保险箱保持锁定、不标成功；回前台只解除应用锁遮罩，由门禁按当前状态重新验证（`onStop` 亦复位该等待标记并 `onAppLocked()` 清空库密钥）。`beginUnwrap`/`finishUnwrap` 失败复用 `OfflineWrapPolicy.shouldClearStoredWrap`：`KEY_INVALIDATED`/`KEY_MISSING`/`KEY_UNRECOVERABLE`/`AUTH_TAG_MISMATCH`/`WRAP_MALFORMED` 为永久失败，先清持久化封装与 Keystore 别名（`beginUnwrap` 失败经 `discardOfflineHardwareWrap` 确认清理完成后才交还 `ZkGateDialog`，清理未完成如实告警）再回退手动用户密钥；`USER_NOT_AUTHENTICATED`/`CIPHER_MISMATCH`/`CRYPTO_ERROR` 为临时失败，保留封装与别名、解除应用锁遮罩但保险箱仍锁定，由 `ZkGateDialog` 要求用户密钥或重试硬件解锁。即使系统认证成功，只要 `finishUnwrap` 未得到合法 raw 或 `keyCheck` 失败，也不得把保险箱标为解锁。
- **首次手动在线解锁后的自动硬件封装**：`HardwareUnlockPolicy.shouldOfferAutoWrap` 只在 Active、`unlockedWithUserKey=true`（用户密钥在线手动解锁成功，非硬件解封路径）、已开启生物识别锁、尚无有效硬件封装、已登录且非离线时成立；真正发起提示还由 `canStartAutoWrap` 要求待办令牌为当前解锁代际、前台、已解锁且未被应用锁遮挡；首次离线手动解锁不自动封装，联网后下次手动解锁可再引导。`AutoHardwareWrapEffect` 由一次性 `autoHardwareWrapToken` 驱动，`beginAutoHardwareWrap` 领取即清待办并再次检查无有效封装，`OfflineKeyWrap.beginWrap` 的同一 `Cipher` 放入 `BiometricPrompt.CryptoObject`；成功后在 `completeAutoHardwareWrap` 复核令牌归属、当前解锁代际、前台、未应用锁、已登录、Active 已解锁非离线、开启生物识别锁、尚无有效封装且服务器 origin 未变，才 `finishWrap` 并调用 `saveHardwareVaultKeyWrap` 仅保存独立硬件封装（不创建或保留离线快照）。取消/失败只清理属于该 token 的待办/在途标记并提示，不阻塞、不循环、不清 `VaultKey`，下次手动解锁仍可再提示一次；已有硬件封装或硬件解封路径不触发。代际 guard：`setForeground(false)`、`onAppLocked`/`lockZkVaultNow`、登出/吊销（`handleSessionExpired`）、模式切换或新的解锁会使待办/在途令牌失效；后台、锁库、换代后的迟到回调在提交前被策略拒绝，不触碰新状态、不把旧密钥标成功。`AutoHardwareWrapEffect` 另以本地 attempt 序号和 disposed 标记拒绝后台/销毁后的旧回调。
- **已销毁组合的迟到回调（v1.4.1）**：`WebLoginApprovalDialog.approveWithBiometric` 与 `MainActivity.AppUnlockPasswordDialog` 在认证/验密回调开头先检查 `disposed.get()`，再执行 `busy=false` 或后续成功/失败动作；已销毁对话框不再写状态，也不触发过期的 `onUnlocked`。
- **记录更新的服务端版本校验（v1.4.1）**：`ZkVaultEngine.putExisting` 在更新请求已返回、但服务端响应记录的 `version<=0` 时抛出 `ApiException(502, "invalid_server_version")`，**不按 `expectedVersion+1` 推算权威版本、不把未知版本写入本地缓存**，保留原记录/原版本并提示用户刷新核对，避免后续乐观锁带着伪造版本继续写。正数版本仍严格采用服务端返回值；仅返回的 ID 为空时回退本次写入 ID。该防护由 `ZkVaultEngineTest` 的 JVM 假 API 用例覆盖，非真机网络验证。
- **401 擦除**：业务请求路径把 HTTP `401` 且 `code != "invalid_password"` 判为远端吊销（`SessionRevocationPolicy`）；刷新路径只有 `/api/mobile/refresh` 明确返回 HTTP `401` 才由 `RefreshOutcome.Revoked` → `SessionManager.expireIfCurrent(tag)`（仅当仍是当前 origin+代际才清凭证）→ `SessionEvent.Expired` 判为吊销。`403`、`409`（含 `refresh_conflict`、`session_changed`）、`426`、`429`、`5xx`、网络错误、超时与管理员密码错误 `invalid_password` 均不得误擦离线副本；刷新临时失败时原本的 `401` 会被改写为可重试的非 401 错误。吊销触发后，ViewModel 的 `wipeRevokedOffline()` 先作废在途解锁、取消待导出授权并递增分页代际，调用 `wipeOfflineForRevocation()`（经 `OfflineSnapshotCommitter.wipe` 递增代际）清零内存引擎、删除离线快照及临时文件，清除 `SecureStore` 中离线封装与离线元数据，删除 `av_offline_vaultkey_wrap_v1*` 与 `av_offline_snapshot_pkg_v1` 别名，并清理登录凭证与剪贴板自有内容后通知界面退出；各步骤结果（含 `credentialsCleared`）经 `OfflineCleanupResult` 校验，未全部成功时界面明确警告“本机离线副本清除未完成”，不虚报成功。用户主动删除离线包只清除离线副本与相应密钥，不清除在线内存保险箱（需由调用方自行锁定）。
- **截屏与剪贴板**：`FLAG_SECURE` 与对话框/弹层的 `SecureFlagPolicy` 阻止截屏与最近任务预览（可在设置关闭）；剪贴板在可配置的 15/30/60 秒后清除，清除前用 SHA-256 摘要核对内容仍属于本次复制，避免误清用户后来复制的内容；Android 13+ 复制内容标记为敏感。
- **生物识别回退与应用锁窗口隔离**：应用锁激活期间不组合任何业务弹层、菜单或 `ZkGateDialog`，避免独立 Dialog 窗口盖住 `AppLockOverlay`，同时 ViewModel 在敏感读写与设置入口校验 `appLocked`。在线模式下应用启动锁或网页批准在 Keystore 不可用/失败时，可回退到应用内输入管理员密码（仅经 `/api/mobile/reauth` 送到服务器校验，不在本机保存）；离线模式下严格禁止发起联网 `/api/mobile/reauth`，应用锁回退提供重试本机生物识别/设备凭据或直接切换至用户密钥离线解锁（`ZkGateDialog`）。

**验证边界**：当前版本（v2.0.0，Android `versionCode` 10）**没有设备/模拟器/instrumented 测试，也没有真机真实网络验证**；以下真实运行时行为只经过 JVM 单测、编译/Lint、静态检查或 Node 仿真，未真机验证：AndroidKeyStore 的实际密钥生成/授权行为、`BiometricPrompt(CryptoObject)`（含 API 30+ 设备凭据）、`EncryptedSharedPreferences` 真实损坏恢复、真实 SAF `CreateDocument`/`OpenDocument` 的 `ON_STOP`、返回与解锁重开时序（含设备凭据/分屏）、真实系统 DNS/代理下的解析结果、真实 OkHttp 并发交错与刷新时序、Compose 在后台/锁屏时清空管理员密码、解锁或同步在途时的前后台切换、剪贴板清除与截屏限制、特定 OEM ROM 行为。`HardwareUnlockPolicyTest`（6 个）覆盖应用锁一次解封选路、永久/临时失败处置与自动封装起点/提交守卫；SAF 导入授权器由 `SafImportAuthorizerTest`（9 个 JVM 用例）覆盖，根部 launcher/Sheet 恢复已按代码核对；`TransientFailureRegistryTest`（7 个）是纯 JVM 真多线程登记表测试，`SessionSecurityTest`（11 个）覆盖 tag 传递/解析与策略，`ZkVaultEngineTest`（**35 个**）覆盖引擎的吊销、写入三态/待确认/透明重放后的 409 不确定、备份恢复目录容量告警等分支。`createVaultCallFactory` 的 `retryOnConnectionFailure(false)` 盲写客户端分流结论来自 JVM 测试与代码审查，不是真机真实网络/代理/并发时序证据；环境无 MockWebServer 离线依赖，这些测试不等同于真实 OkHttp 并发交错、真实 keystore 或真机 SAF 时序通过。JVM 单测、编译、Lint、静态检查或模拟测试通过不等同于这些项目已在真机通过；在目标 API 26–29 与 API 30+ 真机实测前应视为待验证项。B1 的良性刷新竞争由后端动态实测与契约审查覆盖，不是 Android 端真实 OkHttp 并发交错的真机证据。

## 9. Web 客户端安全

- 页面、样式、脚本、图标全部由 Worker 单文件内嵌，无外部 CDN、字体或分析脚本；CSP 只允许带当次 Nonce 的脚本/样式，`img-src 'self' data:`（用于本地生成二维码 SVG），`connect-src 'self'`，禁止 `unsafe-inline`、`unsafe-eval`、内联事件属性。
- 构建期自检（`.dev/check.mjs`）拒绝 `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`、内联 style、缺 Nonce 的 script、`eval`/`new Function`、内联事件与带括号的品牌写法；要求 DOM 仅用 `textContent`/`createElement` 构造。
- v3 解锁后 `VaultKey`、明文记录/标签仅在页面内存；禁用/清空既有的账号元数据 `sessionStorage`/`localStorage` 缓存。切后台（`visibilitychange` 隐藏）、锁屏、`pagehide`、刷新/关闭时立即丢弃密钥与明文缓存并锁定；锁定/退出时递增 `zk.epoch`，使在途异步解密结果失效并清理输入框、明文缓存与关键 DOM。v3 的切后台立即锁定不受普通自动锁偏好影响。
- 迁移会话中的临时 `VaultKey`、明文摘要 Map 同样只存在内存，完成后丢弃；迁移输入的管理员密码与用户密钥在成功后清空。浏览器内存与 JavaScript 字符串不可保证被物理擦除，这是平台限制。
- **Web 解密临时明文缓冲清零（v1.4.1）**：`.dev/src/zk.js` 的 `decryptRecord`、`decryptTagsRaw`、`decryptEncryptedBackup` 在 `utf8Decode` 之后的 `finally` 中清零底层明文字节缓冲（`wipe`）；成功返回、UTF-8 解码错误、JSON 解析错误与结构校验错误路径都会清零。只清内部 `Uint8Array`，不清返回的字符串或密文，不破坏再次解密；JavaScript 字符串、`CryptoKey` 句柄与 GC 前堆副本不可保证物理擦除的既有平台边界不变。
- **扫码确认页可见提示（v1.4.1）**：`.dev/src/page.html` 的 `#loginQrPane` 新增可见提示“扫码确认前请勿切换或最小化当前页面”（复用现有 `warn-text` 样式），提醒用户扫码确认期间保持当前页面可见。只是静态文案，没有 inline handler，不改变 CSP 或任何扫码状态机/密钥中转语义。
- **Web 迟到结果（L-2/M-8）**：TOTP 请求由 `totpSeq` 换代；保存同 ID 的新种子、删除、刷新快照/回源、锁定/wipe 等会清空 `totpPending`/`totpInflight` 与定时器，写缓存前还核对当前记录的种子、算法、位数、周期仍与计算时相同，故旧在途结果不回写，新请求也不会被旧 inflight 挡住。TXT 文件读取以 `textImportReadSeq` 加 `sessionEpoch`、`zk.epoch`、已认证、同一 input 与文件、作用域、弹窗仍开且停在导入 tab 为条件，在 `File.text()` 的 await 后与 catch 都复核；重新选文件/开弹窗/切到导出、锁定或 wipe 递增代际，锁后迟到的明文不回填输入框/状态/提示。
- **Web 写失败三态、创建待确认与多标签导入（M-4/R-M1）**：`zkWriteFailureCertainty` 只有明确 HTTP 4xx 且排除 `408`/`409`/`425`/`429`（如 400/403/404/409/422）才算可证明拒绝；无 status/status 0/408/425/429/任意 5xx/超时断连/响应不可核验/2xx 缺坏 record 均为不确定。`zkUpdateAccountRecord` 不再用 `version+1` 伪造回包；普通编辑/备份覆盖 PUT 响应丢失或 2xx 但缺坏 record 时保留原始异常并标 `updateOutcomeUnknown`，不删除任何一方，也不宣称已 pending 化。`zkCreateAccountRecord` 返回 `confirmed`/`pending`/`rejected` 三态，覆盖全部 Web 创建点（多标签 create-first、文本导入 fresh、普通新增/表单、备份恢复新建）：发送前固定 UUID+密文；不确定失败强制全量回源并按 id+ciphertext 解密核验（同 id+密文+解密内容一致→confirmed，`recoveredCreates`，绝不第二次 POST；同 id 密文不同→冲突；回源未见或失败→pending）。pending 仅把 id+密文存于页面内存 `pendingCreates`，不伪造本地记录、不自动重试或换 UUID，文案“创建结果待确认…仍可能稍后落库…不会自动重试”；后续刷新看到同 id+密文自动清 pending 并按真实状态出现。create-first 遇待确认不进入 detach、不动旧标签；其余明确 4xx 拒绝为确定失败；创建遇 409 `record_exists` 也走回源按同 id+密文判定（一致→confirmed，不同→冲突/rejected，回源失败→pending）。边界：pending 为页面内存态，锁定/退出 wipe 清空；整页重载不再展示旧提示，服务器迟到记录下次回源出现；用户忽略提示手动再次保存仍作为新操作新 UUID，应用不自动阻止。多标签 detach 不确定时先全量回源（最多两次），**即使回源暂见源 version 未前进且仍带目标标签、新副本匹配也不再判 `not_applied`、不删除新副本**——迟到 PUT 仍可能随后落库。只有回源确认源 version 前进且已剥离目标标签、新副本密文及明文可核验 → 保留新副本并计确认成功（`recoveredDetaches`/`updated`）；旧状态/回源失败/状态不一致/新副本不符 → 保留新旧两副本、`pendingDetaches`/`detachFailures`/`failedCount` 且未计入成功，提示“结果待确认…仍可能正在服务器处理中…已保留新副本…请刷新核对”，不称旧记录/标签完整；迟到 PUT 实际落库后刷新可见旧剥离+新副本仍在，不丢目标分组新密码。只有明确 4xx 拒绝（排除 408/409/425/429；Web 的 409 属明确拒绝）才补偿 DELETE 新副本并回源，补偿失败/不确定也如实报告；回源两次及最终刷新失败仍只报待确认、不晋升成功。该流程不是服务端原子事务，也没有跨进程幂等日志。开发根 E2E 完整 **77 组**（其中含定向 `zk-e2e-final-hotfix.mjs` 18 组等可选历史脚本）覆盖上述路径、延迟提交、容量与 TOTP/TXT 迟到等；裁剪发布基线只保留 smoke **43 组**，不是完整开发套件总数。
- **Android 写入、待确认与多标签导入（R-M1）**：`isAmbiguousCommitFailure` 只有明确 4xx 且排除 `408`/`409`/`425`/`429` 才是确定拒绝；**409 现在也不确定**（OkHttp 透明重放可能已提交），status 0/408/409/425/429/5xx/3xx/未知/响应不可核验均不得断言未生效。`createVaultCallFactory` 把 `/api/zk/records`、`/api/zk/tags` 的 POST/PUT/DELETE 盲写分流至 `retryOnConnectionFailure(false)` 客户端防止 OkHttp 跨 route 透明重放，同时保留可重发请求体使 401 刷新重试正常完成；即使仍有外部重放也由 409 不确定分支兜底。`createPlain` 返回 Confirmed/Pending，覆盖所有创建调用（账号创建、多标签 create-first、文本导入新增、备份恢复新增/overwrite 未匹配新建）：发送前固定 UUID+密文；不确定失败先登记内存 `PendingCreate(id,ciphertext)` 再全量回源——同 id+密文一致→确认成功并把真实 version 入 cache；同 id 密文不同→`409 write_conflict`、清 pending、不重试；回源未见/失败→保持 pending，计入 `pendingCreates`/`pendingCreateIds` 与导入 `pending`，`imported`/`updated`/`attached` 不加、`ok=false`，提示“待确认…可能稍后出现…不会自动重试”，不自动换 UUID 重发。刷新/`loadFull`/sync 看到同 id+密文自动确认清 pending，迟到记录作为普通记录出现。边界：pending 仅内存，lock/reset 清标记但服务端数据不删，后续回源真实状态；无跨进程幂等日志，用户忽略提示手动重新提交仍可能重复（人为新操作）。多标签 detach 遇 409/0/408/425/429/5xx/3xx/未知/不可核验先登记 `pendingDetaches` 再全量 `loadFull()`：仅源 version 前进、密文变化、目标标签已剥离且新副本 id+密文完整才确认成功并计 `updated`/`attached`、清 pending；旧状态/回源失败/不一致等保留两副本、不 DELETE、不重试、不计成功，`pending++`/`ok=false`，提示“待确认…可能仍在服务器处理中…已保留新副本…请刷新核对”，不称旧记录完整；迟到 PUT 落库后刷新可见旧剥离且新副本仍在。只有明确 4xx 拒绝（排除 408/409/425/429，如 400/422）才补偿 DELETE 新副本并回源；**409 绝不当作明确拒绝补偿**。普通 `updateAccount`/备份覆盖 PUT 仍按既有抛错语义，不自动删除，未改 pending。上述分支由纯 JVM 故障注入/假 API 的 `ZkVaultEngineTest` 34 例覆盖，不是服务端事务或真机证据。
- **标签目录容量与多个独立请求（M-5/R-L4）**：标签重命名/删除先逐条更新带标签的记录，再写标签目录密文；期间其他客户端可能观察到记录已改而目录未更新（或反之）的短暂不一致。目录写入是独立 CAS：Web 非恢复的纯新增/并入按上节优先本端并显式警告被挤掉的服务器标签，请求放不下或原始超限则 `TAGS_CAPACITY_CONFLICT`（0 PUT）；Android 普通 `pushTags` 必须保留全部 required 且不得静默驱逐非本次移除的服务器标签，否则 `409 tag_limit_conflict`（不 PUT 截断目录）。**备份恢复容量 Low 已修**：两端分别以完整并集+`allowPartialCapacity` / `mergeRestoredTags` 判定，目录超限时仅保留优先级前 20，记录及 record.tags 仍全部导入，Web 返回 `droppedTags`/`capacityWarning`/`tagsWarning`、Android 返回 `tagWarning`/`warnings` 且 `ok=false`，都必须显示告警、不得报普通成功或宣称目录完整（细节见上节与第 10 节）。这些都不是跨请求的分布式事务，也不提供服务端原子多标签导入。
- Web 端没有本地离线保险箱：刷新页面即需要重新输入用户密钥。请使用受控浏览器、及时更新、勿安装可读取页面内容的扩展。

## 10. 数据生命周期、备份与删除

- **D1 备份/时间点恢复**：Cloudflare 侧备份包含 v3 密文、密钥包（含 `verifier`、`keyCheck`）与元数据，但不包含用户密钥或 `ENCRYPTION_KEY`。请限制能够导出 D1 的账号权限并妥善保存备份；v3 密文在离开服务器后仍由用户密钥保护，但拿到密钥包的人可离线猜测用户密钥。
- **v3 备份文件**：由独立备份口令保护，只有密文与 KDF 参数；丢失口令无法恢复。恢复时先在内存完整解密并校验所有记录，任何一条无效则整体不写入（以客户端实现为准）；写入失败不得声称成功，冲突按所选策略处理；创建结果不确定时单列为“待确认”、不计成功且不自动重试。记录及记录内标签按备份恢复，但标签**目录**仍限 20：完整并集装不下时记录照常保留（含第 21 个记录标签），目录只按优先级保留前 20，必须显示 `droppedTags`/`tagWarning` 等告警并提示清理后重试，不能当作普通恢复成功或宣称目录完整。备份文件可能包含较早的已删除记录，请像保护保险箱一样保护备份及其口令。
- **删除语义**：v3 删除账号会写 `zk_changes(kind='delete')` 并删除当前行，使其他客户端增量同步时移除它；旧备份、离线快照、其他设备的缓存可能在下次同步/覆盖前仍保留该数据的密文副本。D1 底层存储、Cloudflare 备份、磁盘残留不承诺物理安全擦除。`/api/sessions/revoke-all` 只撤销会话，不删除 v3 数据。
- **离线快照**：保存在应用私有目录，不参与云备份/设备迁移；注销、被吊销（401）、删除离线包或应用卸载时清除（卸载后 Keystore 别名通常由系统移除，残留文件不可解密）。修改服务器根地址会使旧快照因 `baseUrl` 不匹配被视为不可用并清理。

## 11. 运维安全清单

**部署时**

- 使用独立、随机的 `ENCRYPTION_KEY`（≥32 字节）与 ≥12 位随机 `ADMIN_PASSWORD`；不要把 Secret 写入明文变量、仓库、Issue 或截图。
- 仅通过 HTTPS 访问；不要在生产设置 `ALLOW_INSECURE_LOCAL_DEV`；限制 Cloudflare 账号的管理员权限并启用强认证（Cloudflare 账号被攻陷可改写 Worker 代码，超出应用层防护）。
- 确认 Worker 只绑定 `DB` D1，不引入不必要的绑定/集成；关注 Worker/D1 用量与异常 4xx/5xx。
- 部署后验证登录、限流、会话撤销、备份恢复；升级到 v1.4.0 或更高版本（当前 v2.0.0）后先验证 legacy 正常，再计划迁移。

**迁移前**

- 备份 D1/导出加密备份并验证能恢复；确认 `ENCRYPTION_KEY` 可用、未设置过期 `ENCRYPTION_KEY_OLD` 依赖。
- 准备用户密钥（独立于管理员密码的高熵口令）并离线保存；通知所有使用者 Android 需升级 1.4.0。
- 选择维护窗口；迁移期间不要轮换 Secret、不要修改 D1、不要同时使用旧客户端写入。

**迁移后**

- 立即验证 Web 与 Android 1.4.0 解锁成功、记录数量与迁移前一致、TOTP 正确、v3 备份可导出并能在隔离环境恢复。
- 提醒用户：用户密钥不可找回，切后台/刷新锁定属预期；旧 App 会被 `426`。
- 未完成迁移前保留旧备份；迁移成功后，旧 v2 服务端备份不再能直接导入 v3，保留仅作应急回滚旧数据库之用并注意其中含 legacy 加密数据。

**事件响应**

- 怀疑 `ADMIN_PASSWORD` 泄露：立即更换为新的强随机密码（使全部会话/令牌失效），检查 `GET /api/sessions`，撤销全部会话（`POST /api/sessions/revoke-all`），审查 Cloudflare 审计日志与 D1 变更。若服务器仍为 legacy v2，应假定全部账号明文已泄露并轮换被托管的密码/2FA 种子，随后迁移到 v3。
- 怀疑 `ENCRYPTION_KEY` 泄露：按 6.2 轮换 v2 密钥并升级/重写旧数据；所有会话、限流、扫码记录同时失效属预期。v3 账号密文不受影响，但请同时更换 `ADMIN_PASSWORD` 并复查 Worker 代码是否被篡改。
- 怀疑用户密钥泄露：当前版本无用户密钥轮换界面，应将保险箱内容视为已泄露，立即更换其中托管的账号密码与 TOTP 种子（在安全设备上操作），并在可信环境以新的用户密钥重建（例如重新部署或从可信备份建立新的保险箱）；更换管理员密码与撤销会话不能代替用户密钥轮换。
- 手机丢失/被盗：在 Web 的「安全设置/会话」中清退该设备；服务端拒绝其刷新（`/api/mobile/refresh` 明确返回 `401`）后，App 会清理凭证并擦除离线包与硬件封装密钥（清除未完成时界面会警告），但此前已解锁的屏幕内容与恶意系统权限仍可能泄露。可撤销全部会话并更换 `ADMIN_PASSWORD` 以及该保险箱所托管的账号密码。启用离线包前请评估设备物理安全。
- 发现漏洞或异常：请私下联系仓库维护者，不要在公开 Issue 中附带真实服务器地址、Secret、用户密钥、备份或账号数据。

## 12. 密码学实现说明

- 服务端与 Web 端使用 WebCrypto（`crypto.subtle`）；Android 使用 JDK `SecretKeyFactory`/`Mac`/`Cipher` 与 `android.security.keystore`。PBKDF2 为 HMAC-SHA256、600,000 次、32 字节输出，先做 Unicode NFKC；HKDF 为 RFC 5869 的 SHA-256 Extract-and-Expand；AES-256-GCM 标签 128 位、IV 12 字节、每次加密随机生成。
- 所有二进制字段使用**无填充 Base64URL**（`A-Za-z0-9-_`），文本 UTF-8。Android `ZkBase64Url` 严格拒绝填充、空白、非法字符、非规范尾部位与错误长度；Web `zk.js` 同样严格解码。解密失败统一为完整性错误，不返回部分明文。
- 在内存中尽量清零临时密钥字节数组（`wipe`/`fill(0)`）；`CryptoKey` 句柄、不可变 JS 字符串、垃圾回收前的堆副本无法保证物理擦除。这是浏览器与托管运行时的平台限制，而不是协议保证。
- 跨端互操作由 [ZK_TEST_VECTORS.json](ZK_TEST_VECTORS.json) 的固定向量约束（PBKDF2 master、KEK、authDerived、密钥包包装、记录/标签密文、备份信封）；向量使用固定测试随机数，只用于测试，绝不能用于真实保险箱。`node .dev/verify-zk.mjs` 与 `node --test .dev/tests/zk-core.test.mjs` 以及 Android `ZkCryptoTest` 分别校验 Web 参考实现、客户端纯函数与 Android 实现的字节一致性；扫码的 ECDH/封装另由 `verify-zk.mjs` 的密钥中转流程与 Android `ZkCryptoTest` 的固定 QR 用例覆盖（不依赖该 JSON 的顶层向量段）。
- 协议或密码学参数的变更应被视为破坏性变更：需要更新 [ZK_PROTOCOL.md](ZK_PROTOCOL.md)、[ZK_TEST_VECTORS.json](ZK_TEST_VECTORS.json)、Web 与 Android 两端、迁移策略与版本门禁。不要在没有迁移设计的情况下更改 KDF 参数、AAD、信封格式或 `VaultKey` 封装方式。

## 13. 发布产物、签名材料与供应链边界

- **当前状态**：本文档描述的是当前对外正式版 **v2.0.0**（Android `versionName` 2.0.0、`versionCode` 10，首个公开正式版）的源码行为；此前的 v1.4.0 / v1.4.1 为内部迭代记录，历史验证材料保留于 [DEVELOPMENT.md](DEVELOPMENT.md)。**没有设备/模拟器/instrumented 测试，也没有真机真实网络验证**（真机边界见第 8 节；盲写客户端 `retryOnConnectionFailure(false)` 分流结论由 JVM 测试与代码审查支持）。版本号与本地验收构建产物不代表已有 GitHub Release 或已通过独立审计；正式发布状态与官方资产以仓库 Actions/Releases 为准。
- **签名材料不随项目交付**：`signing/` 是用户本地构建用的签名材料目录（keystore、口令属性文件或 Base64 副本），已被 `.gitignore` 排除，不得进入 git 历史、发布基线、zip 包、Release 附件或文档。仓库与发布包均不包含签名私钥、keystore 或任何口令；本文档也不记录它们。
- **签名由密钥持有人完成**：Release APK 只能由持有该签名密钥的用户在本机配置签名环境变量构建，或在用户自己的 GitHub 仓库配置四个签名 Secret 后由工作流构建（见 [README.md](../README.md)「配置 Release 签名 Secrets」与 [DEVELOPMENT.md](DEVELOPMENT.md)「Release 签名」）。公网克隆者没有该密钥，无法产出与官方包同一签名身份的 APK；Android 也只接受同一签名证书签发的升级包。
- **可验证性边界**：工作流已将第三方 Action 固定到完整 Commit SHA，但构建仍依赖维护者控制的 GitHub 仓库、Secrets、Runner 镜像与依赖下载供应链；签名有效只证明 APK 由对应私钥签发，不等于代码已通过独立审计。需要核对来源时，请以仓库所有者实际公布的签名证书指纹/发布校验值为准，不要仅凭文件名或版本号信任第三方转发的 APK。本仓库不提供独立的可复现构建证明；完整签名证书指纹以维护者/Releases 公布为准（v1.4.0 本地验收构建实测的签名证书 SHA-256 前缀为 `efc8d214…6c45b`，与本地 Release keystore 一致；v1.4.1 最终发布资产与签名校验值以维护者/Releases 公布为准）。
