# AccountVault v3 零知识协议

本文档是 Web、Android 与单文件 Worker 的共同协议。所有二进制值使用无填充 Base64URL
（字母表 `A-Z a-z 0-9 - _`），文本使用 UTF-8。服务端只保存密文、KDF 参数、随机数和
必要的版本/时间元数据，不持有用户密钥、KEK、VaultKey 或任何账号明文。

## 1. 两层密钥

用户密钥只存在于客户端输入框和瞬时派生缓冲区中，永不上传。输入先做 Unicode NFKC
规范化，再按 UTF-8 编码作为 PBKDF2 密码。

| 名称 | 定义 |
|---|---|
| `salt` | 32 字节随机数，每个密钥包唯一 |
| `iterations` | `600000` |
| `master` | `PBKDF2-HMAC-SHA256(password = NFKC(userKey), salt, iterations, dkLen = 32)` |
| `KEK` | `HKDF-SHA256(ikm = master, salt = salt, info = UTF8("accountvault-v3:kek"), L = 32)` |
| `authDerived` | `HKDF-SHA256(ikm = master, salt = salt, info = UTF8("accountvault-v3:auth"), L = 32)` |
| `VaultKey` | 32 字节密码学随机数（DEK），加密所有业务数据 |

`authDerived` 以 Base64URL 存入密钥包 `verifier`，只用于在客户端快速判断用户密钥是否正确，
不用于加密，也不足以恢复 KEK/VaultKey。服务端拿到它无法离线解密；攻击者仍须面对 PBKDF2。

密钥包还包含 `keyCheck = base64url(SHA-256(UTF8("accountvault-v3:vault-key-check|") || rawVaultKey))`。
它是随机 256-bit VaultKey 的承诺值，与用户口令派生无关：普通解锁、扫码解封或任何其他路径
得到 VaultKey 后都必须重算并常量时间比较 `keyCheck`，不匹配立即丢弃并拒绝进入。即使保险箱为空、
没有任何可用密文兜底，也不能接受攻击者选择的任意 32 字节。

`VaultKey` 用 `KEK` 做 AES-256-GCM 包装：

- IV：12 字节随机数；
- AAD：`UTF8("accountvault-v3:key-bundle|" + iterations + "|" + base64url(salt))`；
- 密文：`ciphertext || 16-byte GCM tag`，48 字节。

密钥包（`zk_key_bundle`）的规范 JSON：

```json
{"version":3,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"..."},"keyWrap":{"alg":"AES-256-GCM","iv":"...","ciphertext":"..."},"verifier":"...","keyCheck":"..."}
```

改变用户密钥时，客户端解出 VaultKey，只重新派生 KEK 并重包 VaultKey，账号密文无需改写。

## 2. 业务密文

账号记录使用 `VaultKey` 做 AES-256-GCM：

- IV：12 字节随机数（每次写入重新随机生成，绝不复用）；
- AAD：`UTF8("accountvault:v3|muse_accounts:account|" + recordId)`；
- 编码：`"v3." + base64url(iv) + "." + base64url(ciphertext || tag)`；
- 明文：账号记录的 UTF-8 JSON。双方只要求解密后的 JSON 语义一致；跨端向量测试固定明文字节。

账号明文逻辑字段：

```json
{"account":"","email":"","password":"","totp_secret":"","totp_algorithm":"SHA1","totp_digits":6,"totp_period":30,"tags":[],"created_at":0,"updated_at":0}
```

自定义标签列表也用 `VaultKey` 加密，以 `v3.` 密文保存在 `vault_meta(zk_tags)`：

- AAD：`UTF8("accountvault:v3|vault_meta:tags|zk_tags")`；
- 明文：`{"tags":["标签一","标签二"]}`。

搜索、过滤、排序、标签重命名/删除、`----` 文本导入导出、加密 JSON 备份均只在客户端解密后
处理，再写回 `v3` 密文。服务端旧版 v2 备份/文本接口与服务端 TOTP 计算在 `v3` 模式下统一拒绝。

## 3. D1 状态与路由

不新增任何付费组件，仍为单文件 Worker + D1。`initSchema` 幂等新增 `zk_changes` 变更日志表。

- `vault_meta.zk_state`: 缺省/`legacy` → `migrating` → `active`；
- 内部并发过渡：首次 `start` 先写入短期 `starting:<随机token>:<到期毫秒>` 租约以在读取清单前冻结旧写，
  随后才发布密钥包/manifest 并切到 `migrating`；对外 API 将该内部态归一为 `starting`，不暴露 token。
  租约 30 秒，进程崩溃后可被新 `start` CAS 接管；`finalize` 在同一 D1 batch 内用仅自己可见的 owner token
  认领，外部永远只会观察到 `migrating` 或 `active`。
- `vault_meta.zk_enabled`: 只在迁移全量核对成功后写入 `true`；
- `vault_meta.zk_key_bundle`: 上述密钥包 JSON；
- `vault_meta.zk_migration_manifest`: `{count,digest}`，start 时冻结原始 ID 集合；
- `vault_meta.zk_tags`: 标签列表 `v3` 密文；该行的 `updated_at` 兼作标签目录的 CAS 版本 `tagsVersion`
  （finalize 成功写入时初始化为 1，每次成功 `PUT /api/zk/tags` 加 1；无目录时为 0）；
- `muse_accounts`: `v2`/`v1` 与 `v3` 按行共存，`version` 为乐观锁。

`zk_enabled === true` 后 `POST /api/zk/migration/start` 永远返回 `409 zk_already_enabled`；
Web 同时不再渲染迁移入口。旧 Android 调用业务接口会收到 `426 client_upgrade_required`。

### 3.1 状态

`GET /api/zk/status`（任意已登录会话）

```json
{"ok":true,"zk_enabled":false,"zk_state":"legacy","keyBundle":null,"serverNow":0}
```

迁移中/已启用时返回解析后的 `keyBundle`。旧实例没有这些记录时保持 `legacy`。`/api/zk/status`
**不包含** `tagsVersion`；标签目录版本只随 `GET /api/zk/records`、`PUT /api/zk/tags` 与首次成功的
`finalize` 响应返回。

### 3.2 Web 专属迁移（只接受 Cookie 会话，拒绝 Bearer）

1. `POST /api/zk/migration/start`
   `{password, key_bundle}`。`password` 通过原有二次验密限流与校验；失败 401，限流 429。
   原始 `zk_state` 不是 `migrating/active` 时冻结 ID 清单并保存密钥包，状态置 `migrating`。
   已在 `migrating` 时返回服务器上已有密钥包（`resumed:true`），不覆盖，便于断点续传。
   `active` 时返回 409。
   首次认领用单个 D1 batch 原子写入；两个并发 start 只有一个赢家（201），败者收到
   `resumed:true` 与赢家的密钥包（200），服务器绝不覆盖已认领的 VaultKey 包装。
   **v1.4.1 预检与回滚**：在持有 `starting` 租约后、正式发布 bundle/manifest 并切 `migrating` 前，先只读预检 `muse_accounts`（合法 `v3.` 行跳过解密但仍校验信封；损坏的 `v3.` 信封或旧行解密失败均算坏）与 `custom_tags`（`loadSavedCustomTagsResult`）是否全部可读。任一坏则仅当 `zk_state` 仍严格等于本请求 `claimToken` 时，用一个 D1 batch 删除可能遗留的 `zk_key_bundle`/`zk_migration_manifest` 并回滚 `legacy`，返回 `422`（`migration_record_unreadable` 仅含 `recordId`/`brokenCount`，`tag_metadata_unreadable` 仅固定文案）；若租约已被接管、赢家已 `migrating` 或已 `active`，按当前状态返回 `200 resumed`/`409`，不覆盖赢家。`starting`/`migrating` 窗口内旧业务接口返回 `426 migration_in_progress`，仅 `active` 返回 `426 client_upgrade_required`。
2. `GET /api/zk/migration/source`
   只在 `migrating` 可用。返回尚未转换的明文记录 `{records:[{id,version,data}],customTags,manifest,convertedCount}`；
   已转换的 `v3` 行只计数不返回。任何 v2 行无法解密则 422，绝不跳过或覆盖。
3. `POST /api/zk/migration/chunk`
   `{records:[{id,ciphertext,version}]}`，每条带原 row `version`。服务端逐条以
   `WHERE id=? AND version=? AND payload NOT LIKE 'v3.%'` 条件更新，并写入一条 `zk_changes`；
   返回 `results:[{id,ok,version?,reason?}]`。冲突行不写入，客户端重新拉 source 后继续。
4. `POST /api/zk/migration/finalize`
   `{tags_ciphertext}`。服务端验证全部行均为合法 `v3.` 密文、行数与 ID 摘要等于冻结清单，
   否则 409 `migration_incomplete`。成功后单个 D1 batch 原子写入 `zk_tags`、`zk_state=active`、
   `zk_enabled=true`。首次成功的 `200` 响应含 `keyBundle`、`tagsCiphertext` 与 `tagsVersion`（此时为 1）。
   已 `active` 的幂等重放返回 `200 {ok:true, already:true, zk_enabled:true, zk_state:"active", serverNow}`
   且不读取请求体、不含这三个字段，需要时用 `GET /api/zk/records` 读取当前目录与版本。此后 start 永久拒绝。
   **v1.4.1 owner 清理顺序**：batch 为「认领 owner → 写 `zk_tags` → 删除 `custom_tags` → 写 `zk_enabled` → 在切 `active` 之前以 `EXISTS(zk_state=owner)` 条件删除 `zk_migration_manifest` → 最后切 `active`」。manifest 只能由仍持有租约的赢家删除，并发败者的条件写（含该 DELETE）全为假，不能误删赢家的 manifest；正常路径仍清理。最终 `active` 的 `meta.changes` 判定对应 batch 第 6 条结果（索引 5）。

客户端 finalize 前还须自行解密全部 v3 记录，核对条数、ID 清单和每条明文可完整解析；失败不调用
finalize，保留 `migrating` 供续传。中断后的页面用服务器密钥包与同一用户密钥解封 VaultKey，
解密已转换行，只继续处理仍未转换的 v2 行。

### 3.3 已启用后的盲存储接口

- `GET /api/zk/records?since=SEQ`
  无 `since` 或 `since=0`：全量 `{records, deletedIds:[], tagsCiphertext, tagsVersion, cursor, full:true}`。
  带 `since`：返回 `seq > since` 的变更，`records` 为仍存在的当前行，`deletedIds` 为已删除 ID，
  `cursor` 为已消费的最大日志序号，`hasMore` 表示继续拉取。客户端保存 `cursor`，联网重连先拉差异。
  增量与全量**都在顶层返回当前 `tagsCiphertext` 与 `tagsVersion`**（即使本页没有记录变更）；
  `since > MAX(seq)` 时回退全量。`tagsVersion` 是标签目录的独立 CAS 版本，不随 `cursor` 推进，
  也与记录行 `version` 无关。`migrating` 的只读核对视图返回 `tagsCiphertext:null`、`tagsVersion:0`。
- `POST /api/zk/records` `{id?, ciphertext}` → 201 `{ok,record:{id,version,createdAt,updatedAt}}`。
- `PUT /api/zk/records/:id` `{ciphertext, version}` → 200 新版本；过期版本 409 `version_conflict`。
- `DELETE /api/zk/records/:id?version=N` → 200；版本不匹配 409。删除时写变更日志并在同一 D1 batch 清理行。
- `PUT /api/zk/tags` `{ciphertext, version}`：写完整标签目录并做 CAS，详见下节。

服务端只校验 Base64URL/长度/前缀，不解密、不检查也不改写明文语义。单条密文上限 24 KiB。

**写入结果三态与待确认的客户端语义（M-4/R-M1，最终版；不是服务端事务保证）**：记录的 POST、PUT、DELETE
是各自独立的乐观锁请求；服务端不提供跨记录事务、幂等键或跨进程去重日志。客户端拿不到响应
（断网/超时等）或回包不可核验时，不能仅凭异常断言写入未生效。两端写失败统一分为：
**确定拒绝**仅指明确 HTTP 4xx 且排除 `408`/`409`/`425`/`429`；其余（无 status/status 0、408、425、429、
任意 5xx、超时断连、响应不可核验、2xx 缺坏 record）均为**不确定**，不得断言未提交或自动重试。
`409` 的语义两端不同：**Web 的 409 是明确拒绝**；**Android 的 409 也不确定**（OkHttp 透明重放可能已提交）。

- **Web 写入与创建**：`zkUpdateAccountRecord` 不再用 `version+1` 伪造成功回包，响应丢失或 2xx 缺/坏记录时
  保留原始异常并标 `updateOutcomeUnknown`。普通编辑/备份覆盖 PUT 仅报该不确定，不删除任何一方，不宣称已
  pending 化。`zkCreateAccountRecord` 返回 `confirmed`/`pending`/`rejected`，覆盖全部创建点（多标签
  create-first、文本 fresh、普通新增/表单、备份恢复新建）：发送前固定 UUID+密文；不确定失败强制全量回源
  并按 id+ciphertext 解密核验（同 id+密文+解密内容一致 → `confirmed`，`recoveredCreates++`，绝不第二次
  POST；同 id 密文不同 → 冲突；回源未见或失败 → `pending`）。pending 仅把 id+密文存于页面内存
  `pendingCreates`，不伪造本地记录、不自动重试或换 UUID，文案“创建结果待确认…仍可能稍后落库…不会自动重试”；
  后续刷新看到同 id+密文自动清 pending 并按真实状态出现。create-first 遇待确认不进入 detach、不动旧标签；
  其余明确 4xx 拒绝为确定失败；创建遇 409 `record_exists` 也走回源按同 id+密文判定（一致→confirmed，
  不同→冲突/rejected，回源失败→pending）。边界：pending 为页面内存态，锁定/退出 wipe 清空；整页重载不再展示旧提示，
  服务器迟到记录下次回源出现；若用户忽略提示手动再次保存，仍是新操作新 UUID，应用不自动阻止。
- **Web 多标签 detach**：先创建目标分组新记录，再条件更新源记录剥离目标标签。剥离结果不确定时先全量回源
  （最多两次）并解密核验源/新记录的版本、明文、tags 与密文：①源 `version` 前进且已剥离目标、新副本可核验
  → 保留新副本、计确认成功（`recoveredDetaches`/`updated`）；**②回源暂见源 `version` 未前进且仍带目标标签
  （即使新副本匹配）不再判 `not_applied`、不删除新副本**——迟到 PUT 仍可能正在服务器处理并随后落库；
  ③回源失败、状态不一致或新副本不符 → 同样绝不 DELETE，保留新旧两副本，`pendingDetaches`/`detachFailures`/
  `failedCount` 且未计入成功，提示“结果待确认…仍可能正在服务器处理中…已保留新副本…请刷新核对”，不称
  旧记录/标签完整。迟到的 PUT 实际落库后刷新可见旧记录已剥离且新副本仍在，不丢目标分组新密码。
  **只有明确 4xx 拒绝（排除 408/409/425/429；Web 的 409 属明确拒绝）才补偿 DELETE 新副本并回源**，补偿失败/
  不确定也如实报告。回源两次及最终刷新失败时只报待确认、不晋升成功。
- **Android 创建**：`isAmbiguousCommitFailure` 仅将明确 4xx 且排除 `408`/`409`/`425`/`429` 视为确定拒绝；
  status 0/408/409/425/429/5xx/3xx/未知/不可核验均不确定。`createPlain` 返回 Confirmed/Pending，覆盖账号/
  多标签 create-first/文本新增/备份恢复新建；发送前固定 UUID+密文，不确定失败先登记内存
  `PendingCreate(id,ciphertext)` 再全量回源：同 id+密文一致 → 确认成功且真实 version 入 cache；同 id 密文不同
  → `409 write_conflict`（清 pending、不重试）；回源未见/失败 → 保持 pending，`pendingCreates`/
  `pendingCreateIds` 与导入 `pending` 计数增加，`imported`/`updated`/`attached` 不加、`ok=false`，提示
  “待确认…可能稍后出现…不会自动重试”，不自动换 UUID 重发。刷新/`loadFull`/sync 看到同 id+密文自动确认
  清 pending，迟到记录作为普通记录出现。边界：pending 仅内存，lock/reset 清标记但服务端数据不删，后续回源
  按真实状态恢复；无跨进程幂等日志，用户忽略提示手动重新提交仍可能重复（作为人为新操作）。
- **Android 多标签 detach**：409/0/408/425/429/5xx/3xx/未知/不可核验 → 先登记 `pendingDetaches` 再全量
  `loadFull()`，**绝不未回源就直接补偿**：仅当源 `version` 前进、密文变化、目标标签已剥离且新副本 id+密文完整 →
  确认成功并计 `updated`/`attached`、清 pending；旧状态/回源失败/不一致 → 不 DELETE、不重试、不计成功，
  保留新旧两副本、`pending++`/`ok=false`，提示“待确认…可能仍在服务器处理中…已保留新副本…请刷新核对”，
  不称旧记录完整；迟到的 PUT 真正落库后刷新可见旧剥离+新副本仍在。**只有明确 4xx 拒绝（排除
  408/409/425/429，如 400/422）才补偿 DELETE 新副本并回源**；409 绝不当作明确拒绝补偿。明确 400/422
  补偿的旧路径保留，补偿失败仍如实报告并回源。普通 `updateAccount`/备份覆盖 PUT 仍按既有抛错处理，
  不自动删除，未改 pending。
- **Android 透明重放防护（`createVaultCallFactory`）**：对 `/api/zk/records`、`/api/zk/tags` 的
  POST/PUT/DELETE 盲写通过 `createVaultCallFactory` 分流到 `retryOnConnectionFailure(false)` 的客户端，
  避免 OkHttp 在“请求已写出但响应丢失”时跨 route 透明重放造成重复 POST 或旧 version detach 的 409 假象；
  请求体保持可重复发送（不使用 `isOneShot()`），401 后 `TokenAuthenticator` 完成刷新并重试仍可正常完成。
  即使仍有外部代理/旧客户端触发重放，也由引擎的 409 不确定分支兜底、绝不自动删新副本。该结论来自纯 JVM
  测试与代码审查，**未做真机真实网络验证**。
- **待确认模型字段（Android）**：`BatchImportResponse.pending`、`BackupImportResponse.pending/warnings/
  tagWarning` 均有默认值以兼容旧响应；`VaultViewModel`/`TextTransferSheet`/`BackupSheet` 把“待确认”
  单列且不计成功，备份部分结果分别显示新增/跳过/覆盖/待确认与标签告警。两端都没有跨进程幂等日志；
  回源不可用时只能保持待确认，用户忽略提示手动再提交不能由应用自动跨进程阻止。

#### 标签目录 CAS（`tagsVersion`）与冲突合并

- 请求 `{ciphertext, version}`：`ciphertext` 是重新加密的完整标签列表（仅做信封校验）；`version` **必填**，
  为客户端当前持有的 `tagsVersion`，必须是 `>= 0` 的整数，缺失/非整数/负数返回
  `400 tags_version_required`。
- `version = 0` 只用于目录尚不存在时的首次创建：
  `INSERT INTO vault_meta(key,payload,updated_at) VALUES('zk_tags',?,1) ON CONFLICT(key) DO NOTHING`。
  只有实际插入一行才成功并成为版本 1；目录已被并发创建时不会覆盖。正常 finalize 启用后目录初始已是 1，
  不应再用 0 创建；`version=0` 创建失败且仍无目录时为 `500 zk_tags_write_failed`。
- `version > 0` 执行 `UPDATE vault_meta SET payload=?, updated_at=updated_at+1 WHERE key='zk_tags' AND updated_at=?`，
  只有恰好更新一行才成功。成功 `200 {ok:true, tagsCiphertext:ciphertext, tagsVersion:version+1}`。
- 版本不匹配（含 `version=0` 但目录已存在）不修改当前目录，返回
  `409 {error, code:"tags_version_conflict", currentVersion, tagsCiphertext}`；两者是服务器当前目录的版本
  （即其 `updated_at`）与密文，异常无目录时可为 `0`/`null`。
- **并发语义**：`tagsVersion` 在每次成功 PUT 后恰好加 1，是标签目录的单调版本，独立于记录行 `version`
  与 `cursor`，也不会写入 `zk_changes`。基于同一版本的两个并发 PUT 最多一个成功；另一个收到 409 后
  必须放弃旧版本盲写，先取回最新 `currentVersion` 与 `tagsCiphertext`（缺失时 `GET /api/zk/records`
  回源），用 `VaultKey` 解密出服务器最新标签列表，在本地合并或重放本次意图，再以 `currentVersion` 为
  `version` 重试。客户端每次增量/全量同步都必须用响应顶层的 `tagsCiphertext` 与 `tagsVersion` 更新基线；
  本地有未提交的标签修改时应先合并到最新基线。离线快照必须保存 `tagsVersion`（旧快照缺省 0 仍可读）。
- **客户端合并策略（v1.4.0 已发布并延续到 v1.4.1，目录上限 20，`normalizeTags` 仍限 20）**：
  - Web（`zkPersistTags`）：正常带 `tagsVersion` CAS。纯新增/并入类操作用 `mergeOnConflict`，409 时用
    `zkMergeTagsForCapacity(preferred=本端请求, incoming=服务器最新)`：本端请求的标签整体优先，再按序接纳
    服务器目录，归一到 20 个上限后带 `currentVersion` 重试，最多 4 次尝试。满载时可能取舍服务器其他标签，
    必须通过 `droppedTags`/`capacityWarning` 在 toast/tagError 列出被取舍标签与上限警告，不静默；
    请求标签仍放不下或原始请求超过 20 个 → `TAGS_CAPACITY_CONFLICT`，0 次 PUT、版本不变、报错并保留原目录。
    账号保存、文本导入触发的并入同样提示容量取舍或失败，已写入账号不回滚。重命名/删除遇 409
    不自动覆盖，抛出 `TAGS_VERSION_CONFLICT` 并回源刷新、明确报告未生效；尝试耗尽仍失败则报错提示刷新。
    **备份恢复容量 Low 已修（显式 `allowPartialCapacity` 例外）**：`normalizeBackupPayload` 保留归一化前
    `tagsAll`/`droppedTags`/`recordDroppedTags`（`tags` 及各条记录内 tags 仍按 20 截断，但证据不丢）。
    `zkRestoreBackupRecords` 把归一化前完整并集（已有目录 + 备份顶层完整 tags + 记录 tags + 记录超限证据）
    作为 `requestedTags` 送入 `zkPersistTags(...allowPartialCapacity:true)`；容量不足时按优先级
    「已有目录标签 → 备份顶层顺序 → 记录标签」保留前 20，返回 `droppedTags`/`capacityWarning`/`tagsWarning`。
    记录及记录内 tags 仍全部导入，但目录未完整同步时保留弹窗并以 error 错误条+toast 明示“记录已写入，
    标签目录未完整同步…未能纳入目录的标签…请清理后重试/收敛”，不报普通恢复成功；不能写成所有恢复都目录完整。
    其他新增/保存/导入路径不放宽，原始请求 >20 仍严格 `TAGS_CAPACITY_CONFLICT`、0 PUT。
  - Android（`ZkVaultEngine.pushTags`）：409 时用响应里的最新 `tagsCiphertext` 与 `currentVersion`
    解密并更新本地（字段缺失/不可用时回退全量 `GET /api/zk/records`；最新密文无法解密则以
    `409 tags_conflict_decrypt_failed` 中止），把本次语义变换（新增取并集、重命名映射、删除过滤）
    重新施加到服务器最新列表后带 `currentVersion` 重试，最多 3 次尝试；耗尽返回
    `409 tags_version_conflict` 提示刷新重试，不静默覆盖。成功后用响应 `tagsVersion` 更新本地。
    **普通容量策略与 Web 不同，不驱逐服务器已有标签**：候选归一化后双校验——本次 `requiredTags` 必须全在，
    且除本次明确 `removedTags` 外不得挤掉服务器原有标签；任一不满足即 `409 tag_limit_conflict`，不 PUT
    截断目录、不计成功（`R-L4` 保留）。目录满 20 时，重命名以新名替换有意移除的旧名仍可成功。账号保存后的
    `mergeCustomTagsBestEffort` 仍为 best-effort：满载不写截断目录，账号记录保留其标签，目录元数据待
    腾空后收敛，不回滚账号创建。**备份恢复目录同步不再 best-effort 吞错**：`mergeRestoredTags` 把备份顶层
    `tags` + 各记录 `tags` 的完整并集送入容量判定；`tag_limit_conflict` 或同步失败不再忽略，返回含缺失
    数量/名称的 `tagWarning` 并进入 `BackupImportResponse.warnings`。记录及 `record.tags` 仍全部导入
    （21 条含第 21 个标签均保留），但目录未完整同步时 `ok=false`，由 `VaultViewModel`/`BackupSheet` 以
    error 告警而非普通成功展示，需清理不用标签后重试恢复或手动创建以收敛。其他普通
    `updateAccount`/备份覆盖 PUT 仍既有抛错，不自动删除，未改 pending。

### 3.4 扫码审批零知识扩展

已启用 v3 时 Web `POST /api/qr-login/create` 额外提交 `zk_public_key`：临时 ECDH P-256 公钥的
65 字节未压缩点（`0x04 || X || Y`）的 Base64URL，仅存于当前页面内存的私钥不离开浏览器。
服务端将其存入二维码记录，`inspect` 返回 `zk_required:true, zk_public_key`。

Android 解锁 VaultKey 后生成自己的临时 P-256 密钥对：

- 共享秘密 `Z = ECDH(Android临时私钥, Web临时公钥)`（32 字节 X 坐标）；
- `wrapKey = HKDF-SHA256(ikm=Z, salt=UTF8("accountvault-v3-qr-salt"), info=UTF8("accountvault-v3-qr-wrap"), L=32)`；
- `AAD = UTF8("accountvault-v3:qr-wrap|" + qr_token)`；
- 使用 `wrapKey` + 随机 12 字节 IV 对 32 字节 VaultKey 做 AES-256-GCM；
- `approve` 提交 `zk_sealed_key = JSON.stringify({v:1,epk:base64url(Android临时公钥未压缩点),iv,ciphertext})`。
  服务端除结构/长度外还校验 `epk` 确实在 P-256 曲线上（与 `zk_public_key` 的同一校验：65 字节 `0x04||X||Y` 且可导入为 ECDH P-256 公钥）；长度/前缀错误或 off-curve 一律返回 `400 invalid_zk_sealed_key`（v1.4.1）。

服务端在 `approved` 后首次 `poll`（凭 `qr_token` + `poll_secret`）才返回 `zk_sealed_key` 并消费，
随后删除记录。Web 用内存临时私钥按同一 KDF/AAD 解出 VaultKey，并必须重算比对其 `keyCheck`
（不能用与 VaultKey 无关的用户口令 `verifier` 代替）；不匹配立即丢弃并拒绝进入。
服务端无法解出 VaultKey；旧客户端不提交 `zk_sealed_key` 时 approve 返回 `426 client_upgrade_required`。

## 4. Android 离线只读模式（严格二选一）

- 侧边栏「加密备份与恢复」下方提供「离线模式」单一开关，在线模式与离线模式严格二选一：
  - **在线模式**：所有读写直接走云端盲存储接口，不保留也不自动刷新本机离线包（启动兜底清理任何残留离线快照）。
  - **开启离线模式（在线 → 离线）**：联网拉取完整 `v3` 快照（记录密文、`tagsCiphertext`、`tagsVersion`、`zk_key_bundle`、cursor），在内存用 Android Keystore 非导出 AES-256-GCM 包密钥加密成单一私密包，并在 `OfflineSnapshotCommitter` 单一互斥锁内原子完成临时文件写入、`fsync`、替换 `filesDir/offline_vault/vault_snapshot.v3` 与 `offlineMode=true` 持久化（元数据失败则锁内回滚删除快照）。目录/文件仅应用私有权限；`allowBackup=false` 与 `data_extraction_rules.xml` 继续排除云备份和设备迁移。
  - **关闭离线模式（离线 → 在线）**：先联网校验 `/api/zk/status` 与当前 `VaultKey` 仍匹配服务端最新密钥包并全量刷新云端数据，确认成功后再经 `OfflineSnapshotCommitter.wipe` 删除本机离线快照与包密钥并置 `offlineMode=false`，同时保留独立的硬件封装 `VaultKey`。
- 独立硬件封装与离线解锁：用户密钥经同一 KDF 解包 `VaultKey`；或启用生物识别时由独立 AndroidKeyStore `setUserAuthenticationRequired(true)` 密钥（auth-per-use）包装 `VaultKey`，用 `BiometricPrompt(CryptoObject)` 解封。硬件封装密文与 IV 存于 `SecureStore`，独立于离线快照的创建与删除。
  - **硬件封装 v2 格式**：认证明文为 `version(1B=0x02) || SHA-256(UTF8("AccountVault|offline-vault-key-wrap|v2|" + baseUrl))(32B) || rawVaultKey(32B)`（65 字节），系统认证成功后用单次 `doFinal()` 加密，密文 81 字节（含 16 字节 GCM 标签）、IV 12 字节；不调用 `updateAAD`，以域哈希常量时间绑定 `baseUrl`。解封兼容旧版 v1 的 48 字节密文（认证成功后补 `updateAAD("AccountVault|offline-vault-key-wrap|v1|" + baseUrl)`）。Keystore 别名基名 `av_offline_vaultkey_wrap_v1`（API 30+ 实际为 `_v2`），auth-per-use。
  - **独立设置入口**：侧边栏「安全设置 → 快捷生物识别解锁（零知识）」可手动开启、重新封装或清除硬件封装，独立于在线/离线模式与离线快照；`beginUnwrap` 只加载已存在密钥，缺失返回 `KEY_MISSING`、绝不隐式新建；`finishWrap` 在 `doFinal()` 前读取 IV。包装结果（IV + 密文）存于 `SecureStore`。
- **应用锁一次解封与首次在线手动解锁后的自动封装**：Active 且已有上述硬件封装、保险箱仍锁定时，应用启动锁直接复用 `OfflineKeyWrap.beginUnwrap` 的 `CryptoObject` 解封 `VaultKey`，一次认证同时解除应用锁并进入保险箱（Legacy/Unknown/Migrating/无封装/已解锁仍走既有 `AuthCrypto`）；成功回调迟到至后台时 raw 立即清零、保险箱保持锁定，回前台由门禁重验。首次用用户密钥在线手动解锁成功且已开启生物识别锁、尚无有效封装时仅提示一次自动封装（`OfflineKeyWrap.beginWrap` 的同一 `CryptoObject` 语义），成功后调用 `saveHardwareVaultKeyWrap` 仅持久化硬件封装（不写入离线快照）；取消/失败不阻塞、不循环、不清 `VaultKey`，下次手动解锁可再次提示，首次离线手动解锁不自动封装。离线模式下应用锁回退禁止联网校验管理员密码，提供重试生物识别或改用用户密钥离线解锁。
- 解锁后所有明文只在内存。离线状态下搜索、标签过滤、查看、复制（`EXTRA_SENSITIVE`）与本地时钟 TOTP 全部离线可用；顶部常驻离线模式与同步时间提示，禁止一切云端拉取、新增、编辑、删除、标签修改、备份恢复、文本导入导出与扫码登录审批。锁屏/切后台/退出立即清零 `VaultKey` 与明文缓存。
- 快照写入与擦除/删除由 `OfflineSnapshotCommitter` 的同一互斥锁与单调离线代际串行化，防止并发擦除交错或迟到写回；清除结果按快照、临时文件、硬件别名、包密钥别名与 SecureStore 分项校验，未全部成功时如实提示“离线副本清除未完成”，不宣称成功。
- 同步/刷新遇到明确 `401`（设备被踢或会话吊销；不含管理员密码错误 `invalid_password`）：立即删除离线包，清空 `SecureStore` 中的硬件封装 `VaultKey`，删除相应 AndroidKeyStore 别名，不保留任何可用离线副本。仅 `/api/mobile/refresh` 明确返回 HTTP `401` 才判为刷新令牌被吊销；`403`、`429`、`5xx`、断网/超时与 `409 refresh_conflict` 均不是吊销，保留离线副本。

## 5. v3 客户端加密 JSON 备份信封

v3 模式不再调用旧服务端备份接口。导出的备份是可跨 Web/Android 恢复的自包含 JSON，使用用户在
导出/恢复时单独输入的「备份口令」（可与用户密钥相同，也可不同；不得使用服务器管理员密码作为默认值）：

```json
{"format":"accountvault-v3-backup","version":1,"kdf":{"name":"PBKDF2-HMAC-SHA256","iterations":600000,"salt":"..."},"cipher":{"alg":"AES-256-GCM","iv":"...","ciphertext":"..."},"createdAt":0}
```

- `salt` 32 字节随机数；`backupMaster = PBKDF2-HMAC-SHA256(NFKC(备份口令), salt, 600000, 32)`；
- `backupKey = HKDF-SHA256(ikm=backupMaster, salt=salt, info=UTF8("accountvault-v3:backup-key"), L=32)`；
- `AAD = UTF8("accountvault-v3:backup|1")`；随机 12 字节 IV；密文含 16 字节标签；
- 解密后的 UTF-8 JSON：`{"format":"accountvault-v3-backup-payload","version":1,"exportedAt":0,"tags":[],"records":[...]}`；
  `records` 每项是完整逻辑字段（`account,email,password,totp_secret,totp_algorithm,totp_digits,totp_period,tags,created_at,updated_at`），可带源 `id` 仅供参考；
- 恢复时仅在内存解密并按冲突策略生成新的 v3 密文（导入为新 ID 或覆盖匹配记录需乐观锁）；写入失败不得声称成功；
  创建结果不确定时单列“待确认”（保留固定 id+密文、不自动重试/换 UUID、不计成功），之后刷新见到同 id+密文才确认。
- 记录及记录内 `tags` 按备份恢复（每条最多 20 个标签，超出记录上限的标签只在告警中列出、不进入该记录）；标签**目录**仍限 20：
  Web 将已有目录+备份顶层完整 `tags`+记录 `tags`+记录超限证据的完整并集按「已有目录 → 备份顶层顺序 → 记录标签」保留前 20，
  返回 `droppedTags`/`capacityWarning`/`tagsWarning`；Android `mergeRestoredTags` 以顶层+记录完整并集判定，返回
  `tagWarning`/`warnings` 且 `ok=false`。两端记录均保留，目录未完整同步时明确告警“记录已写入，标签目录未完整同步”而非普通成功，
  需清理标签后重试收敛；其他恢复/新增/保存路径仍严格 20 上限，不能宣称所有恢复目录都完整。

v3 文本导入导出仍使用 `账号----密码----2fa` / `账号----密码`（以及兼容的四列 `账号----邮箱----密码----2fa`）格式，
仅在客户端解密后生成或解析，回写时全部是 `v3` 密文；不得把旧服务端文本接口当作 v3 业务接口。
