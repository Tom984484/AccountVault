# 旧版数据迁移与内部协议版本说明

本文归档从旧版（legacy，服务端加密，内部称 **v2**）迁移到当前零知识端到端加密（内部协议版本 **v3**）的操作步骤、行为边界与兼容标识。面向新用户的 [README.md](../README.md) 不涉及这些内部版本号；字节级协议规范见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md)。

## 1. 内部版本与兼容标识

- 旧版（legacy / v2）：账号由服务端用 `ENCRYPTION_KEY` 派生密钥加密，服务端可见明文并计算 TOTP；不具备零知识属性。
- 当前（v3 零知识）：账号、标签、备份仅在浏览器或 Android 本机加解密；服务端只保存密文与必要元数据。当前对外版本为 **2.0.0**（Android `versionCode` 10）。
- 以下兼容标识在合并和升级中保持不变：Android `applicationId = "com.muse.vault"`；D1 表名 `muse_accounts` / `vault_meta`（以及 `zk_changes` 等辅助表）；零知识协议标识 `accountvault-v3:*` 与密钥包 `version = 3`。旧版协议细节见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md)。
- 服务端对旧客户端的 426 提示仍携带 `min_version: "1.4.0"`，用于标识支持 v3 协议的最低客户端协议门槛。

## 2. 迁移前准备

迁移只允许已登录的 **Web Cookie 会话**执行，Android 与 Bearer 令牌无权触发。开始前请先：

1. **备份**：在旧版模式下导出一次加密 JSON 备份并确认可恢复，或对 D1 做 Cloudflare 侧备份。启用 v3 后旧的服务端备份/恢复、文本导入导出、服务端 TOTP 接口统一停用；请改用客户端加密备份。
2. 记录好要设置的用户密钥，并确认所有还需要访问数据的 Android 设备已升级到支持 v3 的版本（当前 2.0.0）。迁移开始后旧客户端无法继续读写业务数据（`426 migration_in_progress` / `426 client_upgrade_required`）。
3. 选择一个不会中断的时间段。迁移会把全部旧记录在浏览器内逐条加密后上传，再全量解密核对条数与 ID 摘要；大量记录会分批进行。

## 3. 迁移步骤

1. 以管理员密码登录 Worker 网页端。在「设置 → 零知识加密」或页面底部入口点击「零知识加密」/「启用零知识加密…」打开迁移窗口；如检测到未完成的迁移，会出现「继续迁移」提示。
2. 再次输入**管理员密码**（仅用于二次身份验证，不用于加密）。
3. 设置**用户密钥**并再次输入确认，勾选“已了解用户密钥永不上传、丢失无法找回、已妥善备份”的确认项。
4. 提交后浏览器生成随机 `VaultKey` 与密钥包，逐批（每批最多 20 条）把 v2 明文在本地加密为 `v3.` 密文并提交；遇到并发版本冲突会重新拉取源数据后继续。最终客户端自行解密全部记录、核对条数/ID/字段一致，才调用 finalize。

## 4. 迁移中的行为与警告

- 中途刷新、断网或关闭页面**不会丢失已完成的进度**：服务器保持 `migrating` 并保存已有密钥包；重新打开迁移入口后用**同一用户密钥**解包 `VaultKey` 并校验 `keyCheck` 即可续传，已转换的 v3 行不会再次当作 v2 处理。输入错误用户密钥会无法解包并停止，不会生成新密钥覆盖服务器上已有的密钥包。
- 迁移期间 `zk_state=migrating`、`zk_enabled=false`：旧 v2 业务接口返回 `426 migration_in_progress`，`/api/accounts*`、`/api/tags`、`/api/totp`、`/api/backup/*`、`/api/maintenance/upgrade-v1` 都被拦截；网页端只展示迁移界面。`starting` 初始化租约窗口同样按迁移中处理。
- 若旧记录无法用当前 `ENCRYPTION_KEY`（或只读回退 `ENCRYPTION_KEY_OLD`）解密，迁移会以 `422 migration_record_unreadable` 停止并保留原密文；若旧的自定义标签元数据 `vault_meta.custom_tags` 无法解密，则以 `422 tag_metadata_unreadable` 停止。两种情况都不会跳过或覆盖坏数据，请先排查密钥/备份。
- 旧写请求不仅在路由层被 `426` 拦截：D1 触发器会在 `zk_state` 非 `legacy` 时拒绝任何写入 `muse_accounts` 的非 `v3.` 新密文与对 `custom_tags` 的旧格式写入，旧删除也只命中仍为 v2 的行。因此迁移开始前已进入处理器、在读取请求体时才“醒来”的慢写请求同样无法在 v3 启用后写入或删除已转换的记录。
- 若多个迁移窗口几乎同时开始，服务器只允许一个请求认领初始化并冻结数据；另一个可能收到可重试的 `409 migration_start_in_progress`（若发布已完成则直接得到 `200 resumed`）。稍后重试会得到已建立的密钥包并续传，不会生成第二套 `VaultKey`，也不会覆盖先到者的密钥包。
- finalize 要求全部记录均为合法 `v3.` 密文，且条数、ID 清单与开始时冻结的 manifest 完全一致，否则保持未启用。首次 finalize 还必须提交由 `VaultKey` 加密的合法 `tags_ciphertext`（空标签列表也要提交对应的 `{"tags":[]}` 密文）；成功后在一个带 owner token 认领的 D1 batch 中原子写入 `zk_tags`（`updated_at` 初始化为 1，即初始 `tagsVersion`）、删除旧版 `vault_meta.custom_tags`、写入 `zk_enabled=true`、把 `zk_state` 切为 `active` 并删除冻结清单。首次成功响应含 `keyBundle`、`tagsCiphertext` 与 `tagsVersion`；已 `active` 的幂等重放只返回 `already:true`，需要时用 `GET /api/zk/records` 重取。
- **迁移成功后入口永久消失**，`POST /api/zk/migration/start` 永远返回 `409 zk_already_enabled`；v3 没有“迁回 v2”的界面或接口。启用前请确认用户密钥已妥善保存在可信的离线位置。
- 迁移完成后 Web 立即进入 v3 解锁状态；Android 客户端会提示服务器已启用 v3，输入同一用户密钥即可解锁。旧 Android 访问旧业务接口会收到 `426 client_upgrade_required`（`min_version: "1.4.0"`）。
- 迁移前后都不要修改 `ENCRYPTION_KEY`；它仍是旧 v2 数据的解密密钥，也参与会话、限流、扫码记录等的索引/加密。详见 [SECURITY.md](SECURITY.md)。

## 5. 迁移后的备份与兼容

零知识模式不再调用旧的服务端备份接口。客户端使用独立「备份口令」派生备份密钥，以 AES-256-GCM 加密完整记录与标签列表，输出自包含 JSON 信封（`format: "accountvault-v3-backup"`、`version: 1`）；Web 与 Android 可互相恢复。恢复时先完整解密并校验，再按 `skip` / `merge-new` / `overwrite` 冲突策略在客户端重新加密写入，并只按恢复前的记录 ID 快照匹配冲突（不按邮箱回退）。备份口令丢失同样无法恢复该备份文件。

旧版 v2 服务端备份格式 `muse-vault-encrypted-backup` v2 与 v3 客户端备份格式不同，不能互相导入；v3 模式下旧 `/api/backup/*` 接口返回 `426`。完整备份信封格式见 [ZK_PROTOCOL.md](ZK_PROTOCOL.md) 第 5 节。
