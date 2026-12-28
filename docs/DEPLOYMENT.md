# 账号保险箱（AccountVault）部署指南

本文是根目录 [README.md](../README.md) 的详细部署说明，面向首次部署或升级 AccountVault 的管理员。部署只需要一个 Cloudflare Worker、一个 D1 数据库和两个 Secret，不引入 Durable Objects、WASM、KV、R2 或外部 CDN。

## 1. 部署前准备

- 一个 Cloudflare 账号，以及一个已创建的 D1 数据库（已有部署请继续使用原数据库）。
- 两个 Secret：`ADMIN_PASSWORD`、`ENCRYPTION_KEY`。首次部署请直接生成新的随机值；已有旧数据的环境升级时 `ENCRYPTION_KEY` **必须与现有数据所用密钥一致**，否则旧账号无法解密。
- Worker 由 `*.workers.dev` 或自定义域提供 HTTPS 访问。生产环境强制 HTTPS；Android 只接受公网 HTTPS 根地址。

不需要：Durable Objects、WASM、KV、R2、外部 CDN、Node 运行时或强制安装 Wrangler。

## 2. 方式 A：Cloudflare 网页控制台（推荐，无需 CLI）

1. **准备 D1**：Cloudflare Dashboard → **Storage & Databases → D1** → 创建数据库（或使用已有数据库），记下数据库名字。
2. **创建或打开 Worker**：**Workers & Pages** → 创建 Worker 或打开现有 Worker → **Edit code**。用仓库中 `backend/worker.js` 的**全部内容**替换编辑器里的代码并 **Deploy**。这个单文件包含全部后端逻辑、内嵌网页端、图标、零知识协议实现与迁移逻辑。
3. **绑定 D1**：Worker → **Settings → Bindings**（或 Bindings → Add → D1 database）添加绑定，**变量名必须为 `DB`**，选择第 1 步的数据库。保存后按提示重新部署。
4. **配置 Secret**：Worker → **Settings → Variables and Secrets** → 添加以下两项，类型选 **Secret**（不要写成明文 Variables，也不要写进代码）：
   - `ADMIN_PASSWORD`：网页/Android 登录用的管理员密码。最低 6 位、且同时包含大小写字母、数字与特殊字符是兼容策略；生产环境强烈建议使用 **≥12 位的随机密码**（更长、独立、不复用）。
   - `ENCRYPTION_KEY`：至少 32 字节（UTF-8）的高熵随机密钥，用于旧版密文、会话/令牌签名及内部索引。可用 `openssl rand -base64 48` 等密码学安全随机源生成；**不要**复用管理员密码。
5. **首次打开并验证**：访问 Worker 的 HTTPS 地址，用 `ADMIN_PASSWORD` 登录。Worker 会在首次请求时自动建表/补列（`muse_accounts`、`admin_sessions_v2`、`login_limits_v2`、`vault_meta`、`mobile_devices_v2`、`mobile_pair_codes_v2`、`qr_auth_v2`、`zk_changes`；既有表不会被清空）。
6. **可选**：在 Worker → **Settings → Domains & Routes** 绑定自定义域；或加 Cloudflare Access 等边缘防护（不影响应用自身的登录限流与加密）。

> 环境变量保存后需要重新部署/生效；修改 Secret 后旧会话与令牌立即失效（见 [SECURITY.md](SECURITY.md)）。不要把真实 `ADMIN_PASSWORD`、`ENCRYPTION_KEY`、keystore 或签名密码写进仓库、Issue、截图或聊天记录。

## 3. 环境变量

| 变量 | 必需 | 说明 |
|---|---|---|
| `ADMIN_PASSWORD` | 是 | 管理员密码。至少 6 位且含大写、小写、数字、特殊字符；**6 位下限仅为兼容策略**，生产强烈建议 ≥12 位随机密码。泄露即等同于服务器管理权限。 |
| `ENCRYPTION_KEY` | 是 | 至少 32 个 UTF-8 字节的高熵随机密钥。加密/索引旧版数据与会话、限流、配对码、扫码记录、移动设备记录等。与现有旧数据绑定；升级时不可更改。 |
| `ENCRYPTION_KEY_OLD` | 否 | 仅受控轮换期间临时设置的**只读**回退密钥，用于读取旧密文/旧备份。不可用于新写入；全部旧数据升级并确认后应移除。 |
| `ALLOW_INSECURE_LOCAL_DEV` | 否 | 仅本地回环 Node 运行器使用。设为 `true` 时只对 `localhost` / `127.0.0.1` / `::1` 放宽 HTTPS 与 Cookie；生产切勿设置。 |

`ADMIN_PASSWORD`、`ENCRYPTION_KEY` 不合格或缺少 `DB` 绑定时，Worker 以 `503` 拒绝服务，所有页面与 API 均不可用；不会向访问者回显密钥长度或内容。

> 新部署默认处于 legacy（旧版）模式，不会自动开启零知识加密。请在确认账号列表、安全设置、Android 登录与扫码绑定均正常后，按 [MIGRATION.md](MIGRATION.md) 在 Web 端启用零知识加密。

## 4. 方式 B：Wrangler CLI（可选）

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

## 5. 后端能力与兼容性

- 首次请求会自动建表/补列；不会清空既有账号。
- 旧版业务接口在 legacy 下保持 Cookie/Bearer 双认证、CSRF、HTTPS、请求体大小与字段校验；处于迁移中或已启用零知识加密后统一返回 `426`。
- 会话、设备、配对码、扫码登录、限流状态均加密存储于 D1；撤销失败不会返回成功。`/api/zk/*` 的路由、字段、错误码、乐观锁与游标语义见 [API.md](API.md)。
- 记录行使用 `version` 乐观锁，标签目录使用独立 `tagsVersion` CAS（`409 tags_version_conflict` 带 `currentVersion` 与 `tagsCiphertext`）；移动端刷新令牌采用 payload CAS，遇良性并发会回读重试，多次仍失败返回 `409 refresh_conflict`（不吊销、不签发）。
- 限流：主登录每 IP 15 分钟 5 次；二次验密另有按 IP、按「会话/设备 + IP」与按 principal 的独立桶；未认证端点（扫码轮询、移动端刷新、配对码兑换/创建）有独立宽松限流；完整表见 [API.md](API.md) 与 [SECURITY.md](SECURITY.md)。

## 6. 从旧版升级

1. 先在 Cloudflare 侧备份 D1，或在旧版 Web 导出加密备份并验证可恢复。
2. 用新 `backend/worker.js` 的全量内容替换旧 Worker 并部署（绑定 `DB` 与两个 Secret 保持不变）。首次请求会自动创建 `zk_changes`、为 `login_limits_v2` 增加 `exp` 列，并按需幂等迁移历史表；不会改动 `muse_accounts` 中已有行。
3. 若只升级 Worker 而不迁移：legacy 模式继续按原逻辑工作，旧客户端仍可使用。
4. 准备好后由管理员在 **Web** 端执行迁移；迁移开始后旧业务接口返回 `426`，旧客户端停止读写，Android 需升级到支持零知识加密的版本后输入迁移时设置的用户密钥解锁。
5. 确认 Web 与 Android 均能解锁、读取并完成一次加密备份后再投入使用。迁移完成不可回退；如需保留旧模式，请先在迁移前导出备份并确认回滚方案。

完整的旧版迁移步骤、状态机与兼容性见 [MIGRATION.md](MIGRATION.md) 与 [ZK_PROTOCOL.md](ZK_PROTOCOL.md)。

## 7. Web 使用说明

- 打开 Worker 的 HTTPS 地址，用管理员密码登录；网页端使用 `__Host-muse_session` HttpOnly Cookie（本地回环开发为不带 `__Host-` 的 `muse_session`），写操作还要求同源 `Origin` 与 `X-CSRF-Token`。会话 8 小时绝对过期、30 分钟空闲超时。
- **legacy 模式**：服务端按需返回密码/2FA 种子（查看/全部显示），服务端计算 TOTP，文本导出/备份导出/备份恢复等需要再次输入管理员密码；可在「设置 → 零知识加密」开始迁移。
- **零知识模式**：管理员密码登录后进入解锁页，输入用户密钥，在本页内存解封 `VaultKey`，通过 `verifier` 与 `keyCheck` 校验后进入保险箱。列表、搜索、标签、账号增删改、TOTP、文本导入导出、加密备份都在浏览器本地完成；上传的只有密文。切后台、锁屏、离开页面、刷新/关闭页面会立即锁定并清除内存密钥与明文。
- **手机扫码登录**：登录页切换到「手机扫码登录」，生成 90 秒一次性二维码；用已登录的 App「扫一扫登录网页」确认后，网页自动进入保险箱。零知识模式下二维码携带 Web 的临时 P-256 公钥，App 解锁状态下把 `VaultKey` 封装后经服务器一次性中转，浏览器在内存中用临时私钥解封并必须重算比对 `keyCheck`，不匹配立即丢弃并拒绝进入。服务器无法解出 `VaultKey`。
- **安全设置 / 会话**：设置中可查看浏览器与手机会话、逐个清退、撤销全部会话、绑定手机、修改外观与锁定偏好。零知识模式的「切后台立即锁定」不受普通自动锁定偏好影响。

## 8. 部署后检查清单

- [ ] 使用 `ADMIN_PASSWORD` 能登录 Web，页面无配置错误。
- [ ] 账号列表、标签、TOTP、文本导入导出与加密备份可用。
- [ ] Android 可以登录、扫码绑定，并能在解锁后正常读取与写入。
- [ ] 安全设置中可以查看与撤销会话/设备。
- [ ] 从旧版升级时已按 [MIGRATION.md](MIGRATION.md) 备份并完成迁移，Web 与 Android 均验证通过。
- [ ] 生产环境未设置 `ALLOW_INSECURE_LOCAL_DEV`，未将密钥或签名材料提交到仓库。
