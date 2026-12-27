// 核对 backend/worker.js 的安全不变量；开发根有 .dev/worker.original.js 时顺带做模块级差异对比。
// 历史快照不随发布基线（baseline）分发：快照缺失时自动跳过差异对比，仅执行安全不变量检查。
// 说明：第一批（前端美化）时这里断言“除 renderAppPage 外逐字节未变”；之后按用户要求做过
// 图标/配色修改、性能优化，以及本轮 5 个功能/安全修复，后端代码已多处有意改动，
// 因此改为：列出改动模块 + 断言关键安全不变量仍在。
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

const SNAPSHOT = path.resolve('.dev/worker.original.js');
const hasSnapshot = existsSync(SNAPSHOT);
const before = hasSnapshot ? readFileSync(SNAPSHOT, 'utf8') : null;
const after = readFileSync(path.resolve('backend', 'worker.js'), 'utf8');

const MODULE_RE = /\/\* =+ MODULE: (src\/[\w.-]+) =+ \*\/\r?\n?/g;

function splitModules(text) {
  const marks = [];
  for (const m of text.matchAll(MODULE_RE)) marks.push({ name: m[1], index: m.index });
  if (marks.length === 0) throw new Error('找不到模块标记');
  const out = {};
  for (let i = 0; i < marks.length; i++) {
    const end = i + 1 < marks.length ? marks[i + 1].index : text.length;
    out[marks[i].name] = text.slice(marks[i].index, end);
  }
  out['__head__'] = text.slice(0, marks[0].index);
  return out;
}

const a = hasSnapshot ? splitModules(before) : null;
const b = splitModules(after);

const problems = [];
const changed = [];
if (a) {
  const namesBefore = Object.keys(a);
  const namesAfter = Object.keys(b);
  const removedModules = namesBefore.filter((name) => !namesAfter.includes(name));
  if (removedModules.length) problems.push('已有模块被删除：' + removedModules.join(','));
  for (const name of namesAfter) {
    if (!(name in a)) continue;
    if (a[name] !== b[name]) changed.push(name);
  }
  if (a['__head__'] !== b['__head__']) changed.push('文件头注释');
}

// ---- 安全不变量 ----
// 1) CSP 仍然只有 nonce，没有 unsafe-inline / unsafe-eval
if (/(default-src|script-src|style-src)[^\n]*unsafe-(inline|eval)/.test(after)) {
  problems.push('CSP 指令里出现了 unsafe-inline / unsafe-eval');
}
if (!/script-src 'nonce-\$\{cspNonce\}'/.test(after)) problems.push('CSP 的 script-src nonce 写法丢了');

// 2) 关键安全函数仍在
for (const fn of [
  'function enforceHttps', 'function buildSecurityHeaders', 'function validateCsrf', 'function validateOrigin',
  'async function verifyAdminPassword', 'async function verifySession', 'async function handleLogin',
  'async function encryptRecordV2', 'async function decryptRecord', 'function validateRuntimeConfig',
  'async function handleExportBackup', 'async function handleImportBackup', 'async function deriveBackupKeys',
  'async function keyedIndexId', 'function constantTimeEqual',
  'async function readZkVaultState', 'async function handleZkMigrationStart', 'async function handleZkMigrationChunk',
  'async function handleZkMigrationFinalize', 'async function handleZkGetRecords', 'function isValidZkCiphertext',
]) {
  if (!after.includes(fn)) problems.push('缺少 ' + fn);
}

// 3) 明文会话 / 限流表只剩迁移里的旧行读取与 DROP，不能再被写入或按列查询
if (/INSERT INTO admin_sessions\b|UPDATE admin_sessions\b/.test(after)) {
  problems.push('仍有语句在写明文 admin_sessions 表');
}
const plainSelects = [...after.matchAll(/SELECT[^\n]*FROM admin_sessions\b/g)].map((m) => m[0]);
const allowedLegacySelect = 'SELECT sid, csrf_token, created_at, last_active_at, expires_at, revoked, ua_hash FROM admin_sessions';
if (plainSelects.some((s) => !s.includes(allowedLegacySelect))) {
  problems.push('仍有语句在明文 admin_sessions 表里按列查询');
}
if (/INSERT INTO login_rate_limits\b|UPDATE login_rate_limits\b|SELECT[^\n]*FROM login_rate_limits\b/.test(after)) {
  problems.push('仍有语句在读写明文 login_rate_limits 表');
}

// 4) 会话与限流写入都必须经过加密（出现 encryptRecordV2 于 auth/security 模块）
if (!/encryptRecordV2\(/.test(b['src/auth.js'] || '')) problems.push('auth.js 里没有加密写入');
if (!/encryptRecordV2\(/.test(b['src/security.js'] || '')) problems.push('security.js 里没有加密写入');

// 5) 旧 v2 写入不得把真实时间写进明文列；v3 的列时间仅用于盲同步游标，不承载账号字段。
const legacyAfter = after.replace(b['src/zk-v3.js'] || '', '');
if (/INSERT INTO muse_accounts[^\n]*VALUES \(\?, \?, \?, \?, 1\)/.test(legacyAfter)) problems.push('v2 muse_accounts 仍在写入明文时间戳（insert）');
if (/SET payload = \?, updated_at = \?, version/.test(legacyAfter)) problems.push('v2 muse_accounts 仍在写入明文时间戳（update）');
if (/decryptRecord\([^\n]*v3\./.test(b['src/zk-v3.js'] || '')) problems.push('zk-v3 模块不得尝试解密 v3 业务密文');

if (a) {
  console.log('模块改动：', changed.length ? changed.join(', ') : '无');
  console.log('文件长度：', before.length, '->', after.length);
} else {
  console.log('差异基线：未提供 .dev/worker.original.js（发布基线不含历史快照），跳过模块级差异对比，仅执行安全不变量检查');
}
console.log('后端校验：', problems.length ? problems.join('；') : '通过（安全不变量均满足）');
if (problems.length) process.exitCode = 1;
