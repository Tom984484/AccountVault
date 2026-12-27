/**
 * 把 .dev/src 下的网页模板合成为 backend/worker.js 里的 renderAppPage 模板字符串。
 *
 * 用法（必须在仓库根目录执行）：node .dev/build.mjs [--write|--check]
 * 不带参数时只试运行并报告生成字符数，不写回；--write 才写回 worker.js；
 * --check 只校验 worker.js 中现有的 renderAppPage 是否与当前源码生成结果一致，不写文件，不一致时以非零退出码结束。
 *
 * 约束与易错点：
 * - 只替换 worker.js 中从 renderAppPage 函数声明到 src/worker.js MODULE 标记之间的内容；
 * - CSS / JS 会嵌入 JS 模板字符串，脚本统一转义反斜杠、反引号与 ${；
 * - 源码中不能出现 </script 或 </style（会破坏外层 HTML，脚本直接报错）；
 * - 该脚本只在开发期使用，不参与部署，也不是 Worker 的运行时依赖。
 */
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve('.');
const WORKER = path.join(ROOT, 'backend', 'worker.js');
const SRC = path.join(ROOT, '.dev', 'src');
const args = process.argv.slice(2);
const shouldWrite = args.includes('--write');
const shouldCheck = args.includes('--check');
if (shouldWrite && shouldCheck) throw new Error('--write 与 --check 不能同时使用');

// CSS / JS 会被塞进模板字符串：反斜杠、反引号、${ 必须转义，否则正则和字符串会被吃掉
const escapeForTemplate = (text) =>
  text.replace(/\\/g, '\\\\').replace(/`/g, '\\`').replace(/\$\{/g, '\\${');

const css = escapeForTemplate(readFileSync(path.join(SRC, 'style.css'), 'utf8').replace(/\s+$/, ''));
// qrcode.js 为 MIT 许可的本地二维码编码器（Kazuhiko Arase），仅用于网页端「绑定手机」离线生成 SVG 二维码，
// 不依赖任何外网图片/CDN，符合现有严格 CSP（img-src 'self' data:）。
const qrLib = readFileSync(path.join(SRC, 'qrcode.js'), 'utf8').replace(/\s+$/, '');
const js = escapeForTemplate(qrLib + '\n\n' + readFileSync(path.join(SRC, 'app.js'), 'utf8').replace(/\s+$/, ''));
const shell = readFileSync(path.join(SRC, 'page.html'), 'utf8').replace(/\s+$/, '');

if (/<\/script/i.test(js) || /<\/style/i.test(css)) {
  throw new Error('前端源码里不能出现 </script 或 </style');
}

const body = shell
  .replace('/*__STYLE__*/', () => css)
  .replace('/*__SCRIPT__*/', () => js)
  .replace('__LOGIN_HIDDEN__', () => '${loginHidden}')
  .replace('__VAULT_HIDDEN__', () => '${vaultHidden}')
  .replace('/*__AUTH__*/ false', () => '${authLiteral}');

const newFunction = [
  'function renderAppPage(isAuthenticated, cspNonce) {',
  "  const nonceAttr = escapeHtmlServer(cspNonce || '');",
  "  const loginHidden = isAuthenticated ? 'hidden' : '';",
  "  const vaultHidden = isAuthenticated ? '' : 'hidden';",
  "  const authLiteral = isAuthenticated ? 'true' : 'false';",
  '  return `' + body + '`;',
  '}',
  '',
].join('\n');

const original = readFileSync(WORKER, 'utf8');
const startMarker = 'function renderAppPage(isAuthenticated, cspNonce) {';
const endMarker = '/* ==================== MODULE: src/worker.js ==================== */';
const startIdx = original.indexOf(startMarker);
const endIdx = original.indexOf(endMarker);
if (startIdx < 0 || endIdx < 0 || endIdx < startIdx) {
  throw new Error('worker.js 里找不到 renderAppPage 的边界');
}

const out = original.slice(0, startIdx) + newFunction + original.slice(endIdx);

if (shouldWrite) {
  writeFileSync(WORKER, out, 'utf8');
  console.log('[build] worker.js 已更新（renderAppPage ' + newFunction.length + ' 字符）');
} else if (shouldCheck) {
  if (out === original) {
    console.log('[build] 校验通过：worker.js 与当前前端源码一致（renderAppPage ' + newFunction.length + ' 字符）');
  } else {
    console.error('[build] 校验失败：worker.js 与当前前端源码不一致，请运行 node .dev/build.mjs --write');
    process.exitCode = 1;
  }
} else {
  console.log('[build] 试运行通过，未写入（renderAppPage ' + newFunction.length + ' 字符）');
}
