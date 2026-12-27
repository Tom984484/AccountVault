// 仅供本地 E2E 测试：按 .dev/build.mjs 的同一模板替换逻辑，把当前前端源码合成到临时 worker 副本（不改 backend/worker.js）。
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WORKER = path.join(ROOT, 'backend', 'worker.js');
const SRC = path.join(ROOT, '.dev', 'src');
const OUT = path.join(ROOT, '.dev', '.zk-e2e-worker.mjs');

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const escaped = (text) => text.replace(/\\/g, '\\\\').replace(/`/g, '\\`').replace(/\$\{/g, '\\${');
  const css = escaped(readFileSync(path.join(SRC, 'style.css'), 'utf8').replace(/\s+$/, ''));
  const qrLib = readFileSync(path.join(SRC, 'qrcode.js'), 'utf8').replace(/\s+$/, '');
  const zkLib = readFileSync(path.join(SRC, 'zk.js'), 'utf8').replace(/\s+$/, '');
  const appJs = readFileSync(path.join(SRC, 'app.js'), 'utf8').replace(/\s+$/, '');
  const js = escaped(qrLib + '\n\n' + zkLib + '\n\n' + appJs);
  const shell = readFileSync(path.join(SRC, 'page.html'), 'utf8').replace(/\s+$/, '');
  if (/<\/script/i.test(js) || /<\/style/i.test(css)) throw new Error('前端源码里不能出现 </script 或 </style');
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
  if (startIdx < 0 || endIdx < 0 || endIdx < startIdx) throw new Error('worker.js 里找不到 renderAppPage 的边界');
  const out = original.slice(0, startIdx) + newFunction + original.slice(endIdx);
  writeFileSync(OUT, out, 'utf8');
  console.log('[zk-temp-build] ' + OUT + ' (' + out.length + ' chars)');
}
