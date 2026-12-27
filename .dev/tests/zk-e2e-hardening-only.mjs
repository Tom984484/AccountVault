// 仅运行「审计 B 加固场景」的快速入口（与 zk-e2e.mjs 共用同一套 deps 与真实 headless Edge）。
// 用法：node .dev/tests/zk-e2e-hardening-only.mjs [--root-worker]
// 说明：最终验收仍以 node .dev/tests/zk-e2e.mjs（原 32 组 + 加固场景）为准；本脚本只用于迭代定位。
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, openSync, rmSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CdpBrowser, findBrowser, sleep } from './cdp.mjs';
import { runHardeningScenarios } from './zk-e2e-hardening.mjs';

const TESTS = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS, '..', '..');
const ARTIFACTS = path.join(TESTS, 'artifacts');
const WORKER = path.join(ROOT, '.dev', '.zk-e2e-worker.mjs');
const useRootWorker = process.argv.includes('--root-worker');
const activeWorker = useRootWorker ? path.join(ROOT, 'backend', 'worker.js') : WORKER;

const summary = [];
function ok(name, extra = '') {
  summary.push(name);
  console.log('  ✔ ' + name + (extra ? ' — ' + extra : ''));
}
function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => { const port = srv.address().port; srv.close(() => resolve(port)); });
  });
}
function killTree(child) {
  if (!child || !child.pid) return;
  if (process.platform === 'win32') {
    try { spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }); } catch { /* ignore */ }
  } else {
    try { child.kill('SIGKILL'); } catch { /* ignore */ }
  }
}
async function startServer(dbFile, port) {
  rmSync(dbFile, { force: true });
  const logFd = openSync(path.join(ARTIFACTS, 'server-' + port + '.log'), 'w');
  const child = spawn(process.execPath, ['.dev/run.mjs'], {
    cwd: ROOT,
    env: { ...process.env, WORKER_PATH: activeWorker, DB_FILE: dbFile, PORT: String(port), ADMIN_PASSWORD: 'Adm1n!Passw0rd', ENCRYPTION_KEY: 'local-dev-encryption-key-0123456789abcdef-XYZ' },
    stdio: ['ignore', logFd, logFd],
    windowsHide: true,
  });
  let lastErr = '';
  const started = Date.now();
  while (Date.now() - started < 20000) {
    try {
      const res = await fetch('http://127.0.0.1:' + port + '/api/session');
      if (res.ok) return { child, baseUrl: 'http://127.0.0.1:' + port, port };
      lastErr = 'HTTP ' + res.status;
    } catch (err) { lastErr = err.message; }
    await sleep(150);
  }
  killTree(child);
  throw new Error('本地 Worker 未能启动：' + lastErr);
}

async function main() {
  mkdirSync(ARTIFACTS, { recursive: true });
  const browserExe = findBrowser();
  if (!browserExe) throw new Error('未找到 Edge/Chrome，可设置 ZK_E2E_BROWSER');
  if (!useRootWorker) {
    const build = spawnSync(process.execPath, [path.join(TESTS, 'zk-temp-build.mjs')], { cwd: ROOT, stdio: 'inherit' });
    if (build.status !== 0) throw new Error('临时 worker 构建失败');
  }
  const browser = new CdpBrowser({ executable: browserExe, port: await freePort() });
  await browser.launch();
  try {
    await runHardeningScenarios({ browser, startServer, killTree, freePort, ok });
    if (browser.exceptions.length) throw new Error('未捕获页面 JS 异常：' + browser.exceptions.join(' | '));
    console.log('\n[HARDENING PASS] ' + summary.length + ' 组加固断言全部通过；未捕获页面 JS 异常 0 个。');
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error('\n[HARDENING FAIL] ' + (err && err.stack ? err.stack : String(err)));
  process.exitCode = 1;
});
