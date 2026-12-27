// 极简 CDP 客户端 + headless Edge 启动器（仅测试用；不依赖任何 npm 包）。
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function findBrowser() {
  const candidates = [
    process.env.ZK_E2E_BROWSER,
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  ].filter(Boolean);
  for (const c of candidates) if (existsSync(c)) return c;
  return null;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class CdpBrowser {
  constructor({ executable, port, profileDir }) {
    this.executable = executable;
    this.port = port;
    this.profileDir = profileDir || mkdtempSync(path.join(os.tmpdir(), 'zk-web-e2e-'));
    this.ownsProfile = !profileDir;
    this.proc = null;
    this.ws = null;
    this.seq = 0;
    this.pending = new Map();
    this.listeners = [];
    this.requests = [];
    this.exceptions = [];
  }

  async launch() {
    const args = [
      '--headless=new',
      '--remote-debugging-port=' + this.port,
      '--user-data-dir=' + this.profileDir,
      '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-extensions',
      '--disable-background-networking', '--disable-component-update', '--disable-sync',
      '--window-size=1280,900',
      'about:blank',
    ];
    this.proc = spawn(this.executable, args, { stdio: 'ignore', windowsHide: true });
    let version = null;
    const start = Date.now();
    while (Date.now() - start < 20000) {
      try {
        const res = await fetch('http://127.0.0.1:' + this.port + '/json/version');
        if (res.ok) { version = await res.json(); break; }
      } catch { /* retry */ }
      await sleep(150);
    }
    if (!version) throw new Error('无法连接 headless 浏览器的 CDP 端口 ' + this.port);
    const list = await (await fetch('http://127.0.0.1:' + this.port + '/json/list')).json();
    const target = list.find((t) => t.type === 'page');
    if (!target) throw new Error('找不到可用的页面 target');
    this.ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', () => resolve(), { once: true });
      this.ws.addEventListener('error', (e) => reject(new Error('CDP WebSocket 连接失败: ' + (e && e.message ? e.message : 'error'))), { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      let msg;
      try { msg = JSON.parse(String(ev.data)); } catch { return; }
      if (msg.id) {
        const p = this.pending.get(msg.id);
        if (!p) return;
        this.pending.delete(msg.id);
        if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else p.resolve(msg.result);
        return;
      }
      if (msg.method === 'Network.requestWillBeSent') {
        this.requests.push({ url: msg.params.request.url, method: msg.params.request.method, ts: Date.now() });
      } else if (msg.method === 'Runtime.exceptionThrown') {
        const d = msg.params.exceptionDetails || {};
        this.exceptions.push((d.exception && (d.exception.description || d.exception.value)) || d.text || 'unknown exception');
      }
      for (const cb of this.listeners) { try { cb(msg); } catch { /* ignore */ } }
    });
    await this.send('Page.enable');
    await this.send('Runtime.enable');
    await this.send('Network.enable');
    return this;
  }

  send(method, params = {}) {
    if (!this.ws) return Promise.reject(new Error('CDP 未连接'));
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  async navigate(url) {
    await this.send('Page.navigate', { url });
  }

  async reload() {
    await this.send('Page.reload', { ignoreCache: true });
  }

  async setViewport(width, height, mobile = false) {
    await this.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile });
  }

  async evaluate(fnOrSource) {
    const expression = typeof fnOrSource === 'function' ? '(' + fnOrSource.toString() + ')()' : String(fnOrSource);
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (res.exceptionDetails) {
      const d = res.exceptionDetails;
      const desc = (d.exception && (d.exception.description || d.exception.value)) || d.text || '页面脚本执行异常';
      throw new Error(desc + (d.lineNumber !== undefined ? ' (line ' + d.lineNumber + ')' : ''));
    }
    return res.result ? res.result.value : undefined;
  }

  async waitFor(predicateFn, timeoutMs = 12000, intervalMs = 100) {
    const expression = '(' + predicateFn.toString() + ')()';
    const start = Date.now();
    let lastErr = null;
    while (Date.now() - start < timeoutMs) {
      try {
        const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
        if (!res.exceptionDetails && res.result && res.result.value) return true;
        if (res.exceptionDetails) lastErr = res.exceptionDetails.text || 'exception';
      } catch (err) {
        lastErr = err.message;
      }
      await sleep(intervalMs);
    }
    throw new Error('waitFor 超时（' + timeoutMs + 'ms）：' + predicateFn.toString().slice(0, 180) + (lastErr ? '；最后错误：' + lastErr : ''));
  }

  async screenshot(filePath) {
    const shot = await this.send('Page.captureScreenshot', { format: 'png' });
    writeFileSync(filePath, Buffer.from(shot.data, 'base64'));
    return filePath;
  }

  async clearCookies() {
    try { await this.send('Network.clearBrowserCookies'); } catch { /* ignore */ }
  }

  async close() {
    try { if (this.ws) this.ws.close(); } catch { /* ignore */ }
    this.ws = null;
    const pid = this.proc && this.proc.pid;
    if (pid) {
      if (process.platform === 'win32') {
        try { spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }); } catch { /* ignore */ }
      } else {
        try { this.proc.kill('SIGKILL'); } catch { /* ignore */ }
      }
    }
    await sleep(300);
    if (this.ownsProfile) {
      try { rmSync(this.profileDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }
}

export { sleep };
