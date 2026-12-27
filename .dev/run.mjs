/**
 * 本地测试运行器：用 node:sqlite 模拟 D1，把 worker.js 原样作为 ES Module 加载。
 *
 * 用法（在仓库根目录执行）：node .dev/run.mjs
 * 环境变量：PORT（默认 8787）、WORKER_PATH（默认 backend/worker.js）、
 * DB_FILE（默认 .dev/.local-d1.sqlite）、ADMIN_PASSWORD、ENCRYPTION_KEY。
 * 未设置后两项时使用本脚本内的本地测试默认值，切勿用于生产。
 *
 * 运行方式：把 worker.js 复制为 .dev/.worker-under-test.mjs 后 import，
 * 以 ALLOW_INSECURE_LOCAL_DEV=true 调用 fetch，并把请求代理到仅监听 127.0.0.1 的 HTTP 服务。
 * 运行环境要求 Node.js >= 22.5（使用内置 node:sqlite）。
 * 仅用于本地验证，不参与部署。
 */
import { createServer } from 'node:http';
import { readFileSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const WORKER_PATH = process.env.WORKER_PATH || path.resolve('backend', 'worker.js');
const PORT = Number(process.env.PORT || 8787);
const REQUEST_ORIGIN = `http://127.0.0.1:${PORT}`;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Adm1n!Passw0rd';
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'local-dev-encryption-key-0123456789abcdef-XYZ';

// worker.js 是 ES Module，但扩展名为 .js；复制为 .mjs 以便本地直接 import
const WORKER_MJS = path.resolve('.dev/.worker-under-test.mjs');
writeFileSync(WORKER_MJS, readFileSync(WORKER_PATH, 'utf8'));
const workerModule = await import(pathToFileURL(WORKER_MJS).href + '?t=' + Date.now());
const worker = workerModule.default;

function makeStatement(db, sql) {
  let bound = [];
  const api = {
    bind(...args) {
      bound = args;
      return api;
    },
    async all() {
      const stmt = db.prepare(sql);
      const results = stmt.all(...bound);
      return { results, success: true, meta: {} };
    },
    async first(col) {
      const stmt = db.prepare(sql);
      const row = stmt.get(...bound);
      if (!row) return null;
      return col ? row[col] : row;
    },
    async run() {
      const stmt = db.prepare(sql);
      const info = stmt.run(...bound);
      return { success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } };
    },
  };
  return api;
}

function makeD1(file) {
  const db = new DatabaseSync(file);
  return {
    prepare(sql) {
      return makeStatement(db, sql);
    },
    async batch(statements) {
      const out = [];
      for (const s of statements) out.push(await s.all());
      return out;
    },
    async exec(sql) {
      db.exec(sql);
      return { count: 0, duration: 0 };
    },
    _raw: db,
  };
}

const dbFile = process.env.DB_FILE || path.resolve('.dev/.local-d1.sqlite');
const D1 = makeD1(dbFile);
const env = { DB: D1, ADMIN_PASSWORD, ENCRYPTION_KEY, ALLOW_INSECURE_LOCAL_DEV: 'true' };

const server = createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    // 只按本地监听的地址构造请求；外部 Host 头不参与 origin/URL，也不转发给 Worker。
    const url = REQUEST_ORIGIN + (typeof req.url === 'string' && req.url.startsWith('/') ? req.url : '/');
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (k.toLowerCase() === 'host') continue;
      if (Array.isArray(v)) v.forEach((vv) => headers.append(k, vv));
      else if (v !== undefined) headers.set(k, v);
    }
    const init = { method: req.method, headers };
    if (req.method !== 'GET' && req.method !== 'HEAD') init.body = body;
    const request = new Request(url, init);
    const response = await worker.fetch(request, env, { waitUntil() {} });
    const buf = Buffer.from(await response.arrayBuffer());
    res.statusCode = response.status;
    response.headers.forEach((value, key) => {
      if (key.toLowerCase() === 'set-cookie') {
        const existing = res.getHeader('Set-Cookie');
        res.setHeader('Set-Cookie', existing ? [].concat(existing, value) : [value]);
      } else {
        res.setHeader(key, value);
      }
    });
    res.end(buf);
  } catch (err) {
    res.statusCode = 500;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('LOCAL RUNNER ERROR: ' + (err && err.stack ? err.stack : String(err)));
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`[runner] http://127.0.0.1:${PORT}  worker=${WORKER_PATH}`);
});
