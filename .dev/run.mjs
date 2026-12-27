// 本地测试运行器：用 node:sqlite 模拟 D1，把 worker.js 原样作为 ES Module 加载。
// 要求 Node.js >= 22.5（内置 node:sqlite）。
// 仅用于本地验证，不参与部署。
//
// 审计 Info 修复：D1 batch() 以前逐条 await s.all()，写语句既不走 run() 也不回填 meta.changes，语义失真。
// 现在 batch() 在单个同步 BEGIN IMMEDIATE … COMMIT 事务中依次执行全部语句（读语句返回 results，写语句返回 meta.changes），
// 任一条抛错（约束冲突/语句无效等）即 ROLLBACK 并原样抛出，本地行为与生产 D1 的原子 batch 对齐。
import { createServer } from 'node:http';
import { readFileSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL, fileURLToPath } from 'node:url';
import path from 'node:path';

export function makeStatement(db, sql) {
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
    // D1 batch 内部使用的同步执行：读语句返回 { results, success, meta:{} }；写语句返回 { results: [], success, meta:{changes,last_row_id} }。
    _execSync() {
      const stmt = db.prepare(sql);
      let returnsRows = false;
      try {
        const cols = typeof stmt.columns === 'function' ? stmt.columns() : null;
        if (Array.isArray(cols)) returnsRows = cols.length > 0;
        else returnsRows = /^\s*(SELECT|WITH|PRAGMA|EXPLAIN|VALUES)\b/i.test(sql) || /\bRETURNING\b/i.test(sql);
      } catch {
        // node:sqlite 对不返回数据的语句调用 columns() 可能抛错：回退到 SQL 前缀判断
        returnsRows = /^\s*(SELECT|WITH|PRAGMA|EXPLAIN|VALUES)\b/i.test(sql) || /\bRETURNING\b/i.test(sql);
      }
      if (returnsRows) {
        const results = stmt.all(...bound);
        return { results, success: true, meta: {} };
      }
      const info = stmt.run(...bound);
      return { results: [], success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } };
    },
  };
  return api;
}

export function makeD1(file) {
  const db = new DatabaseSync(file);
  return {
    prepare(sql) {
      return makeStatement(db, sql);
    },
    async batch(statements) {
      const list = Array.from(statements || []);
      const out = [];
      if (list.length === 0) return out;
      let began = false;
      try {
        db.exec('BEGIN IMMEDIATE');
        began = true;
        // 这里必须全程同步：一旦 await，别的请求的 batch 可能在 COMMIT 前插入同一连接造成嵌套事务。
        for (const s of list) {
          if (!s || typeof s._execSync !== 'function') throw new Error('D1 batch 只接受由 prepare().bind() 返回的语句');
          out.push(s._execSync());
        }
        db.exec('COMMIT');
        began = false;
        return out;
      } catch (err) {
        if (began) {
          try { db.exec('ROLLBACK'); } catch { /* 回滚失败不覆盖原始错误 */ }
        }
        throw err;
      }
    },
    async exec(sql) {
      db.exec(sql);
      return { count: 0, duration: 0 };
    },
    _raw: db,
  };
}

const IS_MAIN = (() => {
  try {
    return Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
})();

async function main() {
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
}

if (IS_MAIN) await main();
