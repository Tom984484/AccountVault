// 本地 D1 模拟器 batch() 回归：事务原子、读语句 results、写语句 meta.changes 回填（审计 Info）。
// 运行：node --test .dev/tests/d1-batch.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeD1 } from '../run.mjs';

test('batch：单事务执行，写语句回填 meta.changes / last_row_id，读语句返回 results', async () => {
  const db = makeD1(':memory:');
  await db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT UNIQUE NOT NULL, n INTEGER NOT NULL DEFAULT 0)');
  const res = await db.batch([
    db.prepare('INSERT INTO t (v, n) VALUES (?, ?)').bind('a', 0),
    db.prepare('INSERT INTO t (v) VALUES (?)').bind('b'),
    db.prepare("UPDATE t SET n = n + 1 WHERE v = 'a'"),
    db.prepare('SELECT v, n FROM t ORDER BY v ASC'),
  ]);
  assert.equal(res.length, 4);
  assert.equal(res[0].success, true);
  assert.equal(res[0].meta.changes, 1);
  assert.equal(res[0].meta.last_row_id, 1);
  assert.equal(res[1].meta.changes, 1);
  assert.equal(res[1].meta.last_row_id, 2);
  assert.equal(res[2].meta.changes, 1);
  assert.deepEqual(res[3].results.map((r) => ({ ...r })), [{ v: 'a', n: 1 }, { v: 'b', n: 0 }]);
  assert.equal(Array.isArray(res[3].results), true);

  const miss = await db.batch([db.prepare("UPDATE t SET n = n + 1 WHERE v = 'missing'")]);
  assert.equal(miss[0].meta.changes, 0);
  const del = await db.batch([db.prepare("DELETE FROM t WHERE v = 'missing'")]);
  assert.equal(del[0].meta.changes, 0);
  assert.deepEqual(await db.batch([]), []);
});

test('batch：任一条失败（唯一约束）整体 ROLLBACK，不留下前序写入', async () => {
  const db = makeD1(':memory:');
  await db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT UNIQUE NOT NULL, n INTEGER NOT NULL DEFAULT 0)');
  await db.batch([
    db.prepare('INSERT INTO t (v, n) VALUES (?, ?)').bind('a', 0),
    db.prepare('INSERT INTO t (v, n) VALUES (?, ?)').bind('b', 0),
  ]);
  await assert.rejects(
    () => db.batch([
      db.prepare('INSERT INTO t (v, n) VALUES (?, ?)').bind('c', 9),
      db.prepare('UPDATE t SET n = 777 WHERE v = ?').bind('a'),
      db.prepare('INSERT INTO t (v, n) VALUES (?, ?)').bind('a', 1), // UNIQUE 冲突
    ]),
    /UNIQUE|constraint/i
  );
  const rows = await db.prepare('SELECT v, n FROM t ORDER BY v ASC').all();
  assert.deepEqual(rows.results.map((r) => ({ ...r })), [{ v: 'a', n: 0 }, { v: 'b', n: 0 }]);
  const c = await db.prepare("SELECT COUNT(*) AS n FROM t WHERE v = 'c'").first('n');
  assert.equal(c, 0);
  // 回滚后连接可继续正常开启事务
  const after = await db.batch([db.prepare('INSERT INTO t (v, n) VALUES (?, ?)').bind('d', 4)]);
  assert.equal(after[0].meta.changes, 1);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM t').first('n'), 3);
});

test('batch：读改写同一事务内可见（CAS 式 UPDATE 后 SELECT 返回新值），运行器非主模块导入不启动 HTTP 服务', async () => {
  const db = makeD1(':memory:');
  await db.exec('CREATE TABLE kv (k TEXT PRIMARY KEY, version INTEGER NOT NULL, payload TEXT)');
  await db.batch([db.prepare('INSERT INTO kv VALUES (?, ?, ?)').bind('row1', 1, 'v2-cipher')]);
  const res = await db.batch([
    db.prepare("UPDATE kv SET payload = ?, version = version + 1 WHERE k = ? AND version = ? AND payload LIKE 'v2-%'").bind('v3-cipher', 'row1', 1),
    db.prepare('SELECT payload, version FROM kv WHERE k = ?').bind('row1'),
  ]);
  assert.equal(res[0].meta.changes, 1);
  assert.deepEqual(res[1].results.map((r) => ({ ...r })), [{ payload: 'v3-cipher', version: 2 }]);
  // 过期 version 的条件更新必须如实返回 changes=0（供 Worker 判定版本冲突）
  const stale = await db.batch([
    db.prepare("UPDATE kv SET payload = ?, version = version + 1 WHERE k = ? AND version = ?").bind('lost-update', 'row1', 1),
  ]);
  assert.equal(stale[0].meta.changes, 0);
  const final = await db.batch([db.prepare('SELECT payload, version FROM kv WHERE k = ?').bind('row1')]);
  assert.deepEqual(final[0].results.map((r) => ({ ...r })), [{ payload: 'v3-cipher', version: 2 }]);
});
