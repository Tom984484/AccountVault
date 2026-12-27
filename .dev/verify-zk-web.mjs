#!/usr/bin/env node
// Web v3 零知识客户端一键验证入口：
//   1) 静态自检（品牌/内联事件/ID/class/CSP 写法）
//   2) Node 纯函数 + docs/ZK_TEST_VECTORS.json 协议向量 + 纯逻辑（文本导入导出、备份 payload 校验等）
//   3) 本地 D1 batch 事务/meta.changes 回归
//   4) build --check（根 worker 与当前 .dev/src 一致；--temp-worker 时改为只试运行 build，不要求根 worker 已重建）
//   5) 真实 headless Edge 端到端（默认直接测根 backend/worker.js；自动启动本地 run.mjs，不修改根 worker）
// 用法：
//   node .dev/verify-zk-web.mjs              全部（含浏览器 E2E，约 30–60 秒）
//   node .dev/verify-zk-web.mjs --no-e2e     只跑静态/向量/D1/build-check
//   node .dev/verify-zk-web.mjs --temp-worker  E2E 用按当前源码现拼的临时 worker（在 lead 尚未 build --write 时使用；跳过根 worker 一致性检查）
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NODE = process.execPath;
const args = new Set(process.argv.slice(2));
const noE2E = args.has('--no-e2e');
let tempWorker = args.has('--temp-worker');
if (tempWorker && !existsSync(path.join(ROOT, '.dev', 'tests', 'zk-temp-build.mjs'))) {
  // 发布基线剔除了这个一次性临时构建脚本；此时 --temp-worker 回退为默认模式（校验并测试根 worker）。
  console.warn('[verify-zk-web] 当前发布包不含一次性脚本 .dev/tests/zk-temp-build.mjs，--temp-worker 不可用，回退为默认模式（校验并直接测试根 backend/worker.js）。');
  tempWorker = false;
}

function run(title, command, commandArgs, extraEnv = {}) {
  console.log('\n=== ' + title + ' ===');
  const started = Date.now();
  const res = spawnSync(command, commandArgs, {
    cwd: ROOT,
    stdio: 'inherit',
    env: { ...process.env, ...extraEnv },
    windowsHide: true,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    console.error('\n[verify-zk-web] 失败：' + title + '（exit ' + res.status + '）');
    process.exit(res.status || 1);
  }
  console.log('[verify-zk-web] 通过：' + title + '（' + ((Date.now() - started) / 1000).toFixed(1) + 's）');
}

mkdirSync(path.join(ROOT, '.dev', 'tests', 'artifacts'), { recursive: true });

run('静态自检 .dev/check.mjs', NODE, ['.dev/check.mjs']);
run('协议向量与纯函数测试 .dev/tests/zk-core.test.mjs', NODE, ['--test', '.dev/tests/zk-core.test.mjs']);
run('D1 batch 事务回归 .dev/tests/d1-batch.test.mjs', NODE, ['--test', '.dev/tests/d1-batch.test.mjs']);
if (tempWorker) {
  // 根 worker 由 lead 在验收后执行 `node .dev/build.mjs --write` 落盘；此前的临时 worker 模式只验证源码可构建。
  run('前端源码可构建（试运行，不写根 worker） node .dev/build.mjs', NODE, ['.dev/build.mjs']);
  console.log('[verify-zk-web] --temp-worker：已跳过根 worker 一致性检查（lead 执行 build --write 后请再跑一次不带该参数的完整校验）。');
} else {
  run('构建一致性 node .dev/build.mjs --check', NODE, ['.dev/build.mjs', '--check']);
}
if (!noE2E) {
  run('真实浏览器 E2E .dev/tests/zk-e2e.mjs', NODE, ['.dev/tests/zk-e2e.mjs', ...(tempWorker ? [] : ['--root-worker'])]);
} else {
  console.log('\n[verify-zk-web] 已按 --no-e2e 跳过真实浏览器 E2E。');
}
console.log('\n[verify-zk-web] 全部通过。');
