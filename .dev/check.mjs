// 静态自检：app.js 里 $('x') 引用的 id 必须在 page.html 里存在；class 也要在 style.css 里定义
import { readFileSync } from 'node:fs';
import path from 'node:path';

const SRC = path.resolve('.dev/src');
const js = readFileSync(path.join(SRC, 'app.js'), 'utf8');
const html = readFileSync(path.join(SRC, 'page.html'), 'utf8');
const css = readFileSync(path.join(SRC, 'style.css'), 'utf8');

const htmlIds = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const jsIds = new Set([...js.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
const missingIds = [...jsIds].filter((id) => !htmlIds.has(id));

// 未使用的 id（只提示，不算错）
const unusedIds = [...htmlIds].filter((id) => !jsIds.has(id) && !js.includes(`'${id}'`));

const jsCode = js.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
const cssClasses = new Set([...css.matchAll(/\.([a-zA-Z][\w-]*)/g)].map((m) => m[1]));
const TAGS = new Set(['button', 'div', 'span', 'article', 'p', 'a', 'input', 'textarea', 'select', 'label', 'h2', 'code']);
const usedClasses = new Set();
for (const m of jsCode.matchAll(/(?:el\((?:'[^']*'|"[^"]*")\s*,\s*|className\s*=\s*|classList\.(?:add|remove|toggle)\()['"]([^'"]+)['"]/g)) {
  for (const c of m[1].split(/\s+/)) if (c && !c.includes('+') && !TAGS.has(c)) usedClasses.add(c);
}
for (const m of html.matchAll(/\sclass="([^"]+)"/g)) {
  for (const c of m[1].split(/\s+/)) if (c && !c.includes('__')) usedClasses.add(c);
}
const missingClasses = [...usedClasses].filter((c) => !cssClasses.has(c));
const unusedClasses = [...cssClasses].filter((c) => !usedClasses.has(c) && !css.includes(`.${c}:`) && !css.includes(`.${c}[`));

// 检查不该出现的东西
const problems = [];
if (/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(jsCode)) problems.push('app.js 出现了 innerHTML 类写法');
if (/style\s*=/.test(html.replace(/<style[\s\S]*?<\/style>/g, ''))) problems.push('page.html 出现了内联 style 属性');
if (/<script(?![^>]*nonce)/.test(html)) problems.push('page.html 有脚本缺 nonce');
if (/on(click|change|input|submit)\s*=/.test(html)) problems.push('page.html 出现了内联事件属性');

console.log('缺少的 id：', missingIds.length ? missingIds.join(', ') : '无');
console.log('HTML 里未被 JS 引用的 id：', unusedIds.length ? unusedIds.join(', ') : '无');
console.log('缺少的 class：', missingClasses.length ? missingClasses.join(', ') : '无');
console.log('CSS 里没被用到的 class：', unusedClasses.length ? unusedClasses.join(', ') : '无');
console.log('其他问题：', problems.length ? problems.join('；') : '无');
if (missingIds.length || missingClasses.length || problems.length) process.exitCode = 1;
