// 静态自检：id/class 引用、禁止的 DOM 写法；内联事件检测覆盖空白与 `/` 分隔，并在扫描 JS 前剥离注释/字符串字面量。
// 同时执行 <svg/onload=...> 回归断言，防止检测器本身失效。用法：node .dev/check.mjs
import { readFileSync } from 'node:fs';
import path from 'node:path';

const SRC = path.resolve('.dev/src');
const js = readFileSync(path.join(SRC, 'app.js'), 'utf8');
const html = readFileSync(path.join(SRC, 'page.html'), 'utf8');
const css = readFileSync(path.join(SRC, 'style.css'), 'utf8');
const qrLib = readFileSync(path.join(SRC, 'qrcode.js'), 'utf8');
const zkLib = readFileSync(path.join(SRC, 'zk.js'), 'utf8');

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

/* ==================== 内联事件检测（NEW-L6） ==================== */

// HTML 注释替换为等长空白（保留换行，行号不偏移）。
function stripHtmlComments(text) {
  return text.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n\r]/g, ' '));
}

/**
 * 把 JS 源码中的注释、字符串/模板字面量、正则字面量替换为等长空白，保留换行与代码位置。
 * 理由：DOM 只用 textContent/createElement，不拼 HTML；字符串里出现 `onclick=` 不会成为内联事件属性。
 * 仍需覆盖真正代码区的 `on...=`（例如被误写的属性赋值），因此不是整段删除，而是仅遮蔽字面量/注释。
 */
function stripJsCommentsAndStrings(src) {
  const out = src.split('');
  const n = src.length;
  const blank = (from, to) => {
    for (let k = from; k < to && k < n; k++) {
      if (src[k] !== '\n' && src[k] !== '\r') out[k] = ' ';
    }
  };
  let prevChar = '';
  let prevWord = '';
  const regexPrefixChars = '([{,;=:!&|?+-*%^~<>';
  const regexPrefixWords = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
  const regexAllowed = () => prevChar === '' || regexPrefixChars.includes(prevChar) || regexPrefixWords.has(prevWord);
  let i = 0;
  while (i < n) {
    const ch = src[i];
    if (ch === '/' && src[i + 1] === '/') {
      let j = i + 2;
      while (j < n && src[j] !== '\n' && src[j] !== '\r') j++;
      blank(i, j);
      i = j;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      const j = end < 0 ? n : end + 2;
      blank(i, j);
      i = j;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === quote) { j++; break; }
        if (src[j] === '\n') break; // 异常未闭合字符串：只遮蔽到行尾，避免吞掉整个文件
        j++;
      }
      blank(i, j);
      i = j;
      prevChar = 'x';
      prevWord = '';
      continue;
    }
    if (ch === '`') {
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '`') { j++; break; }
        j++;
      }
      blank(i, j);
      i = j;
      prevChar = 'x';
      prevWord = '';
      continue;
    }
    if (ch === '/' && regexAllowed()) {
      let j = i + 1;
      let inClass = false;
      while (j < n) {
        const c = src[j];
        if (c === '\\') { j += 2; continue; }
        if (c === '\n' || c === '\r') break;
        if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) {
          j++;
          while (j < n && /[a-z]/i.test(src[j])) j++;
          break;
        }
        j++;
      }
      blank(i, j);
      i = j;
      prevChar = 'x';
      prevWord = '';
      continue;
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let j = i;
      while (j < n && /[A-Za-z0-9_$]/.test(src[j])) j++;
      prevWord = src.slice(i, j);
      prevChar = src[j - 1];
      i = j;
      continue;
    }
    if (!/\s/.test(ch)) {
      prevChar = ch;
      prevWord = '';
    }
    i++;
  }
  return out.join('');
}

// 内联事件属性：前面必须是空白或 `/`（例如 <svg/onload=...>），大小写不敏感，`=` 两侧允许空白。
const INLINE_EVENT_RE = /(?:^|[\s/])on[a-z]+\s*=/gi;

function findInlineEventHits(text) {
  const hits = [];
  INLINE_EVENT_RE.lastIndex = 0;
  let m;
  while ((m = INLINE_EVENT_RE.exec(text))) {
    const lead = m[0].match(/^[\s/]/) ? 1 : 0;
    hits.push({ index: m.index + lead, attr: m[0].trim() });
  }
  return hits;
}

function describeHits(name, sanitized, hits) {
  return hits.map((h) => {
    const line = sanitized.slice(0, h.index).split('\n').length;
    return name + ':' + line + ' (' + h.attr + ')';
  });
}

const pageHtmlSanitized = stripHtmlComments(html);
const appJsSanitized = stripJsCommentsAndStrings(stripHtmlComments(js));
const zkJsSanitized = stripJsCommentsAndStrings(stripHtmlComments(zkLib));
const qrJsSanitized = stripJsCommentsAndStrings(stripHtmlComments(qrLib));

/* ==================== 问题汇总 ==================== */
const problems = [];
if (/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(jsCode)) problems.push('app.js 出现了 innerHTML 类写法');
if (/style\s*=/.test(html.replace(/<style[\s\S]*?<\/style>/g, ''))) problems.push('page.html 出现了内联 style 属性');
if (/<script(?![^>]*nonce)/.test(html)) problems.push('page.html 有脚本缺 nonce');
if (/\beval\s*\(|new\s+Function\s*\(/.test(appJsSanitized + '\n' + zkJsSanitized)) problems.push('app.js / zk.js 出现了 eval 或 new Function');
if (/（AccountVault）|\(AccountVault\)/.test(html + '\n' + js + '\n' + zkLib + '\n' + css + '\n' + qrLib)) {
  problems.push('Web 前端源码仍出现带括号的品牌写法「（AccountVault）」，应统一为两行 lockup 或去掉括号');
}

const inlineEventHits = [];
for (const [name, sanitized] of [['page.html', pageHtmlSanitized], ['app.js', appJsSanitized], ['zk.js', zkJsSanitized], ['qrcode.js', qrJsSanitized]]) {
  inlineEventHits.push(...describeHits(name, sanitized, findInlineEventHits(sanitized)));
}
if (inlineEventHits.length) problems.push('前端源码出现了内联事件属性：' + inlineEventHits.join('、'));

/* ==================== 检测器自检（必须实际执行） ==================== */
let selfTestOk = true;
const selfTests = [];
function expectSelf(condition, message) {
  if (!condition) {
    selfTestOk = false;
    problems.push('内联事件检测自检失败：' + message);
  }
}
try {
  // 回归用例：`/` 分隔的 <svg/onload=...> 必须命中，空白分隔、大小写、= 两侧空白也必须命中
  expectSelf(findInlineEventHits('<svg/onload=alert(1)>').length === 1, '<svg/onload=alert(1)> 未命中');
  expectSelf(findInlineEventHits('<svg/onload = alert(1)>').length === 1, '<svg/onload = ...> 未命中');
  expectSelf(findInlineEventHits('<svg onload="x">').length === 1, '空白分隔的 onload= 未命中');
  expectSelf(findInlineEventHits('<img src=x ONERROR=alert(1)>').length === 1, '大写 ONERROR= 未命中');
  expectSelf(findInlineEventHits('<body\tONCLICK\t=\t"x">').length === 1, 'Tab 分隔/大写 ONCLICK= 未命中');
  expectSelf(findInlineEventHits('<div data-onload="x" data-x="1">').length === 0, 'data-onload= 不应误报');
  // HTML 注释中的载荷不算（先剥离注释）
  expectSelf(findInlineEventHits(stripHtmlComments('<!-- <svg/onload=alert(1)> -->')).length === 0, 'HTML 注释内的内容不应命中');
  // JS 字符串、模板、注释、正则里的文本不算（先剥离字面量与注释）
  const jsFixture = [
    "const a = '<svg/onload=alert(1)>';",
    'const b = "<img src=x onerror=alert(1)>";',
    '// <svg/onload=alert(1)>',
    '/* <svg onload = alert(1)> */',
    'const c = /<svg\\/onload=alert/gi;',
    'const d = 1;',
  ].join('\n');
  const jsFixtureStripped = stripJsCommentsAndStrings(jsFixture);
  expectSelf(findInlineEventHits(jsFixtureStripped).length === 0, 'JS 字符串/注释/正则内的内联事件文本不应误报');
  expectSelf(jsFixtureStripped.length === jsFixture.length, 'JS 剥离应等长保留换行/位置');
  expectSelf(jsFixtureStripped.split('\n').length === jsFixture.split('\n').length, 'JS 剥离后行数不应变化');
  // 真正代码区（非字符串/注释）里的 on...= 仍必须命中
  expectSelf(findInlineEventHits(stripJsCommentsAndStrings('let ok = 1;\nnode onclick = handler;')).length === 1, '代码区的 on...= 应命中');
  // 整段真实的 app.js 经剥离后不应有内联事件（上面 inlineEventHits 已断言），这里再断言检测器对真实源码不是恒假：
  expectSelf(findInlineEventHits('<svg/onload=x>').length > 0, '检测器恒假保护');
  if (selfTestOk) selfTests.push('内联事件检测自检通过（<svg/onload=...>、空白/大小写/制表符、HTML 注释、JS 字符串/模板/注释/正则）');
} catch (err) {
  selfTestOk = false;
  problems.push('内联事件检测自检执行异常：' + (err && err.message ? err.message : String(err)));
}

console.log('缺少的 id：', missingIds.length ? missingIds.join(', ') : '无');
console.log('HTML 里未被 JS 引用的 id：', unusedIds.length ? unusedIds.join(', ') : '无');
console.log('缺少的 class：', missingClasses.length ? missingClasses.join(', ') : '无');
console.log('CSS 里没被用到的 class：', unusedClasses.length ? unusedClasses.join(', ') : '无');
console.log('内联事件自检：', selfTests.length ? selfTests.join('；') : '未通过（见其他问题）');
console.log('其他问题：', problems.length ? problems.join('；') : '无');
if (missingIds.length || missingClasses.length || problems.length || !selfTestOk) process.exitCode = 1;
