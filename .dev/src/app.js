/* 账号保险箱 AccountVault 前端逻辑：全部走 DOM API，不拼 innerHTML */
const PAGE_SIZES = [15, 50, 100];
const DEFAULT_PAGE_SIZE = 15;
const SNAPSHOT_KEY = 'vault_snapshot_v1';
const SNAPSHOT_TTL_MS = 5 * 60 * 1000;
const LOGIN_METHOD_KEY = 'vault_login_method_v1';
const TOTP_WINDOWS = 4;
const PREF_KEY = 'vault_ui_prefs_v4';
const PRESET_PLATFORMS = ['Google', 'GitHub', 'X', 'Discord', 'TikTok', 'PayPal', 'OpenAI', 'Apple', 'Microsoft', 'Telegram'];
const MASK = '••••••••••';
const RING_R = 10;
const RING_C = 2 * Math.PI * RING_R;
const MODAL_IDS = ['accountModal', 'deleteModal', 'pwdModal', 'settingsModal', 'pairPhoneModal', 'backupModal', 'tagManageModal', 'textIoModal', 'zkMigrateModal'];
const TOTP_MIN_PERIOD = 15;
const TOTP_MAX_PERIOD = 300;
const MAX_TEXT_IMPORT_FILE_BYTES = 2 * 1024 * 1024;
const MAX_BACKUP_FILE_BYTES = 2 * 1024 * 1024;
const OBJECT_URL_REVOKE_DELAY_MS = 1000;

const state = {
  authenticated: /*__AUTH__*/ false,
  csrfToken: '',
  accounts: [],
  tags: [],
  totpMap: {},
  totpSeq: 0,              // 每次 resetTotpRequests（锁定/回源刷新）递增；旧计算/旧接口迟到回包不得写回 totpMap
  secretCache: new Map(),
  revealed: new Set(),
  expanded: new Set(),
  allRevealed: false,
  sessionEpoch: 0,            // 独立于 zk.epoch：任何锁定/退出/清空都会递增；旧版 reveal / 配对码等迟到回包必须复核
  seedPreviewSeq: 0,          // TOTP 种子预览异步计算的请求序号（旧结果不得覆盖新输入）
  textImportReadSeq: 0,       // TXT 读取代际：重新选文件/关闭弹窗/切换导出/锁定同步递增，迟到 File.text 结果不得回填
  scope: '__OVERVIEW__',
  query: '',
  page: 1,
  totalPages: 1,
  decryptFailedCount: 0,
  legacyV1Count: 0,
  modalTags: new Set(),
  serverOffsetMs: 0,
  deletingId: null,
  pwdModalSubmit: null,
  clearTotp: false,
  totpTimer: null,
  serviceDown: false,
  lastActivityAt: Date.now(),
  idleTimer: null,
  hiddenTimer: null,
  clipboardTimer: null,
  lastCopiedValue: null,
  clipboardClearSeq: 0,       // 新复制或显式遗忘时递增，使旧定时器和已移交清理失效；锁定不清
  clipboardLockEpoch: 0,      // 每次清空页面状态时递增，用于识别跨越锁屏的在途复制
  clipboardAttemptSeq: 0,     // 每次复制尝试的唯一编号
  clipboardLastWriteSeq: 0,   // 最近一次成功写入剪贴板的复制尝试编号
  pairPhoneTimer: null,
  pairPhoneExpiresAt: 0,
  pairPhoneSeq: 0,            // 绑定手机二维码请求序号；关闭/锁定/重新生成即失效在途响应
  loginMethod: '',
  qrLogin: {
    active: false,
    qrToken: '',
    pollSecret: '',
    expiresAt: 0,
    pollTimer: null,
    countdownTimer: null,
    polling: false,
    seq: 0,
    zkPrivateKey: null,     // v3 扫码登录：仅本页内存的临时 ECDH 私钥，消费/过期/失败即丢弃
    zkPublicKey: '',
    zkUnsealKey: null,
  },
  zk: {
    enabled: false,         // 服务器 zk_enabled
    state: 'legacy',        // legacy | migrating | active
    bundle: null,           // 服务器下发的公开密钥包（不含 VaultKey 明文）
    statusLoaded: false,
    loginZkEnabled: false,  // 登录页生成二维码前由 /api/session 得知的 zk_enabled
    vaultKey: null,         // CryptoKey：只存在于 JS 内存，锁定/退出/切后台即丢弃
    unlocked: false,
    epoch: 0,               // 每次 wipeSensitiveState 自增，异步派生/解密返回后必须复核
    cursor: 0,
    tagsVersion: 0,         // zk_tags 的 CAS 版本（GET /api/zk/records 返回；PUT /api/zk/tags 必须携带）
    tagsBroken: false,      // 标签密文无法解密：备份等操作不得静默按完整成功处理
    migrateTokenSeq: 0,
    migrating: null,        // 进行中的迁移会话（含临时 VaultKey），不得写入任何存储
    pendingCreates: [],     // 结果待确认的创建尝试（仅内存：固定 id + 密文，不含明文）；回源核对到同 id+密文后清除
  },
  prefs: {
    theme: 'system',
    viewMode: 'list',
    sort: 'updated',
    pageSize: DEFAULT_PAGE_SIZE,
    idleMinutes: 5,
    hiddenLock: '60',
    clipboardSeconds: 30,
  },
};

try {
  state.loginMethod = sessionStorage.getItem(LOGIN_METHOD_KEY) || '';
} catch {
  state.loginMethod = '';
}

const $ = (id) => document.getElementById(id);

function setLoginMethod(method) {
  state.loginMethod = method;
  try {
    if (method) sessionStorage.setItem(LOGIN_METHOD_KEY, method);
    else sessionStorage.removeItem(LOGIN_METHOD_KEY);
  } catch {
    // sessionStorage 不可用时仅保留在内存
  }
}

/* ---------- 图标 ---------- */
const ICONS = {
  eye: ['M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7z', 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z'],
  eyeOff: ['M3 3l18 18', 'M10.6 10.6a2 2 0 0 0 2.8 2.8', 'M9.5 5.3A9.9 9.9 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-3.3 4.2', 'M6.4 6.5A17.4 17.4 0 0 0 2 12s3.6 7 10 7a9.7 9.7 0 0 0 4.2-.9'],
  copy: ['M9 9h10v10H9z', 'M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1'],
  check: ['M4 12.5l5 5L20 6.5'],
  edit: ['M4 20h4L19 9l-4-4L4 16v4z', 'M13.5 6.5l4 4'],
  trash: ['M4 7h16', 'M9 7V5h6v2', 'M6 7l1 12h10l1-12'],
  chevron: ['M6 9l6 6 6-6'],
  x: ['M6 6l12 12', 'M18 6L6 18'],
  plus: ['M12 5v14', 'M5 12h14'],
  folder: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  inbox: ['M3 13h5l2 3h4l2-3h5', 'M5 5h14l2 8v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5z'],
  overview: ['M4 4h7v7H4z', 'M13 4h7v4h-7z', 'M13 10h7v10h-7z', 'M4 13h7v7H4z'],
};

function icon(name, size = 16) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of ICONS[name] || []) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
  }
  return svg;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function iconButton(name, title, action, dataset) {
  const b = el('button', 'icon-btn');
  b.type = 'button';
  b.title = title;
  b.setAttribute('aria-label', title);
  b.dataset.icon = name;
  if (action) b.dataset.action = action;
  Object.assign(b.dataset, dataset || {});
  b.appendChild(icon(name, 16));
  return b;
}

/* ---------- 自绘下拉：原生 select 换成按钮 + 浮层，样式跟着界面走 ---------- */
const csState = { ctrl: null, index: -1 };
let csMenu = null;

function ensureCsMenu() {
  if (csMenu) return csMenu;
  csMenu = el('div', 'cselect-menu hidden');
  csMenu.id = 'cselectMenu';
  csMenu.setAttribute('role', 'listbox');
  csMenu.addEventListener('mousedown', (e) => e.preventDefault());
  document.body.appendChild(csMenu);
  return csMenu;
}

function syncCsLabel(ctrl) {
  const opt = ctrl.sel.options[ctrl.sel.selectedIndex];
  ctrl.label.textContent = opt ? opt.textContent : '';
}

function positionCsMenu(ctrl) {
  const r = ctrl.btn.getBoundingClientRect();
  const menu = ensureCsMenu();
  const mh = menu.offsetHeight;
  const spaceBelow = window.innerHeight - r.bottom - 8;
  const openUp = spaceBelow < mh && r.top - 8 > spaceBelow;
  const left = Math.max(8, Math.min(r.left, window.innerWidth - menu.offsetWidth - 8));
  menu.style.left = Math.round(left) + 'px';
  menu.style.top = Math.round(openUp ? Math.max(8, r.top - mh - 4) : r.bottom + 4) + 'px';
}

function setCsIndex(ctrl, index) {
  csState.index = index;
  if (!csMenu) return;
  const opts = csMenu.children;
  for (let i = 0; i < opts.length; i++) opts[i].classList.toggle('is-active', i === index);
  if (opts[index]) {
    opts[index].scrollIntoView({ block: 'nearest' });
    ctrl.btn.setAttribute('aria-activedescendant', opts[index].id);
  }
}

function closeCsMenu(refocus) {
  const ctrl = csState.ctrl;
  if (!ctrl) return;
  csState.ctrl = null;
  ctrl.btn.setAttribute('aria-expanded', 'false');
  ctrl.btn.removeAttribute('aria-activedescendant');
  if (csMenu) csMenu.classList.add('hidden');
  if (refocus) ctrl.btn.focus();
}

function chooseCsOption(ctrl, index) {
  const changed = ctrl.sel.selectedIndex !== index;
  ctrl.sel.selectedIndex = index;
  syncCsLabel(ctrl);
  closeCsMenu(true);
  if (changed) ctrl.sel.dispatchEvent(new Event('change', { bubbles: true }));
}

function openCsMenu(ctrl) {
  if (csState.ctrl === ctrl) return closeCsMenu(true);
  closeCsMenu();
  const menu = ensureCsMenu();
  menu.replaceChildren();
  for (let i = 0; i < ctrl.sel.options.length; i++) {
    const opt = ctrl.sel.options[i];
    const item = el('button', 'cselect-opt');
    item.type = 'button';
    item.setAttribute('role', 'option');
    item.setAttribute('aria-selected', String(i === ctrl.sel.selectedIndex));
    item.id = ctrl.sel.id + '-opt-' + i;
    item.dataset.index = String(i);
    item.appendChild(el('span', 'cselect-opt-label', opt.textContent));
    if (i === ctrl.sel.selectedIndex) item.appendChild(icon('check', 14));
    item.addEventListener('click', () => chooseCsOption(ctrl, i));
    item.addEventListener('mousemove', () => setCsIndex(ctrl, i));
    menu.appendChild(item);
  }
  csState.ctrl = ctrl;
  ctrl.btn.setAttribute('aria-expanded', 'true');
  menu.style.minWidth = Math.max(96, Math.round(ctrl.btn.getBoundingClientRect().width)) + 'px';
  menu.classList.remove('hidden');
  positionCsMenu(ctrl);
  setCsIndex(ctrl, Math.max(0, ctrl.sel.selectedIndex));
}

function enhanceSelect(sel) {
  if (sel.dataset.cs === '1') return;
  sel.dataset.cs = '1';
  const wrap = el('div', 'cselect');
  sel.parentNode.insertBefore(wrap, sel);
  wrap.appendChild(sel);

  const btn = el('button', 'cselect-btn');
  btn.type = 'button';
  btn.setAttribute('aria-haspopup', 'listbox');
  btn.setAttribute('aria-expanded', 'false');
  const label = el('span', 'cselect-label');
  btn.append(label, icon('chevron', 14));
  wrap.appendChild(btn);

  const ctrl = { sel, btn, label };
  const lab = sel.id ? document.querySelector('label[for="' + sel.id + '"]') : null;
  if (lab) {
    if (!lab.id) lab.id = sel.id + '-label';
    btn.setAttribute('aria-labelledby', lab.id);
    lab.addEventListener('click', (e) => {
      e.preventDefault();
      btn.focus();
    });
  } else if (sel.getAttribute('aria-label')) {
    btn.setAttribute('aria-label', sel.getAttribute('aria-label'));
  }

  // 代码里直接改 sel.value 时，同步按钮上的文字
  const valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
  Object.defineProperty(sel, 'value', {
    configurable: true,
    get() { return valueDesc.get.call(sel); },
    set(v) { valueDesc.set.call(sel, v); syncCsLabel(ctrl); },
  });

  sel.tabIndex = -1;
  sel.setAttribute('aria-hidden', 'true');
  syncCsLabel(ctrl);
  btn.addEventListener('click', (e) => { e.stopPropagation(); openCsMenu(ctrl); });
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      openCsMenu(ctrl);
    }
  });
}

document.addEventListener('mousedown', (e) => {
  if (!csState.ctrl) return;
  const t = e.target;
  if (t && t.closest && (t.closest('.cselect-btn') || t.closest('.cselect-menu'))) return;
  closeCsMenu();
});

document.addEventListener('keydown', (e) => {
  const ctrl = csState.ctrl;
  if (!ctrl) return;
  const n = ctrl.sel.options.length;
  if (e.key === 'Escape') {
    e.preventDefault();
    e.stopPropagation();
    closeCsMenu(true);
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    setCsIndex(ctrl, (csState.index + 1) % n);
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    setCsIndex(ctrl, (csState.index - 1 + n) % n);
  } else if (e.key === 'Home') {
    e.preventDefault();
    setCsIndex(ctrl, 0);
  } else if (e.key === 'End') {
    e.preventDefault();
    setCsIndex(ctrl, n - 1);
  } else if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    chooseCsOption(ctrl, csState.index);
  } else if (e.key === 'Tab') {
    closeCsMenu();
  }
}, true);

window.addEventListener('resize', () => closeCsMenu());

/* ---------- 文本溢出：悬停时来回滚动显示全文，而不是打省略号 ---------- */
function stopTextScroll(node) {
  node.dataset.scrolling = '0';
  if (node._raf) cancelAnimationFrame(node._raf);
  node._raf = null;
  node.scrollLeft = 0;
}

function startTextScroll(node) {
  if (node.dataset.scrolling === '1') return;
  if (node.scrollWidth <= node.clientWidth + 1) return;
  node.dataset.scrolling = '1';
  const max = node.scrollWidth - node.clientWidth;
  const speed = 36;
  let pos = 0;
  let dir = 1;
  let wait = 420;
  let last = performance.now();
  const tick = (now) => {
    if (node.dataset.scrolling !== '1') return;
    const dt = Math.min(64, now - last);
    last = now;
    if (wait > 0) {
      wait -= dt;
    } else {
      pos += (speed * dt) / 1000 * dir;
      if (pos >= max) { pos = max; dir = -1; wait = 800; }
      else if (pos <= 0) { pos = 0; dir = 1; wait = 600; }
      node.scrollLeft = pos;
    }
    node._raf = requestAnimationFrame(tick);
  };
  node._raf = requestAnimationFrame(tick);
}

document.addEventListener('mouseover', (e) => {
  const t = e.target;
  const node = t && t.closest ? t.closest('.tx') : null;
  if (node) startTextScroll(node);
});
document.addEventListener('mouseout', (e) => {
  const t = e.target;
  const node = t && t.closest ? t.closest('.tx') : null;
  if (node && !node.contains(e.relatedTarget)) stopTextScroll(node);
});

/* ---------- 偏好 ---------- */
function loadPrefs() {
  try {
    const raw = localStorage.getItem(PREF_KEY);
    if (raw) {
      const p = JSON.parse(raw);
      if (['system', 'light', 'dark'].includes(p.theme)) state.prefs.theme = p.theme;
      if (['list', 'cards'].includes(p.viewMode)) state.prefs.viewMode = p.viewMode;
      if (['updated', 'name', 'created'].includes(p.sort)) state.prefs.sort = p.sort;
      if (PAGE_SIZES.includes(Number(p.pageSize))) state.prefs.pageSize = Number(p.pageSize);
      if ([0, 1, 5, 15, 30].includes(Number(p.idleMinutes))) state.prefs.idleMinutes = Number(p.idleMinutes);
      if (['immediate', '60', 'off'].includes(p.hiddenLock)) state.prefs.hiddenLock = p.hiddenLock;
      if ([0, 15, 30, 60].includes(Number(p.clipboardSeconds))) state.prefs.clipboardSeconds = Number(p.clipboardSeconds);
    }
  } catch {
    /* 读不到就用默认值 */
  }
  applyTheme();
}

function savePrefs() {
  try {
    localStorage.setItem(PREF_KEY, JSON.stringify(state.prefs));
  } catch {
    /* 隐私模式下可能写不进去，忽略 */
  }
}

const THEME_LABEL = { system: '外观：跟随系统', light: '外观：浅色', dark: '外观：深色' };
const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

function resolvedTheme() {
  if (state.prefs.theme !== 'system') return state.prefs.theme;
  return darkQuery && darkQuery.matches ? 'dark' : 'light';
}

function applyTheme() {
  document.documentElement.setAttribute('data-theme', resolvedTheme());
  const btn = $('themeToggleBtn');
  if (btn) btn.textContent = THEME_LABEL[state.prefs.theme] || THEME_LABEL.system;
}

if (darkQuery && typeof darkQuery.addEventListener === 'function') {
  darkQuery.addEventListener('change', () => {
    if (state.prefs.theme === 'system') applyTheme();
  });
}

/* ---------- Toast ---------- */
let lastToast = { text: '', at: 0 };

function toast(message, type = '') {
  const text = String(message || '');
  const now = Date.now();
  if (text === lastToast.text && now - lastToast.at < 1200) return;
  lastToast = { text, at: now };
  const node = el('div', 'toast' + (type ? ' ' + type : ''), text);
  node.setAttribute('role', type === 'error' ? 'alert' : 'status');
  $('toastContainer').appendChild(node);
  setTimeout(() => node.remove(), type === 'error' ? 4200 : 2400);
}

/* ---------- 剪贴板 ---------- */
function flashCopied(btn) {
  if (!btn) return;
  btn.replaceChildren(icon('check', 15));
  btn.classList.add('is-done');
  setTimeout(() => {
    if (!btn.isConnected) return;
    btn.classList.remove('is-done');
    btn.replaceChildren(icon(btn.dataset.icon || 'copy', 15));
  }, 1300);
}

// 成功复制按偏好定时尝试清除；sensitive 标记密码、种子、验证码和导出明文。锁定/退出会立即尝试清除所有 pending 复制；跨越锁屏才完成的写入不登记，改为尝试直接清掉。
async function copyText(text, label, sensitive = false, btn = null) {
  const copyEpoch = state.clipboardLockEpoch;
  const copyAttempt = ++state.clipboardAttemptSeq;
  let ok = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok && copyEpoch === state.clipboardLockEpoch) {
    try {
      const ta = el('textarea', 'offscreen');
      ta.value = text;
      ta.setAttribute('readonly', 'true');
      document.body.appendChild(ta);
      ta.select();
      ok = document.execCommand('copy');
      ta.remove();
    } catch {
      ok = false;
    }
  }
  if (!ok) {
    if (copyEpoch === state.clipboardLockEpoch) toast('复制失败，浏览器可能没给剪贴板权限', 'error');
    return;
  }
  state.clipboardLastWriteSeq = copyAttempt;
  if (copyEpoch !== state.clipboardLockEpoch) {
    // 这次写入在锁屏之后才落进剪贴板：不再登记定时器，只尝试清除它自己的值。
    // 晚到的写入已经覆盖了剪贴板，其他 pending 登记（例如重新登录后的新复制）也不再成立。
    forgetClipboardClear();
    await clearCopiedClipboard(text, null, copyAttempt).catch(() => {});
    return;
  }
  flashCopied(btn);
  const sec = state.prefs.clipboardSeconds;
  if (sec > 0) {
    toast((label || '内容') + '已复制，将在 ' + sec + ' 秒后尝试清除剪贴板（尽力而为）');
    scheduleClipboardClear(text, sec, sensitive, copyAttempt);
  } else {
    forgetClipboardClear();
    toast((label || '内容') + '已复制');
  }
}

// 显式遗忘当前 pending，并使旧定时器和已经移交的清理失效；清空页面状态时不能调用它。
function forgetClipboardClear() {
  if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
  state.clipboardTimer = null;
  state.lastCopiedValue = null;
  state.clipboardClearSeq += 1;
}

function isClipboardOwner(seq, writeSeq) {
  return (seq === null || state.clipboardClearSeq === seq)
    && (writeSeq === null || state.clipboardLastWriteSeq === writeSeq);
}

// 尽力清空剪贴板：能读取时仅在仍是本次写入值时写空；读取被拒时沿用定时清除的降级策略，继续尝试写空。
// 每次异步返回后先核对归属，已被新复制或显式遗忘取代就放弃。
async function clearCopiedClipboard(expected, seq = state.clipboardClearSeq, writeSeq = state.clipboardLastWriteSeq) {
  if (navigator.clipboard && navigator.clipboard.readText) {
    try {
      const current = await navigator.clipboard.readText();
      if (!isClipboardOwner(seq, writeSeq)) return 'stale';
      if (current !== expected) return current ? 'changed' : 'cleared';
    } catch {
      // 页面不可见、无焦点或未授权读取时无法核对；仍继续尽力尝试写入空内容。
    }
  }
  if (!isClipboardOwner(seq, writeSeq)) return 'stale';
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText('');
    } else {
      const ta = el('textarea', 'offscreen');
      ta.value = '';
      ta.setAttribute('readonly', 'true');
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    return 'cleared';
  } catch {
    return 'failed';
  }
}

function scheduleClipboardClear(expected, seconds, sensitive = false, writeSeq = state.clipboardLastWriteSeq) {
  forgetClipboardClear();
  const seq = state.clipboardClearSeq;
  state.lastCopiedValue = expected;
  let timerId = null;
  timerId = setTimeout(async () => {
    if (state.clipboardTimer !== timerId) return;
    if (!isClipboardOwner(seq, writeSeq)) {
      state.clipboardTimer = null;
      state.lastCopiedValue = null;
      return;
    }
    state.clipboardTimer = null;
    const target = state.lastCopiedValue;
    state.lastCopiedValue = null;
    if (!target || state.prefs.clipboardSeconds <= 0) return;
    const result = await clearCopiedClipboard(target, seq, writeSeq);
    if (result === 'stale') return;
    if (result === 'changed') {
      toast('剪切板内容已变化，未覆盖新内容');
      return;
    }
    if (result === 'cleared' || result === 'failed') toast('已对剪切板内复制的账号数据执行清除');
  }, seconds * 1000);
  state.clipboardTimer = timerId;
}

/* ---------- 锁定与清理 ---------- */
function closeAllModals() {
  for (const id of MODAL_IDS) $(id).classList.add('hidden');
  state.deletingId = null;
  state.pwdModalSubmit = null;
}

// 明文展示缓存整体归还：锁定/退出/新登录都必须调用；参考 W2 的 sessionEpoch 守卫独立于 v3 的 zk.epoch。
function clearRevealedSecrets() {
  state.secretCache.clear();
  state.revealed.clear();
  state.allRevealed = false;
  const btn = $('toggleAllSecretsBtn');
  if (btn) { btn.textContent = '全部显示明文'; btn.disabled = false; }
}

function wipeSensitiveState() {
  const pendingClipboard = state.lastCopiedValue;
  const pendingClearSeq = state.clipboardClearSeq;
  const pendingWriteSeq = state.clipboardLastWriteSeq;
  // 取消当前 pending 的定时器但不递增 clipboardClearSeq：已经移交的清理仍应完成。
  if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
  state.clipboardTimer = null;
  state.lastCopiedValue = null;
  state.clipboardLockEpoch += 1;
  state.sessionEpoch += 1;
  state.seedPreviewSeq += 1;
  state.textImportReadSeq += 1;
  // v3：先丢弃内存 VaultKey 与迁移中的临时 VaultKey，再清理明文缓存/DOM；epoch 使在途异步结果失效。
  state.zk.epoch += 1;
  state.zk.vaultKey = null;
  state.zk.unlocked = false;
  state.zk.migrating = null;
  state.zk.cursor = 0;
  state.zk.tagsVersion = 0;
  state.zk.tagsBroken = false;
  state.zk.pendingCreates = [];
  stopQrLoginFlow(true);
  stopPairPhoneTimer();
  state.pairPhoneExpiresAt = 0;
  $('pairPhoneQr').removeAttribute('src');
  state.accounts = [];
  state.tags = [];
  state.totpMap = {};
  clearRevealedSecrets();
  state.expanded.clear();
  state.scope = '__OVERVIEW__';
  state.query = '';
  state.page = 1;
  state.totalPages = 1;
  state.decryptFailedCount = 0;
  state.legacyV1Count = 0;
  state.clearTotp = false;
  state.modalTags = new Set();
  $('searchInput').value = '';
  $('searchBox').classList.remove('has-value');
  $('accountsContainer').replaceChildren();
  $('sideNav').replaceChildren();
  $('toggleAllSecretsBtn').textContent = '全部显示明文';
  closeAllModals();
  for (const id of ['fieldAccount', 'fieldEmail', 'fieldPassword', 'fieldTotpSecret', 'fieldCustomTags', 'backupAdminPassword', 'textExportPwd', 'batchImportText', 'batchImportFile', 'backupFileInput', 'pwdModalInput', 'adminPassword', 'zkUnlockInput', 'zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2', 'newTagNameInput']) {
    const node = $(id);
    if (!node) continue;
    try { node.value = ''; } catch { /* 忽略只读输入 */ }
  }
  // 清所有可能残留账号明文/种子/删除目标/文件名的关键 DOM；文件输入置空同时清空 .files。
  $('deleteConfirmText').textContent = '';
  $('seedPreviewCode').textContent = '';
  for (const id of ['modalError', 'tagManageError', 'pwdModalError', 'backupError', 'textIoError', 'pairPhoneError', 'zkUnlockError', 'zkMigrateError', 'pairPhoneLoading', 'pairPhoneContent', 'seedPreview']) {
    const node = $(id);
    if (!node) continue;
    if (node.classList.contains('notice')) node.textContent = '';
    node.classList.add('hidden');
  }
  $('seedPreviewLabel').textContent = '验证码预览';
  for (const id of ['modalTagPicker', 'tagManageList', 'presetTagChips', 'sessionsList', 'toastContainer']) {
    const node = $(id);
    if (node) node.replaceChildren();
  }
  resetZkMigrationDom();
  stopTotpLoop();
  resetTotpRequests();
  clearSnapshot();
  if (pendingClipboard) {
    clearCopiedClipboard(pendingClipboard, pendingClearSeq, pendingWriteSeq).catch(() => {});
  }
}

/**
 * 锁定并清除页面明文。options.logoutMode：
 * - 'best-effort'（默认）：先完成本地锁定，再尽力通知服务端撤销；
 * - 'await'：主动退出时等待服务端确认撤销，失败则保留当前登录状态供重试；
 * - 'skip'：会话已失效或服务端已撤销，不再重复请求。
 * 返回是否已完成本地锁定。
 */
async function lockVault(message, options = {}) {
  const mode = options.logoutMode || 'best-effort';
  const hadCsrf = state.csrfToken;
  const requestLogout = () => fetch('/api/logout', {
    method: 'POST',
    headers: { 'X-CSRF-Token': hadCsrf },
  });
  if (mode === 'await') {
    if (!hadCsrf) {
      toast('退出失败：本页登录校验信息已丢失，请刷新页面后重试', 'error');
      return false;
    }
    try {
      const res = await requestLogout();
      if (!res.ok && res.status !== 401) {
        const hint = res.status === 403 ? '安全校验未通过，请刷新页面后重试' : '请稍后重试';
        toast('退出失败：服务端未确认撤销登录状态（HTTP ' + res.status + '），' + hint, 'error');
        return false;
      }
    } catch {
      toast('退出失败：无法连接服务器，登录状态尚未确认撤销，请重试', 'error');
      return false;
    }
  }
  const wasQrLogin = state.loginMethod === 'qr';
  const sessionExpired = typeof message === 'string' && message.includes('登录状态已失效');
  state.authenticated = false;
  state.csrfToken = '';
  wipeSensitiveState();
  $('vaultView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  stopAutoLockWatchers();
  if (hadCsrf && mode === 'best-effort') requestLogout().catch(() => {});
  if (message) toast(message);
  showLogin(sessionExpired && wasQrLogin);
  if (!(sessionExpired && wasQrLogin)) $('adminPassword').focus();
  return true;
}

function touchActivity() {
  state.lastActivityAt = Date.now();
}

function startAutoLockWatchers() {
  stopAutoLockWatchers();
  state.lastActivityAt = Date.now();
  state.idleTimer = setInterval(() => {
    if (!state.authenticated) return;
    const mins = state.prefs.idleMinutes;
    if (mins > 0 && Date.now() - state.lastActivityAt >= mins * 60 * 1000) {
      lockVault('太久没操作，已自动锁定');
    }
  }, 5000);
}

function stopAutoLockWatchers() {
  if (state.idleTimer) { clearInterval(state.idleTimer); state.idleTimer = null; }
  if (state.hiddenTimer) { clearTimeout(state.hiddenTimer); state.hiddenTimer = null; }
}

for (const evt of ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll']) {
  window.addEventListener(evt, touchActivity, { passive: true });
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden' && state.qrLogin.active && state.qrLogin.zkPrivateKey) {
    // 未登录的登录页同样不留临时 ECDH 私钥在后台：作废当前二维码，回到前台需点击刷新重新生成。
    stopQrLoginFlow(false);
    $('loginQrFrame').classList.add('is-expired');
    $('loginQrStatus').textContent = '已切到后台，登录二维码的临时密钥已清除，请点击「刷新二维码」重新生成';
    $('loginQrCountdown').textContent = '';
    $('loginQrRefreshBtn').disabled = false;
  }
  if (!state.authenticated || state.serviceDown) return;
  if (document.visibilityState === 'hidden') {
    stopTotpLoop();
    // 零知识模式：切到后台/锁屏立即丢弃 VaultKey 与全部明文缓存，不受「离开 60 秒后锁定 / 不处理」偏好影响。
    if (zkHasSensitiveMaterial()) {
      lockVault('已离开页面，零知识保险箱已锁定并清除内存密钥');
      return;
    }
    if (state.prefs.hiddenLock === 'immediate') {
      lockVault('已离开页面，保险箱已锁定');
    } else if (state.prefs.hiddenLock === '60') {
      if (state.hiddenTimer) clearTimeout(state.hiddenTimer);
      state.hiddenTimer = setTimeout(() => {
        if (document.visibilityState === 'hidden' && state.authenticated) {
          lockVault('离开超过 1 分钟，已自动锁定');
        }
      }, 60 * 1000);
    }
  } else {
    if (state.hiddenTimer) { clearTimeout(state.hiddenTimer); state.hiddenTimer = null; }
    touchActivity();
    startTotpLoop();
  }
});

// 零知识模式：页面被卸载/进入往返缓存（pagehide）时同步清空 VaultKey、明文缓存与关键 DOM。
window.addEventListener('pagehide', () => {
  if (state.qrLogin.zkPrivateKey) stopQrLoginFlow(true);
  if (state.authenticated && zkHasSensitiveMaterial()) lockVault('', { logoutMode: 'skip' });
});

/* ---------- 弹窗里的 2FA 预览 ---------- */
function parseTotpInputClient(raw) {
  const input = String(raw || '').trim();
  if (!input) return { empty: true };
  let secret = input;
  let algorithm = $('fieldTotpAlgorithm').value || 'SHA1';
  let digits = Number($('fieldTotpDigits').value);
  let period = Number($('fieldTotpPeriod').value);
  let fromUri = false;

  if (/^otpauth:\/\//i.test(input)) {
    try {
      const u = new URL(input);
      if (u.hostname.toLowerCase() !== 'totp') return { error: '只认 otpauth://totp/ 链接' };
      secret = (u.searchParams.get('secret') || '').trim();
      if (!secret) return { error: '链接里没有 secret 参数' };
      const a = u.searchParams.get('algorithm');
      if (a) algorithm = a;
      const d = u.searchParams.get('digits');
      if (d) digits = Number(d);
      const p = u.searchParams.get('period');
      if (p) period = Number(p);
      fromUri = true;
    } catch {
      return { error: 'otpauth:// 链接格式不对' };
    }
  }

  algorithm = String(algorithm || '').trim().toUpperCase().replace('-', '');
  if (!['SHA1', 'SHA256', 'SHA512'].includes(algorithm)) {
    return { error: 'TOTP 算法仅支持 SHA1、SHA256 或 SHA512' };
  }
  if (!Number.isInteger(digits) || (digits !== 6 && digits !== 8)) {
    return { error: 'TOTP 验证码位数仅支持 6 位或 8 位' };
  }
  if (!Number.isInteger(period) || period < TOTP_MIN_PERIOD || period > TOTP_MAX_PERIOD) {
    return { error: 'TOTP 刷新周期须为 ' + TOTP_MIN_PERIOD + ' 至 ' + TOTP_MAX_PERIOD + ' 秒之间的整数' };
  }

  const clean = secret.replace(/[\s-]/g, '').replace(/=+$/g, '').toUpperCase();
  if (clean.length > 256) {
    return { error: '种子不能超过 256 位' };
  }
  if (clean.length < 8 || !/^[A-Z2-7]+$/.test(clean)) {
    return { error: '种子至少 8 位，只能包含 A-Z 和 2-7' };
  }
  return { secret: clean, algorithm, digits, period, fromUri };
}

function base32ToBytes(clean) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = alphabet.indexOf(clean[i]);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

async function computeClientTotp(parsed) {
  if (!parsed || typeof parsed !== 'object' || typeof parsed.secret !== 'string') return null;
  const hashMap = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
  const algorithm = String(parsed.algorithm || '').trim().toUpperCase().replace('-', '');
  const digits = Number(parsed.digits);
  const period = Number(parsed.period);
  if (!Object.prototype.hasOwnProperty.call(hashMap, algorithm)) return null;
  if (!Number.isInteger(digits) || (digits !== 6 && digits !== 8)) return null;
  if (!Number.isInteger(period) || period < TOTP_MIN_PERIOD || period > TOTP_MAX_PERIOD) return null;
  const clean = parsed.secret.replace(/[\s-]/g, '').replace(/=+$/g, '').toUpperCase();
  if (clean.length < 8 || clean.length > 256) return null;
  const keyBytes = base32ToBytes(clean);
  if (!keyBytes || keyBytes.length < 5) return null;
  const nowMs = Date.now() + state.serverOffsetMs;
  if (!Number.isFinite(nowMs) || nowMs < 0) return null;
  const counter = Math.floor(nowMs / 1000 / period);
  if (!Number.isSafeInteger(counter) || counter < 0) return null;
  const buf = new Uint8Array(8);
  let temp = counter;
  for (let i = 7; i >= 0; i--) { buf[i] = temp & 0xff; temp = Math.floor(temp / 256); }
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: hashMap[algorithm] }, false, ['sign']);
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(bin % Math.pow(10, digits)).padStart(digits, '0');
}

function formatCode(code) {
  if (!code || code.length < 6) return '--- ---';
  const mid = Math.floor(code.length / 2);
  return code.slice(0, mid) + ' ' + code.slice(mid);
}

/* ---------- 服务端配置校验 503：停在原地给出原因 ---------- */
function showServiceDown(message, details) {
  if (state.serviceDown) return;
  state.serviceDown = true;
  stopTotpLoop();
  closeAllModals();
  $('serviceDownMsg').textContent = message || '服务配置未通过校验，服务已暂停使用。';
  const list = $('serviceDownDetails');
  list.replaceChildren();
  if (Array.isArray(details) && details.length > 0) {
    for (const line of details) list.appendChild(el('li', '', line));
    list.classList.remove('hidden');
  } else {
    list.classList.add('hidden');
  }
  $('serviceDown').classList.remove('hidden');
  $('serviceDownRetry').focus();
}

/* ---------- API ---------- */
async function apiFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(method) && state.csrfToken) {
    headers['X-CSRF-Token'] = state.csrfToken;
  }
  const res = await fetch(url, { ...options, method, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 503) {
    const message = (data && data.error) || '服务暂时不可用（HTTP 503），请稍后再试。';
    showServiceDown(message, data && data.details);
    // 503 是明确的 HTTP 状态但结果不确定（服务端/网关可能在提交后才返回 503）：附上 status 供写失败分类器识别。
    throw Object.assign(new Error(message), { status: 503, code: 'service_unavailable' });
  }
  if (res.status === 401 && url !== '/api/login' && !options.skipAuthRedirect) {
    await lockVault('登录状态已失效，请重新解锁', { logoutMode: 'skip' });
    throw Object.assign(new Error(data.error || '未登录'), { status: 401 });
  }
  // NEW-L7：403 分支与 401 对齐——skipAuthRedirect 的请求（如导出/迁移二次验密）不触发重登录或清态。
  if (res.status === 403 && !options.skipAuthRedirect && state.authenticated && url !== '/api/login' && url !== '/api/session') {
    // 403 可能是 CSRF/Origin 等请求校验失败，也可能会话已失效：绕过 apiFetch 直接核验，避免递归。
    let session = null;
    try {
      const probe = await fetch('/api/session', { cache: 'no-store', headers: { Accept: 'application/json' } });
      if (probe.ok) session = await probe.json().catch(() => null);
    } catch {
      session = null;
    }
    if (session && session.authenticated === false) {
      const msg = '登录状态已失效，请重新解锁';
      await lockVault(msg, { logoutMode: 'skip' });
      throw Object.assign(new Error(msg), { status: 403 });
    }
    const detail = data && data.error ? '（' + data.error + '）' : '';
    if (session && session.authenticated === true) {
      const refreshed = typeof session.csrfToken === 'string' && session.csrfToken && session.csrfToken !== state.csrfToken;
      if (typeof session.csrfToken === 'string' && session.csrfToken) state.csrfToken = session.csrfToken;
      syncClock(session.serverNow);
      const msg = refreshed
        ? '操作被拒绝（HTTP 403）' + detail + '：登录状态仍有效，已刷新校验令牌，请重试。'
        : '操作被拒绝（HTTP 403）' + detail + '：登录状态仍有效，请刷新页面或稍后重试。';
      toast(msg, 'error');
      throw Object.assign(new Error(msg), { status: 403 });
    }
    const msg = '操作被拒绝（HTTP 403）' + detail + '：暂时无法核验登录状态，请稍后重试或刷新页面。';
    toast(msg, 'error');
    throw Object.assign(new Error(msg), { status: 403 });
  }
  if (!res.ok) {
    const error = new Error(data.error || '请求失败（' + res.status + '）');
    error.status = res.status;
    error.code = (data && data.code) || '';
    error.data = data || {};
    throw error;
  }
  return data;
}

function syncClock(serverNow) {
  if (typeof serverNow !== 'number' || !Number.isFinite(serverNow)) return;
  state.serverOffsetMs = serverNow - Date.now();
  const diff = Math.round(state.serverOffsetMs / 1000);
  const badge = $('clockSyncBadge');
  const dot = $('clockDot');
  if (Math.abs(diff) <= 2) {
    badge.textContent = '时钟已同步';
    dot.classList.remove('warn');
  } else {
    badge.textContent = '本机时钟偏差 ' + (diff > 0 ? '+' : '') + diff + ' 秒，已修正';
    dot.classList.add('warn');
  }
}

/* ---------- 首屏快照：只存账号名/邮箱/标签等元数据，不存密码、种子和验证码 ---------- */
function readSnapshot() {
  try {
    const raw = sessionStorage.getItem(SNAPSHOT_KEY);
    if (!raw) return null;
    const snap = JSON.parse(raw);
    if (!snap || !Array.isArray(snap.accounts) || typeof snap.at !== 'number') return null;
    return snap;
  } catch {
    return null;
  }
}

function saveSnapshot() {
  // 零知识模式下绝不把任何账号元数据写入 sessionStorage/localStorage；旧快照一并移除。
  if (zkIsActive() || state.zk.vaultKey) {
    clearSnapshot();
    return;
  }
  try {
    sessionStorage.setItem(SNAPSHOT_KEY, JSON.stringify({
      at: Date.now(),
      accounts: state.accounts,
      tags: state.tags,
      decryptFailedCount: state.decryptFailedCount,
      legacyV1Count: state.legacyV1Count,
    }));
  } catch {
    /* 写不进去（隐私模式 / 配额满）就每次重新拉，不影响功能 */
  }
}

function clearSnapshot() {
  try { sessionStorage.removeItem(SNAPSHOT_KEY); } catch { /* 忽略 */ }
}

function updateBanners() {
  const warn = $('decryptWarnBanner');
  if (state.decryptFailedCount > 0) {
    warn.textContent = zkIsActive()
      ? '有 ' + state.decryptFailedCount + ' 条记录无法用当前 VaultKey 解开，或解密后的明文格式无效。原始密文没有被改动，请核对保险箱数据完整性，或从加密备份恢复。'
      : '有 ' + state.decryptFailedCount + ' 条记录用当前密钥解不开。原始密文没被动过，请确认 ENCRYPTION_KEY 是否改过。';
    warn.classList.remove('hidden');
  } else {
    warn.classList.add('hidden');
  }
  const v1 = $('legacyV1Banner');
  if (state.legacyV1Count > 0) {
    $('legacyV1Text').textContent = '有 ' + state.legacyV1Count + ' 条记录还是旧版密文格式，能正常读取，建议升级到新版。';
    v1.classList.remove('hidden');
  } else {
    v1.classList.add('hidden');
  }
}

function applyAccountsPayload(data) {
  syncClock(data.serverNow);
  state.accounts = data.accounts || [];
  state.tags = data.tags || [];
  state.decryptFailedCount = data.decryptFailedCount || 0;
  state.legacyV1Count = data.legacyV1Count || 0;

  if (state.scope !== '__OVERVIEW__' && state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__') {
    const exists = state.tags.some((t) => t.toLowerCase() === String(state.scope).toLowerCase());
    if (!exists) state.scope = '__OVERVIEW__';
  }
  updateBanners();
  saveSnapshot();
}

function showLogin(preferQrExpired = false) {
  if (preferQrExpired) showQrSessionExpired();
  else switchLoginTab('password');
  $('vaultView').classList.add('hidden');
  $('zkUnlockView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  if (!preferQrExpired) $('adminPassword').focus();
}

function showVault() {
  state.authenticated = true;
  // H-1/W2：新登录会话从零开始，不继承上一会话任何已显示/已缓存的明文。
  clearRevealedSecrets();
  $('loginView').classList.add('hidden');
  $('zkUnlockView').classList.add('hidden');
  $('vaultView').classList.remove('hidden');
  startAutoLockWatchers();
}

// 零知识已启用：管理员密码只证明会话；在用户密钥解包 VaultKey 之前不显示保险箱，也不加载任何账号数据。
function showZkUnlock() {
  stopQrLoginFlow(true);
  state.zk.unlocked = false;
  state.zk.vaultKey = null;
  $('loginView').classList.add('hidden');
  $('vaultView').classList.add('hidden');
  $('zkUnlockView').classList.remove('hidden');
  const err = $('zkUnlockError');
  err.textContent = '';
  err.classList.add('hidden');
  $('zkUnlockInput').value = '';
  startAutoLockWatchers();
  $('zkUnlockInput').focus();
}

function enterVault() {
  stopQrLoginFlow(true);
  if (zkIsActive()) {
    showZkUnlock();
    return;
  }
  if (state.zk.state === 'migrating') {
    // 迁移中服务端已用 426 拦截全部旧业务接口：不调用 /api/accounts，只显示空保险箱与迁移横幅/入口，保证可续传。
    state.scope = '__OVERVIEW__';
    clearSnapshot();
    showVault();
    render();
    toast('零知识加密迁移尚未完成，请在顶部横幅或安全设置里继续迁移');
    return;
  }
  state.scope = '__OVERVIEW__';
  clearSnapshot();
  showVault();
  loadAccounts();
}

// 零知识解锁成功（或迁移完成）后进入 v3 保险箱：先清空旧 v2 明文缓存，再全量拉取并解密 v3 密文。
async function enterZkVault(preloadedSnapshot = null) {
  if (!zkIsActive() || !state.zk.vaultKey) {
    showZkUnlock();
    return null;
  }
  stopQrLoginFlow(true);
  state.scope = '__OVERVIEW__';
  clearSnapshot();
  state.accounts = [];
  state.tags = [];
  state.totpMap = {};
  resetTotpRequests();
  clearRevealedSecrets();
  state.expanded.clear();
  state.decryptFailedCount = 0;
  state.legacyV1Count = 0;
  state.zk.tagsVersion = 0;
  state.zk.tagsBroken = false;
  state.query = '';
  state.page = 1;
  state.totalPages = 1;
  $('searchInput').value = '';
  $('searchBox').classList.remove('has-value');
  state.authenticated = true;
  state.zk.unlocked = true;
  state.zk.epoch += 1;
  showVault();
  if (preloadedSnapshot) {
    zkApplySnapshot(preloadedSnapshot);
    render();
    startTotpLoop();
    return preloadedSnapshot;
  }
  return loadZkAccounts();
}

// 管理员密码 / 会话校验通过后的统一入口：先查 /api/zk/status，再决定进入 v3 解锁页还是沿用 v2 保险箱。
async function completeLogin(res) {
  state.csrfToken = (res && res.csrfToken) || state.csrfToken;
  syncClock(res && res.serverNow);
  state.authenticated = true;
  let status;
  try {
    status = await apiFetch('/api/zk/status');
  } catch (err) {
    if (!state.serviceDown && state.authenticated) {
      await lockVault('无法确认保险箱加密状态：' + (err.message || '请稍后重试'));
    }
    return false;
  }
  if (!state.authenticated) return false;
  applyZkStatus(status);
  if (zkIsActive()) {
    state.zk.vaultKey = null;
    state.zk.unlocked = false;
    clearSnapshot();
    showZkUnlock();
    toast('已登录，请输入用户密钥解锁零知识保险箱');
    return true;
  }
  state.zk.vaultKey = null;
  state.zk.unlocked = false;
  enterVault();
  return true;
}

async function bootstrapSession() {
  // 服务端渲染时已带登录态：直接进保险箱，把「会话 + 账号列表」并行发出去，一次往返拿数据
  if (state.authenticated) {
    await bootVault();
    return;
  }
  try {
    const res = await apiFetch('/api/session');
    syncClock(res.serverNow);
    applyZkSessionHint(res);
    if (res.authenticated && res.csrfToken) {
      state.csrfToken = res.csrfToken;
      await completeLogin(res);
    } else {
      state.authenticated = false;
      showLogin();
    }
  } catch {
    if (state.serviceDown) return;
    $('clockSyncBadge').textContent = '连不上服务器，验证码按本机时间算';
    $('clockDot').classList.add('warn');
    showLogin();
  }
}

async function bootVault() {
  // 服务端渲染时带了登录态：先查零知识状态；active 时在拿到用户密钥前绝不加载 /api/accounts 或快照明文。
  let zkStatus = null;
  try {
    zkStatus = await apiFetch('/api/zk/status');
  } catch (err) {
    if (state.serviceDown) return;
    if (!state.authenticated) return;
    await lockVault('无法确认保险箱加密状态：' + (err.message || '请稍后重试'), { logoutMode: 'skip' });
    return;
  }
  if (!state.authenticated) return;
  applyZkStatus(zkStatus);
  if (zkIsActive()) {
    try {
      const sessionRes = await apiFetch('/api/session');
      if (state.serviceDown) return;
      if (!sessionRes.authenticated || !sessionRes.csrfToken) {
        await lockVault('登录状态已失效，请重新解锁', { logoutMode: 'skip' });
        return;
      }
      state.csrfToken = sessionRes.csrfToken;
      syncClock(sessionRes.serverNow);
    } catch (err) {
      if (!state.serviceDown && state.authenticated) {
        await lockVault('无法确认登录状态：' + (err.message || '请稍后重试'), { logoutMode: 'skip' });
      }
      return;
    }
    state.authenticated = true;
    state.zk.vaultKey = null;
    state.zk.unlocked = false;
    clearSnapshot();
    showZkUnlock();
    return;
  }
  if (state.zk.state === 'migrating') {
    // 新标签页/关闭后重开（没有 sessionStorage 快照）：迁移中旧 /api/accounts 会被 426 拒绝。
    // 必须先单独取 /api/session 拿到 CSRF，再显示迁移横幅/入口；不调用任何旧业务接口，确保能直接续传。
    try {
      const sessionRes = await apiFetch('/api/session');
      if (state.serviceDown) return;
      if (!sessionRes.authenticated || !sessionRes.csrfToken) {
        await lockVault('登录状态已失效，请重新解锁', { logoutMode: 'skip' });
        return;
      }
      state.csrfToken = sessionRes.csrfToken;
      syncClock(sessionRes.serverNow);
    } catch (err) {
      if (!state.serviceDown && state.authenticated) {
        await lockVault('无法确认登录状态：' + (err.message || '请稍后重试'), { logoutMode: 'skip' });
      }
      return;
    }
    const legacySnap = readSnapshot();
    if (legacySnap) {
      state.accounts = legacySnap.accounts || [];
      state.tags = legacySnap.tags || [];
      state.decryptFailedCount = legacySnap.decryptFailedCount || 0;
      state.legacyV1Count = legacySnap.legacyV1Count || 0;
      updateBanners();
    }
    state.scope = '__OVERVIEW__';
    showVault();
    render();
    startTotpLoop();
    return;
  }
  const snap = readSnapshot();
  const fresh = Boolean(snap) && Date.now() - snap.at <= SNAPSHOT_TTL_MS;
  if (snap) {
    // 先用本标签页上次的快照立刻铺出界面，再决定要不要回源
    state.accounts = snap.accounts || [];
    state.tags = snap.tags || [];
    state.decryptFailedCount = snap.decryptFailedCount || 0;
    state.legacyV1Count = snap.legacyV1Count || 0;
    updateBanners();
    showVault();
    render();
    startTotpLoop();
  }

  try {
    if (fresh) {
      // 快照还新鲜：只确认会话（1 行 D1），账号列表不重拉
      const sessionRes = await apiFetch('/api/session');
      if (state.serviceDown) return;
      if (!sessionRes.authenticated || !sessionRes.csrfToken) {
        wipeSensitiveState();
        state.authenticated = false;
        showLogin();
        return;
      }
      syncClock(sessionRes.serverNow);
      state.csrfToken = sessionRes.csrfToken;
      state.scope = '__OVERVIEW__';
      return;
    }

    const [sessionRes, accRes] = await Promise.all([
      apiFetch('/api/session'),
      apiFetch('/api/accounts'),
    ]);
    if (state.serviceDown) return;
    if (!sessionRes.authenticated || !sessionRes.csrfToken) {
      wipeSensitiveState();
      state.authenticated = false;
      showLogin();
      return;
    }
    state.csrfToken = sessionRes.csrfToken;
    state.scope = '__OVERVIEW__';
    showVault();
    applyAccountsPayload(accRes);
    render();
    startTotpLoop();
  } catch (err) {
    if (state.serviceDown || !state.authenticated) return;
    $('clockSyncBadge').textContent = '连不上服务器，验证码按本机时间算';
    $('clockDot').classList.add('warn');
    if (snap) {
      toast('连不上服务器，先显示上次的缓存', 'error');
    } else {
      showVault();
      loadAccounts();
    }
  }
}

/* ---------- 数据 ---------- */
async function loadAccounts() {
  if (state.serviceDown) return;
  if (zkIsActive()) {
    await loadZkAccounts();
    return;
  }
  if (state.zk.state === 'migrating') {
    toast('零知识加密迁移尚未完成，请在顶部横幅或安全设置里继续迁移');
    return;
  }
  $('loadingBanner').classList.remove('hidden');
  try {
    const data = await apiFetch('/api/accounts');
    if (!state.authenticated) return;
    applyAccountsPayload(data);
    render();
    startTotpLoop();
  } catch (err) {
    if (!state.serviceDown) toast(err.message || '加载失败', 'error');
  } finally {
    $('loadingBanner').classList.add('hidden');
  }
}

/* ---------- TOTP 验证码：只取当前页需要的账号，一次预取几个窗口 ---------- */
const totpPending = new Set();
const totpInflight = new Set();
let totpFlushTimer = null;
let totpBackoffUntil = 0;

function resetTotpRequests() {
  totpPending.clear();
  totpInflight.clear();
  totpBackoffUntil = 0;
  state.totpSeq += 1;
  if (totpFlushTimer) { clearTimeout(totpFlushTimer); totpFlushTimer = null; }
}

function requestTotp(ids) {
  if (!zkIsActive() && Date.now() < totpBackoffUntil) return;
  let added = false;
  for (const id of ids) {
    if (!totpPending.has(id) && !totpInflight.has(id)) { totpPending.add(id); added = true; }
  }
  if (!added || totpFlushTimer) return;
  totpFlushTimer = setTimeout(flushTotpRequests, 120);
}

async function flushTotpRequests() {
  totpFlushTimer = null;
  const ids = [...totpPending].filter((id) => !totpInflight.has(id));
  totpPending.clear();
  if (ids.length === 0 || !state.authenticated || state.serviceDown) return;
  const totpCtx = { seq: state.totpSeq, sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch };
  const totpStillCurrent = () => totpCtx.seq === state.totpSeq
    && totpCtx.sessionEpoch === state.sessionEpoch
    && totpCtx.zkEpoch === state.zk.epoch
    && state.authenticated === true;
  ids.forEach((id) => totpInflight.add(id));
  try {
    if (zkIsActive()) {
      // v3：服务端不再计算 TOTP。用本机时间 + 服务器校准偏移，在当前页面纯 JS 计算当前窗口验证码。
      const epoch = state.zk.epoch;
      const nowSec = (Date.now() + state.serverOffsetMs) / 1000;
      if (!Number.isFinite(nowSec) || nowSec < 0) throw new Error('时钟不可用');
      for (const id of ids) {
        const item = state.accounts.find((a) => a.id === id && !a.broken && a.has_totp);
        if (!item || !item.totp_secret) {
          state.totpMap[id] = { error: true };
          continue;
        }
        const period = item.totp_period || 30;
        const slot = Math.floor(nowSec / period);
        let code = null;
        try {
          code = await computeClientTotp({
            secret: item.totp_secret,
            algorithm: item.totp_algorithm || 'SHA1',
            digits: item.totp_digits || 6,
            period,
          });
        } catch {
          code = null;
        }
        if (epoch !== state.zk.epoch || !state.authenticated || !zkIsActive() || !totpStillCurrent()) return;
        // L-2 残留：保存/删除/回源会 resetTotpRequests 换代；这里再核对当前账号仍是同一把种子，
        // 避免任何遗漏的本地替换让旧种子在途结果写进新种子的缓存。
        const stillSameSeed = state.accounts.some((a) => a.id === id && !a.broken && a.has_totp
          && a.totp_secret === item.totp_secret
          && (a.totp_algorithm || 'SHA1') === (item.totp_algorithm || 'SHA1')
          && (a.totp_digits || 6) === (item.totp_digits || 6)
          && (a.totp_period || 30) === (item.totp_period || 30));
        if (!stillSameSeed) continue;
        state.totpMap[id] = code
          ? { codes: [code], window: slot, period, algorithm: item.totp_algorithm || 'SHA1', digits: item.totp_digits || 6 }
          : { error: true };
      }
      updateTotpDom();
      return;
    }
    const data = await apiFetch('/api/totp?windows=' + TOTP_WINDOWS + '&ids=' + encodeURIComponent(ids.join(',')));
    if (!state.authenticated || !totpStillCurrent()) return;
    syncClock(data.serverNow);
    Object.assign(state.totpMap, data.codes || {});
    updateTotpDom();
  } catch (err) {
    if (!totpStillCurrent()) return;
    if (zkIsActive()) {
      if (!state.serviceDown) {
        $('clockSyncBadge').textContent = '验证码计算出错，稍后重试';
        $('clockDot').classList.add('warn');
      }
      return;
    }
    totpBackoffUntil = Date.now() + 5000;
    if (!state.serviceDown) {
      $('clockSyncBadge').textContent = '验证码同步失败，稍后重试';
      $('clockDot').classList.add('warn');
    }
  } finally {
    if (totpCtx.seq === state.totpSeq) ids.forEach((id) => totpInflight.delete(id));
  }
}

function updateTotpDom() {
  const nowSec = (Date.now() + state.serverOffsetMs) / 1000;
  const needIds = [];

  for (const box of document.querySelectorAll('[data-totp-id]')) {
    const id = box.getAttribute('data-totp-id');
    const entry = state.totpMap[id];
    const codeEl = box.querySelector('.otp-code');
    const textEl = box.querySelector('.ring-text');
    const ringEl = box.querySelector('.ring-fg');

    if (!entry) {
      if (codeEl) { codeEl.textContent = '同步中…'; codeEl.dataset.rawCode = ''; }
      needIds.push(id);
      continue;
    }
    if (entry.error) {
      if (codeEl) { codeEl.textContent = '不可用'; codeEl.dataset.rawCode = ''; }
      continue;
    }

    const period = entry.period || 30;
    const slot = Math.floor(nowSec / period);
    const remaining = period - (Math.floor(nowSec) % period);
    const expiring = remaining <= 5;
    const codes = Array.isArray(entry.codes) ? entry.codes : (entry.code ? [entry.code, entry.nextCode] : []);
    const idx = slot - (entry.window || 0);
    const code = idx >= 0 && idx < codes.length ? codes[idx] : null;

    // 没有可用验证码，或者最后一个预取窗口快用完时，提前再要一批
    if (code === null || (idx === codes.length - 1 && remaining <= 3)) needIds.push(id);

    if (codeEl) {
      codeEl.textContent = code ? formatCode(code) : '同步中…';
      codeEl.dataset.rawCode = code || '';
      codeEl.classList.toggle('expiring', expiring && Boolean(code));
    }
    if (textEl) textEl.textContent = String(remaining);
    if (ringEl) {
      ringEl.setAttribute('stroke-dasharray', RING_C.toFixed(2));
      ringEl.setAttribute('stroke-dashoffset', (RING_C * (1 - remaining / period)).toFixed(2));
      ringEl.classList.toggle('expiring', expiring);
    }
  }

  if (needIds.length > 0) requestTotp(needIds);
  if (!$('accountModal').classList.contains('hidden')) updateSeedPreview();
}

function startTotpLoop() {
  stopTotpLoop();
  if (state.serviceDown) return;
  updateTotpDom();
  state.totpTimer = setInterval(updateTotpDom, 1000);
}

function stopTotpLoop() {
  if (state.totpTimer) { clearInterval(state.totpTimer); state.totpTimer = null; }
}

/* ---------- 筛选与排序 ---------- */
function inScope(item, scope) {
  if (scope === '__ALL__') return true;
  const tags = Array.isArray(item.tags) ? item.tags : [];
  if (scope === '__UNTAGGED__') return tags.length === 0;
  return tags.some((t) => t.toLowerCase() === String(scope).toLowerCase());
}

function matchesQuery(item, q) {
  if (!q) return true;
  const needle = q.trim().toLowerCase();
  if (!needle) return true;
  if ((item.account || '').toLowerCase().includes(needle)) return true;
  if ((item.email || '').toLowerCase().includes(needle)) return true;
  if (Array.isArray(item.tags) && item.tags.some((t) => t.toLowerCase().includes(needle))) return true;
  return false;
}

function displayName(item) {
  if (item.broken) return '解不开的记录';
  return item.account || item.email || '未命名账号';
}

function sortItems(items) {
  const copy = items.slice();
  if (state.prefs.sort === 'name') {
    copy.sort((a, b) => displayName(a).localeCompare(displayName(b), 'zh-Hans-CN'));
  } else if (state.prefs.sort === 'created') {
    copy.sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
  } else {
    copy.sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
  }
  return copy;
}

function scopeTitle(scope) {
  if (scope === '__OVERVIEW__') return '账号总览';
  if (scope === '__ALL__') return '全部账号';
  if (scope === '__UNTAGGED__') return '未分组';
  return scope;
}

function setScope(scope) {
  state.scope = scope;
  state.query = '';
  state.page = 1;
  $('searchInput').value = '';
  $('searchBox').classList.remove('has-value');
  render();
  scrollMainTop();
}

function scrollMainTop() {
  const main = $('appMain');
  if (main) main.scrollTop = 0;
}

/* ---------- 渲染 ---------- */
function render() {
  renderSidebar();
  renderList();
  updateTotpDom();
}

function renderSidebar() {
  const nav = $('sideNav');
  nav.replaceChildren();
  const frag = document.createDocumentFragment();

  const counts = new Map();
  for (const tag of state.tags) counts.set(tag.toLowerCase(), 0);
  let untagged = 0;
  for (const item of state.accounts) {
    const tags = Array.isArray(item.tags) ? item.tags : [];
    if (tags.length === 0) untagged++;
    for (const t of tags) {
      const key = t.toLowerCase();
      if (counts.has(key)) counts.set(key, counts.get(key) + 1);
    }
  }

  frag.appendChild(buildNavItem('__OVERVIEW__', '账号总览', state.accounts.length, 'overview'));
  frag.appendChild(buildNavItem('__ALL__', '全部账号', state.accounts.length, 'folder'));
  if (untagged > 0) frag.appendChild(buildNavItem('__UNTAGGED__', '未分组', untagged, 'inbox'));

  const head = el('div', 'nav-head');
  head.appendChild(el('span', '', '标签'));
  const manage = el('button', 'link-btn', '管理');
  manage.type = 'button';
  manage.addEventListener('click', openTagManageModal);
  head.appendChild(manage);
  frag.appendChild(head);

  const tagWrap = el('div', 'nav-tags');
  if (state.tags.length === 0) {
    tagWrap.appendChild(el('div', 'nav-empty', '还没有标签，点「管理」建一个'));
  } else {
    for (const tag of state.tags) {
      tagWrap.appendChild(buildNavItem(tag, tag, counts.get(tag.toLowerCase()) || 0, null));
    }
  }
  frag.appendChild(tagWrap);
  nav.appendChild(frag);
}

function buildNavItem(scope, label, count, iconName) {
  const active = state.scope === scope;
  const btn = el('button', 'nav-item' + (active ? ' active' : ''));
  btn.type = 'button';
  btn.dataset.scope = scope;
  if (active) btn.setAttribute('aria-current', 'page');
  if (iconName) btn.appendChild(icon(iconName, 15));
  btn.appendChild(el('span', 'nav-label tx', label));
  btn.appendChild(el('span', 'nav-count', String(count)));
  btn.addEventListener('click', () => setScope(scope));
  return btn;
}

function overviewStat(label, value, iconName, tone, onClick) {
  const btn = el('button', 'ov-stat' + (tone ? ' ' + tone : ''));
  btn.type = 'button';
  const ico = el('span', 'ov-stat-icon');
  ico.appendChild(icon(iconName, 16));
  btn.append(ico, el('span', 'ov-stat-label', label), el('span', 'ov-stat-value', String(value)));
  btn.addEventListener('click', onClick);
  return btn;
}

function renderOverview() {
  const all = state.accounts;
  const total = all.length;
  const withTotp = all.filter((a) => a.has_totp && !a.broken).length;
  const untagged = all.filter((a) => !Array.isArray(a.tags) || a.tags.length === 0).length;
  const tagCount = state.tags.length;

  $('listTitle').textContent = '账号总览';
  $('listSub').textContent = total + ' 个账号 · ' + withTotp + ' 个已设 2FA · ' + tagCount + ' 个标签分组';
  $('groupTextIoBtn').classList.add('hidden');
  $('toggleAllSecretsBtn').classList.add('hidden');
  $('sortWrap').classList.add('hidden');
  $('viewSeg').classList.add('hidden');
  $('paginationBar').classList.add('hidden');
  $('emptyState').classList.add('hidden');

  const container = $('accountsContainer');
  container.className = 'overview';
  container.replaceChildren();

  // 运行状态主卡
  const hero = el('section', 'ov-card ov-hero');
  const heroTop = el('div', 'ov-hero-top');
  const totpPercent = total > 0 ? Math.round((withTotp / total) * 100) : 0;
  const gauge = el('div', 'ov-gauge' + (total === 0 ? ' is-empty' : ''));
  gauge.appendChild(el('span', '', total === 0 ? '—' : totpPercent + '%'));
  if (total > 0) {
    gauge.style.background = 'conic-gradient(var(--accent) 0 ' + totpPercent + '%, var(--surface-3) ' + totpPercent + '% 100%)';
  }
  const heroBody = el('div');
  const live = el('div', 'ov-live');
  live.append(el('i'), el('span', '', '运行状态'));
  heroBody.appendChild(live);
  heroBody.appendChild(el(
    'div',
    'ov-hero-title',
    total === 0 ? '还没有账号，先添加第一条记录' : (withTotp === total ? '全部账号已开启 2FA' : `${Math.max(0, total - withTotp)} 个账号未开启 2FA`)
  ));
  heroBody.appendChild(el(
    'div',
    'ov-hero-sub',
    total === 0 ? '新增账号时可顺手创建标签，所有数据只加密保存在你的 Worker'
      : withTotp + ' / ' + total + ' 个账号已启用实时 2FA'
  ));
  heroTop.append(gauge, heroBody);
  const heroActions = el('div', 'ov-hero-actions');
  const addBtn = el('button', 'btn primary ov-action', '＋ 新增账号');
  addBtn.type = 'button';
  addBtn.addEventListener('click', () => openAccountModal(null));
  const manageTagsBtn = el('button', 'btn ov-action', '标签管理');
  manageTagsBtn.type = 'button';
  manageTagsBtn.addEventListener('click', openTagManageModal);
  heroActions.append(addBtn, manageTagsBtn);
  hero.append(heroTop, heroActions);
  container.appendChild(hero);

  // 四个统计卡片
  const stats = el('div', 'ov-stats');
  stats.appendChild(overviewStat('全部账号', total, 'folder', '', () => setScope('__ALL__')));
  stats.appendChild(overviewStat('标签分组', tagCount, 'overview', '', openTagManageModal));
  stats.appendChild(overviewStat('已启用 2FA', withTotp, 'check', 'is-green', () => setScope('__ALL__')));
  stats.appendChild(overviewStat('未分组', untagged, 'inbox', untagged > 0 ? 'is-warn' : '', () => setScope('__UNTAGGED__')));
  container.appendChild(stats);

  // 分组账号分布
  const distCard = el('section', 'ov-card');
  const distHead = el('div', 'ov-card-head');
  distHead.append(el('div', 'ov-card-title', '分组账号分布'), el('div', 'ov-card-meta', '未分组 ' + untagged));
  distCard.appendChild(distHead);
  const dist = el('div', 'ov-dist');
  const distItems = state.tags.map((tag) => ({
    label: tag,
    count: all.filter((a) => Array.isArray(a.tags) && a.tags.some((t) => t.toLowerCase() === tag.toLowerCase())).length,
    scope: tag,
    tone: 'is-green',
  }));
  if (untagged > 0) distItems.push({ label: '未分组', count: untagged, scope: '__UNTAGGED__', tone: 'is-warn' });
  if (distItems.length === 0) {
    dist.appendChild(el('div', 'ov-empty', '还没有标签分组。点右上角「标签管理」，或在新增账号时直接输入新标签。'));
  } else {
    const maxCount = Math.max(1, ...distItems.map((item) => item.count));
    for (const item of distItems) {
      const row = el('button', 'ov-dist-row' + (item.tone ? ' ' + item.tone : ''));
      row.type = 'button';
      row.title = '查看「' + item.label + '」';
      const dot = el('span', 'ov-dist-dot');
      const bar = el('span', 'ov-dist-bar');
      const fill = el('i');
      fill.style.width = Math.max(4, Math.round((item.count / maxCount) * 100)) + '%';
      bar.appendChild(fill);
      row.append(dot, el('span', 'ov-dist-label', item.label), bar, el('span', 'ov-dist-count', String(item.count)));
      row.addEventListener('click', () => setScope(item.scope));
      dist.appendChild(row);
    }
  }
  distCard.appendChild(dist);
  container.appendChild(distCard);

  // 快速进入账号
  const quickWrap = el('section', 'ov-quick');
  const quickHead = el('div', 'ov-quick-head');
  quickHead.appendChild(el('div', 'ov-card-title', '快速进入账号'));
  const allLink = el('button', 'ov-link', '查看全部');
  allLink.type = 'button';
  allLink.addEventListener('click', () => setScope('__ALL__'));
  quickHead.appendChild(allLink);
  quickWrap.appendChild(quickHead);
  const quickItems = all
    .filter((item) => !item.broken)
    .slice()
    .sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0))
    .slice(0, 4);
  if (quickItems.length === 0) {
    quickWrap.appendChild(el('div', 'ov-empty', '添加账号后，这里会展示最近更新的记录，方便快速进入。'));
  } else {
    const grid = el('div', 'ov-quick-grid');
    for (const item of quickItems) {
      const card = el('button', 'ov-quick-card');
      card.type = 'button';
      const top = el('div', 'ov-quick-top');
      top.appendChild(el('span', 'ov-pill', (item.tags && item.tags[0]) || '未分组'));
      const status = el('span', 'ov-pill' + (item.has_totp ? ' ok' : ''));
      if (item.has_totp) status.appendChild(el('span', 'dot'));
      status.appendChild(document.createTextNode(item.has_totp ? '2FA 正常' : '未启用 2FA'));
      top.appendChild(status);
      const name = displayName(item);
      const nameEl = el('div', 'ov-quick-name', name);
      nameEl.title = name;
      const emailEl = el('div', 'ov-quick-email', item.email || '未填写邮箱');
      const foot = el('div', 'ov-quick-foot');
      foot.append(
        el('span', 'ov-quick-type', item.email ? '邮箱账号' : '平台账号'),
        el('span', 'ov-quick-arrow', '→')
      );
      card.append(top, nameEl, emailEl, foot);
      card.addEventListener('click', () => openAccountModal(item));
      grid.appendChild(card);
    }
    quickWrap.appendChild(grid);
  }
  container.appendChild(quickWrap);
}

function renderList() {
  const scope = state.scope;
  if (scope === '__OVERVIEW__') {
    renderOverview();
    return;
  }
  const all = state.accounts.filter((item) => inScope(item, scope));
  const q = state.query.trim();
  const filtered = sortItems(all.filter((item) => matchesQuery(item, q)));

  $('listTitle').textContent = scopeTitle(scope);
  $('listSub').textContent = q
    ? '“' + q + '” 命中 ' + filtered.length + ' / ' + all.length + ' 个账号'
    : all.length + ' 个账号 · ' + all.filter((a) => a.has_totp && !a.broken).length + ' 个已设 2FA';
  $('groupTextIoBtn').classList.toggle('hidden', scope === '__ALL__');
  $('toggleAllSecretsBtn').classList.remove('hidden');
  $('sortWrap').classList.remove('hidden');
  $('viewSeg').classList.remove('hidden');
  $('sortSelect').value = state.prefs.sort;
  $('pageSizeSelect').value = String(state.prefs.pageSize || DEFAULT_PAGE_SIZE);
  applyViewModeUi();

  const container = $('accountsContainer');
  const empty = $('emptyState');
  const pager = $('paginationBar');
  container.replaceChildren();
  container.className = state.prefs.viewMode === 'list' ? 'list' : 'cards';

  if (filtered.length === 0) {
    state.totalPages = 1;
    pager.classList.add('hidden');
    empty.classList.remove('hidden');
    renderEmptyState(all.length, q);
    return;
  }
  empty.classList.add('hidden');

  const perPage = state.prefs.pageSize || DEFAULT_PAGE_SIZE;
  const totalPages = Math.max(1, Math.ceil(filtered.length / perPage));
  if (state.page > totalPages) state.page = totalPages;
  if (state.page < 1) state.page = 1;
  state.totalPages = totalPages;
  const start = (state.page - 1) * perPage;
  const end = Math.min(start + perPage, filtered.length);

  const frag = document.createDocumentFragment();
  for (const item of filtered.slice(start, end)) {
    frag.appendChild(state.prefs.viewMode === 'list' ? buildRow(item) : buildCard(item));
  }
  container.appendChild(frag);

  // 分页条常驻：即使只有 1 页，也能在这里改每页条数
  pager.classList.remove('hidden');
  $('pageInfoText').textContent = '第 ' + (start + 1) + '–' + end + ' 条 · 共 ' + filtered.length + ' 条';
  $('pageTotalText').textContent = String(totalPages);
  const pageInput = $('pageJumpInput');
  pageInput.value = String(state.page);
  pageInput.max = String(totalPages);
  pageInput.disabled = totalPages <= 1;
  $('prevPageBtn').disabled = state.page <= 1;
  $('nextPageBtn').disabled = state.page >= totalPages;
}

/* ---------- 分页：每页条数 + 跳页 ---------- */
function setPageSize(size) {
  const next = Number(size);
  if (!PAGE_SIZES.includes(next) || next === state.prefs.pageSize) return;
  const firstIndex = (state.page - 1) * (state.prefs.pageSize || DEFAULT_PAGE_SIZE);
  state.prefs.pageSize = next;
  state.page = Math.floor(firstIndex / next) + 1;
  savePrefs();
  render();
  scrollMainTop();
}

function jumpToPage(raw) {
  const n = parseInt(String(raw).trim(), 10);
  if (!Number.isFinite(n)) {
    $('pageJumpInput').value = String(state.page);
    return;
  }
  const target = Math.min(Math.max(1, n), state.totalPages || 1);
  if (target !== state.page) {
    state.page = target;
    render();
    scrollMainTop();
  } else {
    $('pageJumpInput').value = String(state.page);
  }
}

function renderEmptyState(totalInScope, q) {
  const scope = state.scope;
  const addBtn = $('emptyAddBtn');
  const importBtn = $('emptyImportBtn');
  const widen = $('emptyWidenBtn');
  addBtn.classList.remove('hidden');
  importBtn.classList.toggle('hidden', scope === '__ALL__');
  widen.classList.add('hidden');

  if (q) {
    $('emptyTitle').textContent = '没有匹配“' + q + '”的账号';
    if (scope === '__ALL__') {
      $('emptyDesc').textContent = '换个关键词试试，搜索会同时匹配账号、邮箱和标签。';
      addBtn.classList.add('hidden');
    } else {
      $('emptyDesc').textContent = '这里只搜了「' + scopeTitle(scope) + '」，可以到全部账号里再找一次。';
      addBtn.classList.add('hidden');
      importBtn.classList.add('hidden');
      widen.classList.remove('hidden');
    }
    return;
  }

  if (totalInScope === 0) {
    if (scope === '__ALL__') {
      $('emptyTitle').textContent = '还没有账号';
      $('emptyDesc').textContent = '点「新增账号」加第一条；手上有现成的文本，也可以先建标签再批量导入。';
    } else if (scope === '__UNTAGGED__') {
      $('emptyTitle').textContent = '没有未分组的账号';
      $('emptyDesc').textContent = '所有账号都已经归到标签下了。';
      addBtn.classList.add('hidden');
    } else {
      $('emptyTitle').textContent = '「' + scope + '」下还没有账号';
      $('emptyDesc').textContent = '可以逐个新增，也可以把现成的文本一次导入进来。';
    }
  }
}

function applyViewModeUi() {
  const isList = state.prefs.viewMode === 'list';
  $('viewListBtn').setAttribute('aria-pressed', String(isList));
  $('viewCardsBtn').setAttribute('aria-pressed', String(!isList));
}

/* ---------- 明文状态 ---------- */
function isRevealed(id, field) {
  return state.allRevealed || state.revealed.has(id + ':' + field);
}

function cachedSecret(id, field) {
  const cached = state.secretCache.get(id);
  return cached && typeof cached[field] === 'string' ? cached[field] : null;
}

async function ensureSecret(id, field) {
  const existing = cachedSecret(id, field);
  if (existing !== null) return existing;
  // H-1/W2：独立 sessionEpoch + v3 的 zk.epoch；所有 await 之后必须复核，锁后的迟到回包不得回填缓存或展示状态。
  const ctx = { sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch };
  if (zkIsActive()) {
    // v3：密码/种子本来就在内存里，查看与复制不再调用任何旧服务端 reveal 接口。
    if (!revealContextAlive(ctx)) return null;
    const item = state.accounts.find((a) => a.id === id && !a.broken);
    if (!item) throw new Error('这条记录无法用当前 VaultKey 解密');
    const value = typeof item[field] === 'string' ? item[field] : '';
    const merged = { ...(state.secretCache.get(id) || {}), [field]: value };
    state.secretCache.set(id, merged);
    return value;
  }
  let res;
  try {
    res = await apiFetch('/api/accounts/' + encodeURIComponent(id) + '/reveal', {
      method: 'POST',
      body: JSON.stringify({ fields: [field] }),
    });
  } catch (err) {
    if (!revealContextAlive(ctx)) return null;
    throw err;
  }
  if (!revealContextAlive(ctx)) return null;
  const merged = { ...(state.secretCache.get(id) || {}), ...res };
  state.secretCache.set(id, merged);
  return merged[field] || '';
}

function revealContextSnapshot() {
  return { sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch };
}

function revealContextAlive(ctx) {
  if (!ctx) return false;
  if (ctx.sessionEpoch !== state.sessionEpoch || ctx.zkEpoch !== state.zk.epoch) return false;
  if (state.authenticated !== true || state.serviceDown) return false;
  if (zkIsActive() && (!state.zk.unlocked || !state.zk.vaultKey)) return false;
  return true;
}

function dropCachedSecret(id, field) {
  const cached = state.secretCache.get(id);
  if (!cached) return;
  delete cached[field];
  if (typeof cached.password !== 'string' && typeof cached.totp_secret !== 'string') {
    state.secretCache.delete(id);
  }
}

/* ---------- 行 / 卡片 ---------- */
function buildRing() {
  const ns = 'http://www.w3.org/2000/svg';
  const wrap = el('div', 'ring');
  wrap.title = '这条验证码还能用几秒';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  const bg = document.createElementNS(ns, 'circle');
  bg.setAttribute('class', 'ring-bg');
  bg.setAttribute('cx', '12');
  bg.setAttribute('cy', '12');
  bg.setAttribute('r', String(RING_R));
  const fg = document.createElementNS(ns, 'circle');
  fg.setAttribute('class', 'ring-fg');
  fg.setAttribute('cx', '12');
  fg.setAttribute('cy', '12');
  fg.setAttribute('r', String(RING_R));
  svg.append(bg, fg);
  wrap.appendChild(svg);
  wrap.appendChild(el('span', 'ring-text', ''));
  return wrap;
}

function buildOtpCell(item) {
  const cell = el('div', 'otp-cell');
  if (!item.has_totp) {
    cell.classList.add('is-empty');
    cell.appendChild(el('span', 'cell-label', '未设 2FA'));
    return cell;
  }
  const code = el('button', 'otp-code' + (item.totp_digits === 8 ? ' is-8' : ''), '--- ---');
  code.type = 'button';
  code.dataset.action = 'copy-totp';
  code.dataset.id = item.id;
  code.dataset.rawCode = '';
  code.title = '点击复制验证码';
  const copy = iconButton('copy', '复制验证码', 'copy-totp', { id: item.id });
  cell.append(code, buildRing(), copy);
  return cell;
}

function buildTagBadges(tags) {
  const wrap = el('div', 'tags');
  if (!tags || tags.length === 0) {
    const b = el('button', 'tag', '未分组');
    b.type = 'button';
    b.dataset.action = 'jump-scope';
    b.dataset.scope = '__UNTAGGED__';
    wrap.appendChild(b);
    return wrap;
  }
  for (const t of tags) {
    const b = el('button', 'tag', t);
    b.type = 'button';
    b.dataset.action = 'jump-scope';
    b.dataset.scope = t;
    wrap.appendChild(b);
  }
  return wrap;
}

function buildIdentity(item) {
  const wrap = el('div', 'row-id');
  const name = displayName(item);
  wrap.appendChild(el('div', 'avatar', item.broken ? '!' : name.slice(0, 1).toUpperCase()));
  const text = el('div', 'row-text');
  const nameEl = el('div', 'row-name tx', name);
  nameEl.title = name;
  text.appendChild(nameEl);
  const sub = el('div', 'row-sub tx');
  if (item.broken) {
    sub.textContent = 'ID ' + item.id + ' · 原始密文完好';
  } else {
    sub.textContent = item.email || (item.account ? '未填邮箱' : '');
    if (item.encryption_version === 'v1') sub.textContent += ' · 旧版密文';
  }
  text.appendChild(sub);
  if (!item.broken && item.tags && item.tags.length > 0) text.appendChild(buildTagBadges(item.tags));
  wrap.appendChild(text);
  return wrap;
}

function buildSecretCell(item, field, label) {
  const cell = el('div', 'cell');
  cell.appendChild(el('span', 'cell-label', label));
  const value = cachedSecret(item.id, field);
  const shown = isRevealed(item.id, field) && value !== null;
  const val = el('span', 'cell-val mono tx' + (shown ? '' : ' masked'), shown ? value : MASK);
  cell.appendChild(val);
  const btns = el('div', 'cell-btns');
  btns.append(
    iconButton(shown ? 'eyeOff' : 'eye', shown ? '隐藏' : '查看', 'toggle', { id: item.id, field }),
    iconButton('copy', '复制' + label, 'copy', { id: item.id, field }),
  );
  cell.appendChild(btns);
  return cell;
}

function buildRow(item) {
  const row = el('article', 'row');
  const open = state.expanded.has(item.id);
  if (item.broken) row.classList.add('is-broken');
  if (open) row.classList.add('is-open');
  if (!item.broken && item.has_totp) row.setAttribute('data-totp-id', item.id);

  row.appendChild(buildIdentity(item));

  if (item.broken) {
    row.appendChild(el('div', 'cell-label', '用当前密钥解不开'));
    const actions = el('div', 'row-actions');
    const del = iconButton('trash', '删除这条记录', 'delete', { id: item.id });
    del.classList.add('danger');
    actions.appendChild(del);
    row.appendChild(actions);
    return row;
  }

  row.appendChild(buildSecretCell(item, 'password', '密码'));
  row.appendChild(buildOtpCell(item));

  const actions = el('div', 'row-actions');
  const expand = el('button', 'icon-btn' + (open ? ' is-flipped' : ''));
  expand.type = 'button';
  expand.dataset.action = 'expand';
  expand.dataset.id = item.id;
  expand.dataset.icon = 'chevron';
  expand.title = open ? '收起详情' : '展开详情';
  expand.setAttribute('aria-label', expand.title);
  expand.setAttribute('aria-expanded', String(open));
  expand.appendChild(icon('chevron', 16));
  const del = iconButton('trash', '删除', 'delete', { id: item.id });
  del.classList.add('danger');
  actions.append(expand, iconButton('edit', '编辑', 'edit', { id: item.id }), del);
  row.appendChild(actions);

  if (open) row.appendChild(buildDrawer(item));
  return row;
}

function buildField(item, label, field, value, opts = {}) {
  const row = el('div', 'field');
  const content = el('div', 'field-text');
  content.appendChild(el('div', 'field-name', label));
  const val = el('div', 'field-val tx' + (opts.mono ? ' mono' : '') + (opts.masked ? ' masked' : '') + (opts.muted ? ' muted' : ''), value);
  if (!opts.sensitive && !opts.masked && !opts.muted && value) val.title = value;
  content.appendChild(val);
  row.appendChild(content);

  const btns = el('div', 'cell-btns');
  if (opts.toggle) {
    btns.appendChild(iconButton(opts.masked ? 'eye' : 'eyeOff', opts.masked ? '查看' : '隐藏', 'toggle', { id: item.id, field }));
  }
  if (!opts.muted) {
    btns.appendChild(iconButton('copy', '复制' + label, 'copy', { id: item.id, field }));
  }
  row.appendChild(btns);
  return row;
}

function buildFields(item) {
  const grid = el('div', 'fields');
  grid.appendChild(buildField(item, '账号', 'account', item.account || '未填写', { muted: !item.account }));
  grid.appendChild(buildField(item, '邮箱', 'email', item.email || '未填写', { muted: !item.email }));

  const pwd = cachedSecret(item.id, 'password');
  const pwdShown = isRevealed(item.id, 'password') && pwd !== null;
  grid.appendChild(buildField(item, '密码', 'password', pwdShown ? pwd : MASK, { mono: true, masked: !pwdShown, toggle: true, sensitive: true }));

  if (item.has_totp) {
    const seed = cachedSecret(item.id, 'totp_secret');
    const seedShown = isRevealed(item.id, 'totp_secret') && seed !== null;
    grid.appendChild(buildField(item, '2FA 种子', 'totp_secret', seedShown ? seed : MASK, { mono: true, masked: !seedShown, toggle: true, sensitive: true }));
  } else {
    grid.appendChild(buildField(item, '2FA 种子', 'totp_secret', '未设置', { muted: true }));
  }
  return grid;
}

function buildDrawer(item) {
  const drawer = el('div', 'drawer');
  drawer.appendChild(buildFields(item));
  const meta = el('div', 'drawer-meta');
  meta.appendChild(el('span', '', item.has_totp
    ? item.totp_algorithm + ' · ' + item.totp_digits + ' 位 · ' + item.totp_period + ' 秒一换'
    : '没有 2FA，需要的话在编辑里补上'));
  const updated = new Date(item.updated_at).toLocaleString('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  });
  meta.appendChild(el('span', '', '更新于 ' + updated));
  drawer.appendChild(meta);
  return drawer;
}

function buildCard(item) {
  const card = el('article', 'card');
  if (item.broken) card.classList.add('is-broken');
  if (!item.broken && item.has_totp) card.setAttribute('data-totp-id', item.id);

  const head = el('div', 'card-head');
  head.appendChild(buildIdentity(item));
  const actions = el('div', 'row-actions');
  if (!item.broken) actions.appendChild(iconButton('edit', '编辑', 'edit', { id: item.id }));
  const del = iconButton('trash', '删除', 'delete', { id: item.id });
  del.classList.add('danger');
  actions.appendChild(del);
  head.appendChild(actions);
  card.appendChild(head);

  if (item.broken) {
    card.appendChild(el('p', 'card-meta', '用当前密钥解不开这条记录（ID ' + item.id + '），原始密文没被动过。'));
    return card;
  }

  card.appendChild(buildOtpCell(item));
  card.appendChild(buildFields(item));

  const updated = new Date(item.updated_at).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  card.appendChild(el('div', 'card-meta', '更新于 ' + updated));
  return card;
}

/* ---------- 列表事件 ---------- */
async function handleListClick(e) {
  const target = e.target.closest('[data-action]');
  if (!target) return;
  const action = target.dataset.action;

  if (action === 'jump-scope') {
    setScope(target.dataset.scope);
    return;
  }

  const id = target.dataset.id;
  const field = target.dataset.field;
  const item = state.accounts.find((a) => a.id === id);
  if (!item) return;

  if (action === 'expand') {
    if (state.expanded.has(id)) state.expanded.delete(id);
    else state.expanded.add(id);
    render();
  } else if (action === 'edit') {
    openAccountModal(item);
  } else if (action === 'delete') {
    openDeleteModal(item);
  } else if (action === 'toggle' && field) {
    const key = id + ':' + field;
    if (isRevealed(id, field)) {
      if (state.allRevealed) {
        state.allRevealed = false;
        $('toggleAllSecretsBtn').textContent = '全部显示明文';
        state.revealed.clear();
        for (const acc of state.accounts) {
          if (acc.broken) continue;
          state.revealed.add(acc.id + ':password');
          if (acc.has_totp) state.revealed.add(acc.id + ':totp_secret');
        }
      }
      state.revealed.delete(key);
      dropCachedSecret(id, field);
      render();
    } else {
      const ctx = revealContextSnapshot();
      try {
        const value = await ensureSecret(id, field);
        if (!revealContextAlive(ctx) || value === null) return;
        if (!state.accounts.some((a) => a.id === id && !a.broken)) return;
        state.revealed.add(key);
        render();
      } catch (err) {
        if (!revealContextAlive(ctx)) return;
        toast(err.message || '读取失败', 'error');
      }
    }
  } else if (action === 'copy' && field) {
    const labels = { account: '账号', email: '邮箱', password: '密码', totp_secret: '2FA 种子' };
    const sensitive = field === 'password' || field === 'totp_secret';
    const ctx = revealContextSnapshot();
    try {
      const value = sensitive ? await ensureSecret(id, field) : (item[field] || '');
      if (!revealContextAlive(ctx)) return;
      if (value === null) return;
      if (!state.accounts.some((a) => a.id === id && !a.broken)) return;
      if (!value) { toast('这一项是空的', 'error'); return; }
      await copyText(value, labels[field], sensitive, target);
      if (sensitive && !isRevealed(id, field) && revealContextAlive(ctx)) dropCachedSecret(id, field);
    } catch (err) {
      if (!revealContextAlive(ctx)) return;
      toast(err.message || '复制失败', 'error');
    }
  } else if (action === 'copy-totp') {
    const box = target.closest('[data-totp-id]');
    const codeEl = box ? box.querySelector('.otp-code') : null;
    const raw = codeEl ? codeEl.dataset.rawCode : '';
    if (!raw) { toast('验证码还在同步，稍等一下', 'error'); return; }
    await copyText(raw, '验证码', true, target);
  }
}

/* ---------- 本地增量更新：增删改后用接口返回的元数据就地改，不再整表重拉 ---------- */
function upsertAccountLocally(account) {
  if (!account || !account.id) return;
  const idx = state.accounts.findIndex((a) => a.id === account.id);
  if (idx >= 0) state.accounts[idx] = account;
  else state.accounts.unshift(account);
  for (const t of account.tags || []) {
    if (!state.tags.some((x) => x.toLowerCase() === t.toLowerCase())) state.tags.push(t);
  }
  delete state.totpMap[account.id];
  resetTotpRequests();
  if (account.has_totp) requestTotp([account.id]);
  saveSnapshot();
}

/* ---------- 账号弹窗 ---------- */
function renderTagPicker(containerId, selected) {
  const wrap = $(containerId);
  wrap.replaceChildren();
  if (state.tags.length === 0) {
    wrap.appendChild(el('span', 'hint mt-0', '还没有标签，在下面直接输入就行'));
    return;
  }
  for (const tag of state.tags) {
    const chip = el('button', 'tag-chip' + (selected.has(tag) ? ' selected' : ''), tag);
    chip.type = 'button';
    chip.setAttribute('aria-pressed', String(selected.has(tag)));
    chip.addEventListener('click', () => {
      if (selected.has(tag)) selected.delete(tag);
      else selected.add(tag);
      renderTagPicker(containerId, selected);
    });
    wrap.appendChild(chip);
  }
}

function setPasswordVisibility(input, btn, visible) {
  input.type = visible ? 'text' : 'password';
  btn.replaceChildren(icon(visible ? 'eyeOff' : 'eye', 16));
  btn.dataset.icon = visible ? 'eyeOff' : 'eye';
}

function openAccountModal(item = null) {
  state.seedPreviewSeq += 1;
  $('modalError').classList.add('hidden');
  $('editAccountId').value = item ? item.id : '';
  $('editAccountVersion').value = item ? String(item.version || 1) : '';
  $('modalTitle').textContent = item ? '编辑账号' : '新增账号';
  $('fieldAccount').value = item ? item.account : '';
  $('fieldEmail').value = item ? item.email : '';
  $('fieldPassword').value = '';
  $('fieldPassword').required = !item;
  setPasswordVisibility($('fieldPassword'), $('toggleModalPwd'), false);
  $('pwdOptionalHint').textContent = item ? '可留空' : '必填';
  $('fieldTotpSecret').value = '';
  $('fieldTotpSecret').disabled = false;
  $('fieldCustomTags').value = '';
  $('seedPreview').classList.add('hidden');
  $('editPwdHint').classList.toggle('hidden', !item);
  $('editSeedHint').classList.toggle('hidden', !item);
  $('editSeedHint').textContent = item && item.has_totp ? '留空表示保持原有种子不变。' : '留空表示这条账号不设 2FA。';
  state.clearTotp = false;
  const hasSeed = Boolean(item && item.has_totp);
  $('seedManageRow').classList.toggle('hidden', !hasSeed);
  $('clearTotpBtn').textContent = '清除 2FA';
  $('seedStateText').textContent = hasSeed ? '这条账号已设置 2FA 种子' : '';
  $('seedStateText').classList.remove('warn-text');

  const algo = item ? (item.totp_algorithm || 'SHA1') : 'SHA1';
  const digits = item ? (item.totp_digits || 6) : 6;
  const period = item ? (item.totp_period || 30) : 30;
  $('fieldTotpAlgorithm').value = algo;
  $('fieldTotpDigits').value = String(digits);
  $('fieldTotpPeriod').value = String(period);
  $('totpAdvanced').open = algo !== 'SHA1' || digits !== 6 || period !== 30;

  state.modalTags = new Set();
  if (item && Array.isArray(item.tags)) {
    for (const t of item.tags) state.modalTags.add(t);
  } else if (!item && state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__' && state.scope !== '__OVERVIEW__') {
    state.modalTags.add(state.scope);
  }
  renderTagPicker('modalTagPicker', state.modalTags);

  openModal('accountModal', $('fieldAccount'));
}

function closeAccountModal() {
  state.seedPreviewSeq += 1;
  $('accountModal').classList.add('hidden');
  $('fieldPassword').value = '';
  $('fieldTotpSecret').value = '';
  $('seedPreviewCode').textContent = '';
  $('fieldTotpSecret').disabled = false;
  state.clearTotp = false;
  restoreFocus();
}

function setClearTotpState(on) {
  state.clearTotp = Boolean(on);
  const btn = $('clearTotpBtn');
  const hint = $('seedStateText');
  const field = $('fieldTotpSecret');
  if (state.clearTotp) {
    btn.textContent = '撤销清除';
    hint.textContent = '保存后会删除这条账号的 2FA 种子';
    hint.classList.add('warn-text');
    field.value = '';
    field.disabled = true;
    $('seedPreview').classList.add('hidden');
  } else {
    btn.textContent = '清除 2FA';
    hint.textContent = '这条账号已设置 2FA 种子';
    hint.classList.remove('warn-text');
    field.disabled = false;
  }
}

async function updateSeedPreview() {
  // L-2：每次输入/参数变化都换代；await 返回后必须仍是同一请求、同一会话且弹窗仍打开，旧预览码不得覆盖新输入。
  const seq = ++state.seedPreviewSeq;
  const epoch = state.sessionEpoch;
  const zkEpoch = state.zk.epoch;
  const raw = $('fieldTotpSecret').value.trim();
  const box = $('seedPreview');
  if (!raw) { box.classList.add('hidden'); return; }
  const parsed = parseTotpInputClient(raw);
  box.classList.remove('hidden');
  if (parsed.error) {
    $('seedPreviewLabel').textContent = parsed.error;
    $('seedPreviewCode').textContent = '';
    return;
  }
  if (parsed.fromUri) {
    $('fieldTotpAlgorithm').value = parsed.algorithm;
    $('fieldTotpDigits').value = String(parsed.digits);
    $('fieldTotpPeriod').value = String(parsed.period);
  }
  const code = await computeClientTotp(parsed).catch(() => null);
  if (seq !== state.seedPreviewSeq || epoch !== state.sessionEpoch || zkEpoch !== state.zk.epoch
    || state.authenticated !== true || $('accountModal').classList.contains('hidden')) return;
  $('seedPreviewLabel').textContent = '当前验证码（' + parsed.algorithm + ' · ' + parsed.digits + ' 位 · ' + parsed.period + ' 秒）';
  $('seedPreviewCode').textContent = code ? formatCode(code) : '';
}

function openDeleteModal(item) {
  state.deletingId = item.id;
  const label = item.account || item.email || item.id;
  $('deleteConfirmText').textContent = '「' + label + '」会被永久删除，删掉就找不回来了。';
  openModal('deleteModal', $('cancelDeleteBtn'));
}

function closeDeleteModal() {
  state.deletingId = null;
  $('deleteModal').classList.add('hidden');
  restoreFocus();
}

/* ---------- 密码确认弹窗 ---------- */
function askPassword(text, onSubmit) {
  $('pwdModalText').textContent = text;
  $('pwdModalInput').value = '';
  $('pwdModalError').classList.add('hidden');
  state.pwdModalSubmit = onSubmit;
  openModal('pwdModal', $('pwdModalInput'));
}

function closePwdModal() {
  state.pwdModalSubmit = null;
  $('pwdModalInput').value = '';
  $('pwdModal').classList.add('hidden');
  restoreFocus();
}

/* ---------- 标签管理 ---------- */
function openTagManageModal() {
  $('tagManageError').classList.add('hidden');
  $('newTagNameInput').value = '';
  renderTagManage();
  openModal('tagManageModal', $('newTagNameInput'));
}

function tagError(message) {
  const box = $('tagManageError');
  box.textContent = message;
  box.classList.remove('hidden');
}

function renderTagManage() {
  const preset = $('presetTagChips');
  preset.replaceChildren();
  for (const name of PRESET_PLATFORMS) {
    if (state.tags.some((t) => t.toLowerCase() === name.toLowerCase())) continue;
    const chip = el('button', 'tag-chip', '+ ' + name);
    chip.type = 'button';
    chip.addEventListener('click', () => createTag(name));
    preset.appendChild(chip);
  }

  const list = $('tagManageList');
  list.replaceChildren();
  if (state.tags.length === 0) {
    list.appendChild(el('p', 'hint mt-0', '还没有标签。上面输入名字，或者点常用平台加一个。'));
    return;
  }
  for (const tag of state.tags) list.appendChild(buildTagManageRow(tag));
}

/* ---------- v3 标签操作：全部在客户端解密后按条串行回写密文（不再调用 /api/tags） ---------- */
function zkCheckTagName(name) {
  if (!name || name.length > AVZK.LIMITS.tag) throw new Error('标签名称不能为空且不能超过 ' + AVZK.LIMITS.tag + ' 个字符');
  if (AVZK.isReservedCustomTagName(name)) throw new Error('不能使用系统保留分组名');
}

// M-5：从 409/tags_version_conflict 的响应（或回源 GET）取最新目录密文与版本；标签版本是独立 CAS，绝不静默覆盖。
async function zkLatestTagsFromConflict(err, ctx) {
  let version = err && err.data && Number.isInteger(err.data.currentVersion) ? err.data.currentVersion : null;
  let cipher = err && err.data && typeof err.data.tagsCiphertext === 'string' ? err.data.tagsCiphertext : null;
  if (version === null || cipher === null) {
    const snap = await apiFetch('/api/zk/records');
    zkRequireContext(ctx);
    version = Number.isInteger(snap && snap.tagsVersion) ? snap.tagsVersion : 0;
    cipher = snap && typeof snap.tagsCiphertext === 'string' ? snap.tagsCiphertext : null;
  }
  let latest = [];
  if (cipher) {
    try {
      latest = AVZK.normalizeTags(await AVZK.decryptTags(ctx.vaultKey, cipher));
    } catch {
      const e = new Error('标签目录发生版本冲突，且服务器上的最新标签密文无法解密');
      e.code = 'TAGS_VERSION_CONFLICT';
      e.currentVersion = version;
      throw e;
    }
    zkRequireContext(ctx);
  }
  return { version, latest };
}

/* M-5 残留（容量）：normalizeTags 会按本端输入顺序静默截断到 20 个。409 合并若把服务器目录放前面，
 * 本端请求的新标签排在第 21 个就会被悄悄丢弃。下面保留原始请求标签并显式记录被容量取舍掉的标签。 */
function zkNormalizedTagNamesAll(rawTags) {
  if (!Array.isArray(rawTags)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawTags) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim().slice(0, AVZK.LIMITS.tag);
    if (!trimmed || AVZK.isReservedCustomTagName(trimmed)) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

function zkTagsCapacityError(message, details = {}) {
  const e = new Error(message);
  e.code = 'TAGS_CAPACITY_CONFLICT';
  Object.assign(e, details);
  return e;
}

function zkMissingRequestedTags(tags, requested) {
  const kept = new Set((tags || []).map((t) => String(t).toLowerCase()));
  return (requested || []).filter((t) => !kept.has(String(t).toLowerCase()));
}

/** 并集超容量时：preferred（本端请求）整体在前优先保留，再按输入顺序接纳 incoming（服务器最新目录）。 */
function zkMergeTagsForCapacity(preferred, incoming) {
  const unique = [];
  const seen = new Set();
  for (const t of [...(preferred || []), ...(incoming || [])]) {
    if (typeof t !== 'string') continue;
    const key = t.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(t);
  }
  const tags = AVZK.normalizeTags(unique);
  const kept = new Set(tags.map((t) => t.toLowerCase()));
  return { tags, dropped: unique.filter((t) => !kept.has(t.toLowerCase())) };
}

/**
 * 写 zk_tags（必须带当前 tagsVersion）。options.mergeOnConflict=true 用于纯新增/并入标签的操作：
 * 409 时解密响应里的最新目录，在 20 个上限内优先保留本端请求的标签，再尽量接纳服务器目录；被容量取舍掉的
 * 标签通过 droppedTags/capacityWarning 如实返回，调用方必须提示用户，不能当作无冲突的完整合并。
 * 若归一化后的结果缺少任一请求标签，直接抛 TAGS_CAPACITY_CONFLICT，绝不把截断后的内容当成功写入/上报。
 * 其他操作（重命名/删除）遇 409 抛 TAGS_VERSION_CONFLICT，由调用方回源刷新并明确报冲突，不静默覆盖。
 * 锁后（ctx 失效）一律抛 STALE_CONTEXT，不把结果写回本地。
 */
async function zkPersistTags(nextTags, ctx, options = {}) {
  if (!ctx) ctx = zkRequestContext();
  zkRequireContext(ctx);
  const mergeOnConflict = options.mergeOnConflict === true;
  const allowPartialCapacity = options.allowPartialCapacity === true;
  // options.requestedTags：调用方传入归一化前的完整请求清单（例如备份恢复的完整并集），避免被预截断后丢失告警证据。
  const fullRequested = zkNormalizedTagNamesAll(options.requestedTags !== undefined ? options.requestedTags : nextTags);
  const tagLimit = AVZK.LIMITS.tagsPerAccount;
  const overflowDropped = [];
  let requestedAll = fullRequested;
  if (fullRequested.length > tagLimit) {
    if (!allowPartialCapacity) {
      throw zkTagsCapacityError('标签目录上限为 ' + tagLimit + ' 个：本次请求包含 ' + fullRequested.length + ' 个不同标签，未写入服务器，请先清理不再使用的标签后重试', { requestedCount: fullRequested.length, limit: tagLimit });
    }
    // 仅备份恢复等「恢复语义」允许做有损但有明确告警的容量取舍：保留优先级最高的前 20 个，其余进入 droppedTags。
    requestedAll = fullRequested.slice(0, tagLimit);
    for (const t of fullRequested.slice(tagLimit)) overflowDropped.push(t);
  }
  const requested = requestedAll.slice();
  let desired = AVZK.normalizeTags(nextTags);
  let version = Number.isInteger(state.zk.tagsVersion) ? state.zk.tagsVersion : 0;
  const capacityDropped = [];
  const noteCapacityDropped = (names) => {
    for (const name of names || []) {
      if (!capacityDropped.some((t) => t.toLowerCase() === name.toLowerCase())) capacityDropped.push(name);
    }
  };
  noteCapacityDropped(overflowDropped);
  const maxAttempts = 4;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    zkRequireContext(ctx);
    const missingBeforeSend = zkMissingRequestedTags(desired, requested);
    if (missingBeforeSend.length > 0) {
      throw zkTagsCapacityError('标签目录合并后无法保留本端请求的标签「' + missingBeforeSend.join('、') + '」（上限 ' + tagLimit + ' 个）；未写入且未报告成功，请先清理标签后重试', { missingTags: missingBeforeSend, tagsVersion: version, limit: tagLimit });
    }
    const ciphertext = await AVZK.encryptTags(ctx.vaultKey, desired);
    zkRequireContext(ctx);
    let res;
    try {
      res = await apiFetch('/api/zk/tags', { method: 'PUT', body: JSON.stringify({ ciphertext, version }) });
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      const isTagsConflict = Boolean(err && err.status === 409 && err.data && err.data.code === 'tags_version_conflict');
      if (!isTagsConflict) throw err;
      const latestInfo = await zkLatestTagsFromConflict(err, ctx);
      version = latestInfo.version;
      if (!mergeOnConflict) {
        const ce = new Error('标签目录已被其他设备修改（版本冲突），已停止覆盖');
        ce.code = 'TAGS_VERSION_CONFLICT';
        ce.currentVersion = version;
        ce.latestTags = latestInfo.latest;
        throw ce;
      }
      // 纯新增/并入语义：容量内优先保留本端请求，再接纳服务器最新目录；丢弃了谁必须让调用方如实提示。
      const merged = zkMergeTagsForCapacity(desired, latestInfo.latest);
      noteCapacityDropped(merged.dropped);
      desired = merged.tags;
      continue;
    }
    if (!zkContextAlive(ctx)) throw zkStaleError();
    const finalKeys = new Set(desired.map((t) => t.toLowerCase()));
    const missingAfter = zkMissingRequestedTags(desired, requested);
    if (missingAfter.length > 0) {
      // 正常不会到达（发送前已校验）；即便服务器返回 2xx，也绝不把丢失请求标签的结果上报成功。
      throw zkTagsCapacityError('标签目录保存结果未能保留本端请求的标签「' + missingAfter.join('、') + '」；未计为成功，请回源核对目录', { missingTags: missingAfter, tagsVersion: version, limit: tagLimit });
    }
    const droppedTags = capacityDropped.filter((t) => !finalKeys.has(t.toLowerCase()));
    const overflowDroppedFinal = overflowDropped.filter((t) => !finalKeys.has(t.toLowerCase()));
    const capacityWarning = droppedTags.length > 0
      ? (allowPartialCapacity
        ? '标签目录已达上限（' + tagLimit + ' 个）：本次请求共涉及 ' + fullRequested.length + ' 个不同标签，按优先级仅保留了 ' + requestedAll.length + ' 个，未能纳入目录的标签「' + droppedTags.join('、') + '」'
        : '标签目录已达上限（' + tagLimit + ' 个）：冲突合并时已优先保留本端请求的标签，但未能纳入其他端/服务器原有标签「' + droppedTags.join('、') + '」')
      : '';
    const newVersion = Number.isInteger(res && res.tagsVersion) ? res.tagsVersion : version + 1;
    // 并发标签写入的 2xx 可能乱序到达：版本只前进不回退（否则下一次写入会拿旧版本触发无谓 409）。
    state.zk.tagsVersion = Math.max(Number.isInteger(state.zk.tagsVersion) ? state.zk.tagsVersion : 0, newVersion);
    state.zk.tagsBroken = false; // 已成功写入可解密的标签目录密文
    return { ok: true, tags: desired, tagsVersion: state.zk.tagsVersion, tagsCiphertext: res && typeof res.tagsCiphertext === 'string' ? res.tagsCiphertext : ciphertext, droppedTags, overflowDropped: overflowDroppedFinal, requestedCount: fullRequested.length, capacityWarning };
  }
  const e = new Error('标签目录被其他设备反复修改，保存未成功，请刷新后重试');
  e.code = 'TAGS_VERSION_CONFLICT';
  throw e;
}

async function zkCreateTag(clean) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  zkCheckTagName(clean);
  if (state.tags.some((t) => t.toLowerCase() === clean.toLowerCase())) throw new Error('该标签已存在');
  const candidate = AVZK.normalizeTags([...state.tags, clean]);
  if (!candidate.some((t) => t.toLowerCase() === clean.toLowerCase())) {
    throw zkTagsCapacityError('标签数量已达上限（' + AVZK.LIMITS.tagsPerAccount + ' 个），无法新增「' + clean + '」；未写入目录，请先清理不再使用的标签', { limit: AVZK.LIMITS.tagsPerAccount });
  }
  const saved = await zkPersistTags(candidate, ctx, { mergeOnConflict: true });
  if (!zkContextAlive(ctx)) throw zkStaleError();
  // 并发新增时旧成功回包可能较晚到达：与当前本地目录取并集，不丢掉另一请求已写入的标签。
  state.tags = zkUnionTags(state.tags, saved.tags);
  return saved;
}

/** 重命名标签：逐个更新带旧标签的账号（PUT + 乐观锁），全部成功后才更新标签列表密文。 */
async function zkRenameTag(oldName, newName) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  zkCheckTagName(newName);
  const oldLower = oldName.toLowerCase();
  const newLower = newName.toLowerCase();
  let updated = 0;
  let conflicts = 0;
  let failed = 0;
  let lastError = null;
  const affectedIds = state.accounts
    .filter((a) => !a.broken && Array.isArray(a.tags) && a.tags.some((t) => t.toLowerCase() === oldLower))
    .map((a) => a.id);
  for (const id of affectedIds) {
    if (!zkContextAlive(ctx)) throw zkStaleError();
    const current = state.accounts.find((a) => a.id === id && !a.broken);
    if (!current) continue;
    const curTags = Array.isArray(current.tags) ? current.tags : [];
    if (!curTags.some((t) => t.toLowerCase() === oldLower)) continue;
    const nextTags = AVZK.normalizeTags(curTags.map((t) => (t.toLowerCase() === oldLower ? newName : t)));
    const nextData = { ...current, tags: nextTags, updated_at: zkNowMs() };
    try {
      const saved = await zkUpdateAccountRecord(current.id, current.version || 1, nextData, ctx);
      if (!zkReplaceLocalAccount(current.id, nextData, saved.version, ctx)) throw zkStaleError();
      updated++;
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      if (err && (err.status === 409 || err.status === 404)) conflicts++;
      else { failed++; lastError = err; }
    }
  }
  if (conflicts > 0 || failed > 0) {
    await loadZkAccounts();
    if (!zkContextAlive(ctx)) throw zkStaleError();
  }
  const replaced = [];
  const seen = new Set();
  const push = (x) => { const k = x.toLowerCase(); if (!seen.has(k)) { seen.add(k); replaced.push(x); } };
  for (const t of state.tags) { if (t.toLowerCase() === oldLower) push(newName); else push(t); }
  push(newName);
  let desired = AVZK.normalizeTags(replaced);
  if (conflicts > 0 || failed > 0) {
    const stillOld = state.accounts.some((a) => !a.broken && (a.tags || []).some((t) => t.toLowerCase() === oldLower));
    const hasNew = state.accounts.some((a) => !a.broken && (a.tags || []).some((t) => t.toLowerCase() === newLower));
    if (stillOld && !desired.some((t) => t.toLowerCase() === oldLower)) desired = AVZK.normalizeTags([...desired, oldName]);
    if (hasNew && !desired.some((t) => t.toLowerCase() === newLower)) desired = AVZK.normalizeTags([...desired, newName]);
  }
  let persistError = null;
  let tagsConflict = false;
  try {
    const saved = await zkPersistTags(desired, ctx, { mergeOnConflict: false });
    if (!zkContextAlive(ctx)) throw zkStaleError();
    state.tags = saved.tags;
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    if (err && err.code === 'TAGS_VERSION_CONFLICT') {
      tagsConflict = true;
      // M-5：标签目录被其他设备改过——回源取最新账号/标签后刷新；不覆盖对方目录。
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    } else {
      persistError = (err && err.message) || '标签列表保存失败';
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    }
  }
  return { updated, conflicts, failed, lastError, persistError, tagsConflict, tagsVersion: state.zk.tagsVersion };
}

/** 删除标签：逐个从账号 tags 移除（PUT + 乐观锁），全部成功后才更新标签列表密文。 */
async function zkDeleteTag(name) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  const lower = name.toLowerCase();
  let updated = 0;
  let conflicts = 0;
  let failed = 0;
  let lastError = null;
  const affectedIds = state.accounts
    .filter((a) => !a.broken && Array.isArray(a.tags) && a.tags.some((t) => t.toLowerCase() === lower))
    .map((a) => a.id);
  for (const id of affectedIds) {
    if (!zkContextAlive(ctx)) throw zkStaleError();
    const current = state.accounts.find((a) => a.id === id && !a.broken);
    if (!current) continue;
    const curTags = Array.isArray(current.tags) ? current.tags : [];
    if (!curTags.some((t) => t.toLowerCase() === lower)) continue;
    const nextTags = AVZK.normalizeTags(curTags.filter((t) => t.toLowerCase() !== lower));
    const nextData = { ...current, tags: nextTags, updated_at: zkNowMs() };
    try {
      const saved = await zkUpdateAccountRecord(current.id, current.version || 1, nextData, ctx);
      if (!zkReplaceLocalAccount(current.id, nextData, saved.version, ctx)) throw zkStaleError();
      updated++;
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      if (err && (err.status === 409 || err.status === 404)) conflicts++;
      else { failed++; lastError = err; }
    }
  }
  if (conflicts > 0 || failed > 0) {
    await loadZkAccounts();
    if (!zkContextAlive(ctx)) throw zkStaleError();
  }
  let desired = state.tags.filter((t) => t.toLowerCase() !== lower);
  if (conflicts > 0 || failed > 0) {
    // 冲突账号仍带旧标签：标签列表保留旧名，避免这些账号在侧栏里失去归属；重试即可收敛。
    if (state.accounts.some((a) => !a.broken && (a.tags || []).some((t) => t.toLowerCase() === lower))) {
      desired = AVZK.normalizeTags([...desired, name]);
    }
  }
  let persistError = null;
  let tagsConflict = false;
  try {
    const saved = await zkPersistTags(desired, ctx, { mergeOnConflict: false });
    if (!zkContextAlive(ctx)) throw zkStaleError();
    state.tags = saved.tags;
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    if (err && err.code === 'TAGS_VERSION_CONFLICT') {
      tagsConflict = true;
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    } else {
      persistError = (err && err.message) || '标签列表保存失败';
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) throw zkStaleError();
    }
  }
  return { updated, conflicts, failed, lastError, persistError, tagsConflict, tagsVersion: state.zk.tagsVersion };
}

function buildTagManageRow(tag) {
  const row = el('div', 'tag-row');
  const count = state.accounts.filter((a) => inScope(a, tag)).length;
  row.append(
    el('span', 'tag-row-name tx', tag),
    el('span', 'tag-row-count', count + ' 个账号'),
  );

  const rename = el('button', 'btn sm', '重命名');
  rename.type = 'button';
  const del = el('button', 'btn sm', '删除');
  del.type = 'button';
  row.append(rename, del);

  rename.addEventListener('click', () => {
    const input = el('input', 'input');
    input.type = 'text';
    input.maxLength = 32;
    input.value = tag;
    input.id = 'tagRenameInput';
    input.setAttribute('aria-label', '新的标签名');
    const save = el('button', 'btn sm primary', '保存');
    save.type = 'button';
    const cancel = el('button', 'btn sm', '取消');
    cancel.type = 'button';
    row.replaceChildren(input, save, cancel);
    input.focus();
    input.select();
    const restore = () => renderTagManage();
    cancel.addEventListener('click', restore);
    const submit = async () => {
      const next = input.value.trim();
      if (!next || next === tag) { restore(); return; }
      if (zkIsActive()) {
        const ctx = zkRequestContext();
        try {
          const r = await zkRenameTag(tag, next);
          if (!zkContextAlive(ctx)) return;
          const hasIssue = r.conflicts > 0 || r.failed > 0 || r.persistError || r.tagsConflict;
          if (r.updated > 0 && state.scope === tag && !hasIssue) state.scope = next;
          if (hasIssue) {
            render();
            renderTagManage();
            let msg = '标签重命名未全部完成：已更新 ' + r.updated + ' 条';
            if (r.conflicts > 0) msg += '，' + r.conflicts + ' 条因版本冲突未写入';
            if (r.failed > 0) msg += '，' + r.failed + ' 条写入失败' + (r.lastError && r.lastError.message ? '（' + r.lastError.message + '）' : '');
            if (r.tagsConflict) msg += '；标签目录版本冲突（409），其他设备刚修改了标签目录，未覆盖对方修改';
            if (r.persistError) msg += '；标签列表保存失败：' + r.persistError;
            msg += '。列表已按服务器最新数据刷新，请核对后重试。';
            tagError(msg);
            return;
          }
          toast('已改名为「' + next + '」');
          render();
          renderTagManage();
          return;
        } catch (err) {
          if (!zkContextAlive(ctx)) return;
          if (err && err.code === 'TAGS_VERSION_CONFLICT') {
            await loadZkAccounts();
            if (!zkContextAlive(ctx)) return;
            render();
            renderTagManage();
            tagError('标签目录版本冲突（409）：标签已被其他设备修改，列表已刷新，请核对后重试。');
            return;
          }
          renderTagManage();
          tagError(err.message || '重命名失败');
          return;
        }
      }
      try {
        await apiFetch('/api/tags', { method: 'PUT', body: JSON.stringify({ oldName: tag, newName: next }) });
        if (state.scope === tag) state.scope = next;
        toast('已改名为「' + next + '」');
        await loadAccounts();
        renderTagManage();
      } catch (err) {
        restore();
        tagError(err.message || '重命名失败');
      }
    };
    save.addEventListener('click', submit);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); submit(); }
      if (e.key === 'Escape') { e.preventDefault(); restore(); }
    });
  });

  del.addEventListener('click', () => {
    const text = el('span', 'tag-row-name', '删除「' + tag + '」？账号会留着，只是不再属于这个标签。');
    const yes = el('button', 'btn sm danger', '删除');
    yes.type = 'button';
    const no = el('button', 'btn sm', '取消');
    no.type = 'button';
    row.replaceChildren(text, yes, no);
    yes.addEventListener('click', async () => {
      if (zkIsActive()) {
        const ctx = zkRequestContext();
        try {
          const r = await zkDeleteTag(tag);
          if (!zkContextAlive(ctx)) return;
          const hasIssue = r.conflicts > 0 || r.failed > 0 || r.persistError || r.tagsConflict;
          if (state.scope === tag && !hasIssue) state.scope = '__OVERVIEW__';
          if (hasIssue) {
            render();
            renderTagManage();
            let msg = '标签删除未全部完成：已从 ' + r.updated + ' 条账号移除';
            if (r.conflicts > 0) msg += '，' + r.conflicts + ' 条因版本冲突未写入';
            if (r.failed > 0) msg += '，' + r.failed + ' 条写入失败' + (r.lastError && r.lastError.message ? '（' + r.lastError.message + '）' : '');
            if (r.tagsConflict) msg += '；标签目录版本冲突（409），其他设备刚修改了标签目录，未覆盖对方修改';
            if (r.persistError) msg += '；标签列表保存失败：' + r.persistError;
            msg += '。列表已按服务器最新数据刷新，请核对后重试。';
            tagError(msg);
            return;
          }
          toast('标签已删除');
          render();
          renderTagManage();
          return;
        } catch (err) {
          if (!zkContextAlive(ctx)) return;
          if (err && err.code === 'TAGS_VERSION_CONFLICT') {
            await loadZkAccounts();
            if (!zkContextAlive(ctx)) return;
            render();
            renderTagManage();
            tagError('标签目录版本冲突（409）：标签已被其他设备修改，列表已刷新，请核对后重试。');
            return;
          }
          renderTagManage();
          tagError(err.message || '删除失败');
          return;
        }
      }
      try {
        await apiFetch('/api/tags', { method: 'DELETE', body: JSON.stringify({ name: tag }) });
        if (state.scope === tag) state.scope = '__OVERVIEW__';
        toast('标签已删除');
        await loadAccounts();
        renderTagManage();
      } catch (err) {
        renderTagManage();
        tagError(err.message || '删除失败');
      }
    });
    no.addEventListener('click', () => renderTagManage());
  });

  return row;
}

async function createTag(name) {
  $('tagManageError').classList.add('hidden');
  const clean = String(name || '').trim();
  if (!clean) return;
  if (zkIsActive()) {
    const ctx = zkRequestContext();
    try {
      const saved = await zkCreateTag(clean);
      if (!zkContextAlive(ctx)) return;
      $('newTagNameInput').value = '';
      render();
      renderTagManage();
      if (saved && saved.capacityWarning) {
        const notice = '已添加标签「' + clean + '」，但' + saved.capacityWarning + '。请核对目录，必要时清理标签后重试。';
        tagError(notice);
        toast(notice, 'error');
      } else {
        toast('已添加标签「' + clean + '」');
      }
    } catch (err) {
      if (!zkContextAlive(ctx)) return;
      if (err && err.code === 'TAGS_VERSION_CONFLICT') {
        await loadZkAccounts();
        if (!zkContextAlive(ctx)) return;
        render();
        renderTagManage();
        tagError('标签目录被其他设备反复修改，已刷新，请核对后重试。');
        return;
      }
      if (err && err.code === 'TAGS_CAPACITY_CONFLICT') {
        const msg = err.message || '标签目录已达上限，添加未完成';
        tagError(msg);
        toast(msg, 'error');
        return;
      }
      tagError(err.message || '添加失败');
    }
    return;
  }
  try {
    await apiFetch('/api/tags', { method: 'POST', body: JSON.stringify({ name: clean }) });
    $('newTagNameInput').value = '';
    toast('已添加标签「' + clean + '」');
    await loadAccounts();
    renderTagManage();
  } catch (err) {
    tagError(err.message || '添加失败');
  }
}

/* ---------- 分组内导入 / 导出 ---------- */
/* 顶部胶囊把弹窗分成「导入」「导出」两个工作区，一次只显示一个 */
function setTextIoTab(tab, opts) {
  const exportOn = tab === 'export';
  // 离开导入工作区即取消尚未完成的 TXT 读取，迟到明文不得再写入隐藏的导入 textarea。
  if (exportOn) state.textImportReadSeq += 1;
  const importTab = $('textIoTabImport');
  const exportTab = $('textIoTabExport');
  importTab.setAttribute('aria-selected', String(!exportOn));
  exportTab.setAttribute('aria-selected', String(exportOn));
  importTab.tabIndex = exportOn ? -1 : 0;
  exportTab.tabIndex = exportOn ? 0 : -1;
  // 胶囊滑块只改 data-tab，由 CSS transition 做带一点回弹的滑动
  $('textIoTabs').dataset.tab = exportOn ? 'export' : 'import';
  const importPanel = $('textIoImportPanel');
  const exportPanel = $('textIoExportPanel');
  importPanel.setAttribute('aria-hidden', String(exportOn));
  exportPanel.setAttribute('aria-hidden', String(!exportOn));
  importPanel.inert = exportOn;
  exportPanel.inert = !exportOn;
  $('textIoError').classList.add('hidden');
  if (opts && opts.focus) (exportOn ? exportTab : importTab).focus();
}

function openTextIoModal() {
  const scope = state.scope;
  if (scope === '__ALL__') {
    toast('先在左边选一个标签或「未分组」，再导入导出', 'error');
    return;
  }
  $('batchImportText').value = '';
  $('batchImportFile').value = '';
  $('textExportPwd').value = '';
  state.textImportReadSeq += 1;
  $('textIoGroupBadge').textContent = '作用于「' + scopeTitle(scope) + '」';
  setTextIoTab('import');
  openModal('textIoModal', $('batchImportText'));
}

async function runImport() {
  const errBox = $('textIoError');
  errBox.classList.add('hidden');
  const scope = state.scope;
  if (scope === '__ALL__') {
    errBox.textContent = '先选一个标签或「未分组」再导入';
    errBox.classList.remove('hidden');
    return;
  }
  const text = $('batchImportText').value;
  if (!text.trim()) {
    errBox.textContent = '先粘贴内容，或者选一个 .txt 文件';
    errBox.classList.remove('hidden');
    return;
  }
  const btn = $('doBatchImportBtn');
  btn.disabled = true;
  btn.textContent = '导入中…';
  const v3ctx = zkIsActive() ? zkRequestContext() : null;
  try {
    if (zkIsActive()) {
      const res = await zkRunImport(text, scope);
      if (!zkContextAlive(v3ctx)) return;
      let summary = '新增 ' + res.imported + ' 条，覆盖 ' + (res.updated || 0) + ' 条';
      if (res.recoveredCreates > 0) summary += '，其中 ' + res.recoveredCreates + ' 条创建响应异常但已回源确认落库';
      if (res.recoveredDetaches > 0) summary += '，其中 ' + res.recoveredDetaches + ' 条剥离响应异常但已回源确认生效（新副本已保留）';
      if (res.pendingDetaches > 0) summary += '，' + res.pendingDetaches + ' 条仅部分完成/待回源确认';
      if (res.pendingCreates > 0) summary += '，' + res.pendingCreates + ' 条创建结果待确认（未计入成功）';
      if (res.aliasDeduped > 0) summary += '，同源重复行合并 ' + res.aliasDeduped + ' 行';
      if (res.failedCount > 0 || res.tagsError) {
        let msg = summary;
        if (res.failedCount > 0) msg += '，有 ' + res.failedCount + ((res.pendingDetaches > 0 || res.pendingCreates > 0) ? ' 条未完整成功/待确认：' : ' 条未导入：') + (res.errors || []).join('；');
        if (res.tagsError) msg += '；标签列表同步失败：' + res.tagsError;
        errBox.textContent = msg;
        errBox.classList.remove('hidden');
      } else {
        hideModal('textIoModal');
        toast('导入完成：' + summary);
      }
      return;
    }
    const res = await apiFetch('/api/accounts/batch-import', {
      method: 'POST',
      body: JSON.stringify({ text, tag: scope }),
    });
    const summary = '新增 ' + res.imported + ' 条，覆盖 ' + (res.updated || 0) + ' 条';
    if (res.failedCount > 0) {
      errBox.textContent = summary + '，有 ' + res.failedCount + ' 行没导入：' + (res.errors || []).join('；');
      errBox.classList.remove('hidden');
    } else {
      hideModal('textIoModal');
      toast('导入完成：' + summary);
    }
    await loadAccounts();
  } catch (err) {
    if (v3ctx && !zkContextAlive(v3ctx)) return;
    errBox.textContent = err.message || '导入失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '导入到当前分组';
  }
}

async function runExport(mode) {
  const errBox = $('textIoError');
  errBox.classList.add('hidden');
  const scope = state.scope;
  if (scope === '__ALL__') {
    errBox.textContent = '文本导出只能在标签或「未分组」里用；要导出全部数据请用「备份与恢复」';
    errBox.classList.remove('hidden');
    return;
  }
  if (zkIsActive()) {
    // v3：文本在浏览器本地解密生成，不上传、不再要求管理员密码。
    const btn = mode === 'copy' ? $('doTextCopyExportBtn') : $('doTextExportBtn');
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = '生成中…';
    try {
      const res = AVZK.buildTextExport(state.accounts, scope);
      if (res.error) {
        errBox.textContent = res.error;
        errBox.classList.remove('hidden');
        return;
      }
      // L-3：损坏记录不得被静默丢掉后仍显示完整成功。文本格式无法证明完整 → 显式中止。
      if (res.brokenCount > 0) {
        const msg = '有 ' + res.brokenCount + ' 条记录无法用当前 VaultKey 解密（损坏或密钥不匹配），无法确认文本导出完整，已中止导出，未生成下载/复制内容。请先处理损坏记录；加密备份同样会拒绝不完整数据。';
        errBox.textContent = msg;
        errBox.classList.remove('hidden');
        toast('存在损坏记录，已中止文本导出', 'error');
        return;
      }
      if (res.unsafeCount > 0) {
        errBox.textContent = res.warning + ' 本次仅包含其余 ' + res.count + ' 条，导出内容不完整。';
        errBox.classList.remove('hidden');
      }
      const out = res.text || '';
      if (!out) {
        toast(res.unsafeCount > 0 ? '没有可导出的账号（部分记录含无法写入文本格式的字符）' : '这个分组里没有可导出的账号', 'error');
        return;
      }
      if (mode === 'copy') {
        await copyText(out, res.count + ' 条账号文本', true);
      } else {
        const blob = new Blob([out], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = el('a');
        const safe = scope === '__UNTAGGED__' ? 'untagged' : scope.replace(/[^a-zA-Z0-9\u4e00-\u9fa5_-]/g, '_');
        a.href = url;
        a.download = 'accounts-' + safe + '-' + new Date().toISOString().slice(0, 10) + '.txt';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
        toast('已导出 ' + res.count + ' 条' + (res.unsafeCount > 0 ? '（另有 ' + res.unsafeCount + ' 条被跳过，导出不完整）' : ''));
      }
      $('textExportPwd').value = '';
    } catch (err) {
      errBox.textContent = err.message || '导出失败';
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
    return;
  }
  const password = $('textExportPwd').value;
  if (!password) {
    errBox.textContent = '先输入管理员密码';
    errBox.classList.remove('hidden');
    $('textExportPwd').focus();
    return;
  }
  const btn = mode === 'copy' ? $('doTextCopyExportBtn') : $('doTextExportBtn');
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = '处理中…';
  try {
    const res = await apiFetch('/api/accounts/text-export', {
      method: 'POST',
      body: JSON.stringify({ password, tag: scope }),
      skipAuthRedirect: true,
    });
    const out = res.text || '';
    if (!out) { toast('这个分组里没有可导出的账号', 'error'); return; }
    if (mode === 'copy') {
      await copyText(out, res.count + ' 条账号文本', true);
    } else {
      const blob = new Blob([out], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = el('a');
      const safe = scope === '__UNTAGGED__' ? 'untagged' : scope.replace(/[^a-zA-Z0-9\u4e00-\u9fa5_-]/g, '_');
      a.href = url;
      a.download = 'accounts-' + safe + '-' + new Date().toISOString().slice(0, 10) + '.txt';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
      toast('已导出 ' + res.count + ' 条');
    }
    $('textExportPwd').value = '';
  } catch (err) {
    errBox.textContent = err.message || '导出失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

/* ---------- 事件绑定 ---------- */
function setViewMode(mode) {
  if (state.prefs.viewMode === mode) return;
  state.prefs.viewMode = mode;
  savePrefs();
  render();
}

function topModalId() {
  for (const id of MODAL_IDS) {
    if (!$(id).classList.contains('hidden')) return id;
  }
  return null;
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const open = topModalId();
    if (open === 'accountModal') closeAccountModal();
    else if (open === 'deleteModal') closeDeleteModal();
    else if (open === 'pwdModal') closePwdModal();
    else if (open === 'pairPhoneModal') closePairPhoneModal();
    else if (open === 'zkMigrateModal') closeZkMigrateModal();
    else if (open) hideModal(open);
    else if (state.query) {
      state.query = '';
      state.page = 1;
      $('searchInput').value = '';
      $('searchBox').classList.remove('has-value');
      render();
    }
    return;
  }
  if (e.key === '/' && !topModalId() && state.authenticated) {
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    e.preventDefault();
    const input = $('searchInput');
    input.focus();
    input.select();
  }
});

$('toggleLoginPwd').appendChild(icon('eye', 16));
$('toggleLoginPwd').dataset.icon = 'eye';
$('toggleLoginPwd').addEventListener('click', () => {
  const input = $('adminPassword');
  setPasswordVisibility(input, $('toggleLoginPwd'), input.type === 'password');
});

$('toggleModalPwd').appendChild(icon('eye', 16));
$('toggleModalPwd').dataset.icon = 'eye';
$('toggleModalPwd').addEventListener('click', () => {
  const input = $('fieldPassword');
  setPasswordVisibility(input, $('toggleModalPwd'), input.type === 'password');
});

for (const id of ['closeModalBtn', 'closeTagManageBtn', 'closeTextIoBtn', 'closeDeleteBtn', 'closePwdBtn', 'closeSettingsBtn', 'closeBackupBtn']) {
  $(id).appendChild(icon('x', 16));
}

$('viewListBtn').addEventListener('click', () => setViewMode('list'));
$('viewCardsBtn').addEventListener('click', () => setViewMode('cards'));

$('sortSelect').addEventListener('change', (e) => {
  state.prefs.sort = e.target.value;
  savePrefs();
  state.page = 1;
  render();
});

$('themeToggleBtn').addEventListener('click', () => {
  const order = ['system', 'light', 'dark'];
  state.prefs.theme = order[(order.indexOf(state.prefs.theme) + 1) % order.length];
  savePrefs();
  applyTheme();
});

$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!$('loginQrPane').classList.contains('hidden')) return;
  const btn = $('loginSubmitBtn');
  const errBox = $('loginError');
  errBox.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = '验证中…';
  try {
    const res = await apiFetch('/api/login', {
      method: 'POST',
      body: JSON.stringify({ password: $('adminPassword').value }),
    });
    $('adminPassword').value = '';
    setLoginMethod('password');
    const ok = await completeLogin(res);
    if (ok && !zkIsActive()) toast('已解锁');
  } catch (err) {
    errBox.textContent = err.message || '登录失败';
    errBox.classList.remove('hidden');
    $('adminPassword').select();
  } finally {
    btn.disabled = false;
    btn.textContent = '解锁';
  }
});

$('lockNowBtn').addEventListener('click', () => lockVault('已锁定，页面上的明文已清除'));
$('logoutBtn').addEventListener('click', async () => {
  const btn = $('logoutBtn');
  if (btn.disabled) return;
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = '退出中…';
  try {
    await lockVault('已退出登录', { logoutMode: 'await' });
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

$('addAccountBtn').addEventListener('click', () => openAccountModal(null));
$('emptyAddBtn').addEventListener('click', () => openAccountModal(null));
$('emptyImportBtn').addEventListener('click', openTextIoModal);
$('emptyWidenBtn').addEventListener('click', () => {
  state.scope = '__ALL__';
  state.page = 1;
  render();
});
$('closeModalBtn').addEventListener('click', closeAccountModal);
$('cancelModalBtn').addEventListener('click', closeAccountModal);
$('closeDeleteBtn').addEventListener('click', closeDeleteModal);
$('cancelDeleteBtn').addEventListener('click', closeDeleteModal);

$('tagManageBtn').addEventListener('click', openTagManageModal);
$('closeTagManageBtn').addEventListener('click', () => hideModal('tagManageModal'));
$('doneTagManageBtn').addEventListener('click', () => hideModal('tagManageModal'));
$('createTagBtn').addEventListener('click', () => createTag($('newTagNameInput').value));
$('newTagNameInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); createTag($('newTagNameInput').value); }
});
$('fieldCustomTags').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); $('accountForm').requestSubmit(); }
});

/* 打开弹窗时记住焦点来源，关闭后还回去 */
let focusBeforeModal = null;

function openModal(id, focusEl) {
  focusBeforeModal = document.activeElement;
  $(id).classList.remove('hidden');
  if (focusEl) focusEl.focus();
}

function hideModal(id) {
  if (id === 'textIoModal') state.textImportReadSeq += 1;
  $(id).classList.add('hidden');
  restoreFocus();
}

function restoreFocus() {
  if (focusBeforeModal && focusBeforeModal.isConnected) focusBeforeModal.focus();
  focusBeforeModal = null;
}

/* 点击弹窗外的遮罩关闭；带输入的弹窗不关，避免误触丢内容 */
const BACKDROP_CLOSABLE = ['deleteModal', 'settingsModal', 'pairPhoneModal'];

for (const id of BACKDROP_CLOSABLE) {
  $(id).addEventListener('mousedown', (e) => {
    if (e.target !== e.currentTarget) return;
    if (id === 'deleteModal') closeDeleteModal();
    else if (id === 'pairPhoneModal') closePairPhoneModal();
    else hideModal(id);
  });
}

$('groupTextIoBtn').addEventListener('click', openTextIoModal);
$('closeTextIoBtn').addEventListener('click', () => hideModal('textIoModal'));
$('cancelTextIoBtn').addEventListener('click', () => hideModal('textIoModal'));

$('textIoTabImport').addEventListener('click', () => setTextIoTab('import'));
$('textIoTabExport').addEventListener('click', () => setTextIoTab('export'));
$('textIoTabs').addEventListener('keydown', (e) => {
  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    e.preventDefault();
    setTextIoTab($('textIoTabExport').getAttribute('aria-selected') === 'true' ? 'import' : 'export', { focus: true });
  } else if (e.key === 'Home') {
    e.preventDefault();
    setTextIoTab('import', { focus: true });
  } else if (e.key === 'End') {
    e.preventDefault();
    setTextIoTab('export', { focus: true });
  }
});

$('batchImportFile').addEventListener('change', async (e) => {
  const input = e.target;
  const file = input.files[0];
  if (!file) return;
  // M-8 残留：File.text() 可能被大文件/恶意页面/主线程卡顿拖到锁定或重新选择之后才兑现。
  // 捕获独立代际 + 会话/加密代际 + 选择与导入上下文；await 之后任何一项变化都不允许写 DOM/状态/提示。
  const seq = ++state.textImportReadSeq;
  const epoch = state.sessionEpoch;
  const zkEpoch = state.zk.epoch;
  const scope = state.scope;
  const readStillCurrent = () => seq === state.textImportReadSeq
    && epoch === state.sessionEpoch
    && zkEpoch === state.zk.epoch
    && state.authenticated === true
    && input === $('batchImportFile')
    && Boolean(input.files && input.files[0] === file)
    && state.scope === scope
    && !$('textIoModal').classList.contains('hidden')
    && $('textIoTabImport').getAttribute('aria-selected') === 'true';
  if (file.size > MAX_TEXT_IMPORT_FILE_BYTES) {
    input.value = '';
    const msg = 'TXT 文件超过 2 MB，未读取。请拆分文件后分批导入。';
    $('textIoError').textContent = msg;
    $('textIoError').classList.remove('hidden');
    toast(msg, 'error');
    return;
  }
  try {
    $('textIoError').classList.add('hidden');
    const text = await file.text();
    if (!readStillCurrent()) return;
    $('batchImportText').value = text;
    toast('已读入 ' + file.name);
  } catch {
    if (!readStillCurrent()) return;
    toast('读取 TXT 文件失败，请重试', 'error');
  }
});
$('doBatchImportBtn').addEventListener('click', runImport);
$('doTextCopyExportBtn').addEventListener('click', () => runExport('copy'));
$('textExportForm').addEventListener('submit', (e) => {
  e.preventDefault();
  runExport('download');
});

$('fieldTotpSecret').addEventListener('input', () => {
  if (state.clearTotp && $('fieldTotpSecret').value.trim()) setClearTotpState(false);
  updateSeedPreview();
});
$('clearTotpBtn').addEventListener('click', () => {
  if ($('seedManageRow').classList.contains('hidden')) return;
  setClearTotpState(!state.clearTotp);
});
$('fieldTotpAlgorithm').addEventListener('change', updateSeedPreview);
$('fieldTotpDigits').addEventListener('change', updateSeedPreview);
$('fieldTotpPeriod').addEventListener('input', updateSeedPreview);

$('searchInput').addEventListener('input', (e) => {
  state.query = e.target.value;
  state.page = 1;
  if (state.query && state.scope === '__OVERVIEW__') state.scope = '__ALL__';
  $('searchBox').classList.toggle('has-value', Boolean(state.query));
  renderList();
  updateTotpDom();
});

$('prevPageBtn').addEventListener('click', () => {
  if (state.page > 1) { state.page--; render(); scrollMainTop(); }
});
$('nextPageBtn').addEventListener('click', () => {
  if (state.page >= state.totalPages) return;
  state.page++;
  render();
  scrollMainTop();
});

$('pageSizeSelect').addEventListener('change', (e) => setPageSize(e.target.value));

$('pageJumpInput').addEventListener('change', (e) => jumpToPage(e.target.value));
$('pageJumpInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    jumpToPage(e.target.value);
    e.target.blur();
  }
});

$('refreshBtn').addEventListener('click', () => { loadAccounts(); toast('已刷新'); });

$('toggleAllSecretsBtn').addEventListener('click', async () => {
  const btn = $('toggleAllSecretsBtn');
  if (state.allRevealed) {
    state.allRevealed = false;
    state.revealed.clear();
    state.secretCache.clear();
    btn.textContent = '全部显示明文';
    render();
    return;
  }
  if (zkIsActive()) {
    // v3：账号密码与种子已在本页内存，全部显示只是把内存明文放进已解锁的展示缓存，不请求服务器。
    const v3ctx = revealContextSnapshot();
    if (!revealContextAlive(v3ctx)) return;
    state.secretCache.clear();
    for (const acc of state.accounts) {
      if (acc.broken) continue;
      state.secretCache.set(acc.id, { password: acc.password || '', totp_secret: acc.totp_secret || '' });
    }
    state.allRevealed = true;
    btn.textContent = '全部隐藏明文';
    render();
    return;
  }
  btn.disabled = true;
  btn.textContent = '读取中…';
  const ctx = revealContextSnapshot();
  try {
    const res = await apiFetch('/api/accounts/reveal-all', { method: 'POST', body: JSON.stringify({}) });
    // H-1/W2：迟到回包必须复核独立 sessionEpoch + authenticated + zk.unlocked；锁后不得回填 secretCache/allRevealed。
    if (!revealContextAlive(ctx)) return;
    for (const [id, val] of Object.entries(res.secrets || {})) {
      if (state.accounts.some((a) => a.id === id && !a.broken)) state.secretCache.set(id, val);
    }
    state.allRevealed = true;
    btn.textContent = '全部隐藏明文';
    render();
  } catch (err) {
    if (!revealContextAlive(ctx)) return;
    toast(err.message || '读取失败', 'error');
    btn.textContent = '全部显示明文';
  } finally {
    btn.disabled = false;
  }
});

$('accountForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errBox = $('modalError');
  const saveBtn = $('saveAccountBtn');
  errBox.classList.add('hidden');

  const extra = $('fieldCustomTags').value.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
  const tags = Array.from(new Set([...state.modalTags, ...extra]));
  const id = $('editAccountId').value;
  const payload = {
    account: $('fieldAccount').value,
    email: $('fieldEmail').value,
    password: $('fieldPassword').value,
    totp_secret: $('fieldTotpSecret').value,
    totp_algorithm: $('fieldTotpAlgorithm').value,
    totp_digits: Number($('fieldTotpDigits').value),
    totp_period: Number($('fieldTotpPeriod').value),
    tags,
  };
  if (id) payload.version = Number($('editAccountVersion').value) || 1;
  if (id && state.clearTotp) payload.clear_totp = true;

  saveBtn.disabled = true;
  saveBtn.textContent = '保存中…';
  const saveCtx = zkIsActive() ? zkRequestContext() : null;
  try {
    if (zkIsActive()) {
      const saved = await zkSaveAccountFromForm(id, payload);
      if (!zkContextAlive(saveCtx) || !saved || saved.stale) return;
      if (saved.viaReadback) toast('新增响应异常，已回源确认落库，账号已加密保存');
      else toast(saved.created ? '账号已加密保存' : '已保存修改');
      closeAccountModal();
      render();
      return;
    }
    if (id) {
      const res = await apiFetch('/api/accounts/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify(payload) });
      state.secretCache.delete(id);
      state.revealed.delete(id + ':password');
      state.revealed.delete(id + ':totp_secret');
      upsertAccountLocally(res.account);
      toast('已保存修改');
    } else {
      const res = await apiFetch('/api/accounts', { method: 'POST', body: JSON.stringify(payload) });
      upsertAccountLocally(res.account);
      toast('账号已加密保存');
    }
    closeAccountModal();
    render();
  } catch (err) {
    if (zkIsActive()) {
      if (!zkContextAlive(saveCtx)) return;
      if (err && (err.createPending || err.createRejected)) {
        // 创建结果待确认 / 被明确拒绝：按 zkCreateAccountRecord 的真实语义提示，不套用“编辑冲突”文案。
        if (err.createRejected && err.status === 409) {
          await loadZkAccounts();
          if (!zkContextAlive(saveCtx)) return;
        }
        errBox.textContent = err.message || '保存结果待确认';
      } else if (err && err.status === 409) {
        await loadZkAccounts();
        if (!zkContextAlive(saveCtx)) return;
        const latest = id ? state.accounts.find((a) => a.id === id && !a.broken) : null;
        if (latest) {
          $('editAccountVersion').value = String(latest.version || 1);
          errBox.textContent = '保存冲突（409）：这条记录已在其他设备被修改。列表已刷新为最新版本，请核对后再保存；再次保存将覆盖最新版本。';
        } else {
          errBox.textContent = '保存冲突（409）：这条记录已不存在。列表已刷新，请关闭弹窗后重新添加。';
        }
      } else if (err && err.status === 404) {
        await loadZkAccounts();
        if (!zkContextAlive(saveCtx)) return;
        errBox.textContent = '这条记录已不存在（可能已在其他设备删除），列表已刷新。';
      } else {
        errBox.textContent = err.message || '保存失败';
      }
      errBox.classList.remove('hidden');
      return;
    }
    errBox.textContent = err.message || '保存失败';
    errBox.classList.remove('hidden');
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = '保存';
  }
});

$('confirmDeleteBtn').addEventListener('click', async () => {
  if (!state.deletingId) return;
  const deletedId = state.deletingId;
  const btn = $('confirmDeleteBtn');
  btn.disabled = true;
  btn.textContent = '删除中…';
  try {
    if (zkIsActive()) {
      const ctx = zkRequestContext();
      zkRequireContext(ctx);
      const item = state.accounts.find((a) => a.id === deletedId);
      if (!item) {
        closeDeleteModal();
        toast('这条记录已不存在，已刷新列表', 'error');
        await loadZkAccounts();
        return;
      }
      try {
        await zkDeleteAccountRecord(deletedId, item.version || 1, ctx);
      } catch (err) {
        if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) return;
        if (err && (err.status === 409 || err.status === 404)) {
          closeDeleteModal();
          toast(err.status === 409
            ? '删除冲突（409）：这条记录已在其他设备被修改，列表已刷新，请确认后重新删除。'
            : '这条记录已不存在，列表已刷新。', 'error');
          await loadZkAccounts();
          if (!zkContextAlive(ctx)) return;
          return;
        }
        throw err;
      }
      if (!zkContextAlive(ctx)) return;
      state.secretCache.delete(deletedId);
      state.revealed.delete(deletedId + ':password');
      state.revealed.delete(deletedId + ':totp_secret');
      state.expanded.delete(deletedId);
      delete state.totpMap[deletedId];
      // L-2 残留：删除也使该 ID（以及其他仍在计算的请求）作废旧代，绝不允许迟到结果把缓存写回来。
      resetTotpRequests();
      state.accounts = state.accounts.filter((a) => a.id !== deletedId);
      closeDeleteModal();
      toast('已删除');
      render();
      return;
    }
    await apiFetch('/api/accounts/' + encodeURIComponent(deletedId), { method: 'DELETE' });
    state.secretCache.delete(deletedId);
    state.expanded.delete(deletedId);
    delete state.totpMap[deletedId];
    resetTotpRequests();
    state.accounts = state.accounts.filter((a) => a.id !== deletedId);
    closeDeleteModal();
    toast('已删除');
    saveSnapshot();
    render();
  } catch (err) {
    if (!state.authenticated) return;
    toast(err.message || '删除失败', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = '删除';
  }
});

$('closePwdBtn').addEventListener('click', closePwdModal);
$('cancelPwdBtn').addEventListener('click', closePwdModal);
$('pwdModalForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const handler = state.pwdModalSubmit;
  const value = $('pwdModalInput').value;
  if (!handler) return;
  if (!value) {
    $('pwdModalError').textContent = '请输入管理员密码';
    $('pwdModalError').classList.remove('hidden');
    return;
  }
  const btn = $('confirmPwdBtn');
  btn.disabled = true;
  btn.textContent = '处理中…';
  try {
    await handler(value);
    closePwdModal();
  } catch (err) {
    $('pwdModalError').textContent = err.message || '操作失败';
    $('pwdModalError').classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '继续';
  }
});

/* ---------- 设置 ---------- */
$('settingsModalBtn').addEventListener('click', () => {
  $('settingIdleMinutes').value = String(state.prefs.idleMinutes);
  $('settingHiddenLock').value = state.prefs.hiddenLock;
  $('settingClipboardSeconds').value = String(state.prefs.clipboardSeconds);
  openModal('settingsModal', $('settingIdleMinutes'));
  loadSessionsList();
});
$('closeSettingsBtn').addEventListener('click', () => hideModal('settingsModal'));
$('saveSettingsBtn').addEventListener('click', () => {
  state.prefs.idleMinutes = Number($('settingIdleMinutes').value);
  state.prefs.hiddenLock = $('settingHiddenLock').value;
  const nextClipboardSeconds = Number($('settingClipboardSeconds').value);
  state.prefs.clipboardSeconds = nextClipboardSeconds;
  if (nextClipboardSeconds <= 0) forgetClipboardClear();
  savePrefs();
  touchActivity();
  hideModal('settingsModal');
  toast('设置已保存');
});
$('revokeAllSessionsBtn').addEventListener('click', async () => {
  try {
    await apiFetch('/api/sessions/revoke-all', { method: 'POST', body: JSON.stringify({}) });
    await lockVault('所有会话已撤销，请重新解锁', { logoutMode: 'skip' });
  } catch (err) {
    toast(err.message || '撤销失败', 'error');
  }
});

/* ---------- 绑定手机：网页端二维码属于高敏凭证，仅存在内存中，关闭即清除 ---------- */
function stopPairPhoneTimer() {
  // 序号递增使所有在途 createPairPhoneCode 响应/旧定时器回调失效（W4）。
  state.pairPhoneSeq += 1;
  if (state.pairPhoneTimer) {
    clearInterval(state.pairPhoneTimer);
    state.pairPhoneTimer = null;
  }
}

function closePairPhoneModal() {
  stopPairPhoneTimer();
  $('pairPhoneQr').removeAttribute('src');
  hideModal('pairPhoneModal');
}

function updatePairPhoneCountdown() {
  // 过期时间是服务器时间；统一用本机时间 + serverOffsetMs 的后端校准时间比较（W4）。
  const nowMs = Date.now() + (Number.isFinite(state.serverOffsetMs) ? state.serverOffsetMs : 0);
  const left = Math.max(0, Math.ceil((state.pairPhoneExpiresAt - nowMs) / 1000));
  const label = $('pairPhoneCountdown');
  const content = $('pairPhoneContent');
  if (left > 0) {
    label.textContent = '二维码 ' + left + ' 秒后失效 · 仅可使用一次';
    label.classList.remove('is-expired');
    content.classList.remove('is-expired');
    return;
  }
  label.textContent = '二维码已失效，请点击「重新生成」';
  label.classList.add('is-expired');
  content.classList.add('is-expired');
  stopPairPhoneTimer();
}

function renderPairPhoneQr(payload) {
  // qrcode-generator（MIT）在本地生成 SVG，再以 data URI 交给 CSP 允许的 img-src 'self' data:
  const qr = qrcode(0, 'M');
  qr.addData(payload);
  qr.make();
  const svg = qr.createSvgTag({ cellSize: 5, margin: 2, scalable: true });
  $('pairPhoneQr').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
}

async function createPairPhoneCode() {
  stopPairPhoneTimer();
  const seq = state.pairPhoneSeq;
  const epoch = state.sessionEpoch;
  const zkEpoch = state.zk.epoch;
  const stillValid = () => seq === state.pairPhoneSeq
    && epoch === state.sessionEpoch
    && zkEpoch === state.zk.epoch
    && state.authenticated === true
    && !state.serviceDown
    && !$('pairPhoneModal').classList.contains('hidden');
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneContent').classList.remove('is-expired');
  $('pairPhoneLoading').classList.remove('hidden');
  $('regeneratePairBtn').disabled = true;
  try {
    const res = await apiFetch('/api/mobile/pair/create', { method: 'POST', body: JSON.stringify({}) });
    if (!stillValid()) return; // 锁定/退出/关闭弹窗/重新生成后迟到的响应：不渲染配对码、不启动计时
    if (!res || !res.pair_code || !res.server_url) throw new Error('服务器未返回有效的配对码');
    const payload = JSON.stringify({ server_url: res.server_url, pair_code: res.pair_code });
    renderPairPhoneQr(payload);
    state.pairPhoneExpiresAt = Number(res.expires_at) || (Date.now() + (state.serverOffsetMs || 0) + 60 * 1000);
    $('pairPhoneLoading').classList.add('hidden');
    $('pairPhoneContent').classList.remove('hidden');
    updatePairPhoneCountdown();
    if (!stillValid()) {
      stopPairPhoneTimer();
      $('pairPhoneQr').removeAttribute('src');
      $('pairPhoneContent').classList.add('hidden');
      state.pairPhoneExpiresAt = 0;
      return;
    }
    state.pairPhoneTimer = setInterval(() => {
      if (!stillValid()) {
        stopPairPhoneTimer();
        $('pairPhoneQr').removeAttribute('src');
        $('pairPhoneContent').classList.add('hidden');
        state.pairPhoneExpiresAt = 0;
        return;
      }
      updatePairPhoneCountdown();
    }, 250);
  } catch (err) {
    if (!stillValid()) return;
    $('pairPhoneLoading').classList.add('hidden');
    const box = $('pairPhoneError');
    box.textContent = err.message || '生成配对码失败，请稍后重试';
    box.classList.remove('hidden');
  } finally {
    if (stillValid()) $('regeneratePairBtn').disabled = false;
  }
}

$('pairPhoneBtn').addEventListener('click', () => {
  hideModal('settingsModal');
  $('pairPhoneQr').removeAttribute('src');
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneLoading').classList.remove('hidden');
  $('regeneratePairBtn').disabled = false;
  openModal('pairPhoneModal', $('donePairBtn'));
  createPairPhoneCode();
});
$('closePairPhoneBtn').addEventListener('click', closePairPhoneModal);
$('donePairBtn').addEventListener('click', closePairPhoneModal);
$('regeneratePairBtn').addEventListener('click', createPairPhoneCode);

/* ---------- 登录方式：主密码 / 手机扫码登录网页 ---------- */
function renderQrToImage(imgEl, text) {
  // qrcode-generator（MIT）纯前端生成 SVG，再以 data URI 交给 CSP 允许的 img-src 'self' data:
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const svg = qr.createSvgTag({ cellSize: 5, margin: 2, scalable: true });
  imgEl.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
  imgEl.classList.remove('hidden');
  $('loginQrPlaceholder').classList.add('hidden');
  $('loginQrFrame').classList.remove('is-expired');
}

function showQrPlaceholder() {
  const img = $('loginQrImg');
  img.classList.add('hidden');
  img.removeAttribute('src');
  $('loginQrPlaceholder').classList.remove('hidden');
  $('loginQrFrame').classList.remove('is-expired');
}

function showQrSessionExpired() {
  stopQrLoginFlow(false);
  $('loginTabPassword').setAttribute('aria-selected', 'false');
  $('loginTabQr').setAttribute('aria-selected', 'true');
  $('loginPasswordPane').classList.add('hidden');
  $('loginQrPane').classList.remove('hidden');
  $('loginError').classList.add('hidden');
  $('loginQrError').classList.add('hidden');
  showQrPlaceholder();
  $('loginQrStatus').textContent = '登录已退出，请重新扫码';
  $('loginQrCountdown').textContent = '';
  $('loginQrRefreshBtn').disabled = false;
}

function stopQrLoginFlow(clearUi) {
  const q = state.qrLogin;
  q.active = false;
  q.polling = false;
  q.seq = (q.seq || 0) + 1;
  if (q.pollTimer) { clearInterval(q.pollTimer); q.pollTimer = null; }
  if (q.countdownTimer) { clearInterval(q.countdownTimer); q.countdownTimer = null; }
  q.qrToken = '';
  q.pollSecret = '';
  q.expiresAt = 0;
  q.zkPrivateKey = null;
  q.zkPublicKey = '';
  q.zkUnsealKey = null;
  if (clearUi) {
    showQrPlaceholder();
    $('loginQrStatus').textContent = '登录已退出，请重新扫码';
    $('loginQrCountdown').textContent = '';
    $('loginQrError').classList.add('hidden');
    $('loginQrRefreshBtn').disabled = false;
  }
}

function switchLoginTab(tab) {
  const isQr = tab === 'qr';
  $('loginTabPassword').setAttribute('aria-selected', String(!isQr));
  $('loginTabQr').setAttribute('aria-selected', String(isQr));
  $('loginPasswordPane').classList.toggle('hidden', isQr);
  $('loginQrPane').classList.toggle('hidden', !isQr);
  $('loginError').classList.add('hidden');
  if (isQr) startQrLogin();
  else stopQrLoginFlow(true);
}

function markQrLoginExpired() {
  stopQrLoginFlow(false);
  $('loginQrFrame').classList.add('is-expired');
  $('loginQrStatus').textContent = '二维码已失效，请点击下方「刷新二维码」重新生成';
  $('loginQrCountdown').textContent = '';
  $('loginQrRefreshBtn').disabled = false;
}

function updateLoginQrCountdown() {
  const q = state.qrLogin;
  if (!q.active) return;
  const left = Math.max(0, Math.ceil((q.expiresAt - Date.now()) / 1000));
  if (left <= 0) {
    markQrLoginExpired();
    return;
  }
  $('loginQrCountdown').textContent = '二维码 ' + left + ' 秒后失效 · 仅可使用一次';
}

async function pollQrLoginOnce() {
  const q = state.qrLogin;
  if (!q.active || !q.qrToken || q.polling) return;
  const seq = q.seq;
  if (Date.now() >= q.expiresAt) {
    markQrLoginExpired();
    return;
  }
  q.polling = true;
  let res = null;
  try {
    res = await apiFetch('/api/qr-login/poll', {
      method: 'POST',
      body: JSON.stringify({ qr_token: q.qrToken, poll_secret: q.pollSecret }),
      skipAuthRedirect: true,
    });
    if (!q.active || q.seq !== seq) {
      // 在途轮询期间用户已离开或刷新二维码，但服务端已签发会话 Cookie：立即尽力撤销该会话。
      if (res && res.status === 'consumed' && res.csrfToken) {
        fetch('/api/logout', {
          method: 'POST',
          headers: { 'X-CSRF-Token': res.csrfToken },
        }).catch(() => {});
      }
      return;
    }
    if (res.status === 'consumed' && res.csrfToken) {
      await completeQrLogin(q, seq, res);
      return;
    }
    if (res.status === 'expired') {
      markQrLoginExpired();
      return;
    }
    if (res.status === 'scanned') {
      $('loginQrStatus').textContent = '手机已扫描，请在手机上核对浏览器信息并确认登录';
    } else if (res.status === 'approved') {
      $('loginQrStatus').textContent = '手机已确认，正在完成登录…';
    } else {
      $('loginQrStatus').textContent = '请用已登录的 AccountVault App 扫描二维码';
    }
  } catch (err) {
    if (!q.active || q.seq !== seq) {
      // 在途轮询期间用户已离开或刷新二维码，但服务端已签发会话 Cookie：立即尽力撤销该会话。
      if (res && res.status === 'consumed' && res.csrfToken) {
        fetch('/api/logout', {
          method: 'POST',
          headers: { 'X-CSRF-Token': res.csrfToken },
        }).catch(() => {});
      }
      return;
    }
    const msg = err.message || '轮询失败';
    if (/无法连接|网络|加载失败|Failed to fetch|NetworkError|network/i.test(msg)) {
      $('loginQrStatus').textContent = '网络波动，正在重试…';
    } else {
      stopQrLoginFlow(false);
      $('loginQrFrame').classList.add('is-expired');
      $('loginQrStatus').textContent = msg;
      $('loginQrCountdown').textContent = '';
      $('loginQrRefreshBtn').disabled = false;
    }
  } finally {
    if (q.seq === seq) q.polling = false;
  }
}

async function startQrLogin(retried = false) {
  stopQrLoginFlow(true);
  const q = state.qrLogin;
  const seq = q.seq;
  $('loginQrError').classList.add('hidden');
  $('loginQrFrame').classList.remove('is-expired');
  $('loginQrStatus').textContent = '正在生成登录二维码…';
  $('loginQrRefreshBtn').disabled = true;
  try {
    // 登录前无会话：/api/session 在未登录时也返回 zk_enabled/zk_state，用来判定本二维码是否需要临时 ECDH 公钥。
    try {
      const hintRes = await apiFetch('/api/session', { skipAuthRedirect: true });
      if (q.seq !== seq || $('loginQrPane').classList.contains('hidden')) return;
      applyZkSessionHint(hintRes);
    } catch {
      if (q.seq !== seq) return;
    }
    const body = {};
    if (state.zk.loginZkEnabled) {
      const pair = await AVZK.generateEcdhKeyPair();
      if (q.seq !== seq || $('loginQrPane').classList.contains('hidden')) return;
      q.zkPrivateKey = pair.privateKey;
      q.zkPublicKey = pair.publicKey;
      body.zk_public_key = pair.publicKey;
    }
    const res = await apiFetch('/api/qr-login/create', {
      method: 'POST',
      body: JSON.stringify(body),
      skipAuthRedirect: true,
    });
    if (q.seq !== seq || $('loginQrPane').classList.contains('hidden')) return;
    if (!res || !res.qr_token || !res.poll_secret) throw new Error('服务器未返回有效的登录二维码');
    if (res.zk_required === true && !body.zk_public_key) {
      throw Object.assign(new Error('服务器要求零知识扫码登录，请重试'), { code: 'zk_public_key_required' });
    }
    q.qrToken = res.qr_token;
    q.pollSecret = res.poll_secret;
    q.expiresAt = Number(res.expires_at) || (Date.now() + 90 * 1000);
    q.active = true;
    renderQrToImage($('loginQrImg'), res.qr_token);
    $('loginQrStatus').textContent = '请用已登录的 AccountVault App 扫描二维码';
    updateLoginQrCountdown();
    const interval = Math.max(1500, Number(res.poll_interval_ms) || 2000);
    q.pollTimer = setInterval(pollQrLoginOnce, interval);
    q.countdownTimer = setInterval(updateLoginQrCountdown, 250);
    pollQrLoginOnce();
  } catch (err) {
    if (q.seq !== seq) return;
    q.zkPrivateKey = null;
    q.zkPublicKey = '';
    if (!retried && err && err.code === 'zk_public_key_required') {
      state.zk.loginZkEnabled = true;
      startQrLogin(true);
      return;
    }
    $('loginQrStatus').textContent = '生成登录二维码失败';
    const box = $('loginQrError');
    box.textContent = err.message || '生成登录二维码失败，请稍后重试';
    box.classList.remove('hidden');
  } finally {
    if (q.seq === seq) $('loginQrRefreshBtn').disabled = false;
  }
}

$('loginTabPassword').addEventListener('click', () => switchLoginTab('password'));
$('loginTabQr').addEventListener('click', () => switchLoginTab('qr'));
$('loginQrRefreshBtn').addEventListener('click', () => startQrLogin());

/* ---------- 安全设置：双端已登录设备列表 ---------- */
function formatSessionTime(ms) {
  if (!ms) return '—';
  return new Date(ms).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

async function revokeSession(sessionId, isCurrent) {
  if (!sessionId) return;
  try {
    const res = await apiFetch('/api/sessions/' + encodeURIComponent(sessionId), { method: 'DELETE' });
    if (res.current || isCurrent) {
      await lockVault('当前设备已退出登录', { logoutMode: 'skip' });
      return;
    }
    toast('已退出该设备');
    await loadSessionsList();
  } catch (err) {
    toast(err.message || '退出设备失败', 'error');
  }
}

async function loadSessionsList() {
  const box = $('sessionsList');
  if (!box) return;
  box.replaceChildren(el('div', 'sessions-empty', '正在读取已登录设备…'));
  try {
    const data = await apiFetch('/api/sessions');
    const sessions = data.sessions || [];
    box.replaceChildren();
    if (sessions.length === 0) {
      box.appendChild(el('div', 'sessions-empty', '暂无已登录设备'));
      return;
    }
    for (const s of sessions) {
      const row = el('div', 'session-row');
      const main = el('div', 'session-main');
      const name = el('div', 'session-name');
      const label = s.deviceName || (s.type === 'web' ? '网页浏览器' : 'Android 设备');
      const nameText = el('span', 'tx', label);
      nameText.title = label;
      name.appendChild(nameText);
      if (s.current) {
        name.appendChild(el('span', 'session-badge is-current', '当前设备'));
      } else {
        name.appendChild(el('span', 'session-badge', s.type === 'web' ? '网页' : '手机 App'));
      }
      const metaText = (s.type === 'web'
        ? (s.browser || '未知浏览器') + ' · ' + (s.os || '未知系统') + ' · IP ' + (s.ipMasked || '未知')
        : 'AccountVault App · Android') + ' · 最近活跃 ' + formatSessionTime(s.lastActiveAt);
      main.append(name, el('div', 'session-meta', metaText));
      const btn = el('button', 'btn sm session-revoke', '退出');
      btn.type = 'button';
      btn.addEventListener('click', () => revokeSession(s.id, Boolean(s.current)));
      row.append(main, btn);
      box.appendChild(row);
    }
  } catch (err) {
    box.replaceChildren(el('div', 'sessions-empty', err.message || '读取已登录设备失败'));
  }
}
$('refreshSessionsBtn').addEventListener('click', loadSessionsList);

/* ---------- 备份 ---------- */
$('backupModalBtn').addEventListener('click', () => {
  $('backupError').classList.add('hidden');
  applyZkV3UiHints();
  $('backupAdminPassword').value = '';
  $('backupFileInput').value = '';
  openModal('backupModal', $('backupAdminPassword'));
});
$('closeBackupBtn').addEventListener('click', () => hideModal('backupModal'));
$('cancelBackupBtn').addEventListener('click', () => hideModal('backupModal'));

$('backupExportForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errBox = $('backupError');
  errBox.classList.add('hidden');
  errBox.textContent = '';
  const password = $('backupAdminPassword').value;
  if (zkIsActive()) {
    // v3：独立「备份口令」→ PBKDF2→HKDF→AES-GCM，完全在浏览器内加密；不调用旧 /api/backup/export，不要求管理员密码。
    if (!password) {
      errBox.textContent = '先输入备份口令（独立于管理员密码与用户密钥）';
      errBox.classList.remove('hidden');
      $('backupAdminPassword').focus();
      return;
    }
    const btn = $('doExportBackupBtn');
    btn.disabled = true;
    btn.textContent = '加密中…';
    const ctx = zkRequestContext();
    try {
      zkRequireContext(ctx);
      const broken = state.accounts.filter((a) => a.broken).length;
      if (broken > 0) throw new Error('存在 ' + broken + ' 条无法解密的记录，已中止备份以防止生成不完整的备份文件');
      // L-3：标签目录密文损坏/密钥不匹配时不能拿账号里推导出的残缺标签集冒充完整备份。
      if (state.zk.tagsBroken) throw new Error('标签目录密文无法用当前 VaultKey 解密（损坏或密钥不匹配），已中止备份以防止生成丢失/不完整标签的备份文件');
      const records = state.accounts.map((a) => ({
        id: a.id,
        account: a.account || '',
        email: a.email || '',
        password: a.password || '',
        totp_secret: a.totp_secret || '',
        totp_algorithm: a.totp_algorithm || 'SHA1',
        totp_digits: a.totp_digits || 6,
        totp_period: a.totp_period || 30,
        tags: Array.isArray(a.tags) ? a.tags.slice() : [],
        created_at: Number(a.created_at) || 0,
        updated_at: Number(a.updated_at) || 0,
      }));
      const tags = state.tags.slice();
      const backup = await AVZK.createEncryptedBackup(password, { records, tags });
      if (!zkContextAlive(ctx)) return;
      const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = el('a');
      a.href = url;
      a.download = 'vault-v3-backup-' + new Date().toISOString().slice(0, 10) + '.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
      $('backupAdminPassword').value = '';
      toast('v3 加密备份已下载，共 ' + records.length + ' 条；请另行妥善保管备份口令');
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) return;
      errBox.textContent = err.message || '导出失败';
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = '下载加密备份';
    }
    return;
  }
  if (!password) {
    errBox.textContent = '先输入管理员密码';
    errBox.classList.remove('hidden');
    return;
  }
  const btn = $('doExportBackupBtn');
  btn.disabled = true;
  btn.textContent = '生成中…';
  try {
    const res = await apiFetch('/api/backup/export', { method: 'POST', body: JSON.stringify({ password }), skipAuthRedirect: true });
    const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = el('a');
    a.href = url;
    a.download = 'vault-backup-' + new Date().toISOString().slice(0, 10) + '.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), OBJECT_URL_REVOKE_DELAY_MS);
    $('backupAdminPassword').value = '';
    toast('备份已下载，共 ' + res.backup.record_count + ' 条');
  } catch (err) {
    errBox.textContent = err.message || '导出失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '下载加密备份';
  }
});

$('backupRestoreForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errBox = $('backupError');
  errBox.classList.add('hidden');
  errBox.textContent = '';
  const password = $('backupAdminPassword').value;
  const file = $('backupFileInput').files[0];
  if (zkIsActive()) {
    if (!password) {
      errBox.textContent = '先输入备份口令';
      errBox.classList.remove('hidden');
      $('backupAdminPassword').focus();
      return;
    }
    if (!file) {
      errBox.textContent = '先选择备份文件';
      errBox.classList.remove('hidden');
      return;
    }
    if (file.size > MAX_BACKUP_FILE_BYTES) {
      $('backupFileInput').value = '';
      errBox.textContent = '备份文件超过 2 MB，未读取。请选择不超过 2 MB 的 v3 加密备份。';
      errBox.classList.remove('hidden');
      return;
    }
    const btn = $('doImportBackupBtn');
    btn.disabled = true;
    btn.textContent = '校验并恢复…';
    const ctx = zkRequestContext();
    try {
      zkRequireContext(ctx);
      let backup;
      try {
        backup = JSON.parse(await file.text());
      } catch {
        if (!zkContextAlive(ctx)) return;
        throw new Error('备份文件不是有效的 JSON');
      }
      if (!zkContextAlive(ctx)) return;
      const payload = await AVZK.decryptEncryptedBackup(password, backup);
      if (!zkContextAlive(ctx)) return;
      const normalized = AVZK.normalizeBackupPayload(payload, zkNowMs());
      if (!zkContextAlive(ctx)) return;
      const conflictMode = $('backupConflictMode').value;
      if (!['skip', 'merge-new', 'overwrite'].includes(conflictMode)) throw new Error('无效的冲突处理策略');
      const modeLabels = { skip: '跳过', 'merge-new': '另存为新记录', overwrite: '覆盖' };
      const r = await zkRestoreBackupRecords(normalized, conflictMode);
      if (!zkContextAlive(ctx)) return;
      await loadZkAccounts();
      if (!zkContextAlive(ctx)) return;
      let summary = '新增 ' + r.imported + '，跳过 ' + r.skipped + '，覆盖 ' + r.overwritten;
      if (r.recoveredCreates > 0) summary += '（其中 ' + r.recoveredCreates + ' 条创建响应异常但已回源确认落库）';
      const pendingCount = Number(r.pendingCreates) || 0;
      const tagWarnParts = [];
      if (r.tagsWarning) tagWarnParts.push(r.tagsWarning);
      if (Array.isArray(r.recordTagsTruncated) && r.recordTagsTruncated.length > 0) {
        tagWarnParts.push('部分记录自身标签超过单条 ' + AVZK.LIMITS.tagsPerAccount + ' 个上限，超出部分未随记录保存：「' + r.recordTagsTruncated.join('、') + '」');
      }
      const tagWarning = tagWarnParts.join('；');
      const hardIssue = r.conflicts > 0 || r.failed > 0 || pendingCount > 0 || Boolean(r.tagsError);
      if (hardIssue || tagWarning) {
        let msg = (hardIssue ? '恢复未全部成功' : '恢复已写入记录，但标签目录未完整同步') + '（策略：' + modeLabels[conflictMode] + '）：' + summary;
        if (r.conflicts > 0) msg += '；' + r.conflicts + ' 条因版本冲突未写入';
        if (r.failed > 0) msg += '；' + r.failed + ' 条写入失败';
        if (pendingCount > 0) msg += '；' + pendingCount + ' 条创建结果待确认（可能稍后落库，已保留尝试信息，不会自动重试；请刷新核对）';
        if (r.errors && r.errors.length) msg += '：' + r.errors.slice(0, 8).join('；');
        if (r.tagsError) msg += '；标签列表同步失败：' + r.tagsError;
        if (tagWarning) msg += '；' + tagWarning + '。记录已恢复，但标签目录未完整同步：未能纳入目录的标签见上，请清理不再使用的标签后重试恢复或收敛';
        if (hardIssue) msg += '。已成功的记录不会回滚，请核对后重试。';
        $('backupAdminPassword').value = '';
        $('backupFileInput').value = '';
        errBox.textContent = msg;
        errBox.classList.remove('hidden');
        toast(hardIssue ? '恢复未全部成功，请查看提示' : '记录已恢复但标签目录未完整同步，请查看提示', 'error');
      } else {
        $('backupAdminPassword').value = '';
        $('backupFileInput').value = '';
        hideModal('backupModal');
        toast('恢复完成：' + summary);
      }
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) return;
      errBox.textContent = err.message || '恢复失败';
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = '校验并恢复';
    }
    return;
  }
  if (!password) {
    errBox.textContent = '先输入管理员密码';
    errBox.classList.remove('hidden');
    return;
  }
  if (!file) {
    errBox.textContent = '先选择备份文件';
    errBox.classList.remove('hidden');
    return;
  }
  if (file.size > MAX_BACKUP_FILE_BYTES) {
    $('backupFileInput').value = '';
    errBox.textContent = '备份文件超过 2 MB，未读取。请选择不超过 2 MB 的加密备份。';
    errBox.classList.remove('hidden');
    return;
  }
  const btn = $('doImportBackupBtn');
  btn.disabled = true;
  btn.textContent = '校验中…';
  try {
    const backup = JSON.parse(await file.text());
    const res = await apiFetch('/api/backup/import', {
      method: 'POST',
      body: JSON.stringify({ password, conflictMode: $('backupConflictMode').value, backup }),
      skipAuthRedirect: true,
    });
    $('backupAdminPassword').value = '';
    $('backupFileInput').value = '';
    hideModal('backupModal');
    toast('恢复完成：新增 ' + res.imported + '，跳过 ' + res.skipped + '，覆盖 ' + res.overwritten);
    await loadAccounts();
  } catch (err) {
    errBox.textContent = err.message || '恢复失败';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '校验并恢复';
  }
});

$('upgradeV1Btn').addEventListener('click', () => {
  askPassword('升级会把这批旧版密文重新加密成新版格式，账号内容不会变。', async (password) => {
    const res = await apiFetch('/api/maintenance/upgrade-v1', {
      method: 'POST',
      body: JSON.stringify({ password, dryRun: false }),
      skipAuthRedirect: true,
    });
    toast('已升级 ' + res.upgraded + ' 条记录');
    await loadAccounts();
  });
});

$('accountsContainer').addEventListener('click', handleListClick);

/* ==========================================================================
 * 零知识（v3）客户端：解锁、数据层、迁移与扫码登录
 * 安全边界：用户密钥/管理员密码/备份口令只在输入框与瞬时局部变量；VaultKey 以不可导出 CryptoKey 仅存于 state.zk；
 * 明文只存在于已解锁页面的 state.accounts / state.tags / secretCache；任何锁定/退出/切后台/离开页面立即清空。
 * ========================================================================== */
function zkIsActive() {
  return state.zk.enabled === true && state.zk.state === 'active';
}

function zkHasSensitiveMaterial() {
  return Boolean(state.zk.vaultKey || state.zk.unlocked || state.zk.migrating || state.zk.enabled);
}

function zkNowMs() {
  // 用服务器校准后的时间写入密文内时间戳，与旧服务端 Date.now() 语义一致。
  return Math.floor(Date.now() + (Number.isFinite(state.serverOffsetMs) ? state.serverOffsetMs : 0));
}

async function zkSha256Hex(text) {
  const bytes = typeof text === 'string' ? new TextEncoder().encode(text) : AVZK.toUint8Array(text);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  let out = '';
  for (const b of digest) out += b.toString(16).padStart(2, '0');
  return out;
}

function applyZkSessionHint(res) {
  if (!res || typeof res !== 'object') return;
  if (typeof res.zk_enabled === 'boolean') state.zk.loginZkEnabled = res.zk_enabled;
  if (!state.zk.statusLoaded) {
    if (typeof res.zk_enabled === 'boolean') state.zk.enabled = res.zk_enabled;
    if (typeof res.zk_state === 'string') state.zk.state = res.zk_state;
  }
}

function applyZkStatus(data) {
  if (!data || typeof data !== 'object') return;
  syncClock(data.serverNow);
  state.zk.enabled = data.zk_enabled === true;
  state.zk.state = typeof data.zk_state === 'string' ? data.zk_state : (state.zk.enabled ? 'active' : 'legacy');
  state.zk.bundle = data.keyBundle && typeof data.keyBundle === 'object' ? data.keyBundle : null;
  state.zk.statusLoaded = true;
  state.zk.loginZkEnabled = state.zk.enabled;
  updateZkMigrationEntry();
  applyZkV3UiHints();
}

// 迁移入口只在「状态已加载 && zk_enabled !== true && state !== active」时显示；active 时永久隐藏并清空文案。
function updateZkMigrationEntry() {
  const show = state.zk.statusLoaded && state.zk.enabled !== true && state.zk.state !== 'active';
  const migrating = show && state.zk.state === 'migrating';
  $('zkMigrateBtn').classList.toggle('hidden', !show);
  $('zkSettingsBlock').classList.toggle('hidden', !show);
  $('zkMigratingBanner').classList.toggle('hidden', !migrating);
  if (show) {
    $('zkMigrateBtn').textContent = migrating ? '继续零知识迁移' : '零知识加密';
    $('zkSettingsDesc').textContent = migrating
      ? '检测到尚未完成的零知识迁移。续传时需再次输入管理员密码与用户密钥，用已有密钥包解封 VaultKey 后继续加密剩余旧记录并全量核对。'
      : '启用后，账号密码与 2FA 种子只在浏览器本机加解密，服务器只保存密文；管理员密码无法恢复用户密钥。';
    $('zkSettingsMigrateBtn').textContent = migrating ? '继续迁移' : '启用零知识加密…';
    $('zkMigratingBannerText').textContent = '零知识加密迁移尚未完成：仍有旧记录未转换，请继续迁移以完成启用。';
  } else {
    $('zkMigrateBtn').textContent = '';
    $('zkSettingsDesc').textContent = '';
    $('zkSettingsMigrateBtn').textContent = '';
    $('zkMigratingBannerText').textContent = '';
  }
}

// v3 模式下文本导出不再要求管理员密码；备份口令框的语义切换为独立「备份口令」。
function applyZkV3UiHints() {
  const active = zkIsActive();
  $('textExportPwdBlock').classList.toggle('hidden', active);
  $('textExportV3Note').classList.toggle('hidden', !active);
  $('textExportHint').textContent = active
    ? '导出的是明文文本，只在本机由已解锁的账号数据生成，请自己保管好。要连标签一起备份全部数据，用「备份与恢复」。'
    : '导出的是明文文本，请自己保管好。要连标签一起备份全部数据，用「备份与恢复」。';
  const pwd = $('backupAdminPassword');
  pwd.placeholder = active ? '输入备份口令（独立于管理员密码与用户密钥）' : '输入管理员密码确认身份';
  pwd.setAttribute('aria-label', active ? '备份口令' : '管理员密码');
  // v3 模式下备份口令与管理员密码完全独立：切换字段语义并禁用隐藏 admin 用户名，避免密码管理器自动填入管理员密码。
  pwd.setAttribute('autocomplete', active ? 'new-password' : 'current-password');
  pwd.name = active ? 'backup-passphrase' : 'admin-password';
  for (const id of ['backupExportUsername', 'backupRestoreUsername']) {
    const userNode = $(id);
    if (!userNode) continue;
    userNode.disabled = active;
    userNode.value = active ? '' : 'admin';
  }
  $('backupExportHint').textContent = active
    ? 'v3 备份使用你在此单独输入的「备份口令」在浏览器本地加密（PBKDF2 600000 次 + HKDF + AES-256-GCM），包含全部账号与标签。备份口令不上传，也不是管理员密码或用户密钥，请单独妥善保管。'
    : '备份文件是加密的（AES-256-GCM，带完整性签名），包含全部账号和标签。恢复时优先使用当前 ENCRYPTION_KEY；若备份由旧密钥加密，且服务端在密钥轮换期间仍配置对应的 ENCRYPTION_KEY_OLD，可恢复并自动改用当前主密钥重新保存。导入完成前须保留匹配的旧密钥。';
  $('backupExportV3Hint').classList.toggle('hidden', !active);
  $('backupRestoreV3Hint').classList.toggle('hidden', !active);
}

/* ---------- v3 解锁页 ---------- */
async function handleZkUnlockSubmit(e) {
  e.preventDefault();
  if (!zkIsActive()) return;
  const errBox = $('zkUnlockError');
  errBox.textContent = '';
  errBox.classList.add('hidden');
  const input = $('zkUnlockInput');
  const userKey = input.value;
  if (!userKey) {
    errBox.textContent = '请输入用户密钥';
    errBox.classList.remove('hidden');
    input.focus();
    return;
  }
  const btn = $('zkUnlockBtn');
  if (btn.disabled) return;
  btn.disabled = true;
  btn.textContent = '正在派生并校验密钥…';
  const epoch = state.zk.epoch;
  try {
    if (!state.zk.bundle) throw new Error('服务器未返回密钥包，无法解锁');
    const unlocked = await AVZK.unlockKeyBundle(state.zk.bundle, userKey);
    // 异步 PBKDF2 返回后必须复核：期间可能已锁定、退出或切换到别的会话。
    if (epoch !== state.zk.epoch || !state.authenticated || !zkIsActive()) {
      return;
    }
    input.value = '';
    state.zk.vaultKey = unlocked.vaultKey;
    state.zk.unlocked = true;
    await enterZkVault();
    if (epoch + 1 === state.zk.epoch || state.zk.unlocked) toast('保险箱已解锁');
  } catch (err) {
    if (epoch !== state.zk.epoch) return;
    if (err && err.code === 'BAD_USER_KEY') {
      errBox.textContent = '用户密钥不正确，无法解封 VaultKey。请核对后重试（用户密钥不会上传或找回）。';
    } else if (err && err.code === 'INVALID_BUNDLE') {
      errBox.textContent = '服务器密钥包格式无效或已损坏：' + (err.message || '无法解锁');
    } else {
      errBox.textContent = err.message || '解锁失败，请稍后重试';
    }
    errBox.classList.remove('hidden');
    input.select();
  } finally {
    btn.disabled = false;
    btn.textContent = '解锁保险箱';
  }
}

/* ---------- v3 账号读写（只调用 /api/zk/records* 与 /api/zk/tags） ---------- */
function zkUiAccountFromData(data, id, version) {
  return {
    ...data,
    id,
    version: Number(version) || 1,
    has_totp: Boolean(data.totp_secret),
    broken: false,
    encryption_version: 'v3',
  };
}

/* M-7：上下文守卫。sessionEpoch 独立于 zk.epoch；vaultKey 身份、authenticated、unlocked、zk active 全部复核。
 * 所有 await 之后若上下文已失效（锁定/退出/切后台/重新登录），只允许抛 STALE_CONTEXT 并放弃本地写入；回源由新会话重新拉取。 */
function zkRequestContext() {
  return { sessionEpoch: state.sessionEpoch, zkEpoch: state.zk.epoch, vaultKey: state.zk.vaultKey };
}

function zkContextAlive(ctx) {
  return Boolean(ctx)
    && ctx.sessionEpoch === state.sessionEpoch
    && ctx.zkEpoch === state.zk.epoch
    && state.authenticated === true
    && state.zk.unlocked === true
    && state.zk.vaultKey === ctx.vaultKey
    && zkIsActive();
}

function zkStaleError() {
  const err = new Error('保险箱已锁定，操作已中止');
  err.code = 'STALE_CONTEXT';
  return err;
}

function zkRequireContext(ctx) {
  if (!zkContextAlive(ctx)) throw zkStaleError();
}

function zkReplaceLocalAccount(id, data, version, ctx) {
  if (!zkContextAlive(ctx)) return false;
  const idx = state.accounts.findIndex((a) => a.id === id);
  const acc = zkUiAccountFromData(data, id, version);
  if (idx >= 0) state.accounts[idx] = acc;
  else state.accounts.push(acc);
  state.secretCache.delete(id);
  state.revealed.delete(id + ':password');
  state.revealed.delete(id + ':totp_secret');
  delete state.totpMap[id];
  // L-2 残留：同 ID 的种子/算法/周期可能已变。换代使旧在途计算/旧接口回包失效，
  // 同时释放该 ID 的 inflight 占位，确保随后 requestTotp([id]) 能立即按新种子重发。
  resetTotpRequests();
  return true;
}

function zkAddLocalAccount(id, data, version, ctx) {
  if (!zkContextAlive(ctx)) return false;
  state.accounts.unshift(zkUiAccountFromData(data, id, version));
  state.secretCache.delete(id);
  state.revealed.delete(id + ':password');
  state.revealed.delete(id + ':totp_secret');
  delete state.totpMap[id];
  return true;
}

/* 写请求失败的确定性矩阵（Finding A/B）：
 *  - rejected：仅当服务器以明确 HTTP 4xx 处理并拒绝（400/401/403/404/409/410/422 等），且不是 408/425/429。
 *    此时服务端已作出拒绝决定，不会延迟应用；只有明确 4xx（如 409 version_conflict）才允许走原补偿分支。
 *  - uncertain：其余全部（无 status / status 0 / 408 Request Timeout / 425 Too Early / 429 Too Many Requests /
 *    任意 5xx / 响应解析失败 / 2xx 但回包不可核验 / 连接重置或超时）。这类写入可能已在服务器落库或仍在途中，
 *    绝不能据此删除新副本、断言未写入或自动重试。 */
function zkWriteFailureCertainty(err) {
  const status = Number(err && err.status);
  if (Number.isInteger(status) && status >= 400 && status < 500 && status !== 408 && status !== 425 && status !== 429) return 'rejected';
  return 'uncertain';
}

/** 仅当服务器确实回了明确的 4xx 拒绝（且非超时/限流/过早起手）时，才能证明这次写入没有提交。 */
function zkResponseProvablyRejected(err) {
  return zkWriteFailureCertainty(err) === 'rejected';
}

function zkPendingCreateAttempts() {
  if (!Array.isArray(state.zk.pendingCreates)) state.zk.pendingCreates = [];
  return state.zk.pendingCreates;
}

/** 记住一次结果待确认的创建尝试（仅 id + 密文，非明文）；供后续回源/刷新核对，绝不据此自动重发。 */
function zkRememberPendingCreate(attempt) {
  if (!attempt || typeof attempt.id !== 'string' || typeof attempt.ciphertext !== 'string') return;
  const list = zkPendingCreateAttempts();
  if (!list.some((p) => p && p.id === attempt.id)) list.push({ id: attempt.id, ciphertext: attempt.ciphertext, at: Date.now() });
}

function zkForgetPendingCreate(id) {
  if (!Array.isArray(state.zk.pendingCreates)) return;
  state.zk.pendingCreates = state.zk.pendingCreates.filter((p) => !p || p.id !== id);
}

/**
 * 创建一条 v3 记录。发送前固定客户端生成的 id 与密文；返回值三态：
 *  - { status: 'confirmed', id, version, viaReadback }：服务器 2xx 明确回包，或（响应丢失/不可核验时）全量回源按
 *    id + ciphertext 找到并解密核对为本次提交的内容 → 记录已落库，调用方按真实成功处理。
 *  - { status: 'pending', id, ciphertext, reason }：结果不确定且回源也无法确认（回源失败、暂未看到、密文/内容不一致）。
 *    服务器仍可能延迟提交；调用方不得报“未写入/未导入/原记录未改动”，须记 pending、保留尝试信息、不自动重试。
 *  - { status: 'rejected', id, ciphertext, reason, cause }：仅明确 HTTP 4xx 拒绝（非 408/425/429）才返回；本次未写入。
 * STALE_CONTEXT（锁定/退出/切换）始终以异常抛出。发送前的本地校验/加密异常（未构造请求）也按原样抛出，属确定未发出。
 */
async function zkCreateAccountRecord(data, forcedId, ctx) {
  zkRequireContext(ctx);
  const id = forcedId || AVZK.randomUuid();
  const plaintext = AVZK.serializeStoredAccount(data);
  if (new TextEncoder().encode(plaintext).length > 20000) throw new Error('这条记录内容过长，超过单条密文容量限制');
  const ciphertext = await AVZK.encryptRecord(ctx.vaultKey, id, plaintext);
  zkRequireContext(ctx);
  // 发送前固定 id + ciphertext：回源核验只认这一对，绝不重新加密、换 UUID 或自动重发。
  const attempt = { id, ciphertext };

  async function settleByReadback(cause, certainty) {
    const causeStatus = Number(cause && cause.status);
    const fail = (status, reason, extra) => {
      const result = Object.assign({ status, id, ciphertext, cause: cause || null, reason }, extra || {});
      if (status === 'pending') zkRememberPendingCreate(result);
      return result;
    };
    // 强制全量回源（不是差异接口），拿真实密文/版本/标签核对本次尝试是否已落库。
    const read = await zkReadFullRemoteRecordsForRecovery(ctx);
    if (!read.ok) {
      const detail = read.error && read.error.message ? '：' + read.error.message : '';
      return fail('pending', '回源读取失败，无法确认本次创建是否已落库' + detail);
    }
    const row = read.records.find((r) => r && r.id === id);
    if (!row) {
      if (certainty === 'rejected') return fail('rejected', '服务器明确拒绝创建（HTTP ' + causeStatus + '），且回源未见该记录');
      return fail('pending', '回源暂未看到本次创建的记录，服务器仍可能延迟提交');
    }
    if (typeof row.ciphertext !== 'string' || row.ciphertext !== ciphertext) {
      if (certainty === 'rejected') return fail('rejected', '服务器明确拒绝创建（HTTP ' + causeStatus + '）；回源发现同 ID 记录的内容与本次提交的密文不一致', { conflict: true });
      return fail('pending', '回源发现同 ID 记录的内容与本次提交的密文不一致，无法确认是本次创建', { conflict: true });
    }
    let dec;
    try {
      dec = await zkDecryptRecoveryRecord(row, ctx);
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      return fail('pending', '回源已见同 ID/密文的记录，但无法解密核验：' + ((err && err.message) || '格式无效'));
    }
    // 解密后的存储明文必须与本次提交完全一致（id + ciphertext + 解密内容三重核对）。
    if (AVZK.serializeStoredAccount(dec.data) !== plaintext) {
      return fail('pending', '回源同 ID/密文记录解密后的内容与本次提交不一致，无法确认是本次创建', { conflict: true });
    }
    zkForgetPendingCreate(id);
    return {
      status: 'confirmed', id, ciphertext, viaReadback: true, recovered: true,
      version: dec.version,
      createdAt: Number(row.createdAt) || Number(data.created_at) || 0,
      updatedAt: Number(row.updatedAt) || Number(data.updated_at) || 0,
      cause: cause || null,
    };
  }

  let res;
  try {
    res = await apiFetch('/api/zk/records', { method: 'POST', body: JSON.stringify({ id, ciphertext }) });
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    const certainty = zkWriteFailureCertainty(err);
    const status = Number(err && err.status);
    if (certainty === 'rejected') {
      // 409 record_exists 表示同 ID 记录已存在（可能是本客户端更早一次其实已落库的延迟尝试）：回源确认是否就是本次密文。
      if (status === 409) return await settleByReadback(err, certainty);
      return { status: 'rejected', id, ciphertext, cause: err, reason: '服务器明确拒绝创建（HTTP ' + status + '）：' + ((err && err.message) || '请求被拒绝') };
    }
    // status 0/408/425/429/5xx、连接重置/超时、响应解析失败等：结果不确定，强制回源核对。
    return await settleByReadback(err, certainty);
  }
  zkRequireContext(ctx);
  const rec = res && res.record;
  const returnedVersion = Number(rec && rec.version);
  if (!rec || rec.id !== id || !Number.isInteger(returnedVersion) || returnedVersion < 1) {
    // 2xx 却缺/坏 record：同样不可核验，不能当成功也不能当失败，回源按 id+ciphertext 核对。
    const unknown = Object.assign(new Error('服务器未返回可核验的创建结果'), { code: 'CREATE_OUTCOME_UNKNOWN' });
    return await settleByReadback(unknown, 'uncertain');
  }
  zkForgetPendingCreate(id);
  return {
    status: 'confirmed', id, ciphertext, viaReadback: false,
    version: returnedVersion,
    createdAt: Number(rec.createdAt) || Number(data.created_at) || 0,
    updatedAt: Number(rec.updatedAt) || Number(data.updated_at) || 0,
  };
}

async function zkUpdateAccountRecord(id, version, data, ctx) {
  zkRequireContext(ctx);
  const plaintext = AVZK.serializeStoredAccount(data);
  if (new TextEncoder().encode(plaintext).length > 20000) throw new Error('这条记录内容过长，超过单条密文容量限制');
  const ciphertext = await AVZK.encryptRecord(ctx.vaultKey, id, plaintext);
  zkRequireContext(ctx);
  let res;
  try {
    res = await apiFetch('/api/zk/records/' + encodeURIComponent(id), {
      method: 'PUT',
      body: JSON.stringify({ ciphertext, version: Number(version) || 1 }),
    });
  } catch (err) {
    // M-4 残留：fetch 抛错只说明「没拿到可用响应」，不等于服务器未提交（响应可能在提交后丢失）。
    // 保留原始异常并附上真实的不确定信号；只有明确的 HTTP 4xx 拒绝才可证明未应用。
    if (err && typeof err === 'object') err.updateOutcomeUnknown = !zkResponseProvablyRejected(err);
    throw err;
  }
  zkRequireContext(ctx);
  const rec = res && res.record;
  const expectedVersion = (Number(version) || 1) + 1;
  // 不再用 `version + 1` 伪造成功回包元数据：2xx 却缺/坏 record 时同样属于「结果待确认」。
  if (!rec || rec.id !== id || !Number.isInteger(Number(rec.version)) || Number(rec.version) !== expectedVersion) {
    const unknown = new Error('服务器未返回可核验的更新结果，写入是否生效待回源确认');
    unknown.code = 'UPDATE_OUTCOME_UNKNOWN';
    unknown.updateOutcomeUnknown = true;
    throw unknown;
  }
  return { id, version: Number(rec.version), updatedAt: Number(rec.updatedAt) || data.updated_at };
}

async function zkDeleteAccountRecord(id, version, ctx) {
  zkRequireContext(ctx);
  const res = await apiFetch('/api/zk/records/' + encodeURIComponent(id) + '?version=' + encodeURIComponent(String(version)), { method: 'DELETE' });
  zkRequireContext(ctx);
  return res || { ok: true };
}

/* M-4 残留：剥离 PUT 的结果不确定时，先回源读取真实密文/版本/标签；回源只用于识别「已确认成功」或维持 pending。 */
async function zkReadFullRemoteRecordsForRecovery(ctx) {
  let lastErr = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    zkRequireContext(ctx);
    try {
      const data = await apiFetch('/api/zk/records');
      zkRequireContext(ctx);
      if (!data || data.full !== true || !Array.isArray(data.records)) throw new Error('回源未返回完整密文快照');
      return { ok: true, records: data.records };
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      lastErr = err;
      // 响应丢失后连接可能只是瞬断；重试一次。仍失败则保持「不确定」，由调用方保留新副本并如实上报。
      if (attempt === 0) await new Promise((resolve) => setTimeout(resolve, 80));
    }
  }
  return { ok: false, error: lastErr };
}

async function zkDecryptRecoveryRecord(row, ctx) {
  if (!row || typeof row.id !== 'string' || typeof row.ciphertext !== 'string' || !Number.isInteger(Number(row.version))) {
    throw new Error('回源记录元数据或密文无效');
  }
  const text = await AVZK.decryptRecord(ctx.vaultKey, row.id, row.ciphertext);
  zkRequireContext(ctx);
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw new Error('回源密文解密后不是有效 JSON'); }
  const data = AVZK.normalizeStoredAccount(parsed);
  return { data, version: Number(row.version), updatedAt: Number(row.updatedAt) || data.updated_at || 0 };
}

/**
 * 读取服务器上的原记录 + 刚创建的新记录，解密后按 version / 密文内容 / 目标标签判定剥离结果：
 *  - applied：原记录 version 已前进且已剥离目标标签，新记录可核验 → 保留新记录并计确认成功（recovered）；
 *  - pending（observedOld）：回源暂见原记录 version 未前进且仍带目标标签 → 不能证明剥离未提交！延迟的 PUT 仍可能
 *    正在服务器处理中，随后才落库。这里只报告观察结果，绝不授权删除新记录；
 *  - unknown：回源失败、缺失、解密失败、并发导致的状态不一致、新记录内容/版本不符 → 同样一律不删新记录。
 * 自动补偿 DELETE 只允许在服务器明确 4xx 拒绝（非 408/425/429）的确定拒绝分支，与本函数无关。
 */
async function zkInspectDetachOutcome({ sourceId, sourceVersion, targetLower, created, freshData, ctx }) {
  const read = await zkReadFullRemoteRecordsForRecovery(ctx);
  if (!read.ok) {
    const detail = read.error && read.error.message ? '：' + read.error.message : '';
    return { outcome: 'unknown', reason: '回源读取失败' + detail, newPresent: null };
  }
  const sourceRow = read.records.find((r) => r && r.id === sourceId);
  const newRow = read.records.find((r) => r && r.id === created.id);
  if (!newRow) {
    return { outcome: 'unknown', reason: '回源未找到刚创建的新记录，无法确认副本存在', newPresent: false };
  }
  let newDec;
  try {
    newDec = await zkDecryptRecoveryRecord(newRow, ctx);
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    return { outcome: 'unknown', reason: '新记录无法解密/格式无效，无法核验副本内容', newPresent: true };
  }
  const expectedNewPlain = AVZK.serializeStoredAccount(freshData);
  const actualNewPlain = AVZK.serializeStoredAccount(newDec.data);
  const newVerified = newDec.version === created.version && actualNewPlain === expectedNewPlain;
  const baseNew = { newPresent: true, newVerified, newData: newDec.data, newVersion: newDec.version };
  if (!sourceRow) return { outcome: 'unknown', reason: '回源未找到原记录，无法确认其标签与版本', ...baseNew };
  let srcDec;
  try {
    srcDec = await zkDecryptRecoveryRecord(sourceRow, ctx);
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    return { outcome: 'unknown', reason: '原记录无法解密/格式无效，无法确认是否已剥离', ...baseNew };
  }
  const sourceHasTarget = srcDec.data.tags.some((t) => String(t).toLowerCase() === targetLower);
  if (srcDec.version === sourceVersion && sourceHasTarget) {
    if (!newVerified) return { outcome: 'unknown', reason: '回源确认原记录未应用剥离，但新记录内容/版本与创建结果不一致，不能安全补偿删除', ...baseNew };
    return { outcome: 'pending', observedOld: true, reason: '回源暂见原记录版本未前进且仍保留目标标签', newVersion: newDec.version };
  }
  if (srcDec.version > sourceVersion && !sourceHasTarget) {
    if (!newVerified) return { outcome: 'unknown', reason: '原记录已剥离目标标签，但新记录内容/版本与创建结果不一致，无法确认导入副本', ...baseNew };
    return { outcome: 'applied', sourceData: srcDec.data, sourceVersion: srcDec.version, newData: newDec.data, newVersion: newDec.version };
  }
  if (srcDec.version > sourceVersion && sourceHasTarget) {
    return { outcome: 'unknown', reason: '原记录版本已前进但仍保留目标标签（可能被其他端并发修改），不能确认剥离已生效', ...baseNew };
  }
  if (srcDec.version === sourceVersion && !sourceHasTarget) {
    return { outcome: 'unknown', reason: '原记录版本未前进却已不含目标标签（回源状态不一致），不能确认已生效或未应用', ...baseNew };
  }
  return { outcome: 'unknown', reason: '原记录回源版本异常（' + srcDec.version + '），无法确认剥离结果', ...baseNew };
}

async function zkSaveAccountFromForm(id, payload) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  let existing = null;
  if (id) {
    existing = state.accounts.find((a) => a.id === id);
    if (!existing) throw Object.assign(new Error('这条记录已不存在，可能已在其他设备删除'), { status: 404 });
    if (existing.broken) throw new Error('这条记录无法用当前 VaultKey 解密，不能编辑');
  }
  const raw = {
    account: payload.account,
    email: payload.email,
    password: payload.password,
    totp_secret: payload.totp_secret,
    totp_algorithm: payload.totp_algorithm,
    totp_digits: payload.totp_digits,
    totp_period: payload.totp_period,
    tags: payload.tags,
  };
  if (id && payload.clear_totp) raw.clear_totp = true;
  const norm = AVZK.normalizeAccountInput(raw, existing ? { ...existing } : null);
  if (norm.error) throw new Error(norm.error);
  const now = zkNowMs();
  const plain = { ...norm.data, created_at: existing ? (existing.created_at || now) : now, updated_at: now };
  let saved;
  if (id) {
    saved = await zkUpdateAccountRecord(id, existing.version || 1, plain, ctx);
    if (!zkReplaceLocalAccount(id, plain, saved.version, ctx)) return { created: false, stale: true };
  } else {
    const created = await zkCreateAccountRecord(plain, undefined, ctx);
    if (created.status === 'pending') {
      // Finding B：新增可能已经/即将在服务器落库，绝不能提示“保存失败”诱导用户换 UUID 重试。
      const pendingErr = new Error('新增结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建并稍后落库。已保留本次尝试信息用于后续刷新核对，未计入成功，也不会自动重试。请刷新核对真实状态；确认前不要重复保存，以免生成重复记录。');
      pendingErr.code = 'CREATE_OUTCOME_PENDING';
      pendingErr.createPending = true;
      throw pendingErr;
    }
    if (created.status === 'rejected') {
      const rejectedErr = new Error('新增未成功：' + created.reason + '。本次创建未写入，原记录未受影响。');
      rejectedErr.code = 'CREATE_REJECTED';
      rejectedErr.createRejected = true;
      rejectedErr.status = created.cause && created.cause.status;
      rejectedErr.data = created.cause && created.cause.data;
      throw rejectedErr;
    }
    saved = created;
    if (!zkAddLocalAccount(saved.id, plain, saved.version, ctx)) return { created: true, stale: true, id: saved.id };
  }
  // 新标签并入自定义标签列表并加密写回 zk_tags；失败时如实提示，但已保存的账号不回滚。
  let nextTags = state.tags.slice();
  let tagsAdded = false;
  for (const t of plain.tags) {
    if (!nextTags.some((x) => x.toLowerCase() === t.toLowerCase())) { nextTags.push(t); tagsAdded = true; }
  }
  if (tagsAdded) {
    try {
      const persisted = await zkPersistTags(nextTags, ctx, { mergeOnConflict: true });
      if (!zkContextAlive(ctx)) throw zkStaleError();
      state.tags = zkUnionTags(state.tags, persisted.tags);
      if (persisted.capacityWarning) toast('账号已保存；但' + persisted.capacityWarning + '。请核对标签目录，必要时清理标签后重试。', 'error');
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      // 容量冲突时不要把截断后的本地列表伪装成已同步；保留原目录，明确提示账号已保存但标签目录未写入。
      if (!(err && err.code === 'TAGS_CAPACITY_CONFLICT')) state.tags = AVZK.normalizeTags(nextTags);
      toast('账号已保存，但标签列表未能同步到服务器：' + (err.message || '请稍后重试'), 'error');
    }
  }
  if (!zkContextAlive(ctx)) throw zkStaleError();
  if (plain.totp_secret) requestTotp([saved.id]);
  return { created: !id, id: saved.id, viaReadback: saved.viaReadback === true };
}

function zkUnionTags(base, extra) {
  const out = Array.isArray(base) ? base.slice() : [];
  for (const t of extra || []) {
    if (typeof t !== 'string') continue;
    if (!out.some((x) => x.toLowerCase() === t.toLowerCase())) out.push(t);
  }
  return AVZK.normalizeTags(out);
}

/** 全量拉取 /api/zk/records 并在内存解密。epoch 变化（锁定/切换）返回 null；任何一条 GCM 失败只标记该条 broken。 */
async function zkFetchSnapshot(vaultKey, epoch) {
  const data = await apiFetch('/api/zk/records');
  if (epoch !== state.zk.epoch || !state.authenticated) return null;
  if (!data || !Array.isArray(data.records) || data.full !== true) throw new Error('服务器未返回完整的 v3 密文快照');
  syncClock(data.serverNow);
  const accounts = [];
  let failCount = 0;
  let tagsBroken = false;
  for (const row of data.records) {
    const id = row && typeof row.id === 'string' ? row.id : '';
    const version = Number(row && row.version) || 1;
    const createdAt = Number(row && row.createdAt) || 0;
    const updatedAt = Number(row && row.updatedAt) || 0;
    try {
      if (!id || typeof row.ciphertext !== 'string') throw new Error('记录元数据无效');
      const text = await AVZK.decryptRecord(vaultKey, id, row.ciphertext);
      if (epoch !== state.zk.epoch || !state.authenticated) return null;
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error('明文不是有效 JSON');
      }
      const rec = AVZK.normalizeStoredAccount(parsed);
      accounts.push({
        ...rec,
        id,
        version,
        created_at: rec.created_at || createdAt || 0,
        updated_at: rec.updated_at || updatedAt || rec.created_at || createdAt || 0,
        has_totp: Boolean(rec.totp_secret),
        broken: false,
        encryption_version: 'v3',
      });
    } catch {
      failCount++;
      accounts.push({
        id: id || 'invalid-row-' + accounts.length,
        version,
        account: '',
        email: '',
        password: '',
        totp_secret: '',
        totp_algorithm: 'SHA1',
        totp_digits: 6,
        totp_period: 30,
        tags: [],
        created_at: createdAt,
        updated_at: updatedAt,
        has_totp: false,
        broken: true,
        encryption_version: 'unknown',
      });
    }
  }
  let tags = [];
  if (typeof data.tagsCiphertext === 'string' && data.tagsCiphertext) {
    try {
      const decoded = await AVZK.decryptTags(vaultKey, data.tagsCiphertext);
      if (epoch !== state.zk.epoch || !state.authenticated) return null;
      tags = AVZK.normalizeTags(decoded);
    } catch {
      tagsBroken = true;
    }
  }
  if (epoch !== state.zk.epoch || !state.authenticated) return null;
  // 与旧版一致：账号里出现但标签列表未列出的标签也并入显示分组。
  const merged = [];
  const seen = new Set();
  for (const t of tags) { if (!seen.has(t.toLowerCase())) { seen.add(t.toLowerCase()); merged.push(t); } }
  for (const a of accounts) {
    if (a.broken) continue;
    for (const t of a.tags || []) { if (!seen.has(t.toLowerCase())) { seen.add(t.toLowerCase()); merged.push(t); } }
  }
  const tagsVersion = Number.isInteger(data.tagsVersion) ? data.tagsVersion : 0;
  // Finding B：此前结果待确认的创建尝试，若全量回源出现同 ID 且密文逐字节一致的记录，说明延迟提交已落库 → 清除 pending。
  // 只比对 id+ciphertext（非明文）；密文不同的同 ID 记录不属于本次尝试，保持 pending，绝不据此认领或删除。
  let pendingConfirmed = 0;
  if (Array.isArray(state.zk.pendingCreates) && state.zk.pendingCreates.length > 0) {
    const rowById = new Map();
    for (const row of data.records) if (row && typeof row.id === 'string') rowById.set(row.id, row);
    const stillPending = [];
    for (const p of state.zk.pendingCreates) {
      const row = p ? rowById.get(p.id) : null;
      if (row && typeof row.ciphertext === 'string' && row.ciphertext === p.ciphertext) pendingConfirmed++;
      else stillPending.push(p);
    }
    state.zk.pendingCreates = stillPending;
  }
  return { accounts, tags: AVZK.normalizeTags(merged), failCount, tagsBroken, cursor: Number(data.cursor) || 0, tagsVersion, pendingConfirmed };
}

function zkApplySnapshot(snap) {
  state.accounts = snap.accounts;
  state.tags = snap.tags;
  state.decryptFailedCount = snap.failCount;
  state.legacyV1Count = 0;
  state.zk.cursor = snap.cursor || 0;
  state.zk.tagsVersion = Number.isInteger(snap.tagsVersion) ? snap.tagsVersion : 0;
  state.zk.tagsBroken = Boolean(snap.tagsBroken);
  // L-2：刷新/回源后种子、算法、周期可能已变；旧 TOTP 码与旧显示缓存全部作废，由当前页重新计算。
  state.totpMap = {};
  resetTotpRequests();
  clearRevealedSecrets();
  if (state.scope !== '__OVERVIEW__' && state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__') {
    if (!state.tags.some((t) => t.toLowerCase() === String(state.scope).toLowerCase())) state.scope = '__OVERVIEW__';
  }
  updateBanners();
  if (snap.tagsBroken) toast('标签密文无法用当前 VaultKey 解密或被损坏，标签分组暂不可用。', 'error');
}

async function loadZkAccounts() {
  if (!zkIsActive() || !state.zk.vaultKey || !state.zk.unlocked) return null;
  const epoch = state.zk.epoch;
  const vaultKey = state.zk.vaultKey;
  $('loadingBanner').classList.remove('hidden');
  try {
    const snap = await zkFetchSnapshot(vaultKey, epoch);
    if (!snap || epoch !== state.zk.epoch || !state.authenticated || !state.zk.unlocked || state.zk.vaultKey !== vaultKey) return null;
    zkApplySnapshot(snap);
    render();
    startTotpLoop();
    if (snap.pendingConfirmed > 0) toast('此前待确认的新增有 ' + snap.pendingConfirmed + ' 条已回源确认落库，已纳入列表');
    return snap;
  } catch (err) {
    if (!state.serviceDown && epoch === state.zk.epoch && state.authenticated) toast(err.message || '加载失败', 'error');
    return null;
  } finally {
    $('loadingBanner').classList.add('hidden');
  }
}

/** v3 文本导入：解析、合并、逐条加密写回全部在客户端完成。 */
async function zkRunImport(text, scope) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  const parsed = AVZK.parseTextImport(text, scope);
  if (parsed.error) throw new Error(parsed.error);
  const targetTag = parsed.targetTag;
  const targetTags = parsed.targetTags;
  // M-3：按现有记录解析写入计划；同批 `Alice` 与 `alice@example.com` 命中的是同一源 ID，只生成一个 matched 计划，
  // 后行覆盖密码/显式字段，缺失的邮箱/TOTP 由前行与现有记录保留（合批去重）；新记录在 fresh 中。
  const plan = AVZK.planTextImport(parsed, state.accounts, targetTag);
  let imported = 0;
  let updated = 0;
  let failed = 0;
  let detachFailures = 0;
  let compensated = 0;
  let recoveredDetaches = 0;
  let pendingDetaches = 0;
  let pendingCreates = 0;
  let recoveredCreates = 0;
  const errors = parsed.errors.slice();
  for (const entry of plan.matched) {
    zkRequireContext(ctx);
    const current = state.accounts.find((a) => a.id === entry.id && !a.broken);
    if (!current) {
      failed++;
      errors.push('「' + (entry.incoming.account || entry.incoming.email || '未命名账号') + '」写入失败：原记录已不存在');
      continue;
    }
    const label = current.account || current.email || entry.incoming.account || entry.incoming.email || '未命名账号';
    const now = zkNowMs();
    try {
      const curTags = AVZK.normalizeTags(current.tags || []);
      const merged = AVZK.withAccountTimestamps({ ...AVZK.mergeImportedAccount(current, entry.incoming), tags: targetTags }, current, now);
      if (curTags.length > 1 && targetTag !== '__UNTAGGED__') {
        // M-4 create-first：先创建新记录，成功后再条件更新旧记录（剥离目标标签）；旧记录若失败则尽量补偿删除新记录。
        // 这样旧记录在 POST 失败时不会提前丢失目标标签；只有完整成功才计入 updated。
        const remainingTags = curTags.filter((t) => t.toLowerCase() !== targetTag.toLowerCase());
        const freshData = AVZK.withAccountTimestamps({ ...merged, tags: targetTags }, null, now);
        let created;
        try {
          created = await zkCreateAccountRecord(freshData, undefined, ctx);
        } catch (err) {
          if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
          failed++;
          errors.push('「' + label + '」写入失败：' + ((err && err.message) || '未知错误') + '（创建请求未发出，原记录与标签未被改动）');
          continue;
        }
        if (created.status === 'rejected') {
          // 只有服务器明确 4xx 拒绝才可确定未创建；此时尚未发 detach，旧记录/标签原样保留。
          failed++;
          errors.push('「' + label + '」写入失败：' + created.reason + '；未开始剥离旧记录，原记录与标签未被改动');
          continue;
        }
        if (created.status === 'pending') {
          // Finding B：创建结果不确定（响应丢失/超时/5xx 且回源暂未见）→ 不得开始 detach、不得断言未写入、不得自动重试。
          pendingCreates++;
          failed++;
          errors.push('「' + label + '」创建结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建，新记录可能稍后落库。已保留本次尝试信息（ID 与密文已固定，不会自动重试或改用新 ID），未计入成功，也未开始剥离旧记录。请刷新核对真实状态；确认前不要重复导入或删除任何一方。');
          continue;
        }
        if (created.viaReadback) recoveredCreates++;
        const detached = AVZK.withAccountTimestamps({ ...current, tags: remainingTags }, current, now);
        try {
          const savedDetach = await zkUpdateAccountRecord(current.id, current.version || 1, detached, ctx);
          if (!zkReplaceLocalAccount(current.id, detached, savedDetach.version, ctx)) throw zkStaleError();
          if (!zkAddLocalAccount(created.id, freshData, created.version, ctx)) throw zkStaleError();
          updated++;
        } catch (err) {
          if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
          const uncertainOutcome = Boolean(err && err.updateOutcomeUnknown === true);
          if (uncertainOutcome) {
            // M-4 残留：PUT 已提交或仍在途中但响应丢失/不可核验时，catch 不等于未执行。先回源核验原记录+新记录。
            const recovery = await zkInspectDetachOutcome({
              sourceId: current.id,
              sourceVersion: current.version || 1,
              targetLower: targetTag.toLowerCase(),
              created,
              freshData,
              ctx,
            });
            if (recovery.outcome === 'applied') {
              // 最安全的可核验策略：新副本已创建且回源可解密核对；原记录版本已前进并确实剥离目标标签 → 保留新副本并计成功。
              if (!zkReplaceLocalAccount(current.id, recovery.sourceData, recovery.sourceVersion, ctx)) throw zkStaleError();
              if (!zkAddLocalAccount(created.id, recovery.newData, recovery.newVersion, ctx)) throw zkStaleError();
              updated++;
              recoveredDetaches++;
              continue;
            }
            // 除「已确认生效」外的所有结果（包括回源暂见旧状态 observedOld、回源失败、状态不一致）都只能是待确认：
            // 延迟的 PUT 仍可能在服务器落库，绝不能把“即时回源未见提交”当作删除新副本的依据。保留新旧两副本，不计成功。
            detachFailures++;
            pendingDetaches++;
            failed++;
            let keptLocal = false;
            if (recovery.newPresent === true && recovery.newData) {
              // 回源已读到新记录并解密成功，但源记录状态/新记录版本与内容无法完成闭环：保留实际读到的副本。
              if (zkAddLocalAccount(created.id, recovery.newData, recovery.newVersion, ctx)) keptLocal = true;
            } else if (recovery.newPresent === null || recovery.newPresent === undefined) {
              // 回源读取失败：POST 的 2xx 已确认创建过新副本，先按已确认的创建结果保留在本地，等待回源刷新核对。
              if (zkAddLocalAccount(created.id, freshData, created.version, ctx)) keptLocal = true;
            }
            const why = recovery.reason || '回源状态无法判定';
            if (recovery.observedOld) {
              errors.push('「' + label + '」多标签拆分结果待确认：剥离请求的结果不确定（' + ((err && err.message) || '未知错误') + '），' + why + '；但服务器仍可能正在处理该剥离请求，不能据此认定未应用。已保留新副本' + (keptLocal ? '' : '（回源暂未能核验其内容）') + '，未计入成功，也未重试剥离或删除任何一方。请刷新核对真实状态；确认前不要删除新副本。');
            } else if (keptLocal) {
              errors.push('「' + label + '」多标签拆分仅部分完成、需回源确认：新副本已保留，但无法确认原记录是否已剥离目标标签（' + why + '）；未计入成功。请稍后刷新或回源核对真实状态，确认前不要删除新副本。');
            } else {
              errors.push('「' + label + '」多标签拆分状态不明、需回源确认：' + why + '；未确认新副本仍存在，未计入成功。请回源核对该记录，确认前不要删除任何一方。');
            }
            continue;
          }
          detachFailures++;
          failed++;
          // 确定拒绝：只有服务器明确 4xx（非 408/425/429）拒绝了剥离，才允许补偿删除刚创建的新记录。
          // 补偿失败/响应不确定也要如实报告，并由末尾 loadZkAccounts 回源展示真实状态。
          const deleteVersion = created.version;
          let deleteOk = false;
          let deleteErrText = '';
          let deleteProvablyRejected = false;
          try {
            await zkDeleteAccountRecord(created.id, deleteVersion, ctx);
            deleteOk = true;
            compensated++;
          } catch (ce) {
            if (!zkContextAlive(ctx) || (ce && ce.code === 'STALE_CONTEXT')) throw zkStaleError();
            deleteErrText = (ce && ce.message) || '补偿删除未获确认';
            deleteProvablyRejected = zkResponseProvablyRejected(ce);
          }
          const reason = (err && err.status === 409) ? '原记录版本冲突（409）' : ((err && err.message) || '旧记录剥离标签失败');
          if (deleteOk) {
            errors.push('「' + label + '」多标签拆分未完成：' + reason + '；已补偿删除刚创建的新记录，回源确认原记录及其原标签保持完整，未计入成功。请刷新后重试。');
          } else if (deleteProvablyRejected) {
            errors.push('「' + label + '」多标签拆分未完成：' + reason + '；补偿删除新记录被服务器拒绝（' + deleteErrText + '），服务器可能留下一条重复的新记录，已回源刷新，请人工核对。');
          } else {
            errors.push('「' + label + '」多标签拆分未完成：' + reason + '；补偿删除新记录的响应不确定（' + deleteErrText + '），新记录可能仍存在，已回源刷新，请人工核对。');
          }
          continue;
        }
      } else {
        const saved = await zkUpdateAccountRecord(current.id, current.version || 1, merged, ctx);
        if (!zkReplaceLocalAccount(current.id, merged, saved.version, ctx)) throw zkStaleError();
        updated++;
      }
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      failed++;
      errors.push('「' + label + '」写入失败：' + ((err && err.message) || '未知错误'));
    }
  }
  for (const item of plan.fresh) {
    zkRequireContext(ctx);
    const now = zkNowMs();
    const freshLabel = item.data.account || item.data.email || '未命名账号';
    const freshData = AVZK.withAccountTimestamps(item.data, null, now);
    let created;
    try {
      created = await zkCreateAccountRecord(freshData, undefined, ctx);
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      failed++;
      // 仅发送前的本地校验/加密异常会抛到这里：请求未构造，属确定未写入。
      errors.push('「' + freshLabel + '」写入失败：' + ((err && err.message) || '未知错误') + '（创建请求未发出）');
      continue;
    }
    if (created.status === 'pending') {
      pendingCreates++;
      failed++;
      errors.push('「' + freshLabel + '」创建结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建，新记录可能稍后落库。已保留本次尝试信息（ID 与密文已固定，不会自动重试或改用新 ID），未计入成功。请刷新核对真实状态；确认前不要重复导入，以免生成重复记录。');
      continue;
    }
    if (created.status === 'rejected') {
      failed++;
      errors.push('「' + freshLabel + '」写入失败：' + created.reason + '；本次未创建任何记录');
      continue;
    }
    try {
      if (!zkAddLocalAccount(created.id, freshData, created.version, ctx)) throw zkStaleError();
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      failed++;
      errors.push('「' + freshLabel + '」本地列表更新失败：' + ((err && err.message) || '未知错误'));
      continue;
    }
    imported++;
    if (created.viaReadback) recoveredCreates++;
  }
  let tagsError = '';
  if ((imported > 0 || updated > 0) && targetTags.length > 0) {
    zkRequireContext(ctx);
    const union = zkUnionTags(state.tags, targetTags);
    if (union.length !== state.tags.length) {
      try {
        const saved = await zkPersistTags(union, ctx, { mergeOnConflict: true });
        if (!zkContextAlive(ctx)) throw zkStaleError();
        state.tags = zkUnionTags(state.tags, saved.tags);
        // 合并触发容量取舍时不得当作无冲突完整成功：把被取舍的服务器标签如实带到导入结果提示里。
        if (saved.capacityWarning) tagsError = saved.capacityWarning + '；请核对标签目录';
      } catch (err) {
        if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
        tagsError = (err && err.message) || '标签列表保存失败';
        state.tags = union;
      }
    }
  }
  zkRequireContext(ctx);
  // 无论有无冲突/失败都回源重建（锁后仅允许新会话回源；这里 ctx 仍有效）。
  await loadZkAccounts();
  if (!zkContextAlive(ctx)) throw zkStaleError();
  return {
    total: parsed.total, imported, updated, failedCount: errors.length, errors: errors.slice(0, 20), tagsError,
    dedupedInBatch: plan.dedupedInBatch, aliasDeduped: plan.aliasDeduped, detachFailures, compensated, recoveredDetaches, pendingDetaches,
    pendingCreates, recoveredCreates,
  };
}

/** v3 加密备份恢复：只把已解密的记录重新加密为新的 v3 密文；409/404 如实计入冲突，不声称全部成功。 */
async function zkRestoreBackupRecords(normalized, mode) {
  const ctx = zkRequestContext();
  zkRequireContext(ctx);
  const out = {
    imported: 0, skipped: 0, overwritten: 0, conflicts: 0, failed: 0, errors: [], tagsError: '',
    tagsWarning: '', capacityWarning: '', droppedTags: [], recordTagsTruncated: [], pendingCreates: 0, recoveredCreates: 0, requestedTagCount: 0,
  };
  // 仅基于恢复前已有记录的 ID 快照判定冲突，不按邮箱跨服务回退，也不把同批新创建的记录纳入后续匹配。
  const existingById = new Map();
  for (const item of state.accounts) {
    if (item && item.id) existingById.set(item.id, item);
  }
  const reservedCreateIds = new Set(existingById.keys());
  for (const rec of normalized.records) {
    zkRequireContext(ctx);
    const label = rec.data.account || rec.data.email || rec.sourceId || '未命名账号';
    try {
      const existing = rec.sourceId ? (existingById.get(rec.sourceId) || null) : null;
      if (existing && mode === 'skip') { out.skipped++; continue; }
      const now = zkNowMs();
      if (existing && mode === 'overwrite') {
        const data = { ...rec.data, updated_at: now };
        const saved = await zkUpdateAccountRecord(existing.id, existing.version || 1, data, ctx);
        if (!zkReplaceLocalAccount(existing.id, data, saved.version, ctx)) throw zkStaleError();
        existingById.set(existing.id, { ...existing, version: saved.version });
        out.overwritten++;
        continue;
      }
      // 新建：无冲突时尽量保留源 ID 以保证重复恢复幂等；merge-new 或 ID 已被占用时生成新 UUID。
      let preferredId;
      if (mode !== 'merge-new' && rec.sourceId && !reservedCreateIds.has(rec.sourceId)) {
        preferredId = rec.sourceId;
        reservedCreateIds.add(preferredId);
      }
      const data = existing ? { ...rec.data, updated_at: now } : { ...rec.data };
      const created = await zkCreateAccountRecord(data, preferredId, ctx);
      if (created.status === 'pending') {
        // Finding B：备份恢复创建结果不确定 → 待确认（不报写入失败、不自动重试/换 UUID、不谎称未写入）。
        out.pendingCreates++;
        out.errors.push('「' + label + '」创建结果待确认：' + created.reason + '；服务器仍可能正在处理本次创建，新记录可能稍后落库。已保留本次尝试信息（ID 与密文已固定，不会自动重试或改用新 ID），未计入成功。请刷新核对真实状态；确认前不要重复导入，以免生成重复记录。');
        continue;
      }
      if (created.status === 'rejected') {
        out.failed++;
        out.errors.push('「' + label + '」写入失败：' + created.reason);
        continue;
      }
      if (!zkAddLocalAccount(created.id, data, created.version, ctx)) throw zkStaleError();
      out.imported++;
      if (created.viaReadback) out.recoveredCreates++;
    } catch (err) {
      if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
      if (err && (err.status === 409 || err.status === 404)) {
        out.conflicts++;
        out.errors.push('「' + label + '」' + (err.status === 409 ? '版本冲突，未覆盖' : '匹配记录已不存在，未写入'));
      } else {
        out.failed++;
        out.errors.push('「' + label + '」写入失败：' + ((err && err.message) || '未知错误'));
      }
    }
  }
  // M-5 残留（备份恢复容量）：先收集归一化前的完整并集（已有目录 → 备份顶层完整标签 → 记录标签 → 被单条截断的标签证据），
  // 绝不能在送入 zkPersistTags 之前就 normalizeTags 截到 20，否则超出的标签静默消失、无从告警。
  const rawUnion = [];
  const unionSeen = new Set();
  const pushUnion = (t) => {
    if (typeof t !== 'string') return;
    const trimmed = t.trim();
    if (!trimmed) return;
    const key = trimmed.toLowerCase();
    if (unionSeen.has(key)) return;
    unionSeen.add(key);
    rawUnion.push(trimmed);
  };
  for (const t of state.tags || []) pushUnion(t);
  for (const t of normalized.tagsAll || normalized.tags || []) pushUnion(t);
  for (const rec of normalized.records) for (const t of rec.data.tags || []) pushUnion(t);
  for (const t of normalized.recordDroppedTags || []) pushUnion(t);
  const tagLimit = AVZK.LIMITS.tagsPerAccount;
  const requestedAll = zkNormalizedTagNamesAll(rawUnion);
  const desired = requestedAll.slice(0, tagLimit);
  out.requestedTagCount = requestedAll.length;
  out.recordTagsTruncated = Array.isArray(normalized.recordDroppedTags) ? normalized.recordDroppedTags.slice() : [];
  try {
    // M-5：恢复标签为纯并入语义 → 409 合并最新服务器目录后重试，不删除其他端标签。
    // allowPartialCapacity：记录已恢复后目录仍硬上限 20；超出部分按优先级保留前 20 并必须用 droppedTags/capacityWarning 如实告警。
    const saved = await zkPersistTags(desired, ctx, { mergeOnConflict: true, requestedTags: requestedAll, allowPartialCapacity: true });
    if (!zkContextAlive(ctx)) throw zkStaleError();
    state.tags = zkUnionTags(state.tags, saved.tags);
    out.droppedTags = (saved.droppedTags || []).slice();
    out.capacityWarning = saved.capacityWarning || '';
    out.tagsWarning = saved.capacityWarning || '';
  } catch (err) {
    if (!zkContextAlive(ctx) || (err && err.code === 'STALE_CONTEXT')) throw zkStaleError();
    out.tagsError = (err && err.message) || '标签列表保存失败';
    state.tags = desired;
    // 即使目录写入失败，也把因容量未能纳入的标签清单带回给调用方（告警证据不能丢）。
    out.droppedTags = requestedAll.slice(tagLimit);
    if (out.droppedTags.length > 0) {
      out.capacityWarning = '标签目录已达上限（' + tagLimit + ' 个）：本次请求共涉及 ' + requestedAll.length + ' 个不同标签，未能纳入目录的标签「' + out.droppedTags.join('、') + '」';
      out.tagsWarning = out.capacityWarning;
    }
  }
  return out;
}

/* ---------- 扫码登录 v3：消费一次性二维码后解封 VaultKey（只在内存） ---------- */
async function completeQrLogin(q, seq, res) {
  if (q.seq !== seq || !q.active) return;
  const csrf = res.csrfToken;
  const qrToken = q.qrToken;
  const privateKey = q.zkPrivateKey;
  const sealed = res.zk_sealed_key;
  const serverSaidZk = res.zk_required === true;
  stopQrLoginFlow(true); // 丢弃临时私钥/令牌并停止轮询；本地 privateKey 仅在本函数闭包内继续使用
  state.csrfToken = csrf;
  syncClock(res.serverNow);
  setLoginMethod('qr');
  state.authenticated = true;
  let status;
  try {
    status = await apiFetch('/api/zk/status');
  } catch (err) {
    if (!state.serviceDown && state.authenticated) {
      await lockVault('扫码登录后无法确认保险箱加密状态，请重新扫码：' + (err.message || ''));
    }
    return;
  }
  if (!state.authenticated) return;
  applyZkStatus(status);
  if (!zkIsActive()) {
    if (serverSaidZk) {
      await lockVault('扫码响应与服务端加密状态不一致，请刷新页面后重新扫码');
      return;
    }
    state.zk.vaultKey = null;
    state.zk.unlocked = false;
    enterVault();
    toast('手机扫码登录成功');
    return;
  }
  // active：必须由本页临时私钥解封 VaultKey；任何缺失/解封失败都不回退到 v2，也不进入保险箱。
  let rawVaultKey = null;
  let vaultKey = null;
  try {
    AVZK.validateKeyBundle(state.zk.bundle);
    if (!privateKey) throw new Error('本页临时私钥已清除，请重新生成二维码');
    if (!sealed) throw new Error('服务器未返回零知识密钥材料');
    // keyCheck 是 VaultKey 的承诺值：解封函数内部重算并常量时间比对，空库也拒绝任意 32 字节注入。
    rawVaultKey = await AVZK.unsealQrVaultKey(privateKey, sealed, qrToken, state.zk.bundle);
    if (!state.authenticated) { AVZK.wipe(rawVaultKey); rawVaultKey = null; return; }
    if (!(await AVZK.verifyKeyCheck(rawVaultKey, state.zk.bundle))) throw new Error('解出的 VaultKey 未通过 keyCheck 校验');
    vaultKey = await AVZK.importVaultKey(rawVaultKey);
  } catch (err) {
    if (rawVaultKey) AVZK.wipe(rawVaultKey);
    if (state.authenticated) {
      await lockVault('零知识扫码登录失败：' + (err.message || '密钥解封失败') + '。请重新扫码');
    }
    return;
  } finally {
    if (rawVaultKey) AVZK.wipe(rawVaultKey);
  }
  if (!state.authenticated || !zkIsActive()) return;
  // VaultKey 确认：verifier 是用户密钥的校验值，无法由 VaultKey 反推；这里用解出的 VaultKey 对服务器数据做
  // AES-GCM 认证解密（密钥确认）。若存在记录却一条都解不开（或只有标签且解不开），视为密钥不匹配并拒绝进入。
  let snap;
  try {
    snap = await zkFetchSnapshot(vaultKey, state.zk.epoch);
  } catch (err) {
    if (!state.serviceDown && state.authenticated && !zkIsActive()) return;
    if (!state.serviceDown && state.authenticated) {
      await lockVault('零知识扫码登录失败：无法读取并校验保险箱数据（' + (err.message || '') + '），请重新扫码');
    }
    return;
  }
  if (!snap) return;
  const decryptedCount = snap.accounts.length - snap.failCount;
  if ((snap.accounts.length > 0 && decryptedCount === 0) || (snap.accounts.length === 0 && snap.tagsBroken)) {
    await lockVault('零知识扫码登录失败：收到的密钥无法解开保险箱数据，密钥校验未通过。请重新扫码');
    return;
  }
  state.zk.vaultKey = vaultKey;
  state.zk.unlocked = true;
  await enterZkVault(snap);
  toast('手机扫码登录成功');
}

/* ---------- Web 专属迁移：legacy → migrating → active ---------- */
function zkMigrateShowError(message) {
  const box = $('zkMigrateError');
  box.textContent = message;
  box.classList.remove('hidden');
}

function zkMigrateClearError() {
  const box = $('zkMigrateError');
  box.textContent = '';
  box.classList.add('hidden');
}

function zkSetMigrateBusy(busy) {
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2', 'zkMigrateAck', 'zkMigrateSubmitBtn', 'closeZkMigrateBtn', 'cancelZkMigrateBtn']) {
    const node = $(id);
    if (node) node.disabled = Boolean(busy);
  }
}

function resetZkMigrationDom() {
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2']) {
    const node = $(id);
    if (node) node.value = '';
  }
  const ack = $('zkMigrateAck');
  if (ack) ack.checked = false;
  const err = $('zkMigrateError');
  if (err) { err.textContent = ''; err.classList.add('hidden'); }
  const prog = $('zkMigrateProgress');
  if (prog) prog.classList.add('hidden');
  const fill = $('zkMigrateProgressFill');
  if (fill) fill.style.width = '0%';
  const bar = $('zkMigrateProgressBar');
  if (bar) bar.setAttribute('aria-valuenow', '0');
  const txt = $('zkMigrateProgressText');
  if (txt) txt.textContent = '';
  zkSetMigrateBusy(false);
}

function configureZkMigrateForm() {
  const migrating = state.zk.state === 'migrating';
  const corrupt = migrating && !state.zk.bundle;
  const block2 = $('zkMigrateUserKey2Block');
  const resume = $('zkMigrateResumeNotice');
  const running = Boolean(state.zk.migrating && state.zk.migrating.running);
  if (corrupt) {
    $('zkMigrateTitle').textContent = '零知识加密迁移状态异常';
    resume.textContent = '服务器处于迁移中状态，但没有可用的密钥包（zk_state_corrupt）。请勿重新生成新密钥；请联系管理员或从加密备份恢复。';
    resume.classList.remove('hidden');
    block2.classList.add('hidden');
    $('zkMigrateUserKeyLabel').textContent = '用户密钥';
    $('zkMigrateSubmitBtn').textContent = '无法继续';
    $('zkMigrateAckBlock').classList.add('hidden');
    $('zkMigrateSubmitBtn').disabled = true;
    return;
  }
  if (migrating) {
    $('zkMigrateTitle').textContent = '继续零知识加密迁移';
    resume.textContent = '检测到尚未完成的迁移：部分记录已转换为 v3 密文。请输入管理员密码和当初设置的用户密钥，用服务器上的密钥包解封 VaultKey 后继续处理剩余旧记录；已转换的行不会再次当作 v2 加密。';
    resume.classList.remove('hidden');
    block2.classList.add('hidden');
    $('zkMigrateUserKeyLabel').textContent = '用户密钥（解封已有密钥包）';
    $('zkMigrateUserKeyHint').textContent = '必须与迁移开始时设置的用户密钥一致；输入错误将无法解包，不能继续，也不会生成新密钥覆盖。';
    $('zkMigrateSubmitBtn').textContent = running ? '正在迁移…' : '验证并继续迁移';
    $('zkMigrateAckBlock').classList.remove('hidden');
  } else {
    $('zkMigrateTitle').textContent = '启用零知识加密';
    resume.classList.add('hidden');
    resume.textContent = '';
    block2.classList.remove('hidden');
    $('zkMigrateUserKeyLabel').textContent = '设置用户密钥';
    $('zkMigrateUserKeyHint').textContent = '只在本机参与 PBKDF2 派生，永不上传服务器；请使用独立于管理员密码、足够强的口令。会先做 Unicode NFKC 规范化。';
    $('zkMigrateSubmitBtn').textContent = running ? '正在迁移…' : '生成密钥并开始迁移';
    $('zkMigrateAckBlock').classList.remove('hidden');
  }
  $('zkMigrateSubmitBtn').disabled = Boolean(running);
}

async function openZkMigrateModal() {
  if (!state.authenticated) return;
  if (state.zk.migrating && state.zk.migrating.running) return;
  try {
    const st = await apiFetch('/api/zk/status');
    if (!state.authenticated) return;
    applyZkStatus(st);
  } catch (err) {
    if (!state.serviceDown) toast(err.message || '无法获取零知识迁移状态', 'error');
    return;
  }
  if (zkIsActive()) {
    toast('零知识加密已启用，无需迁移');
    updateZkMigrationEntry();
    return;
  }
  if (!$('settingsModal').classList.contains('hidden')) hideModal('settingsModal');
  resetZkMigrationDom();
  configureZkMigrateForm();
  openModal('zkMigrateModal', $('zkMigrateAdminPassword'));
}

function closeZkMigrateModal() {
  if (state.zk.migrating && state.zk.migrating.running) {
    toast('迁移正在进行，请等待完成；如需中断可刷新页面，稍后重新输入密钥续传。');
    return;
  }
  state.zk.migrating = null;
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2']) $(id).value = '';
  hideModal('zkMigrateModal');
}

function zkUpdateProgress(done, total, label) {
  const count = Number(total) || 0;
  const pct = count > 0 ? Math.max(0, Math.min(100, Math.round((Number(done) / count) * 100))) : 100;
  const bar = $('zkMigrateProgressBar');
  bar.setAttribute('aria-valuenow', String(pct));
  $('zkMigrateProgressFill').style.width = pct + '%';
  $('zkMigrateProgressText').textContent = (label ? label + ' ' : '') + '已转换 ' + Number(done) + ' / ' + count + ' 条';
}

/**
 * 迁移主循环：source → 每批 ≤20 加密提交 → 冲突重新 source（累计最多 5 轮）→ 全量 v3 解密核对条数/ID 摘要/字段 →
 * 通过后才加密自定义标签并 finalize。任何一步失败都抛错，服务器保持 migrating 供续传。
 */
async function zkRunMigration(session) {
  const MAX_CONFLICT_ROUNDS = 5;
  const token = session.token;
  const alive = () => state.zk.migrating === session && state.zk.migrating.token === token && state.authenticated && !state.serviceDown;
  const manifest = session.manifest;
  if (!manifest || typeof manifest.count !== 'number' || typeof manifest.digest !== 'string') throw new Error('服务器未返回有效的迁移清单');
  const expectedDigests = session.expected;
  let conflictRounds = 0;
  let totalConverted = 0;
  let lastSource = null;
  while (true) {
    if (!alive()) return;
    const src = await apiFetch('/api/zk/migration/source');
    if (!alive()) return;
    if (!src || !Array.isArray(src.records)) throw new Error('迁移源数据响应无效');
    if (src.manifest && (src.manifest.count !== manifest.count || src.manifest.digest !== manifest.digest)) {
      throw new Error('迁移清单与开始时冻结的清单不一致，已停止迁移');
    }
    lastSource = src;
    totalConverted = Number(src.convertedCount) || 0;
    zkUpdateProgress(totalConverted, manifest.count, '正在读取并加密旧记录…');
    if (src.records.length === 0) break;
    const queue = src.records.slice();
    while (queue.length > 0) {
      if (!alive()) return;
      const batch = queue.splice(0, 20);
      const chunk = [];
      for (const row of batch) {
        const id = row && row.id;
        const version = row && row.version;
        if (typeof id !== 'string' || !id || !Number.isInteger(version) || version < 1) throw new Error('迁移源记录缺少有效的 ID 或版本');
        let base;
        try {
          base = AVZK.normalizeStoredAccount(row.data);
        } catch (err) {
          throw new Error('迁移源记录 ' + id + ' 明文格式无效：' + (err.message || '无法规范化'));
        }
        const now = zkNowMs();
        const createdAt = base.created_at || now;
        const updatedAt = base.updated_at || createdAt;
        const plain = { ...base, created_at: createdAt, updated_at: updatedAt };
        const plaintext = AVZK.serializeStoredAccount(plain);
        const digest = await zkSha256Hex(plaintext);
        if (!alive()) return;
        const ciphertext = await AVZK.encryptRecord(session.vaultKey, id, plaintext);
        if (!alive()) return;
        expectedDigests.set(id, digest);
        chunk.push({ id, version, ciphertext });
      }
      const res = await apiFetch('/api/zk/migration/chunk', { method: 'POST', body: JSON.stringify({ records: chunk }) });
      if (!alive()) return;
      if (!res || !Array.isArray(res.results)) throw new Error('迁移分批响应无效');
      syncClock(res.serverNow);
      const byId = new Map(res.results.map((r) => [r && r.id, r]));
      let conflictInBatch = 0;
      for (const item of chunk) {
        const r = byId.get(item.id);
        if (r && r.ok === true) {
          totalConverted++;
        } else if (r && r.ok === false && r.reason === 'version_conflict') {
          conflictInBatch++;
          expectedDigests.delete(item.id);
        } else if (!r) {
          throw new Error('迁移分批响应缺少记录 ' + item.id + ' 的结果，请稍后重试续传');
        } else {
          throw new Error('迁移分批写入记录 ' + item.id + ' 失败：' + (r.reason || '未知原因'));
        }
      }
      if (totalConverted > manifest.count) throw new Error('迁移计数超过冻结清单，已停止迁移');
      zkUpdateProgress(totalConverted, manifest.count, conflictInBatch > 0 ? '有记录发生版本冲突，重新读取后重试…' : '正在加密并写入 v3 密文…');
      if (conflictInBatch > 0) {
        conflictRounds++;
        if (conflictRounds > MAX_CONFLICT_ROUNDS) {
          throw new Error('迁移期间记录持续发生版本冲突（已重试 ' + MAX_CONFLICT_ROUNDS + ' 轮），请稍后重新打开续传');
        }
        queue.length = 0; // 其余行版本可能也过期：丢弃当前快照剩余队列，重新 GET source
      }
    }
  }
  if (!alive()) return;
  // ---- 全量解密核对：条数、ID 摘要、每条明文可解析且字段完整/类型有效、本会话加密过的行逐字节摘要一致 ----
  zkUpdateProgress(totalConverted, manifest.count, '正在全量解密核对迁移结果…');
  const allData = await apiFetch('/api/zk/records');
  if (!alive()) return;
  syncClock(allData.serverNow);
  if (!allData || !Array.isArray(allData.records) || allData.full !== true) throw new Error('全量核对失败：服务器未返回完整的 v3 快照');
  const rows = allData.records;
  if (rows.length !== manifest.count) {
    throw new Error('全量核对失败：服务器有 ' + rows.length + ' 条记录，与冻结清单 ' + manifest.count + ' 条不一致，未完成启用');
  }
  const PROTOCOL_FIELDS = ['account', 'email', 'password', 'totp_secret', 'totp_algorithm', 'totp_digits', 'totp_period', 'tags', 'created_at', 'updated_at'];
  const idsSeen = new Set();
  const recordTags = [];
  for (const row of rows) {
    if (!alive()) return;
    if (!row || typeof row.id !== 'string' || typeof row.ciphertext !== 'string') throw new Error('全量核对失败：存在元数据无效的记录');
    if (idsSeen.has(row.id)) throw new Error('全量核对失败：存在重复的记录 ID ' + row.id);
    idsSeen.add(row.id);
    let text;
    try {
      text = await AVZK.decryptRecord(session.vaultKey, row.id, row.ciphertext);
    } catch {
      throw new Error('全量核对失败：记录 ' + row.id + ' 无法用 VaultKey 解密，未完成启用');
    }
    if (!alive()) return;
    const expected = expectedDigests.get(row.id);
    if (expected) {
      const actual = await zkSha256Hex(text);
      if (actual !== expected) throw new Error('全量核对失败：记录 ' + row.id + ' 解密后的明文与迁移源不一致，未完成启用');
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error('全量核对失败：记录 ' + row.id + ' 明文不是有效 JSON，未完成启用');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('全量核对失败：记录 ' + row.id + ' 明文不是对象');
    for (const field of PROTOCOL_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(parsed, field)) throw new Error('全量核对失败：记录 ' + row.id + ' 缺少协议字段 ' + field + '，未完成启用');
    }
    let norm;
    try {
      norm = AVZK.normalizeStoredAccount(parsed);
    } catch (err) {
      throw new Error('全量核对失败：记录 ' + row.id + ' 明文字段无效（' + (err.message || '解析失败') + '），未完成启用');
    }
    for (const t of norm.tags || []) recordTags.push(t);
  }
  const computedDigest = await AVZK.computeManifestDigest(Array.from(idsSeen));
  if (computedDigest !== manifest.digest) {
    throw new Error('全量核对失败：解密得到的 ID 清单摘要与开始时冻结的清单不一致，未完成启用');
  }
  if (!alive()) return;
  // ---- 核对通过：加密自定义标签（并入账号中出现的标签）后 finalize ----
  const customTags = lastSource && Array.isArray(lastSource.customTags) ? lastSource.customTags : [];
  const finalTags = zkUnionTags(customTags, recordTags);
  let tagsCiphertext;
  try {
    tagsCiphertext = await AVZK.encryptTags(session.vaultKey, finalTags);
  } catch {
    throw new Error('标签密文生成失败，未完成启用');
  }
  if (!alive()) return;
  zkUpdateProgress(manifest.count, manifest.count, '核对通过，正在完成启用…');
  const fin = await apiFetch('/api/zk/migration/finalize', { method: 'POST', body: JSON.stringify({ tags_ciphertext: tagsCiphertext }) });
  if (!alive()) return;
  syncClock(fin && fin.serverNow);
  if (!fin || fin.zk_enabled !== true || fin.zk_state !== 'active') throw new Error('服务器未确认迁移完成，请稍后重新打开迁移窗口重试');
  // 切换为 active：丢弃迁移会话（明文摘要 Map 清空），保留已解封的 VaultKey 直接进入 v3 模式并重新加载。
  session.running = false;
  if (session.expected) session.expected.clear();
  state.zk.migrating = null;
  state.zk.enabled = true;
  state.zk.state = 'active';
  state.zk.statusLoaded = true;
  state.zk.loginZkEnabled = true;
  state.zk.bundle = fin.keyBundle || session.bundle;
  state.zk.vaultKey = session.vaultKey;
  state.zk.unlocked = true;
  state.zk.migrateTokenSeq = (state.zk.migrateTokenSeq || 0) + 1;
  for (const id of ['zkMigrateAdminPassword', 'zkMigrateUserKey', 'zkMigrateUserKey2']) $(id).value = '';
  zkSetMigrateBusy(false);
  updateZkMigrationEntry();
  applyZkV3UiHints();
  hideModal('zkMigrateModal');
  toast('零知识加密已启用，正在进入 v3 模式');
  await enterZkVault();
}

async function handleZkMigrateSubmit(e) {
  e.preventDefault();
  zkMigrateClearError();
  if (state.zk.migrating && state.zk.migrating.running) return;
  if (!state.authenticated) return;
  const wasMigrating = state.zk.state === 'migrating';
  if (wasMigrating && !state.zk.bundle) {
    zkMigrateShowError('服务器处于迁移中状态，但缺少密钥包，无法继续；请勿重新生成新密钥。');
    return;
  }
  if (state.zk.enabled === true || state.zk.state === 'active') {
    zkMigrateShowError('零知识加密已启用，迁移入口永久关闭。');
    return;
  }
  const adminPassword = $('zkMigrateAdminPassword').value;
  const userKey = $('zkMigrateUserKey').value;
  const userKey2 = $('zkMigrateUserKey2').value;
  if (!adminPassword) { zkMigrateShowError('请输入管理员密码'); $('zkMigrateAdminPassword').focus(); return; }
  if (!userKey) { zkMigrateShowError(wasMigrating ? '请输入用户密钥以解包已有密钥包' : '请设置用户密钥'); $('zkMigrateUserKey').focus(); return; }
  if (!wasMigrating) {
    if (!userKey2) { zkMigrateShowError('请再次输入用户密钥以确认'); $('zkMigrateUserKey2').focus(); return; }
    if (userKey !== userKey2) { zkMigrateShowError('两次输入的用户密钥不一致，请重新确认'); $('zkMigrateUserKey2').focus(); $('zkMigrateUserKey2').select(); return; }
  }
  if (!$('zkMigrateAck').checked) {
    zkMigrateShowError('请先勾选确认：用户密钥永不上传、丢失无法找回，你已妥善备份。');
    return;
  }
  const epoch = state.zk.epoch;
  let session = null;
  zkSetMigrateBusy(true);
  $('zkMigrateProgress').classList.remove('hidden');
  let stageText = wasMigrating ? '正在验证管理员密码并读取已有密钥包…' : '正在派生密钥（PBKDF2 600000 次，请稍候）…';
  if (!wasMigrating) zkUpdateProgress(0, 0, stageText);
  else zkUpdateProgress(0, 0, stageText);
  try {
    let startRes;
    let bundle;
    let vaultKey;
    if (wasMigrating) {
      // 续传：使用服务器已有密钥包，不生成新 salt / 新 VaultKey。
      startRes = await apiFetch('/api/zk/migration/start', { method: 'POST', body: JSON.stringify({ password: adminPassword }), skipAuthRedirect: true });
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      if (!startRes || startRes.resumed !== true || !startRes.keyBundle) throw new Error('服务器状态已变化，请关闭迁移窗口后重新打开');
      $('zkMigrateAdminPassword').value = '';
      bundle = startRes.keyBundle;
      zkUpdateProgress(0, Number(startRes.manifest && startRes.manifest.count) || 0, '正在校验用户密钥并解封已有 VaultKey…');
      const unlocked = await AVZK.unlockKeyBundle(bundle, userKey);
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      vaultKey = unlocked.vaultKey;
      $('zkMigrateUserKey').value = '';
      state.zk.enabled = false;
      state.zk.state = 'migrating';
      state.zk.bundle = bundle;
      updateZkMigrationEntry();
    } else {
      zkUpdateProgress(0, 0, '正在生成新 salt 并派生密钥（PBKDF2 600000 次，请稍候）…');
      const created = await AVZK.createKeyBundle(userKey);
      let generatedRaw = created.vaultKeyRaw;
      let generatedKey;
      try {
        generatedKey = await AVZK.importVaultKey(generatedRaw);
      } finally {
        AVZK.wipe(generatedRaw);
        generatedRaw = null;
      }
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      bundle = created.bundle;
      startRes = await apiFetch('/api/zk/migration/start', { method: 'POST', body: JSON.stringify({ password: adminPassword, key_bundle: bundle }), skipAuthRedirect: true });
      if (epoch !== state.zk.epoch || !state.authenticated) return;
      if (startRes && startRes.resumed === true) {
        // 另一处已开始迁移：丢弃刚生成的 VaultKey，必须用服务器返回的密钥包 + 用户输入密钥解包；失败不能继续。
        generatedKey = null;
        if (!startRes.keyBundle) throw new Error('服务器已有迁移但未返回密钥包，无法继续');
        bundle = startRes.keyBundle;
        $('zkMigrateAdminPassword').value = '';
        const unlocked = await AVZK.unlockKeyBundle(bundle, userKey);
        if (epoch !== state.zk.epoch || !state.authenticated) return;
        vaultKey = unlocked.vaultKey;
      } else {
        if (!startRes || startRes.ok !== true || startRes.zk_state !== 'migrating') throw new Error('服务器未确认迁移已开始');
        // L-1：必须拿到服务器回显的 bundle（缺省不得按本地 bundle 放行）；它必须通过完整 validate，
        // 且与本地生成规范化 bundle 的全部字段一致（含 verifier 与 keyCheck）。
        if (!startRes.keyBundle || typeof startRes.keyBundle !== 'object') {
          generatedKey = null;
          throw new Error('服务器未回显密钥包，无法确认其与本地生成的一致，已停止迁移');
        }
        const returned = startRes.keyBundle;
        let bundleSame = false;
        try {
          AVZK.validateKeyBundle(returned);
          bundleSame = AVZK.keyBundlesEqual(returned, bundle);
        } catch (bundleErr) {
          generatedKey = null;
          throw new Error('服务器返回的密钥包无效（' + ((bundleErr && bundleErr.message) || '格式错误') + '），已停止迁移');
        }
        if (!bundleSame) {
          generatedKey = null;
          throw new Error('服务器返回的密钥包与本地生成的不一致，已停止迁移');
        }
        bundle = returned;
        vaultKey = generatedKey;
      }
      state.zk.enabled = false;
      state.zk.state = 'migrating';
      state.zk.bundle = bundle;
      state.zk.statusLoaded = true;
      updateZkMigrationEntry();
      $('zkMigrateAdminPassword').value = '';
      $('zkMigrateUserKey').value = '';
      $('zkMigrateUserKey2').value = '';
    }
    if (epoch !== state.zk.epoch || !state.authenticated) return;
    if (!vaultKey || !bundle) throw new Error('迁移密钥初始化失败');
    if (!startRes.manifest || typeof startRes.manifest.count !== 'number' || typeof startRes.manifest.digest !== 'string') {
      throw new Error('服务器未返回有效的迁移清单');
    }
    state.zk.statusLoaded = true;
    state.zk.enabled = false;
    state.zk.state = 'migrating';
    state.zk.bundle = bundle;
    state.zk.migrateTokenSeq = (state.zk.migrateTokenSeq || 0) + 1;
    session = {
      token: state.zk.migrateTokenSeq,
      vaultKey,
      bundle,
      manifest: startRes.manifest,
      expected: new Map(),
      running: true,
    };
    state.zk.migrating = session;
    updateZkMigrationEntry();
    configureZkMigrateForm();
    $('zkMigrateProgress').classList.remove('hidden');
    zkUpdateProgress(0, startRes.manifest.count, '准备读取迁移源数据…');
    await zkRunMigration(session);
  } catch (err) {
    if (epoch !== state.zk.epoch || !state.authenticated) return;
    if (session) {
      session.running = false;
      if (session.expected) session.expected.clear();
      if (state.zk.migrating === session) state.zk.migrating = null;
    }
    $('zkMigrateProgress').classList.add('hidden');
    $('zkMigrateAdminPassword').value = '';
    if (state.zk.state === 'migrating') {
      $('zkMigrateUserKey').value = '';
      $('zkMigrateUserKey2').value = '';
    }
    zkSetMigrateBusy(false);
    configureZkMigrateForm();
    updateZkMigrationEntry();
    if (err && err.code === 'BAD_USER_KEY') {
      zkMigrateShowError('用户密钥不正确，无法解包服务器上的迁移密钥包，迁移未继续。已转换的记录仍保持 v3，可重新输入正确密钥续传。');
      $('zkMigrateUserKey').focus();
    } else if (err && err.code === 'zk_already_enabled') {
      zkMigrateShowError('零知识加密已在别处启用，迁移入口已关闭。请刷新页面后重新登录。');
    } else {
      zkMigrateShowError((err && err.message) || '迁移失败，已保留服务器进度，可稍后重新输入密钥续传');
      if (err && err.code === 'invalid_password') $('zkMigrateAdminPassword').focus();
    }
  } finally {
    if (epoch === state.zk.epoch && state.zk.state !== 'active') {
      zkSetMigrateBusy(false);
      configureZkMigrateForm();
    }
  }
}

/* ---------- 新 UI 事件绑定 ---------- */
$('zkUnlockForm').addEventListener('submit', handleZkUnlockSubmit);
$('zkUnlockInput').addEventListener('input', () => {
  const err = $('zkUnlockError');
  if (!err.classList.contains('hidden')) { err.textContent = ''; err.classList.add('hidden'); }
});
$('toggleZkUnlockPwd').appendChild(icon('eye', 16));
$('toggleZkUnlockPwd').dataset.icon = 'eye';
$('toggleZkUnlockPwd').addEventListener('click', () => {
  const input = $('zkUnlockInput');
  setPasswordVisibility(input, $('toggleZkUnlockPwd'), input.type === 'password');
});
$('zkUnlockLogoutBtn').addEventListener('click', async () => {
  const btn = $('zkUnlockLogoutBtn');
  if (btn.disabled) return;
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = '退出中…';
  try {
    await lockVault('已退出登录', { logoutMode: 'await' });
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});
$('zkMigrateBtn').addEventListener('click', openZkMigrateModal);
$('zkSettingsMigrateBtn').addEventListener('click', openZkMigrateModal);
$('zkBannerContinueBtn').addEventListener('click', openZkMigrateModal);
$('zkMigrateForm').addEventListener('submit', handleZkMigrateSubmit);
$('closeZkMigrateBtn').addEventListener('click', closeZkMigrateModal);
$('cancelZkMigrateBtn').addEventListener('click', closeZkMigrateModal);

/* ---------- 启动 ---------- */
for (const sel of document.querySelectorAll('select.select')) enhanceSelect(sel);

const appMain = $('appMain');
appMain.addEventListener('scroll', () => {
  $('topBar').classList.toggle('is-stuck', appMain.scrollTop > 1);
  if (csState.ctrl) closeCsMenu();
}, { passive: true });

$('serviceDownRetry').addEventListener('click', () => window.location.reload());

loadPrefs();
bootstrapSession();
