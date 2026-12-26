/* 账号保险箱前端逻辑：全部走 DOM API，不拼 innerHTML */
const PAGE_SIZES = [15, 50, 100];
const DEFAULT_PAGE_SIZE = 15;
const SNAPSHOT_KEY = 'vault_snapshot_v1';
const SNAPSHOT_TTL_MS = 5 * 60 * 1000;
const TOTP_WINDOWS = 4;
const PREF_KEY = 'vault_ui_prefs_v4';
const PRESET_PLATFORMS = ['Google', 'GitHub', 'X', 'Discord', 'TikTok', 'PayPal', 'OpenAI', 'Apple', 'Microsoft', 'Telegram'];
const MASK = '••••••••••';
const RING_R = 10;
const RING_C = 2 * Math.PI * RING_R;
const MODAL_IDS = ['accountModal', 'deleteModal', 'pwdModal', 'settingsModal', 'pairPhoneModal', 'backupModal', 'tagManageModal', 'textIoModal'];

const state = {
  authenticated: /*__AUTH__*/ false,
  csrfToken: '',
  accounts: [],
  tags: [],
  totpMap: {},
  secretCache: new Map(),
  revealed: new Set(),
  expanded: new Set(),
  allRevealed: false,
  scope: '__ALL__',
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
  pairPhoneTimer: null,
  pairPhoneExpiresAt: 0,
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

const $ = (id) => document.getElementById(id);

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

async function copyText(text, label, sensitive = false, btn = null) {
  let ok = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok) {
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
    toast('复制失败，浏览器可能没给剪贴板权限', 'error');
    return;
  }
  flashCopied(btn);
  const sec = state.prefs.clipboardSeconds;
  if (sensitive && sec > 0) {
    toast((label || '内容') + '已复制，' + sec + ' 秒后自动清空剪贴板');
    scheduleClipboardClear(text, sec);
  } else {
    toast((label || '内容') + '已复制');
  }
}

function scheduleClipboardClear(expected, seconds) {
  if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
  state.lastCopiedValue = expected;
  state.clipboardTimer = setTimeout(async () => {
    state.clipboardTimer = null;
    const target = state.lastCopiedValue;
    state.lastCopiedValue = null;
    if (!target) return;
    if (!navigator.clipboard || !navigator.clipboard.readText || !navigator.clipboard.writeText) {
      toast('这个浏览器不支持自动清空剪贴板，用完记得手动清');
      return;
    }
    try {
      const current = await navigator.clipboard.readText();
      if (current === target) {
        await navigator.clipboard.writeText('');
        toast('剪贴板已清空');
      }
    } catch {
      toast('浏览器不允许自动清空剪贴板，用完记得手动清');
    }
  }, seconds * 1000);
}

/* ---------- 锁定与清理 ---------- */
function closeAllModals() {
  for (const id of MODAL_IDS) $(id).classList.add('hidden');
  state.deletingId = null;
  state.pwdModalSubmit = null;
}

function wipeSensitiveState() {
  state.accounts = [];
  state.tags = [];
  state.totpMap = {};
  state.secretCache.clear();
  state.revealed.clear();
  state.expanded.clear();
  state.allRevealed = false;
  state.scope = '__ALL__';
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
  for (const id of ['fieldPassword', 'fieldTotpSecret', 'backupAdminPassword', 'textExportPwd', 'batchImportText', 'pwdModalInput', 'adminPassword']) {
    $(id).value = '';
  }
  stopTotpLoop();
  resetTotpRequests();
  clearSnapshot();
}

async function lockVault(message) {
  const hadCsrf = state.csrfToken;
  state.authenticated = false;
  state.csrfToken = '';
  wipeSensitiveState();
  $('vaultView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  stopAutoLockWatchers();
  if (hadCsrf) {
    fetch('/api/logout', { method: 'POST', headers: { 'X-CSRF-Token': hadCsrf } }).catch(() => {});
  }
  if (message) toast(message);
  $('adminPassword').focus();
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
  if (!state.authenticated || state.serviceDown) return;
  if (document.visibilityState === 'hidden') {
    stopTotpLoop();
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

/* ---------- 弹窗里的 2FA 预览 ---------- */
function parseTotpInputClient(raw) {
  const input = String(raw || '').trim();
  if (!input) return { empty: true };
  let secret = input;
  let algorithm = $('fieldTotpAlgorithm').value || 'SHA1';
  let digits = Number($('fieldTotpDigits').value) || 6;
  let period = Number($('fieldTotpPeriod').value) || 30;
  let fromUri = false;

  if (/^otpauth:\/\//i.test(input)) {
    try {
      const u = new URL(input);
      if (u.hostname.toLowerCase() !== 'totp') return { error: '只认 otpauth://totp/ 链接' };
      secret = (u.searchParams.get('secret') || '').trim();
      if (!secret) return { error: '链接里没有 secret 参数' };
      const a = (u.searchParams.get('algorithm') || 'SHA1').toUpperCase().replace('-', '');
      if (['SHA1', 'SHA256', 'SHA512'].includes(a)) algorithm = a;
      const d = Number(u.searchParams.get('digits'));
      if (d === 6 || d === 8) digits = d;
      const p = Number(u.searchParams.get('period'));
      if (Number.isInteger(p) && p >= 15 && p <= 300) period = p;
      fromUri = true;
    } catch {
      return { error: 'otpauth:// 链接格式不对' };
    }
  }

  const clean = secret.replace(/[\s-]/g, '').replace(/=+$/g, '').toUpperCase();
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
  const keyBytes = base32ToBytes(parsed.secret);
  if (!keyBytes || keyBytes.length < 5) return null;
  const hashMap = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
  const nowMs = Date.now() + state.serverOffsetMs;
  const counter = Math.floor(nowMs / 1000 / parsed.period);
  const buf = new Uint8Array(8);
  let temp = counter;
  for (let i = 7; i >= 0; i--) { buf[i] = temp & 0xff; temp = Math.floor(temp / 256); }
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: hashMap[parsed.algorithm] || 'SHA-1' }, false, ['sign']);
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(bin % Math.pow(10, parsed.digits)).padStart(parsed.digits, '0');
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
    throw new Error(message);
  }
  if (res.status === 401 && url !== '/api/login' && !options.skipAuthRedirect) {
    await lockVault('登录状态已失效，请重新解锁');
    throw new Error(data.error || '未登录');
  }
  if (!res.ok) throw new Error(data.error || '请求失败（' + res.status + '）');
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
    warn.textContent = '有 ' + state.decryptFailedCount + ' 条记录用当前密钥解不开。原始密文没被动过，请确认 ENCRYPTION_KEY 是否改过。';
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

  if (state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__') {
    const exists = state.tags.some((t) => t.toLowerCase() === String(state.scope).toLowerCase());
    if (!exists) state.scope = '__ALL__';
  }
  updateBanners();
  saveSnapshot();
}

function showLogin() {
  $('vaultView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  $('adminPassword').focus();
}

function showVault() {
  state.authenticated = true;
  $('loginView').classList.add('hidden');
  $('vaultView').classList.remove('hidden');
  startAutoLockWatchers();
}

function enterVault() {
  state.scope = '__ALL__';
  clearSnapshot();
  showVault();
  loadAccounts();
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
    if (res.authenticated && res.csrfToken) {
      state.csrfToken = res.csrfToken;
      enterVault();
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
      state.scope = '__ALL__';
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
    state.scope = '__ALL__';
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
  if (totpFlushTimer) { clearTimeout(totpFlushTimer); totpFlushTimer = null; }
}

function requestTotp(ids) {
  if (Date.now() < totpBackoffUntil) return;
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
  ids.forEach((id) => totpInflight.add(id));
  try {
    const data = await apiFetch('/api/totp?windows=' + TOTP_WINDOWS + '&ids=' + encodeURIComponent(ids.join(',')));
    if (!state.authenticated) return;
    syncClock(data.serverNow);
    Object.assign(state.totpMap, data.codes || {});
    updateTotpDom();
  } catch (err) {
    totpBackoffUntil = Date.now() + 5000;
    if (!state.serviceDown) {
      $('clockSyncBadge').textContent = '验证码同步失败，稍后重试';
      $('clockDot').classList.add('warn');
    }
  } finally {
    ids.forEach((id) => totpInflight.delete(id));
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

function renderList() {
  const scope = state.scope;
  const all = state.accounts.filter((item) => inScope(item, scope));
  const q = state.query.trim();
  const filtered = sortItems(all.filter((item) => matchesQuery(item, q)));

  $('listTitle').textContent = scopeTitle(scope);
  $('listSub').textContent = q
    ? '“' + q + '” 命中 ' + filtered.length + ' / ' + all.length + ' 个账号'
    : all.length + ' 个账号 · ' + all.filter((a) => a.has_totp && !a.broken).length + ' 个已设 2FA';
  $('groupTextIoBtn').classList.toggle('hidden', scope === '__ALL__');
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
  const res = await apiFetch('/api/accounts/' + encodeURIComponent(id) + '/reveal', {
    method: 'POST',
    body: JSON.stringify({ fields: [field] }),
  });
  const merged = { ...(state.secretCache.get(id) || {}), ...res };
  state.secretCache.set(id, merged);
  return merged[field] || '';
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
  val.title = shown ? value : '已隐藏';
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
  if (!opts.masked && !opts.muted && value) val.title = value;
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
  grid.appendChild(buildField(item, '密码', 'password', pwdShown ? pwd : MASK, { mono: true, masked: !pwdShown, toggle: true }));

  if (item.has_totp) {
    const seed = cachedSecret(item.id, 'totp_secret');
    const seedShown = isRevealed(item.id, 'totp_secret') && seed !== null;
    grid.appendChild(buildField(item, '2FA 种子', 'totp_secret', seedShown ? seed : MASK, { mono: true, masked: !seedShown, toggle: true }));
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
      try {
        await ensureSecret(id, field);
        state.revealed.add(key);
        render();
      } catch (err) {
        toast(err.message || '读取失败', 'error');
      }
    }
  } else if (action === 'copy' && field) {
    const labels = { account: '账号', email: '邮箱', password: '密码', totp_secret: '2FA 种子' };
    const sensitive = field === 'password' || field === 'totp_secret';
    try {
      const value = sensitive ? await ensureSecret(id, field) : (item[field] || '');
      if (!value) { toast('这一项是空的', 'error'); return; }
      await copyText(value, labels[field], sensitive, target);
      if (sensitive && !isRevealed(id, field)) dropCachedSecret(id, field);
    } catch (err) {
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
  } else if (!item && state.scope !== '__ALL__' && state.scope !== '__UNTAGGED__') {
    state.modalTags.add(state.scope);
  }
  renderTagPicker('modalTagPicker', state.modalTags);

  openModal('accountModal', $('fieldAccount'));
}

function closeAccountModal() {
  $('accountModal').classList.add('hidden');
  $('fieldPassword').value = '';
  $('fieldTotpSecret').value = '';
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
      try {
        await apiFetch('/api/tags', { method: 'DELETE', body: JSON.stringify({ name: tag }) });
        if (state.scope === tag) state.scope = '__ALL__';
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
  try {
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
      URL.revokeObjectURL(url);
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
    state.csrfToken = res.csrfToken || '';
    syncClock(res.serverNow);
    enterVault();
    toast('已解锁');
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
$('logoutBtn').addEventListener('click', () => lockVault('已退出登录'));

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
  const file = e.target.files[0];
  if (!file) return;
  $('batchImportText').value = await file.text();
  toast('已读入 ' + file.name);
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
  btn.disabled = true;
  btn.textContent = '读取中…';
  try {
    const res = await apiFetch('/api/accounts/reveal-all', { method: 'POST', body: JSON.stringify({}) });
    for (const [id, val] of Object.entries(res.secrets || {})) state.secretCache.set(id, val);
    state.allRevealed = true;
    btn.textContent = '全部隐藏明文';
    render();
  } catch (err) {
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
  try {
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
    await apiFetch('/api/accounts/' + encodeURIComponent(deletedId), { method: 'DELETE' });
    state.secretCache.delete(deletedId);
    state.expanded.delete(deletedId);
    delete state.totpMap[deletedId];
    state.accounts = state.accounts.filter((a) => a.id !== deletedId);
    closeDeleteModal();
    toast('已删除');
    saveSnapshot();
    render();
  } catch (err) {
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
});
$('closeSettingsBtn').addEventListener('click', () => hideModal('settingsModal'));
$('saveSettingsBtn').addEventListener('click', () => {
  state.prefs.idleMinutes = Number($('settingIdleMinutes').value);
  state.prefs.hiddenLock = $('settingHiddenLock').value;
  state.prefs.clipboardSeconds = Number($('settingClipboardSeconds').value);
  savePrefs();
  touchActivity();
  hideModal('settingsModal');
  toast('设置已保存');
});
$('revokeAllSessionsBtn').addEventListener('click', async () => {
  try {
    await apiFetch('/api/sessions/revoke-all', { method: 'POST', body: JSON.stringify({}) });
    await lockVault('所有会话已撤销，请重新解锁');
  } catch (err) {
    toast(err.message || '撤销失败', 'error');
  }
});

/* ---------- 绑定手机：网页端二维码属于高敏凭证，仅存在内存中，关闭即清除 ---------- */
function stopPairPhoneTimer() {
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
  const left = Math.max(0, Math.ceil((state.pairPhoneExpiresAt - Date.now()) / 1000));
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
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneContent').classList.remove('is-expired');
  $('pairPhoneLoading').classList.remove('hidden');
  $('regeneratePairBtn').disabled = true;
  try {
    const res = await apiFetch('/api/mobile/pair/create', { method: 'POST', body: JSON.stringify({}) });
    if (!res || !res.pair_code || !res.server_url) throw new Error('服务器未返回有效的配对码');
    const payload = JSON.stringify({ server_url: res.server_url, pair_code: res.pair_code });
    renderPairPhoneQr(payload);
    state.pairPhoneExpiresAt = Number(res.expires_at) || (Date.now() + 60 * 1000);
    $('pairPhoneLoading').classList.add('hidden');
    $('pairPhoneContent').classList.remove('hidden');
    updatePairPhoneCountdown();
    state.pairPhoneTimer = setInterval(() => {
      if ($('pairPhoneModal').classList.contains('hidden')) {
        stopPairPhoneTimer();
        return;
      }
      updatePairPhoneCountdown();
    }, 250);
  } catch (err) {
    $('pairPhoneLoading').classList.add('hidden');
    const box = $('pairPhoneError');
    box.textContent = err.message || '生成配对码失败，请稍后重试';
    box.classList.remove('hidden');
  } finally {
    $('regeneratePairBtn').disabled = false;
  }
}

$('pairPhoneBtn').addEventListener('click', () => {
  hideModal('settingsModal');
  $('pairPhoneQr').removeAttribute('src');
  $('pairPhoneError').classList.add('hidden');
  $('pairPhoneContent').classList.add('hidden');
  $('pairPhoneLoading').classList.remove('hidden');
  openModal('pairPhoneModal', $('donePairBtn'));
  createPairPhoneCode();
});
$('closePairPhoneBtn').addEventListener('click', closePairPhoneModal);
$('donePairBtn').addEventListener('click', closePairPhoneModal);
$('regeneratePairBtn').addEventListener('click', createPairPhoneCode);

/* ---------- 备份 ---------- */
$('backupModalBtn').addEventListener('click', () => {
  $('backupError').classList.add('hidden');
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
  const password = $('backupAdminPassword').value;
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
    URL.revokeObjectURL(url);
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
  const password = $('backupAdminPassword').value;
  const file = $('backupFileInput').files[0];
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
