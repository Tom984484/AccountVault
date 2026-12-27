// 测试夹具：用 Node 端 AVZK 纯函数模拟 Android App 的零知识扫码审批（不是 Web 运行时代码）。
// 流程：移动端密码登录取 Bearer → inspect 拿 Web 临时公钥 → 用已知用户密钥解出 VaultKey → ECDH 封装 → approve。
// 用法（CLI）：node .dev/tests/zk-android-sim.mjs '{"baseUrl":"http://127.0.0.1:8791","qrToken":"...","webPublicKey":"...","userKey":"...","adminPassword":"..."}'
import { createRequire } from 'node:module';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const AVZK = createRequire(import.meta.url)(path.join(ROOT, '.dev', 'src', 'zk.js'));

async function jsonFetch(url, init = {}) {
  // 模拟原生 App：使用 node:http 直连，不发送浏览器 Origin / Referer / Sec-Fetch-*（undici fetch 会自动加 Sec-Fetch-Mode）。
  const u = new URL(url);
  const transport = u.protocol === 'https:' ? https : http;
  const method = (init.method || 'GET').toUpperCase();
  const body = init.body;
  const headers = { ...(init.headers || {}) };
  if (body !== undefined && body !== null) headers['Content-Length'] = String(Buffer.byteLength(String(body)));
  return new Promise((resolve, reject) => {
    const req = transport.request(u, { method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
        resolve({ status: res.statusCode, data });
      });
    });
    req.on('error', reject);
    if (body !== undefined && body !== null) req.write(String(body));
    req.end();
  });
}

export async function simulateAndroidApproval({ baseUrl, qrToken, webPublicKey, userKey, adminPassword, deviceId = 'zk-e2e-android-0001', deviceName = 'ZK E2E Phone' }) {
  const headersBase = { 'Content-Type': 'application/json' };
  // 1) 移动端密码登录（模拟已登录 Android App；无 Origin/Referer，原生客户端请求）
  const login = await jsonFetch(baseUrl + '/api/mobile/login', {
    method: 'POST',
    headers: headersBase,
    body: JSON.stringify({ password: adminPassword, deviceId, deviceName }),
  });
  if (login.status !== 200 || !login.data || !login.data.accessToken) {
    throw new Error('Android 模拟登录失败: HTTP ' + login.status + ' ' + JSON.stringify(login.data));
  }
  const authHeaders = { ...headersBase, Authorization: 'Bearer ' + login.data.accessToken };

  // 2) inspect：取回服务器保存的 Web 临时公钥（应等于网页内存里的 zk_public_key）
  const inspect = await jsonFetch(baseUrl + '/api/qr-login/inspect', { method: 'POST', headers: authHeaders, body: JSON.stringify({ qr_token: qrToken }) });
  if (inspect.status !== 200 || !inspect.data || inspect.data.zk_required !== true) {
    throw new Error('inspect 失败: HTTP ' + inspect.status + ' ' + JSON.stringify(inspect.data));
  }
  if (inspect.data.zk_public_key !== webPublicKey) throw new Error('服务器返回的 zk_public_key 与 Web 内存公钥不一致');

  // 3) 模拟 Android 用用户密钥解包 VaultKey（真实 App 在手机上输入用户密钥完成；测试用同一公开 bundle + 已知用户密钥）
  const status = await jsonFetch(baseUrl + '/api/zk/status', { headers: { Authorization: 'Bearer ' + login.data.accessToken } });
  if (status.status !== 200 || !status.data || !status.data.keyBundle) throw new Error('Android 读取 keyBundle 失败: ' + JSON.stringify(status.data));
  const vaultKeyRaw = await AVZK.unwrapVaultKeyRaw(status.data.keyBundle, userKey);
  let sealed;
  try {
    sealed = await AVZK.sealQrVaultKey(webPublicKey, vaultKeyRaw, qrToken);
  } finally {
    AVZK.wipe(vaultKeyRaw);
  }
  // 4) approve：提交 zk_sealed_key（JSON 字符串）
  const approve = await jsonFetch(baseUrl + '/api/qr-login/approve', {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({ qr_token: qrToken, confirm: true, zk_sealed_key: sealed }),
  });
  if (approve.status !== 200 || !approve.data || approve.data.status !== 'approved') {
    throw new Error('approve 失败: HTTP ' + approve.status + ' ' + JSON.stringify(approve.data));
  }
  return { deviceId, sealedLength: sealed.length, inspect: inspect.data };
}

/** legacy（v2）扫码登录回归：不生成 ECDH、不提交 zk_sealed_key，approve 直接通过，Web 应直接进入 v2 保险箱。 */
export async function simulateLegacyAndroidApproval({ baseUrl, qrToken, adminPassword, deviceId = 'zk-e2e-android-legacy-0001', deviceName = 'Legacy E2E Phone' }) {
  const headersBase = { 'Content-Type': 'application/json' };
  const login = await jsonFetch(baseUrl + '/api/mobile/login', {
    method: 'POST', headers: headersBase, body: JSON.stringify({ password: adminPassword, deviceId, deviceName }),
  });
  if (login.status !== 200 || !login.data || !login.data.accessToken) throw new Error('legacy Android 模拟登录失败: HTTP ' + login.status + ' ' + JSON.stringify(login.data));
  const authHeaders = { ...headersBase, Authorization: 'Bearer ' + login.data.accessToken };
  const inspect = await jsonFetch(baseUrl + '/api/qr-login/inspect', { method: 'POST', headers: authHeaders, body: JSON.stringify({ qr_token: qrToken }) });
  if (inspect.status !== 200 || !inspect.data) throw new Error('legacy inspect 失败: HTTP ' + inspect.status + ' ' + JSON.stringify(inspect.data));
  if (inspect.data.zk_required !== false || inspect.data.zk_public_key !== null) throw new Error('legacy 二维码不应带 zk_public_key: ' + JSON.stringify(inspect.data));
  const approve = await jsonFetch(baseUrl + '/api/qr-login/approve', { method: 'POST', headers: authHeaders, body: JSON.stringify({ qr_token: qrToken, confirm: true }) });
  if (approve.status !== 200 || !approve.data || approve.data.status !== 'approved') throw new Error('legacy approve 失败: HTTP ' + approve.status + ' ' + JSON.stringify(approve.data));
  return { deviceId, inspect: inspect.data };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const input = JSON.parse(process.argv[2] || '{}');
  const out = await simulateAndroidApproval(input);
  console.log(JSON.stringify(out));
}
