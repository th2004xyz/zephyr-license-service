/**
 * 本地验证 Paddle webhook 签名算法（镜像 Worker 端 verifyPaddleSignature 的逻辑）。
 *
 * 验证内容：
 *  1. 正确的 secret + 原始 body → 验签通过
 *  2. 篡改 body（加一个空格）→ 验签失败
 *  3. 错误的 secret → 验签失败
 *  4. 过期时间戳 ts（超过 5 秒容差）→ 验签失败（防重放）
 *
 * 运行：node scripts/verify-paddle-signature-test.mjs
 * （无需引入任何依赖，Node 18+ 自带全局 WebCrypto）
 */

import { createHmac, timingSafeEqual } from 'node:crypto';

const SECRET = 'pdl_ntfset_test_secret_key_0123456789abcdef';

// ---------- 镜像 Worker 端验证逻辑 ----------
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

function timingSafeEqualBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function verifyPaddleSignature(secretKey, signatureHeader, rawBody, nowMs = Date.now()) {
  if (!secretKey || !signatureHeader) return false;
  const parts = signatureHeader.split(';').map((p) => p.trim());
  let ts = '';
  const h1List = [];
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key === 'ts') ts = value;
    else if (key === 'h1') h1List.push(value);
  }
  if (!ts || h1List.length === 0) return false;

  const tsMs = parseInt(ts, 10) * 1000;
  if (!Number.isFinite(tsMs)) return false;
  if (Math.abs(nowMs - tsMs) > 5000) return false;

  const signedPayload = `${ts}:${rawBody}`;
  const computedHex = createHmac('sha256', secretKey).update(signedPayload, 'utf8').digest('hex');
  const computed = hexToBytes(computedHex);

  for (const h1 of h1List) {
    const provided = hexToBytes(h1);
    if (computed.length === provided.length && timingSafeEqualBytes(computed, provided)) {
      return true;
    }
  }
  return false;
}

// ---------- 模拟 Paddle 端生成签名 ----------
function signAsPaddle(secretKey, rawBody, tsOverride) {
  const ts = tsOverride ?? Math.floor(Date.now() / 1000);
  const signedPayload = `${ts}:${rawBody}`;
  const h1 = createHmac('sha256', secretKey).update(signedPayload, 'utf8').digest('hex');
  return { header: `ts=${ts};h1=${h1}`, ts };
}

// ---------- 测试 ----------
const body = JSON.stringify({
  event_id: 'evt_01abc123',
  event_type: 'subscription.activated',
  data: { items: [{ price: { id: 'pri_monthly_placeholder' } }] },
});

let pass = 0;
let fail = 0;
function assert(name, cond) {
  if (cond) {
    pass++;
    console.log(`  ✅ ${name}`);
  } else {
    fail++;
    console.error(`  ❌ ${name}`);
  }
}

console.log('1) 正确 secret + 原始 body → 应验证通过');
const sigOk = signAsPaddle(SECRET, body);
assert('验签通过', verifyPaddleSignature(SECRET, sigOk.header, body) === true);

console.log('2) 篡改 body（加一个空格）→ 应验证失败');
const tamperedBody = body + ' ';
assert('验签失败', verifyPaddleSignature(SECRET, sigOk.header, tamperedBody) === false);

console.log('3) 错误 secret → 应验证失败');
assert('验签失败', verifyPaddleSignature('wrong_secret_key', sigOk.header, body) === false);

console.log('4) 缺少 Paddle-Signature 头 → 应验证失败');
assert('验签失败', verifyPaddleSignature(SECRET, undefined, body) === false);

console.log('5) 过期时间戳（60 秒前）→ 应验证失败（防重放）');
const oldSig = signAsPaddle(SECRET, body, Math.floor(Date.now() / 1000) - 60);
assert('验签失败', verifyPaddleSignature(SECRET, oldSig.header, body) === false);

console.log('6) 未来时间戳（60 秒后）→ 应验证失败（防重放）');
const futureSig = signAsPaddle(SECRET, body, Math.floor(Date.now() / 1000) + 60);
assert('验签失败', verifyPaddleSignature(SECRET, futureSig.header, body) === false);

console.log('7) 多个 h1（密钥轮换场景，含一个有效）→ 应验证通过');
const validH1 = signAsPaddle(SECRET, body);
const multiHeader = `ts=${validH1.ts};h1=0000000000000000000000000000000000000000000000000000000000000000;h1=${validH1.header.split(';h1=')[1]}`;
assert('验签通过', verifyPaddleSignature(SECRET, multiHeader, body) === true);

console.log(`\n结果: ${pass} 通过, ${fail} 失败`);
if (fail > 0) process.exit(1);
console.log('全部通过 ✅');