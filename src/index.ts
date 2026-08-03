/**
 * Zephyr Translate License Service — Cloudflare Worker
 *
 * Phase 4 阶段 B: 免费邮箱激活后端服务
 * 职责：收集免费邮箱、签发 ES256 签名的 Free JWT License、发送确认邮件
 *
 * ============================================================
 * WARNING: FREE_FEATURES 数组 MUST 与前端的 src/core/types.ts
 * 中的 FREE_FEATURES 常量保持严格一致。如果前端新增/修改了
 * FREE_FEATURES，此处也必须同步更新，否则前端 hasFeature()
 * 判断会全部失效。
 *
 * 当前镜像前端 FREE_FEATURES（2026-07-27 确认）：
 *   ['basic-translation', 'single-document', 'markdown-export']
 * ============================================================
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { SignJWT, importPKCS8 } from 'jose';

// ---- Types ----

export interface Env {
  /** KV namespace for storing activated emails AND Pro customer/license records (customer:<email>) */
  EMAILS_KV: KVNamespace;
  /** KV namespace for Paddle webhook event idempotency keys */
  WEBHOOK_EVENTS_KV: KVNamespace;
  /** ES256 private key in PKCS#8 PEM format (set via wrangler secret) */
  LICENSE_PRIVATE_KEY: string;
  /** Resend API key (set via wrangler secret) */
  RESEND_API_KEY: string;
  /** Paddle Billing webhook endpoint secret key (set via wrangler secret, NEVER hardcode) */
  PADDLE_WEBHOOK_SECRET: string;
  /** Paddle price IDs — 占位值在 wrangler.toml [vars] 中配置，收到真实 ID 后替换 */
  PADDLE_PRICE_MONTHLY?: string;
  PADDLE_PRICE_YEARLY?: string;
  PADDLE_PRICE_LIFETIME?: string;
}

interface ActivateFreeRequest {
  email: string;
}

interface ActivateFreeResponse {
  token: string;
}

// ---- Constants ----

/** 邮件格式校验正则 */
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * 免费版功能列表 — MUST 与前端的 src/core/types.ts FREE_FEATURES 完全一致
 * 这三个字符串是前后端约定的"免费版拥有的功能"，控制 hasFeature() 判断。
 */
const FREE_FEATURES: readonly string[] = [
  'basic-translation',
  'single-document',
  'markdown-export',
];

/** License 有效期：签发后 10 年（单位：秒，Unix timestamp） */
const LICENSE_DURATION_SECONDS = 365 * 10 * 24 * 60 * 60; // ~10 years

/** 发送确认邮件的发件人地址 — TODO: 替换为你的真实发件邮箱 */
const FROM_EMAIL = 'hello@mail.zephyrdn.com';

// ============================================================
// Paddle 支付 webhook 相关常量（Phase 4 阶段 C）
// ============================================================

/**
 * Pro 版功能列表 — MUST 与前端的 src/core/license/verify.ts PRO_FEATURES 完全一致。
 * 当前镜像（2026-08-01 核对，9 项）：
 *   batch-queue, docx-export, pdf-export, bilingual-export, term-import-export,
 *   industry-packs, polish-drawer, glossary-unlimited, batch-export
 *
 * 终身版签发时会把这份列表【冻结】进 JWT（JWT 数组静态，天然满足
 * V1.1 商业方案"终身版功能边界条款"——终身用户拿到的是购买当下的功能集，
 * 未来新增 Pro 功能不会自动解锁老 token）。
 */
const PRO_FEATURES: readonly string[] = [
  'batch-queue',
  'docx-export',
  'pdf-export',
  'bilingual-export',
  'term-import-export',
  'industry-packs',
  'polish-drawer',
  'glossary-unlimited',
  'batch-export',
];

/** 订阅 License 有效期（含 webhook 延迟/续费缓冲）：月付 35 天、年付 370 天（秒） */
const SUBSCRIPTION_MONTHLY_DURATION_SECONDS = 35 * 24 * 60 * 60;
const SUBSCRIPTION_YEARLY_DURATION_SECONDS = 370 * 24 * 60 * 60;
/** 终身版 License 有效期：50 年（秒） */
const LIFETIME_DURATION_SECONDS = 50 * 365 * 24 * 60 * 60;

/** Paddle-Signature 时间戳容差（秒）——官方 SDK 默认 5 秒，防重放攻击 */
const PADDLE_SIGNATURE_TOLERANCE_SECONDS = 5;

/** Webhook 幂等去重键 TTL：30 天（秒），覆盖 Paddle 的网络重试窗口 */
const PADDLE_IDEMPOTENCY_TTL_SECONDS = 30 * 24 * 60 * 60;

/** 占位价格 ID —— 收到真实 Paddle 价格 ID 后在 wrangler.toml [vars] 替换 */
const PADDLE_PRICE_MONTHLY_PLACEHOLDER = 'pri_monthly_placeholder';
const PADDLE_PRICE_YEARLY_PLACEHOLDER = 'pri_yearly_placeholder';
const PADDLE_PRICE_LIFETIME_PLACEHOLDER = 'pri_lifetime_placeholder';

/** 购买成功邮件中的计划显示名 */
const PLAN_LABEL: Record<'monthly' | 'yearly' | 'lifetime', string> = {
  monthly: 'Zephyr Translate Pro (Monthly)',
  yearly: 'Zephyr Translate Pro (Yearly)',
  lifetime: 'Zephyr Translate Pro (Lifetime)',
};

/**
 * 清理字符串：去掉前后空白与多余的引号，用于价格 ID 比对前对齐。
 * 防止因 `"pri_..."`（带引号）与 `pri_...` 直接 === 比对失败，
 * 也兼容 JSON 值在传输中意外被包上引号/空白的情况。
 */
function normalizePriceId(value: unknown): string {
  return String(value ?? '').replace(/"/g, '').trim();
}

/**
 * 解析价格 ID：
 *   - 优先使用环境变量（wrangler.toml [vars] 注入的 PADDLE_PRICE_*）；
 *   - 环境变量缺失时回退到本地占位常量（PADDLE_PRICE_*_PLACEHOLDER）。
 * 返回值统一经过 normalizePriceId 清理，确保与事件中提取的 priceId 完全对齐。
 */
function getResolvedPriceId(envValue: string | undefined, fallback: string): string {
  return normalizePriceId(envValue || fallback);
}

/**
 * 从 Paddle 事件 JSON 中提取 items[0].price.id 并清理。
 * Paddle Billing 的 transaction.completed / subscription.activated
 * 事件结构均为 data.items[0].price.id。
 */
function extractPriceIdFromEvent(event: any): string {
  return normalizePriceId(event?.data?.items?.[0]?.price?.id);
}

// ---- Rate Limiter (in-memory, per-worker) ----

/**
 * 简单的内存速率限制。
 * 注意：Cloudflare Workers 的每个实例独立，这不是全局精确限速，
 * 但足以阻挡绝大多数暴力/滥用请求。
 */
class SimpleRateLimiter {
  private store = new Map<string, { count: number; resetAt: number }>();
  private maxRequests: number;
  private windowMs: number;

  constructor(maxRequests: number, windowSeconds: number) {
    this.maxRequests = maxRequests;
    this.windowMs = windowSeconds * 1000;
  }

  check(key: string): boolean {
    const now = Date.now();
    const entry = this.store.get(key);
    if (!entry || now > entry.resetAt) {
      this.store.set(key, { count: 1, resetAt: now + this.windowMs });
      return true;
    }
    if (entry.count >= this.maxRequests) {
      return false;
    }
    entry.count++;
    return true;
  }
}

/** 每 IP 每 60 秒最多 5 次请求 */
const rateLimiter = new SimpleRateLimiter(5, 60);

// ============================================================
// Paddle Webhook 签名验证（Paddle Billing）
// 官方文档：https://developer.paddle.com/webhooks/about/signature-verification
// ============================================================

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

/** 恒定时间比较两个字节序列，避免时序侧信道 */
function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * 验证 Paddle Billing webhook 签名。
 *
 * 官方算法：
 *   Paddle-Signature 头格式：ts=<unix_timestamp>;h1=<hex_signature>[;h1=...]
 *   signedPayload = `${ts}:${rawBody}`   ← rawBody 必须是原始请求 body，
 *                                          任何格式化/空白变更都会导致验签失败
 *   h1 = HMAC-SHA256(signedPayload, endpointSecretKey)   ← secret 原样使用，不 base64/hex 解码
 *   附加：校验 ts 与当前时间差 <= 5 秒（防重放，官方 SDK 默认容差）
 *
 * Paddle 未来密钥轮换时可能返回多个 h1，任一匹配即视为合法。
 * 任何失败返回 false；调用方直接拒绝请求（4xx）。
 */
async function verifyPaddleSignature(
  secretKey: string,
  signatureHeader: string | undefined,
  rawBody: string,
): Promise<boolean> {
  if (!secretKey || !signatureHeader) return false;

  const parts = signatureHeader.split(';').map((p) => p.trim());
  let ts = '';
  const h1List: string[] = [];
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key === 'ts') ts = value;
    else if (key === 'h1') h1List.push(value);
  }
  if (!ts || h1List.length === 0) return false;

  // 防重放：时间戳新鲜度校验
  const tsMs = parseInt(ts, 10) * 1000;
  if (!Number.isFinite(tsMs)) return false;
  if (Math.abs(Date.now() - tsMs) > PADDLE_SIGNATURE_TOLERANCE_SECONDS * 1000) return false;

  const signedPayload = `${ts}:${rawBody}`;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secretKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(signedPayload));
  const computedHex = [...new Uint8Array(sigBuf)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  const computed = hexToBytes(computedHex);

  // 恒定时间比较；支持多个 h1（密钥轮换期）
  for (const h1 of h1List) {
    const provided = hexToBytes(h1);
    if (computed.length === provided.length && timingSafeEqualBytes(computed, provided)) {
      return true;
    }
  }
  return false;
}

/**
 * 规范化 PKCS#8 私钥字符串，供 importPKCS8 使用。
 *
 * 背景：LICENSE_PRIVATE_KEY 通过 `wrangler secret put` 注入。在多行粘贴时，
 * 换行符容易被保存为字面量 "\\n"（两个字符），或在赋值/序列化过程中丢失
 * PEM 标头/标尾，导致 jose 的 importPKCS8 抛错：
 *   TypeError: "pkcs8" must be PKCS#8 formatted string
 *
 * 处理步骤：
 *   1. trim() 去除首尾空白；
 *   2. 将字面量 \n / \r\n 替换为真正的换行符；
 *   3. 分别检查标头/标尾：
 *      - 缺少 -----BEGIN PRIVATE KEY----- → 整体按 PKCS#8 补全
 *      - 已有标头但缺少 -----END PRIVATE KEY----- → 单独补上标尾
 *      （本项目使用 ES256，即 PKCS#8 私钥）
 */
function normalizePrivateKey(raw: string | undefined): string {
  let key = String(raw ?? '').trim();

  // 字面量 "\n"（两字符）→ 真实换行符；同时兼容 "\r\n"
  key = key.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n');

  // 防呆：若还有字面量反斜杠导致的奇怪空白，再清理一次
  key = key.trim();

  const BEGIN = '-----BEGIN PRIVATE KEY-----';
  const END = '-----END PRIVATE KEY-----';

  // 完全没有 PEM 标头 → 按 PKCS#8 整体补全
  if (!key.includes(BEGIN)) {
    key = `${BEGIN}\n${key}\n${END}`;
  } else if (!key.includes(END)) {
    // 已有标头但缺失标尾 → 补上标尾
    key = `${key}\n${END}`;
  }

  return key;
}

/** 全局 JWT 签名用的 CryptoKey 缓存 */
let privateKeyCache: Awaited<ReturnType<typeof importPKCS8>> | null = null;

async function getSigningKey(env: Env) {
  if (!privateKeyCache) {
    const formattedPrivateKey = normalizePrivateKey(env.LICENSE_PRIVATE_KEY);
    privateKeyCache = await importPKCS8(formattedPrivateKey, 'ES256');
  }
  return privateKeyCache;
}

// ============================================================
// Paddle webhook 辅助函数（KV 记录读写）
// ============================================================

/** 客户记录中 License 的状态；退款/取消订阅只标记，不删除记录 */
type CustomerRecordStatus = 'active' | 'refunded' | 'canceled';

interface CustomerRecord {
  email: string;
  licenseType: 'subscription' | 'lifetime';
  plan: 'monthly' | 'yearly' | 'lifetime';
  licenseKey: string;
  status: CustomerRecordStatus;
  issuedAt: number;
  revokedAt?: number;
  updatedAt: number;
}

/** 客户在 EMAILS_KV 中的存储前缀：`customer:<email>`（小写规范化） */
function customerKey(email: string): string {
  return `customer:${email.trim().toLowerCase()}`;
}

/**
 * 写入/更新客户记录（签发成功时调用）。
 * - 邮箱一律小写规范化，保证退款/取消事件能按同一 key 命中；
 * - 不删除已有记录，只覆盖字段；每次签发新 Key 都会更新 licenseKey。
 */
async function upsertCustomerRecord(
  env: Env,
  email: string,
  params: {
    licenseType: 'subscription' | 'lifetime';
    plan: 'monthly' | 'yearly' | 'lifetime';
    token: string;
    status: CustomerRecordStatus;
  },
): Promise<void> {
  const now = Date.now();
  const key = customerKey(email);
  let record: CustomerRecord;

  const raw = await env.EMAILS_KV.get(key).catch(() => null);
  if (raw) {
    try {
      record = { ...(JSON.parse(raw) as CustomerRecord), ...params, licenseKey: params.token, email, updatedAt: now };
    } catch {
      // 旧记录损坏时按新记录重建，不阻断主流程
      record = { email, ...params, licenseKey: params.token, issuedAt: now, updatedAt: now };
    }
  } else {
    record = { email, ...params, licenseKey: params.token, issuedAt: now, updatedAt: now };
  }

  await env.EMAILS_KV.put(key, JSON.stringify(record));
}

/**
 * 标记客户记录状态（退款/取消订阅时调用）。
 * - 只改 status 与 revokedAt，不删除记录、不吊销已签发 Key；
 * - 找不到记录时返回 false（调用方记录 warning，不抛异常）。
 */
async function markCustomerStatus(
  env: Env,
  email: string,
  status: 'refunded' | 'canceled',
): Promise<boolean> {
  const key = customerKey(email);
  const raw = await env.EMAILS_KV.get(key);
  if (!raw) return false;

  let record: CustomerRecord;
  try {
    record = JSON.parse(raw) as CustomerRecord;
  } catch {
    // 记录损坏：无法标记，按未找到处理（只告警）
    return false;
  }

  record.status = status;
  record.revokedAt = Date.now();
  record.updatedAt = Date.now();
  await env.EMAILS_KV.put(key, JSON.stringify(record));
  return true;
}

/**
 * 业务逻辑【全部成功之后】写入 webhook 幂等去重键。
 * key 格式：processed:${eventId}，TTL 30 天。
 * 写失败仅记日志，不阻断响应（极端情况下宁可极小概率重复处理）。
 */
async function markEventProcessed(
  env: Env,
  eventId: string,
  eventType: string,
  plan: 'monthly' | 'yearly' | 'lifetime' | null,
): Promise<void> {
  try {
    await env.WEBHOOK_EVENTS_KV.put(
      `processed:${eventId}`,
      JSON.stringify({ eventId, eventType, plan, processedAt: Date.now() }),
      { expirationTtl: PADDLE_IDEMPOTENCY_TTL_SECONDS },
    );
  } catch (err) {
    console.error('[webhook-paddle] idempotency put failed:', eventId, err);
  }
}

// ---- Hono App ----

const app = new Hono<{ Bindings: Env }>();

// CORS 配置
// 允许的来源：
// - http://localhost:* (开发环境)
// - tauri://localhost (Tauri 开发模式)
// - http://tauri.localhost (Tauri Windows 打包后的真实 origin, M6 实测确认于 2026-08-01)
//   保留 https://tauri.localhost 以兼容未来 Tauri 版本/平台可能使用的 HTTPS origin
app.use('*', cors({
  origin: [
    'http://localhost:5173',
    'http://localhost:1420',
    'tauri://localhost',
    'http://tauri.localhost',
    'https://tauri.localhost',
  ],
  allowMethods: ['POST', 'OPTIONS'],
  allowHeaders: ['Content-Type'],
  maxAge: 86400,
}));

// 请求体大小限制 — 防止大 payload 攻击。
// 普通 API 路由限制 10KB；Paddle webhook 事件 payload（尤其 transaction.completed
// 含完整 items/addresses 等嵌套结构）很容易超过 10KB，因此单独放宽到 1MB。
// Paddle 官方文档对 webhook 请求体没有公开的上限，1MB 是安全留白。
app.use('*', async (c, next) => {
  const isPaddleWebhook = c.req.path === '/webhook/paddle';
  const limitBytes = isPaddleWebhook ? 1_000_000 : 10_000;
  const contentLength = c.req.header('content-length');
  if (contentLength && parseInt(contentLength) > limitBytes) {
    return c.json({ error: 'Request body too large' }, 413);
  }
  await next();
});

// Health check
app.get('/', (c) => c.text('Zephyr License Service — OK'));

/**
 * POST /activate-free
 *
 * 接收邮箱 → 校验格式 → 查重 → 签名 JWT → 写 KV → 发送确认邮件
 *
 * Request:  { email: string }
 * Response: { token: string }   (201)
 * Errors:
 *   400 — 邮箱格式不合法
 *   409 — 该邮箱已激活过
 *   429 — 请求过于频繁
 *   500 — 内部错误
 */
app.post('/activate-free', async (c) => {
  const ip = c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';

  // ---- 速率限制 ----
  if (!rateLimiter.check(ip)) {
    return c.json({ error: 'Too many requests. Please try again later.' }, 429);
  }

  // ---- 解析请求体 ----
  let body: ActivateFreeRequest;
  try {
    body = await c.req.json<ActivateFreeRequest>();
  } catch {
    return c.json({ error: 'Invalid JSON body' }, 400);
  }

  const email = body?.email?.trim().toLowerCase();

  // ---- 校验邮箱格式 ----
  if (!email || !EMAIL_REGEX.test(email)) {
    return c.json({ error: 'Invalid email format' }, 400);
  }

  // ---- 查重：同一邮箱是否已有记录 ----
  const existing = await c.env.EMAILS_KV.get(email);
  if (existing) {
    // 已存在 -> 返回已签发的信息（不重复发邮件、不重复计数）
    // 但出于用户体验，我们重新签发一个 token（token 有有效期，重新签发无副作用）
    // 实际上更安全的做法是返回已存在的 token，但 KV 没存 token，只存了元信息
    // 所以这里重新签发——这对于"防刷"没有额外坏处，因为每次签发都需要私钥不在客户端。
    // 但为了严格"不要重复发送邮件"，我们跳过热邮件的部分。
    try {
      const token = await issueFreeLicense(c.env, email);
      return c.json({ token } as ActivateFreeResponse, 200);
    } catch (err) {
      console.error('[activate-free] failed to re-issue token for existing email:', email, err);
      return c.json({ error: 'License service error' }, 500);
    }
  }

  // ---- 签发 JWT ----
  let token: string;
  try {
    token = await issueFreeLicense(c.env, email);
  } catch (err) {
    console.error('[activate-free] failed to issue license:', email, err);
    return c.json({ error: 'License issuance failed' }, 500);
  }

  // ---- 写入 KV ----
  const record = {
    email,
    issuedAt: Date.now(),
    tier: 'free' as const,
  };
  await c.env.EMAILS_KV.put(email, JSON.stringify(record));

  // ---- 发送确认邮件（不阻塞响应，但确保 Worker 跑完邮件任务再销毁） ----
  // waitUntil 让 Cloudflare Workers 运行时知道：即使已经 return 了响应，
  // 也不要回收执行环境，直到这个 Promise settle 为止。
  // 不加 waitUntil 的话，Worker 可能在邮件请求发出前就销毁环境，
  // 导致邮件随机丢失且难以排查。
  c.executionCtx.waitUntil(
    sendConfirmationEmail(c.env, email).catch((err) => {
      console.error('[activate-free] failed to send confirmation email:', email, err);
    }),
  );

  // ---- 返回 token ----
  return c.json({ token } as ActivateFreeResponse, 201);
});

/**
 * POST /webhook/paddle
 *
 * Paddle Billing 支付 webhook 入口（Phase 4 阶段 C）。
 *
 * 安全顺序（MUST）：签名验证放在最前面，任何失败直接 4xx，不进入业务逻辑。
 *
 * 监听的购买事件：
 *   - subscription.activated              → 订阅（月付/年付）首笔支付成功并生效
 *   - transaction.completed               → 存在 subscription_id 的订阅支付（首笔/续费）
 *                                            → 月付/年付
 *                                          → 无 subscription_id 的一次性购买
 *                                            → 终身版
 *   - transaction.refunded                → 退款：将对应客户记录标记 status='refunded'
 *   - subscription.canceled               → 取消订阅：将对应客户记录标记 status='canceled'
 *
 * 说明：Paddle Billing 下订阅的初始支付也会产生 transaction.completed 事件
 * （同时携带 subscription_id），因此该分支必须同时兼容订阅与一次性购买，
 * 否则月付/年付的 transaction.completed 会被误判为 "ignored event"。
 *
 * 幂等（生产硬化 · 顺序 MUST）：以 `processed:${eventId}` 为去重键写入
 * WEBHOOK_EVENTS_KV，TTL 30 天。
 *   - 去重查询放在【验签 + 解析 event_id】之后、业务逻辑之前；
 *   - 去重键写入必须放在【业务逻辑全部成功之后】（严禁一开始就写），
 *     否则签名验证失败/价格不匹配/签发失败会导致 Paddle 的合法重试
 *     被误判为重复而永远处理不了；
 *   - 已存在的重复事件直接返回 200 "OK (duplicate)"，不重复执行任何业务。
 *
 * 响应策略：Paddle 要求尽快 200；无法识别的事件类型/价格 ID 返回
 *       200 + ignored（避免触发 Paddle 无限重试）。
 */
app.post('/webhook/paddle', async (c) => {
  const env = c.env;

  // ---- 1. 取原始 body（签名验证 MUST 使用原始字节，严禁先 JSON.parse 再序列化） ----
  const rawBody = await c.req.text();

  // ---- 2. 签名验证（最先，任何失败直接拒绝） ----
  const signatureHeader = c.req.header('Paddle-Signature');
  let signatureValid = false;
  try {
    signatureValid = await verifyPaddleSignature(
      env.PADDLE_WEBHOOK_SECRET,
      signatureHeader,
      rawBody,
    );
  } catch (err) {
    console.error('[webhook-paddle] signature verification threw:', err);
  }
  if (!signatureValid) {
    console.error('[webhook-paddle] rejected: invalid signature');
    return c.json({ error: 'Invalid signature' }, 401);
  }

  // ---- 3. 解析事件（验签通过后才解析 body） ----
  let event: any;
  try {
    event = JSON.parse(rawBody);
  } catch {
    console.error('[webhook-paddle] rejected: invalid JSON body');
    return c.json({ error: 'Invalid JSON body' }, 400);
  }
  const eventId: string | undefined = event?.event_id;
  const eventType: string | undefined = event?.event_type;
  if (!eventId || !eventType) {
    console.error('[webhook-paddle] rejected: missing event_id or event_type');
    return c.json({ error: 'Invalid event payload' }, 400);
  }

  // ---- 4. 幂等检查（验签通过后、业务逻辑前；存在 → 直接 200 不重复执行） ----
  const idemKey = `processed:${eventId}`;
  let isDuplicate = false;
  try {
    const processed = await env.WEBHOOK_EVENTS_KV.get(idemKey);
    if (processed) {
      isDuplicate = true;
    }
  } catch (err) {
    // KV 读失败不阻断主流程：宁可极小概率重复处理，也不让正常支付挂掉
    console.error('[webhook-paddle] idempotency get failed:', eventId, err);
  }
  if (isDuplicate) {
    console.log('[webhook-paddle] duplicate event, already processed:', eventId);
    return c.json({ received: true, duplicate: true, message: 'OK (duplicate)' });
  }

  // ---- 5. 按事件类型分流 ----
  // Paddle Billing 下 transaction.completed 同时覆盖两类交易：
  //   - 一次性购买（无 subscription_id）→ 终身版
  //   - 订阅的首笔支付/续费（有 subscription_id）→ 月付/年付
  // 因此 subscription.activated 与带 subscription_id 的 transaction.completed
  // 都必须比对月付/年付价格 ID；否则月付/年付的 transaction.completed
  // 会落入下方 "ignored event" 分支（这正是上次修复的问题）。
  let plan: 'monthly' | 'yearly' | 'lifetime' | null = null;
  let licenseType: 'subscription' | 'lifetime' | null = null;

  // 统一从事件中提取 items[0].price.id 并清理（去引号、去空白）
  const priceId = extractPriceIdFromEvent(event);

  // 比对基准价格 ID：env 变量优先，缺失时回退本地占位常量，并统一清理
  const monthlyId = getResolvedPriceId(env.PADDLE_PRICE_MONTHLY, PADDLE_PRICE_MONTHLY_PLACEHOLDER);
  const yearlyId = getResolvedPriceId(env.PADDLE_PRICE_YEARLY, PADDLE_PRICE_YEARLY_PLACEHOLDER);
  const lifetimeId = getResolvedPriceId(env.PADDLE_PRICE_LIFETIME, PADDLE_PRICE_LIFETIME_PLACEHOLDER);

  if (eventType === 'subscription.activated') {
    const customerEmail = event?.data?.custom_data?.email || event?.data?.email;
    if (priceId === monthlyId) {
      plan = 'monthly';
      licenseType = 'subscription';
    } else if (priceId === yearlyId) {
      plan = 'yearly';
      licenseType = 'subscription';
    }
    if (!plan) {
      // 无法识别的事件类型/价格：记录日志但返回 200（避免触发 Paddle 重试风暴）
      console.log(
        '[webhook-paddle] ignored event (type or price not matched):',
        eventType,
        'priceId=' + JSON.stringify(priceId),
        'expected monthly=' + JSON.stringify(monthlyId),
        'yearly=' + JSON.stringify(yearlyId),
        'lifetime=' + JSON.stringify(lifetimeId),
      );
      return c.json({ received: true, ignored: true });
    }

    // ---- 6a. 订阅首笔支付成功（subscription.activated）→ 签发 License ----
    const token = await issueProLicense(env, {
      plan,
      licenseType: 'subscription',
      email: customerEmail,
    }).catch((err) => {
      console.error('[webhook-paddle] license issuance failed:', eventId, plan, err);
      // 不写去重键 → 允许 Paddle 重试该事件；重新签发新 Key
      return null;
    });
    if (!token) {
      return c.json({ error: 'License issuance failed' }, 500);
    }

    // 写入/更新客户记录（含最新 License Key 与 status='active'）
    if (customerEmail) {
      await upsertCustomerRecord(env, customerEmail, {
        licenseType: 'subscription',
        plan,
        token,
        status: 'active',
      });
    } else {
      console.warn('[webhook-paddle] no customer email in subscription.activated:', eventId);
    }

    // 发送"购买成功"邮件（不阻塞响应；waitUntil 确保邮件任务跑完不被回收）
    if (customerEmail) {
      c.executionCtx.waitUntil(
        sendPurchaseEmail(env, customerEmail, token, plan).catch((err) => {
          console.error('[webhook-paddle] failed to send purchase email:', eventId, customerEmail, err);
        }),
      );
    }

    // 业务全部成功后落去重键
    await markEventProcessed(env, eventId, eventType, plan);
    console.log('[webhook-paddle] processed:', eventId, eventType, plan);
    return c.json({ received: true });
  }

  if (eventType === 'transaction.completed') {
    const customerEmail = event?.data?.customer?.email;
    const isOneTime = !event?.data?.subscription_id;
    if (isOneTime) {
      // 一次性购买 → 终身版
      if (priceId === lifetimeId) {
        plan = 'lifetime';
        licenseType = 'lifetime';
      }
    } else {
      // 订阅首笔支付/续费 → 月付/年付
      if (priceId === monthlyId) {
        plan = 'monthly';
        licenseType = 'subscription';
      } else if (priceId === yearlyId) {
        plan = 'yearly';
        licenseType = 'subscription';
      }
    }
    if (!plan) {
      // 无法识别的事件类型/价格：记录日志但返回 200（避免触发 Paddle 重试风暴）
      console.log(
        '[webhook-paddle] ignored event (type or price not matched):',
        eventType,
        'priceId=' + JSON.stringify(priceId),
        'expected monthly=' + JSON.stringify(monthlyId),
        'yearly=' + JSON.stringify(yearlyId),
        'lifetime=' + JSON.stringify(lifetimeId),
      );
      return c.json({ received: true, ignored: true });
    }

    // ---- 6b. 交易完成 → 签发 License ----
    const token = await issueProLicense(env, {
      plan,
      licenseType: licenseType as 'subscription' | 'lifetime',
      email: customerEmail,
    }).catch((err) => {
      console.error('[webhook-paddle] license issuance failed:', eventId, plan, err);
      // 不写去重键 → 允许 Paddle 重试该事件；重新签发新 Key
      return null;
    });
    if (!token) {
      return c.json({ error: 'License issuance failed' }, 500);
    }

    // 写入/更新客户记录（含最新 License Key 与 status='active'）
    if (customerEmail) {
      await upsertCustomerRecord(env, customerEmail, {
        licenseType: licenseType as 'subscription' | 'lifetime',
        plan,
        token,
        status: 'active',
      });
    } else {
      console.warn('[webhook-paddle] no customer email in transaction.completed:', eventId);
    }

    // 发送"购买成功"邮件（不阻塞响应；waitUntil 确保邮件任务跑完不被回收）
    if (customerEmail) {
      c.executionCtx.waitUntil(
        sendPurchaseEmail(env, customerEmail, token, plan).catch((err) => {
          console.error('[webhook-paddle] failed to send purchase email:', eventId, customerEmail, err);
        }),
      );
    }

    // 业务全部成功后落去重键
    await markEventProcessed(env, eventId, eventType, plan);
    console.log('[webhook-paddle] processed:', eventId, eventType, plan);
    return c.json({ received: true });
  }

  if (eventType === 'transaction.refunded') {
    // ---- 6c. 退款 → 仅标记客户记录 status='refunded'，不删除记录/不吊销（本轮只做后端标记） ----
    const customerEmail = event?.data?.customer?.email;
    if (!customerEmail) {
      console.warn('[webhook-paddle] transaction.refunded: no customer email in event:', eventId);
      return c.json({ received: true });
    }
    const updated = await markCustomerStatus(env, customerEmail, 'refunded');
    if (!updated) {
      // 找不到对应客户记录：只告警，不抛异常导致整个请求失败
      console.warn(
        '[webhook-paddle] transaction.refunded: customer record not found (warning only):',
        eventId,
        customerEmail,
      );
    } else {
      console.log('[webhook-paddle] processed:', eventId, eventType, 'refunded');
    }
    // 标记已处理（退款事件同样幂等）
    await markEventProcessed(env, eventId, eventType, null);
    return c.json({ received: true });
  }

  if (eventType === 'subscription.canceled') {
    // ---- 6d. 取消订阅 → 仅标记客户记录 status='canceled'，不删除记录（本轮只做后端标记） ----
    const customerEmail = event?.data?.customer?.email || event?.data?.custom_data?.email;
    if (!customerEmail) {
      console.warn('[webhook-paddle] subscription.canceled: no customer email in event:', eventId);
      return c.json({ received: true });
    }
    const updated = await markCustomerStatus(env, customerEmail, 'canceled');
    if (!updated) {
      // 找不到对应客户记录：只告警，不抛异常导致整个请求失败
      console.warn(
        '[webhook-paddle] subscription.canceled: customer record not found (warning only):',
        eventId,
        customerEmail,
      );
    } else {
      console.log('[webhook-paddle] processed:', eventId, eventType, 'canceled');
    }
    // 标记已处理（取消事件同样幂等）
    await markEventProcessed(env, eventId, eventType, null);
    return c.json({ received: true });
  }

  // 其他事件类型：忽略并返回 200（避免触发 Paddle 重试风暴）
  console.log('[webhook-paddle] ignored event (unknown type):', eventType, eventId);
  return c.json({ received: true, ignored: true });
});

// ============================================================
// 内部函数
// ============================================================

/**
 * 签发免费版 JWT License
 *
 * payload 结构 MUST 与前端 verify.ts 期望的一致：
 *   { tier: 'free', features: string[], exp: number, iat: number }
 */
async function issueFreeLicense(env: Env, email: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const key = await getSigningKey(env);

  const token = await new SignJWT({
    tier: 'free',
    features: [...FREE_FEATURES],
    email, // 携带邮箱，方便前端显示（可选，不影响验签）
  })
    .setProtectedHeader({ alg: 'ES256' })
    .setIssuedAt(now)
    .setExpirationTime(now + LICENSE_DURATION_SECONDS)
    .sign(key);

  return token;
}

/**
 * 通过 Resend API 发送确认邮件
 *
 * 这是一次性事务性确认信，非营销邮件，按 CAN-SPAM 规定，
 * 纯事务性邮件豁免退订链接要求，故本次不做退订处理。
 *
 * TODO: 替换 FROM_EMAIL 为你的真实发件人地址
 */
async function sendConfirmationEmail(env: Env, to: string): Promise<void> {
  const subject = 'Welcome to Zephyr Translate — Your Free License is Ready!';
  const html = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
  <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 12px; padding: 40px; color: white; text-align: center;">
    <h1 style="margin: 0 0 10px; font-size: 28px;">Zephyr Translate</h1>
    <p style="margin: 0; font-size: 16px; opacity: 0.9;">Your personal document translation assistant</p>
  </div>
  <div style="padding: 30px 0;">
    <p style="font-size: 16px; line-height: 1.6; color: #333;">Hi there,</p>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">
      Thank you for signing up! Your free Zephyr Translate license has been activated successfully.
    </p>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">
      You now have access to basic translation features. Open the app and start translating your documents right away.
    </p>
    <div style="background: #f3f4f6; border-radius: 8px; padding: 20px; margin: 20px 0;">
      <p style="font-size: 14px; color: #666; margin: 0;">
        <strong>Free plan includes:</strong><br>
        • Basic translation<br>
        • Single document processing<br>
        • Markdown export
      </p>
    </div>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">
      If you need advanced features like batch processing, glossary management, or DOCX/PDF export,
      check out our Pro plan.
    </p>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">Happy translating!<br>The Zephyr Translate Team</p>
  </div>
  <hr style="border: none; border-top: 1px solid #e5e7eb;">
  <p style="font-size: 12px; color: #9ca3af; text-align: center;">
    This is a transactional email about your Zephyr Translate license activation.<br>
    You're receiving this because you submitted your email for a free license.<br>
    Zephyr Translate
  </p>
</body>
</html>`;

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: FROM_EMAIL,
      to,
      subject,
      html,
    }),
  });

  if (!response.ok) {
    const errBody = await response.text();
    throw new Error(`Resend API error (${response.status}): ${errBody}`);
  }
}

interface IssueProLicenseParams {
  plan: 'monthly' | 'yearly' | 'lifetime';
  licenseType: 'subscription' | 'lifetime';
  email?: string;
}

/**
 * 签发 Pro JWT License（订阅 / 终身版共用，Phase 4 阶段 C）。
 *
 * payload 结构 MUST 与前端 src/core/license/verify.ts 期望一致：
 *   { tier: 'pro', features: string[], exp: number, iat: number }
 *
 * features：订阅与终身版均使用当前完整 PRO_FEATURES 集合；
 * 终身版在签发时刻【冻结】该数组副本（JWT 数组静态 →
 * V1.1 终身版功能边界条款天然成立，未来新增 Pro 功能不会解锁老 token）。
 *
 * exp：
 *   monthly  → 35 天（缓冲 webhook 延迟/续费留白）
 *   yearly   → 370 天
 *   lifetime → 50 年
 */
async function issueProLicense(env: Env, params: IssueProLicenseParams): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const key = await getSigningKey(env);

  let expInSeconds: number;
  switch (params.plan) {
    case 'monthly':
      expInSeconds = SUBSCRIPTION_MONTHLY_DURATION_SECONDS;
      break;
    case 'yearly':
      expInSeconds = SUBSCRIPTION_YEARLY_DURATION_SECONDS;
      break;
    case 'lifetime':
      expInSeconds = LIFETIME_DURATION_SECONDS;
      break;
  }

  const token = await new SignJWT({
    tier: 'pro',
    features: [...PRO_FEATURES], // 冻结当前完整功能集
    licenseType: params.licenseType,
    ...(params.email ? { email: params.email } : {}),
  })
    .setProtectedHeader({ alg: 'ES256' })
    .setIssuedAt(now)
    .setExpirationTime(now + expInSeconds)
    .sign(key);

  return token;
}

/**
 * 发送"购买成功"邮件（附 License Key 与激活步骤）。
 * 纯事务性邮件，按 CAN-SPAM 事务邮件豁免退订链接。
 * TODO: 替换 FROM_EMAIL 为你的真实发件人地址
 */
async function sendPurchaseEmail(
  env: Env,
  to: string,
  licenseKey: string,
  plan: 'monthly' | 'yearly' | 'lifetime',
): Promise<void> {
  const planLabel = PLAN_LABEL[plan];
  const subject = `Your Zephyr Translate ${planLabel} License is Ready!`;
  const html = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
  <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 12px; padding: 40px; color: white; text-align: center;">
    <h1 style="margin: 0 0 10px; font-size: 28px;">Thank you for purchasing!</h1>
    <p style="margin: 0; font-size: 16px; opacity: 0.9;">${planLabel}</p>
  </div>
  <div style="padding: 30px 0;">
    <p style="font-size: 16px; line-height: 1.6; color: #333;">Hi there,</p>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">
      Your payment has been confirmed. Here is your Zephyr Translate Pro license key:
    </p>
    <div style="background: #f3f4f6; border-radius: 8px; padding: 20px; margin: 20px 0; text-align: center;">
      <p style="font-size: 13px; color: #666; margin: 0 0 8px;">Your License Key</p>
      <code style="font-size: 14px; word-break: break-all; color: #111827; background: #fff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 10px; display: inline-block; max-width: 100%;">${licenseKey}</code>
    </div>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">
      <strong>How to activate:</strong><br>
      1. Open Zephyr Translate.<br>
      2. Go to <strong>Settings</strong>.<br>
      3. Paste your license key into the License Key field and save.<br>
      4. Your Pro features are now unlocked.
    </p>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">
      Please keep this email safe — license keys can only be resent by our support team.
    </p>
    <p style="font-size: 16px; line-height: 1.6; color: #333;">Happy translating!<br>The Zephyr Translate Team</p>
  </div>
  <hr style="border: none; border-top: 1px solid #e5e7eb;">
  <p style="font-size: 12px; color: #9ca3af; text-align: center;">
    This is a transactional email about your Zephyr Translate purchase.<br>
    Zephyr Translate
  </p>
</body>
</html>`;

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: FROM_EMAIL,
      to,
      subject,
      html,
    }),
  });

  if (!response.ok) {
    const errBody = await response.text();
    throw new Error(`Resend API error (${response.status}): ${errBody}`);
  }
}

export default app;
