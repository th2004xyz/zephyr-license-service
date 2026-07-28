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
  /** KV namespace for storing activated emails */
  EMAILS_KV: KVNamespace;
  /** ES256 private key in PKCS#8 PEM format (set via wrangler secret) */
  LICENSE_PRIVATE_KEY: string;
  /** Resend API key (set via wrangler secret) */
  RESEND_API_KEY: string;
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

/** 全局 JWT 签名用的 CryptoKey 缓存 */
let privateKeyCache: Awaited<ReturnType<typeof importPKCS8>> | null = null;

async function getSigningKey(env: Env) {
  if (!privateKeyCache) {
    privateKeyCache = await importPKCS8(env.LICENSE_PRIVATE_KEY, 'ES256');
  }
  return privateKeyCache;
}

// ---- Hono App ----

const app = new Hono<{ Bindings: Env }>();

// CORS 配置
app.use('*', cors({
  // 允许的来源：
  // - http://localhost:* (开发环境)
  // - tauri://localhost (Tauri 开发)
  // - https://tauri.app (或其他 Tauri 打包后 origin)
  // TODO M6 打包阶段：确认 Tauri 打包后的确切 origin 值并补充
  origin: [
    'http://localhost:5173',
    'http://localhost:1420',
    'tauri://localhost',
    'https://tauri.localhost',
  ],
  allowMethods: ['POST', 'OPTIONS'],
  allowHeaders: ['Content-Type'],
  maxAge: 86400,
}));

// 请求体大小限制 (10KB) — 防止大 payload 攻击
app.use('*', async (c, next) => {
  const contentLength = c.req.header('content-length');
  if (contentLength && parseInt(contentLength) > 10_000) {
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

export default app;