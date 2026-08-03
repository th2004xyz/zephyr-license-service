# Zephyr License Service — 运维手册

> 面向：维护者 / 支持人员
> 范围：手动排查「用户反馈没收到购买邮件」等问题的 Cloudflare Dashboard 操作指南。
> 本手册仅为**纯手动查询指南**，不涉及自动补发接口的开发。

---

## 1. 背景：支付成功后发生了什么

Paddle 支付成功后，`/webhook/paddle` 会按顺序执行：

1. **验签**（Paddle-Signature）
2. **幂等检查**（去重键 `processed:<event_id>`，TTL 30 天）
3. **识别计划**（比对 `items[0].price.id` 与三个价格 ID）
4. **签发 License**（ES256 JWT，写入 JS 内存缓存，不落盘）
5. **写 KV**：
   - `customer:<email>` → 客户记录（含最新 `licenseKey` / `plan` / `status`）
   - `processed:<event_id>` → 幂等去重键
6. **发送购买成功邮件**（Resend，`waitUntil` 后台执行，失败仅记日志）

> 用户收不到邮件的常见原因：
> - Resend 发送失败（日志 `failed to send purchase email`，HTTP 非 2xx）
> - 事件里没有客户邮箱（日志 `no customer email in event`）
> - webhook 被 Paddle 重试前，Woker 已返回 200 但邮件任务被环境回收

---

## 2. 手动排查步骤（Cloudflare Dashboard）

### 2.1 确认 Worker 与 KV 名称

| 项目 | 值 |
|---|---|
| Worker 名称 | `zephyr-license-service` |
| 邮件/客户记录 KV | `EMAILS_KV`（Namespace ID `98f8223fb...`） |
| 幂等去重 KV | `WEBHOOK_EVENTS_KV`（Namespace ID `cf65a1912...`） |

### 2.2 在 Dashboard 中打开对应 KV

1. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com) → **Workers & Pages**。
2. 点击 **KV**（左侧菜单）→ 选择对应的 KV Namespace。
3. 使用右上角搜索框按 key 查找。

### 2.3 查找客户记录

**KV Key 格式**：`customer:<邮箱小写>`

例如用户邮箱是 `Alice@Example.com`，则查询：

```
customer:alice@example.com
```

**预期内容示例**（JSON）：

```json
{
  "email": "alice@example.com",
  "licenseType": "subscription",
  "plan": "monthly",
  "licenseKey": "eyJhbGciOiJFUzI1NiJ9...",
  "status": "active",
  "issuedAt": 1754200000000,
  "updatedAt": 1754200000000
}
```

字段说明：

| 字段 | 说明 |
|---|---|
| `licenseKey` | 已签发的 License Key（JWT），可直接复制给用户 |
| `status` | `active` / `refunded` / `canceled` |
| `plan` | `monthly` / `yearly` / `lifetime` |
| `licenseType` | `subscription` / `lifetime` |

### 2.4 判断 License 是否已签发成功

- **能找到 `customer:<邮箱>` 记录** → License **已签发成功**，Key 在 `licenseKey` 字段中。
  - 若用户仍收不到邮件 → 原因在 **Resend 发送环节**（见 §3），直接将 Key 复制给用户即可。
- **找不到记录** → License **未签发**。
  - 在 `Logs` 里搜该用户的 `event_id`，确认是「ignored」还是「license issuance failed」（见 §2.5）。

### 2.5 用事件日志辅助判断

在 Worker 的 **Logs**（实时日志，仅保留最近一段时间）中按邮箱或事件 ID 搜索：

| 日志关键字 | 含义 | 后续动作 |
|---|---|---|
| `processed:` + `plan` | webhook 处理成功 | License 已签发，查 §2.4 |
| `ignored event (type or price not matched)` | 价格 ID 不匹配 | 检查 Paddle 价格 ID 与 `wrangler.toml [vars]` 是否一致 |
| `license issuance failed` | 签发失败（私钥/算法问题） | 检查 `LICENSE_PRIVATE_KEY` secret |
| `failed to send purchase email` | 邮件发送失败（非阻塞） | 查 §3 Resend |
| `no customer email in event` | 事件缺邮箱 | 只能从 Paddle 后台补 |
| `duplicate event, already processed` | 去重命中 | 正常，无需处理 |

---

## 3. 邮件发送失败的排查（Resend）

1. 确认 `RESEND_API_KEY` secret 已在 Worker 设置（Dashboard → Worker → Settings → Variables and Secrets）。
2. 查看 Worker 日志中的 `failed to send purchase email`，其中包含 Resend 返回的 HTTP 状态与错误体。
3. 常见原因：
   - **401/403** → API Key 失效或权限不足，重新 `wrangler secret put RESEND_API_KEY`。
   - **405/403 域名未验证** → 在 Resend Dashboard 验证发件域名 `mail.zephyrdn.com`。
   - **429** → Resend 限流，等 1 分钟后重试（当前为 `waitUntil` 后台执行，可手动补发）。
4. 若需要**手动补发邮件**：直接把 §2.3 查到的 `licenseKey` 发给用户，附上官方激活步骤即可（参考 `src/index.ts` 中 `sendPurchaseEmail` 的 HTML 文案）。

---

## 4. 幂等去重键（只读参考）

KV Key 格式：`processed:<event_id>`，TTL 30 天。

在排查「为什么某次 webhook 没处理」时可查该键是否存在：

- **存在** → 该事件已被成功处理过（或退款/取消已标记），重复投递会被短路为 `OK (duplicate)`。
- **不存在** → 事件从未成功走到「业务完成后写去重键」这一步（验签失败 / 价格不匹配 / 签发失败都可能导致不写键）。

> 注意：去重键 30 天后自动过期，过期后 Paddle 若再投递同一 `event_id` 会重新处理一次（正常情况 Paddle 不会 30 天后重试）。

---

## 5. 需要人工介入的边界情况

| 情况 | 建议处理 |
|---|---|
| 用户在 Refund 前已激活 Pro，退款后仍可离线用 Key | 接受现状（本轮只做后端标记，不做客户端联动） |
| `customer:<邮箱>` 记录 `status: refunded/canceled` | 该 Key 已被标记失效；如需重新启用需重新购买 |
| 订阅续费成功后旧 Key 过期 | 续费事件会签发新 Key 并覆盖 `customer:<邮箱>` 的 `licenseKey`，把新 Key 发给用户即可 |

---

## 6. 手动补发流程（汇总）

1. 从用户处确认邮箱与大致购买时间。
2. Dashboard → KV → `EMAILS_KV` → 查 `customer:<邮箱小写>`。
3. 有记录 → 复制 `licenseKey` 发给用户（附激活步骤）。
   - 无记录 → 查 Worker 日志确认 webhook 处理状态（§2.5），若 `ignored` 则检查价格 ID 配置。
4. 若邮件是「发了但用户没收到」（垃圾箱等），不需要重发，直接把 Key 给用户最稳妥。

---
*最后更新：2026-08-03 · 与 `src/index.ts` 的 `customer:*` / `processed:*` KV 结构保持一致*