#!/usr/bin/env node
/**
 * Zero-dependency Node.js 22 Feishu & Dify Webhook Automation Bridge
 * - Receives structured Dify workflow outputs (support_ticket / competitor_matrix / ops_anomaly)
 * - Verifies shared HMAC-SHA256 signature (X-Bridge-Timestamp + X-Bridge-Signature) and/or Bearer token
 * - Evaluates deterministic business anomaly thresholds (refund rate spike / ad ROI drop / GMV slump)
 * - Formats rich Feishu Interactive Card JSON (msg_type: "interactive") + optional Feishu Bot Webhook signing
 * - Supports --dry-run simulation, per-client rate limiting, and dead-letter JSONL logging
 */

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_MAX_BODY_BYTES = 256 * 1024;
const DEFAULT_REPLAY_WINDOW_SEC = 300;
const DEFAULT_RATE_LIMIT_MAX = 60;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000;

/**
 * Compute bridge HMAC-SHA256 signature over `${timestamp}.${rawBody}`.
 */
export function computeBridgeHmac(secret, timestamp, rawBody) {
  const mac = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  return `sha256=${mac}`;
}

/**
 * Compute Feishu Custom Bot Webhook signature (`timestamp` in seconds + `secret`).
 * Official Feishu spec: HMAC-SHA256 with key `${timestamp}\n${secret}` and empty message, base64 encoded.
 */
export function computeFeishuBotSign(secret, timestampSec) {
  const stringToSign = `${timestampSec}\n${secret}`;
  return crypto.createHmac('sha256', stringToSign).update('').digest('base64');
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verify incoming Dify -> Bridge authentication.
 * Supports:
 *   1) HMAC mode (X-Bridge-Timestamp + X-Bridge-Signature) when hmacSecret is configured
 *   2) Bearer token mode (Authorization: Bearer <token>) when bearerToken is configured
 * If requireHmac is true, HMAC signature is mandatory even if bearerToken is also configured.
 */
export function verifyRequestAuth({
  headers,
  rawBody,
  hmacSecret = '',
  bearerToken = '',
  requireHmac = false,
  replayWindowSec = DEFAULT_REPLAY_WINDOW_SEC,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  const sigHeader = String(headers['x-bridge-signature'] || '').trim();
  const tsHeader = String(headers['x-bridge-timestamp'] || '').trim();
  const authHeader = String(headers['authorization'] || '').trim();

  if (!hmacSecret && !bearerToken) {
    return { ok: false, status: 500, reason: 'bridge_auth_not_configured' };
  }

  // Attempt HMAC verification if header provided or strictly required
  if (sigHeader || tsHeader || requireHmac) {
    if (!hmacSecret) {
      return { ok: false, status: 401, reason: 'hmac_secret_unavailable' };
    }
    if (!sigHeader || !tsHeader) {
      return { ok: false, status: 401, reason: 'missing_hmac_headers' };
    }
    const tsNum = Number(tsHeader);
    if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > replayWindowSec) {
      return { ok: false, status: 401, reason: 'timestamp_out_of_window' };
    }
    const expected = computeBridgeHmac(hmacSecret, tsHeader, rawBody);
    if (!safeEqual(sigHeader, expected)) {
      return { ok: false, status: 401, reason: 'invalid_hmac_signature' };
    }
    return { ok: true, mode: 'hmac' };
  }

  // Fallback to Bearer token when allowed
  if (bearerToken && authHeader.startsWith('Bearer ')) {
    const provided = authHeader.slice('Bearer '.length).trim();
    if (safeEqual(provided, bearerToken)) {
      return { ok: true, mode: 'bearer' };
    }
    return { ok: false, status: 401, reason: 'invalid_bearer_token' };
  }

  return { ok: false, status: 401, reason: 'missing_credentials' };
}

/**
 * Deterministic e-commerce anomaly evaluator (defense-in-depth alongside Dify code node).
 */
export function evaluateOpsAnomalies(metrics = {}) {
  const gmvToday = Number(metrics.gmv_today ?? 0);
  const gmvBaseline = Math.max(Number(metrics.gmv_baseline ?? 1), 1);
  const refundRatePct = Number(metrics.refund_rate_pct ?? 0);
  const refundThresholdPct = Number(metrics.refund_threshold_pct ?? 12.0);
  const adSpend = Number(metrics.ad_spend ?? 0);
  const adRoi = Number(metrics.ad_roi ?? 0);
  const roiThreshold = Number(metrics.roi_threshold ?? 2.5);

  const gmvDeltaPct = Number((((gmvToday - gmvBaseline) / gmvBaseline) * 100).toFixed(2));
  const refundGapPct = Number((refundRatePct - refundThresholdPct).toFixed(2));
  const roiGap = Number((adRoi - roiThreshold).toFixed(2));

  const anomalies = [];
  if (refundGapPct > 0) {
    anomalies.push({
      metric: 'refund_rate_pct',
      label: '退款率飙升',
      current: `${refundRatePct.toFixed(2)}%`,
      threshold: `<= ${refundThresholdPct.toFixed(2)}%`,
      severity: refundGapPct >= 5.0 ? 'P0_CRITICAL' : 'P1_WARNING',
    });
  }
  if (roiGap < 0) {
    anomalies.push({
      metric: 'ad_roi',
      label: '广告 ROI 跌破阈值',
      current: adRoi.toFixed(2),
      threshold: `>= ${roiThreshold.toFixed(2)}`,
      severity: roiGap <= -0.6 ? 'P0_CRITICAL' : 'P1_WARNING',
    });
  }
  if (gmvDeltaPct <= -15.0) {
    anomalies.push({
      metric: 'gmv_delta_pct',
      label: 'GMV 较 7 日基线显著下滑',
      current: `${gmvDeltaPct >= 0 ? '+' : ''}${gmvDeltaPct.toFixed(2)}%`,
      threshold: '> -15.00%',
      severity: gmvDeltaPct <= -25.0 ? 'P0_CRITICAL' : 'P1_WARNING',
    });
  }

  let severity = 'P2_NORMAL';
  if (anomalies.some((a) => a.severity === 'P0_CRITICAL') || anomalies.length >= 2) {
    severity = 'P0_CRITICAL';
  } else if (anomalies.length === 1) {
    severity = 'P1_WARNING';
  }

  return {
    severity,
    gmvDeltaPct,
    adSpend,
    estimatedRefundLoss: Number((gmvToday * (refundRatePct / 100)).toFixed(2)),
    anomalies,
  };
}

function escapeLarkMd(text) {
  return String(text ?? '').replace(/\r\n/g, '\n').trim();
}

/**
 * Build a rich Feishu Interactive Card payload (`msg_type: "interactive"`).
 */
export function formatFeishuInteractiveCard(payload, routeWorkflowType = '') {
  const workflowType = String(payload.workflow_type || routeWorkflowType || 'generic').trim();
  const timestampStr = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

  if (workflowType === 'support_ticket') {
    const priority = String(payload.priority || 'P2_MEDIUM').toUpperCase();
    const template = priority === 'P0_CRITICAL' ? 'red' : priority === 'P1_HIGH' ? 'orange' : 'blue';
    const riskTags = Array.isArray(payload.risk_tags) && payload.risk_tags.length > 0
      ? payload.risk_tags.join(' / ')
      : '常规转人工';

    return {
      msg_type: 'interactive',
      card: {
        config: { wide_screen_mode: true, enable_forward: true },
        header: {
          template,
          title: {
            tag: 'plain_text',
            content: `[${priority}] 电商智能客服转人工工单 · ${escapeLarkMd(payload.ticket_id || 'TK-AUTO')}`,
          },
        },
        elements: [
          {
            tag: 'div',
            fields: [
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**店铺与渠道**\n${escapeLarkMd(payload.store_name || '官方旗舰店')} (${escapeLarkMd(payload.channel || '未标注')})` },
              },
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**订单编号**\n\`${escapeLarkMd(payload.order_id || '未提供')}\`` },
              },
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**客户标识 / 意图**\n${escapeLarkMd(payload.customer_id || '访客')} · ${escapeLarkMd(payload.intent || 'general')}` },
              },
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**模型置信度 / 风险标签**\n${Number(payload.confidence ?? 0).toFixed(2)} · ${escapeLarkMd(riskTags)}` },
              },
            ],
          },
          { tag: 'hr' },
          {
            tag: 'markdown',
            content:
              `**触发转人工原因**：${escapeLarkMd(payload.escalation_reason || '低置信度兜底')}\n` +
              `**客户原始消息**：${escapeLarkMd(payload.customer_message || '无')}\n` +
              `**建议客服处理方案**：${escapeLarkMd(payload.suggested_agent_action || '请在 10 分钟内核查并回访客户')}`,
          },
          {
            tag: 'note',
            elements: [
              {
                tag: 'plain_text',
                content: `Dify × GLM-5.4 私有化客服引擎 | 建单时间 ${timestampStr}`,
              },
            ],
          },
        ],
      },
    };
  }

  if (workflowType === 'competitor_matrix') {
    const riskLevel = String(payload.risk_level || 'LOW').toUpperCase();
    const template = riskLevel === 'HIGH' ? 'red' : riskLevel === 'MEDIUM' ? 'orange' : 'indigo';
    const painPoints = (payload.top_pain_points || []).map((p) => `- ${escapeLarkMd(p)}`).join('\n') || '- 暂无显性痛点';
    const sellingPoints = (payload.top_selling_points || []).map((s) => `- ${escapeLarkMd(s)}`).join('\n') || '- 暂无高频卖点';
    const flaggedTerms = Array.isArray(payload.flagged_terms) && payload.flagged_terms.length > 0
      ? payload.flagged_terms.join('、')
      : '未命中广告法敏感词';
    const safeTemplates = (payload.safe_copy_templates || []).map((t, i) => `${i + 1}. ${escapeLarkMd(t)}`).join('\n') || '待运营复核';

    return {
      msg_type: 'interactive',
      card: {
        config: { wide_screen_mode: true, enable_forward: true },
        header: {
          template,
          title: {
            tag: 'plain_text',
            content: `竞品差评与爆文拆解完成 · ${escapeLarkMd(payload.competitor_name || '对标竞品')} [风控:${riskLevel}]`,
          },
        },
        elements: [
          {
            tag: 'div',
            fields: [
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**商品类目 / 平台**\n${escapeLarkMd(payload.product_category || '未指定')} · ${escapeLarkMd(payload.target_platform || '小红书')}` },
              },
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**多维表格就绪记录**\n${Number(payload.record_count ?? 0)} 条 | 违禁词拦截 ${Number(payload.flagged_count ?? 0)} 处` },
              },
            ],
          },
          { tag: 'hr' },
          {
            tag: 'markdown',
            content:
              `**核心洞察**：${escapeLarkMd(payload.summary || '已完成竞品评价与爆文结构化拆解。')}\n\n` +
              `**竞品高频差评痛点**\n${painPoints}\n\n` +
              `**高转化核心卖点**\n${sellingPoints}\n\n` +
              `**广告法/平台敏感词拦截**：\`${escapeLarkMd(flaggedTerms)}\`\n\n` +
              `**合规可复用标题草案**\n${safeTemplates}`,
          },
          {
            tag: 'note',
            elements: [
              {
                tag: 'plain_text',
                content: `已输出标准飞书多维表格 CSV/JSON | Dify × GLM-5.4 | ${timestampStr}`,
              },
            ],
          },
        ],
      },
    };
  }

  if (workflowType === 'ops_anomaly') {
    const evaluated = evaluateOpsAnomalies(payload.metrics || {});
    const severity = payload.severity && payload.anomalies?.length
      ? String(payload.severity).toUpperCase()
      : evaluated.severity;
    const anomalies = Array.isArray(payload.anomalies) && payload.anomalies.length > 0
      ? payload.anomalies
      : evaluated.anomalies;

    const template = severity === 'P0_CRITICAL' ? 'red' : severity === 'P1_WARNING' ? 'orange' : 'green';
    const metrics = payload.metrics || {};
    const anomalyLines = anomalies.length > 0
      ? anomalies.map((a) => `- **${escapeLarkMd(a.label)}**：当前 \`${escapeLarkMd(a.current)}\`（安全阈值 ${escapeLarkMd(a.threshold)}）`).join('\n')
      : '- 各项核心经营指标均处于安全阈值区间内';

    const actionLines = Array.isArray(payload.priority_actions) && payload.priority_actions.length > 0
      ? payload.priority_actions.map((a) => `- [${escapeLarkMd(a.owner || '运营')} · ${escapeLarkMd(a.deadline || '今日')}] ${escapeLarkMd(a.action)}`).join('\n')
      : '- 保持当前投放节奏，继续监控晚高峰转化率';

    return {
      msg_type: 'interactive',
      card: {
        config: { wide_screen_mode: true, enable_forward: true },
        header: {
          template,
          title: {
            tag: 'plain_text',
            content: `[${severity}] ${escapeLarkMd(payload.store_name || '旗舰店')} 经营异动巡检 · ${escapeLarkMd(payload.report_date || '今日')}`,
          },
        },
        elements: [
          {
            tag: 'div',
            fields: [
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**当日 GMV / 7日环比**\n¥${Number(metrics.gmv_today ?? 0).toLocaleString('en-US')} (${evaluated.gmvDeltaPct >= 0 ? '+' : ''}${evaluated.gmvDeltaPct}%)` },
              },
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**退款率 / 安全阈值**\n${Number(metrics.refund_rate_pct ?? 0).toFixed(2)}% (<= ${Number(metrics.refund_threshold_pct ?? 12).toFixed(2)}%)` },
              },
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**广告消耗 / 综合 ROI**\n¥${Number(metrics.ad_spend ?? 0).toLocaleString('en-US')} · ROI ${Number(metrics.ad_roi ?? 0).toFixed(2)}` },
              },
              {
                is_short: true,
                text: { tag: 'lark_md', content: `**ROI 安全下限 / 异动项**\n>= ${Number(metrics.roi_threshold ?? 2.5).toFixed(2)} · 命中 ${anomalies.length} 项` },
              },
            ],
          },
          { tag: 'hr' },
          {
            tag: 'markdown',
            content:
              `**30 秒管理层结论**：${escapeLarkMd(payload.executive_summary || payload.headline || '已完成今日经营阈值巡检。')}\n\n` +
              `**异动指标明细**\n${anomalyLines}\n\n` +
              `**今日优先执行动作**\n${actionLines}`,
          },
          {
            tag: 'note',
            elements: [
              {
                tag: 'plain_text',
                content: `确定性阈值引擎 + GLM-5.4 经营晨报 | ${timestampStr}`,
              },
            ],
          },
        ],
      },
      _meta: {
        severity,
        anomalyCount: anomalies.length,
        gmvDeltaPct: evaluated.gmvDeltaPct,
      },
    };
  }

  return {
    msg_type: 'interactive',
    card: {
      config: { wide_screen_mode: true },
      header: {
        template: 'wathet',
        title: { tag: 'plain_text', content: `Dify 企业工作流通知 · ${escapeLarkMd(workflowType)}` },
      },
      elements: [
        {
          tag: 'markdown',
          content: `\`\`\`json\n${JSON.stringify(payload, null, 2).slice(0, 1800)}\n\`\`\``,
        },
      ],
    },
  };
}

/**
 * Simple fixed-window in-memory rate limiter keyed by client IP + workflow route.
 */
export function createRateLimiter({ maxRequests = DEFAULT_RATE_LIMIT_MAX, windowMs = DEFAULT_RATE_LIMIT_WINDOW_MS } = {}) {
  const buckets = new Map();
  return {
    check(key, nowMs = Date.now()) {
      const entry = buckets.get(key);
      if (!entry || nowMs >= entry.resetAt) {
        buckets.set(key, { count: 1, resetAt: nowMs + windowMs });
        return { allowed: true, remaining: Math.max(maxRequests - 1, 0), retryAfterSec: 0 };
      }
      if (entry.count >= maxRequests) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - nowMs) / 1000)),
        };
      }
      entry.count += 1;
      return { allowed: true, remaining: Math.max(maxRequests - entry.count, 0), retryAfterSec: 0 };
    },
  };
}

/**
 * Append failed delivery payload to dead-letter JSONL file.
 */
export function appendDeadLetter(filePath, entry) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const record = {
    timestamp: new Date().toISOString(),
    ...entry,
  };
  fs.appendFileSync(filePath, `${JSON.stringify(record)}\n`, 'utf8');
  return record;
}

function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('payload_too_large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * Create the HTTP bridge server.
 */
export function createBridgeServer(options = {}) {
  const config = {
    dryRun: Boolean(options.dryRun ?? false),
    feishuWebhookUrl: options.feishuWebhookUrl ?? process.env.FEISHU_WEBHOOK_URL ?? '',
    feishuWebhookSecret: options.feishuWebhookSecret ?? process.env.FEISHU_WEBHOOK_SECRET ?? '',
    hmacSecret: options.hmacSecret ?? process.env.BRIDGE_HMAC_SECRET ?? '',
    bearerToken: options.bearerToken ?? process.env.BRIDGE_BEARER_TOKEN ?? '',
    requireHmac: Boolean(options.requireHmac ?? (process.env.BRIDGE_REQUIRE_HMAC === 'true')),
    replayWindowSec: Number(options.replayWindowSec ?? process.env.BRIDGE_REPLAY_WINDOW_SEC ?? DEFAULT_REPLAY_WINDOW_SEC),
    maxBodyBytes: Number(options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES),
    rateLimitMax: Number(options.rateLimitMax ?? process.env.BRIDGE_RATE_LIMIT_MAX ?? DEFAULT_RATE_LIMIT_MAX),
    rateLimitWindowMs: Number(options.rateLimitWindowMs ?? process.env.BRIDGE_RATE_LIMIT_WINDOW_MS ?? DEFAULT_RATE_LIMIT_WINDOW_MS),
    deadLetterPath: options.deadLetterPath ?? process.env.DEAD_LETTER_PATH ?? path.resolve(process.cwd(), 'data/dead-letter.jsonl'),
    fetchImpl: options.fetchImpl ?? globalThis.fetch,
    logger: options.logger ?? (() => {}),
  };

  const limiter = createRateLimiter({
    maxRequests: config.rateLimitMax,
    windowMs: config.rateLimitWindowMs,
  });

  const stats = {
    startedAt: new Date().toISOString(),
    received: 0,
    forwarded: 0,
    dryRunSimulated: 0,
    rejectedAuth: 0,
    rateLimited: 0,
    deadLettered: 0,
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

    if (req.method === 'GET' && url.pathname === '/healthz') {
      return sendJson(res, 200, {
        status: 'ok',
        dryRun: config.dryRun,
        stats,
      });
    }

    if (req.method === 'POST' && (url.pathname === '/webhook/dify' || url.pathname.startsWith('/webhook/dify/'))) {
      stats.received += 1;
      const routeType = url.pathname.startsWith('/webhook/dify/')
        ? url.pathname.slice('/webhook/dify/'.length).split('/')[0]
        : '';

      const clientKey = `${req.socket?.remoteAddress || 'unknown'}:${routeType || 'default'}`;
      const rate = limiter.check(clientKey);
      if (!rate.allowed) {
        stats.rateLimited += 1;
        return sendJson(
          res,
          429,
          { ok: false, error: 'rate_limit_exceeded', retryAfterSec: rate.retryAfterSec },
          { 'Retry-After': String(rate.retryAfterSec) },
        );
      }

      let rawBody = '';
      try {
        rawBody = await readRawBody(req, config.maxBodyBytes);
      } catch (err) {
        const status = err.statusCode || 400;
        return sendJson(res, status, { ok: false, error: err.message });
      }

      const auth = verifyRequestAuth({
        headers: req.headers,
        rawBody,
        hmacSecret: config.hmacSecret,
        bearerToken: config.bearerToken,
        requireHmac: config.requireHmac,
        replayWindowSec: config.replayWindowSec,
      });

      if (!auth.ok) {
        stats.rejectedAuth += 1;
        return sendJson(res, auth.status, { ok: false, error: auth.reason });
      }

      let payload;
      try {
        payload = JSON.parse(rawBody || '{}');
      } catch {
        return sendJson(res, 400, { ok: false, error: 'invalid_json_body' });
      }

      const formatted = formatFeishuInteractiveCard(payload, routeType);
      const { _meta, ...feishuPayload } = formatted;

      // Attach Feishu custom bot webhook signing if configured
      if (config.feishuWebhookSecret) {
        const tsSec = String(Math.floor(Date.now() / 1000));
        feishuPayload.timestamp = tsSec;
        feishuPayload.sign = computeFeishuBotSign(config.feishuWebhookSecret, tsSec);
      }

      if (config.dryRun) {
        stats.dryRunSimulated += 1;
        config.logger({ level: 'info', event: 'dry_run_card_built', workflowType: payload.workflow_type || routeType, meta: _meta });
        return sendJson(res, 200, {
          ok: true,
          dryRun: true,
          authMode: auth.mode,
          meta: _meta || null,
          feishuCard: feishuPayload,
        });
      }

      if (!config.feishuWebhookUrl) {
        stats.deadLettered += 1;
        appendDeadLetter(config.deadLetterPath, {
          reason: 'missing_feishu_webhook_url',
          workflowType: payload.workflow_type || routeType,
          payload,
          feishuCard: feishuPayload,
        });
        return sendJson(res, 502, { ok: false, error: 'missing_feishu_webhook_url', deadLettered: true });
      }

      try {
        const upstream = await config.fetchImpl(config.feishuWebhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(feishuPayload),
        });
        const upstreamText = await upstream.text();
        let upstreamJson = null;
        try {
          upstreamJson = JSON.parse(upstreamText);
        } catch {
          // non-JSON response handled below
        }

        const feishuRejected = upstreamJson && typeof upstreamJson.code === 'number' && upstreamJson.code !== 0;
        if (!upstream.ok || feishuRejected) {
          stats.deadLettered += 1;
          appendDeadLetter(config.deadLetterPath, {
            reason: feishuRejected ? `feishu_api_error_${upstreamJson.code}` : `http_${upstream.status}`,
            workflowType: payload.workflow_type || routeType,
            upstreamStatus: upstream.status,
            upstreamBody: upstreamText.slice(0, 500),
            payload,
            feishuCard: feishuPayload,
          });
          return sendJson(res, 502, {
            ok: false,
            error: 'feishu_delivery_failed',
            upstreamStatus: upstream.status,
            deadLettered: true,
          });
        }

        stats.forwarded += 1;
        return sendJson(res, 200, {
          ok: true,
          dryRun: false,
          authMode: auth.mode,
          meta: _meta || null,
          feishuResponse: upstreamJson || { raw: upstreamText },
        });
      } catch (err) {
        stats.deadLettered += 1;
        appendDeadLetter(config.deadLetterPath, {
          reason: 'network_exception',
          message: err.message,
          workflowType: payload.workflow_type || routeType,
          payload,
          feishuCard: feishuPayload,
        });
        return sendJson(res, 502, { ok: false, error: 'feishu_network_error', deadLettered: true });
      }
    }

    return sendJson(res, 404, { ok: false, error: 'not_found' });
  });

  return { server, stats, config };
}

function parseCliArgs(argv) {
  const args = { dryRun: false, port: Number(process.env.PORT || 8787), host: process.env.HOST || '0.0.0.0' };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--dry-run') args.dryRun = true;
    else if (token === '--port' && argv[i + 1]) args.port = Number(argv[++i]);
    else if (token === '--host' && argv[i + 1]) args.host = argv[++i];
  }
  return args;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const cli = parseCliArgs(process.argv.slice(2));
  const dryRun = cli.dryRun || process.env.DRY_RUN === 'true';
  const hmacSecret = process.env.BRIDGE_HMAC_SECRET || (dryRun ? 'dry-run-local-hmac-secret' : '');
  const bearerToken = process.env.BRIDGE_BEARER_TOKEN || (dryRun ? 'dry-run-local-bearer-token' : '');

  const { server } = createBridgeServer({
    dryRun,
    hmacSecret,
    bearerToken,
    logger: (entry) => console.log(JSON.stringify(entry)),
  });

  server.listen(cli.port, cli.host, () => {
    console.log(
      JSON.stringify({
        event: 'bridge_listening',
        host: cli.host,
        port: cli.port,
        dryRun,
        deadLetterPath: process.env.DEAD_LETTER_PATH || path.resolve(process.cwd(), 'data/dead-letter.jsonl'),
      }),
    );
  });
}
