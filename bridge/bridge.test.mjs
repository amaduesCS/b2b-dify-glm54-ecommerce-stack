import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  computeBridgeHmac,
  computeFeishuBotSign,
  verifyRequestAuth,
  evaluateOpsAnomalies,
  formatFeishuInteractiveCard,
  createBridgeServer,
} from './feishu-alert-bridge.mjs';

function listenOnEphemeral(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

test('HMAC auth rejects missing, invalid, tampered, and expired signatures, and accepts valid HMAC', () => {
  const secret = 'test-enterprise-hmac-secret-2026';
  const body = JSON.stringify({ workflow_type: 'support_ticket', ticket_id: 'TK-001' });
  const nowSec = 1766515200;
  const validSig = computeBridgeHmac(secret, String(nowSec), body);

  // Valid HMAC
  const validRes = verifyRequestAuth({
    headers: { 'x-bridge-timestamp': String(nowSec), 'x-bridge-signature': validSig },
    rawBody: body,
    hmacSecret: secret,
    nowSec,
  });
  assert.equal(validRes.ok, true);
  assert.equal(validRes.mode, 'hmac');

  // Missing auth headers
  const missingRes = verifyRequestAuth({
    headers: {},
    rawBody: body,
    hmacSecret: secret,
    nowSec,
  });
  assert.equal(missingRes.ok, false);
  assert.equal(missingRes.status, 401);

  // Tampered payload
  const tamperedRes = verifyRequestAuth({
    headers: { 'x-bridge-timestamp': String(nowSec), 'x-bridge-signature': validSig },
    rawBody: body.replace('TK-001', 'TK-999'),
    hmacSecret: secret,
    nowSec,
  });
  assert.equal(tamperedRes.ok, false);
  assert.equal(tamperedRes.reason, 'invalid_hmac_signature');

  // Expired replay window
  const expiredRes = verifyRequestAuth({
    headers: { 'x-bridge-timestamp': String(nowSec - 600), 'x-bridge-signature': computeBridgeHmac(secret, String(nowSec - 600), body) },
    rawBody: body,
    hmacSecret: secret,
    replayWindowSec: 300,
    nowSec,
  });
  assert.equal(expiredRes.ok, false);
  assert.equal(expiredRes.reason, 'timestamp_out_of_window');

  // Strict HMAC mode rejects Bearer token fallback
  const bearerBlocked = verifyRequestAuth({
    headers: { authorization: 'Bearer valid-bearer-token' },
    rawBody: body,
    hmacSecret: secret,
    bearerToken: 'valid-bearer-token',
    requireHmac: true,
    nowSec,
  });
  assert.equal(bearerBlocked.ok, false);
  assert.equal(bearerBlocked.status, 401);
});

test('Dify payload -> Feishu Interactive Card formatting for Support, Competitor Matrix, and Ops Anomaly', () => {
  const supportCard = formatFeishuInteractiveCard({
    workflow_type: 'support_ticket',
    ticket_id: 'TK-P0-9001',
    priority: 'P0_CRITICAL',
    store_name: '极地户外官方旗舰店',
    channel: '天猫/淘宝',
    order_id: 'ORD202612240088',
    customer_id: 'tb_vip_882',
    intent: 'complaint_escalation',
    confidence: 0.96,
    risk_tags: ['商品破损', '12315风险'],
    escalation_reason: '收到的冲锋衣拉链开裂，要求主管立即处理',
    customer_message: '刚拆开拉链就是坏的，立刻找经理处理否则12315投诉',
    suggested_agent_action: '15分钟内电话回访，优先补发并申请运费险补偿',
  });
  assert.equal(supportCard.msg_type, 'interactive');
  assert.equal(supportCard.card.header.template, 'red');
  assert.match(supportCard.card.header.title.content, /TK-P0-9001/);
  assert.ok(supportCard.card.elements.some((el) => el.tag === 'markdown' && el.content.includes('15分钟内电话回访')));

  const matrixCard = formatFeishuInteractiveCard({
    workflow_type: 'competitor_matrix',
    product_category: '修护精华',
    competitor_name: '竞品X旗舰店',
    target_platform: '小红书',
    record_count: 6,
    risk_level: 'HIGH',
    flagged_count: 2,
    flagged_terms: ['全网第一', '根治泛红'],
    top_pain_points: ['滴管漏液严重', '搓泥假滑'],
    top_selling_points: ['换季舒缓快', '肤感清爽'],
    summary: '竞品包装滴管差评集中，可作为我方真空按压泵卖点反攻切入点。',
    safe_copy_templates: ['换季泛红急救实测：真空按压设计告别氧化漏液'],
  });
  assert.equal(matrixCard.msg_type, 'interactive');
  assert.equal(matrixCard.card.header.template, 'red');
  assert.ok(matrixCard.card.elements.some((el) => el.tag === 'markdown' && el.content.includes('全网第一、根治泛红')));
});

test('Anomaly threshold evaluator catches refund rate spikes, ad ROI drops, and healthy baselines', () => {
  // Refund rate spike only -> P0 if gap >= 5%, P1 if < 5%
  const refundWarning = evaluateOpsAnomalies({
    gmv_today: 180000,
    gmv_baseline: 185000,
    refund_rate_pct: 15.2,
    refund_threshold_pct: 12.0,
    ad_spend: 25000,
    ad_roi: 2.9,
    roi_threshold: 2.5,
  });
  assert.equal(refundWarning.severity, 'P1_WARNING');
  assert.equal(refundWarning.anomalies.length, 1);
  assert.equal(refundWarning.anomalies[0].metric, 'refund_rate_pct');

  // Combined refund spike + ad ROI drop -> P0_CRITICAL
  const critical = evaluateOpsAnomalies({
    gmv_today: 132000,
    gmv_baseline: 185000,
    refund_rate_pct: 19.6,
    refund_threshold_pct: 12.0,
    ad_spend: 36500,
    ad_roi: 1.72,
    roi_threshold: 2.5,
  });
  assert.equal(critical.severity, 'P0_CRITICAL');
  assert.equal(critical.anomalies.length, 3);
  assert.ok(critical.anomalies.some((a) => a.metric === 'ad_roi'));
  assert.ok(critical.anomalies.some((a) => a.metric === 'refund_rate_pct'));

  // Healthy day -> P2_NORMAL
  const healthy = evaluateOpsAnomalies({
    gmv_today: 204000,
    gmv_baseline: 185000,
    refund_rate_pct: 8.4,
    refund_threshold_pct: 12.0,
    ad_spend: 29000,
    ad_roi: 3.4,
    roi_threshold: 2.5,
  });
  assert.equal(healthy.severity, 'P2_NORMAL');
  assert.equal(healthy.anomalies.length, 0);
});

test('Live localhost HTTP round-trip: dry-run, HMAC rejection, rate limiting, live Feishu forwarding, and dead-letter JSONL', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'feishu-bridge-test-'));
  const deadLetterPath = path.join(tmpDir, 'dead-letter.jsonl');
  const hmacSecret = 'bridge-live-hmac-secret-test';
  const feishuSecret = 'feishu-bot-sign-secret';

  // 1) Spin up a mock Feishu Webhook receiver
  const receivedCards = [];
  let failUpstream = false;
  const mockFeishu = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (failUpstream) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 19001, msg: 'simulated feishu failure' }));
        return;
      }
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      receivedCards.push(parsed);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ code: 0, msg: 'success' }));
    });
  });
  const mockFeishuUrl = await listenOnEphemeral(mockFeishu);

  // 2) Spin up live Bridge server pointing to mock Feishu receiver
  const { server: bridgeServer } = createBridgeServer({
    dryRun: false,
    feishuWebhookUrl: `${mockFeishuUrl}/open-apis/bot/v2/hook/test-hook`,
    feishuWebhookSecret: feishuSecret,
    hmacSecret,
    requireHmac: true,
    rateLimitMax: 4,
    rateLimitWindowMs: 60_000,
    deadLetterPath,
  });
  const bridgeUrl = await listenOnEphemeral(bridgeServer);

  try {
    // Health check
    const healthRes = await fetch(`${bridgeUrl}/healthz`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, 'ok');

    // Unauthorized request -> 401
    const unauthRes = await fetch(`${bridgeUrl}/webhook/dify/ops_anomaly`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workflow_type: 'ops_anomaly' }),
    });
    assert.equal(unauthRes.status, 401);

    // Valid signed Ops Anomaly request -> 200 & delivered to mock Feishu with valid bot signature
    const opsBody = JSON.stringify({
      workflow_type: 'ops_anomaly',
      store_name: '华东品牌旗舰店',
      report_date: '2026-12-24',
      metrics: {
        gmv_today: 142800,
        gmv_baseline: 185000,
        refund_rate_pct: 19.6,
        refund_threshold_pct: 12.0,
        ad_spend: 36500,
        ad_roi: 1.72,
        roi_threshold: 2.5,
      },
      executive_summary: '退款率与广告 ROI 双双触发 P0 警戒线，请立即核查爆款 SKU 尺码问题并关停低效直通车计划。',
      priority_actions: [
        { owner: '投放主管', deadline: '今日11:00前', action: '暂停 ROI < 1.5 的 3 条信息流计划' },
      ],
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = computeBridgeHmac(hmacSecret, ts, opsBody);

    const liveRes = await fetch(`${bridgeUrl}/webhook/dify/ops_anomaly`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Bridge-Timestamp': ts,
        'X-Bridge-Signature': sig,
      },
      body: opsBody,
    });
    assert.equal(liveRes.status, 200);
    const liveJson = await liveRes.json();
    assert.equal(liveJson.ok, true);
    assert.equal(liveJson.meta.severity, 'P0_CRITICAL');
    assert.equal(receivedCards.length, 1);
    assert.equal(receivedCards[0].msg_type, 'interactive');
    assert.equal(receivedCards[0].card.header.template, 'red');
    // Verify Feishu bot webhook signature matches official HMAC spec
    const expectedFeishuSign = computeFeishuBotSign(feishuSecret, receivedCards[0].timestamp);
    assert.equal(receivedCards[0].sign, expectedFeishuSign);

    // Upstream failure triggers dead-letter JSONL persistence
    failUpstream = true;
    const dlRes = await fetch(`${bridgeUrl}/webhook/dify/ops_anomaly`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Bridge-Timestamp': ts,
        'X-Bridge-Signature': sig,
      },
      body: opsBody,
    });
    assert.equal(dlRes.status, 502);
    const dlJson = await dlRes.json();
    assert.equal(dlJson.deadLettered, true);
    const dlLines = fs.readFileSync(deadLetterPath, 'utf8').trim().split('\n');
    assert.equal(dlLines.length, 1);
    const dlRecord = JSON.parse(dlLines[0]);
    assert.equal(dlRecord.workflowType, 'ops_anomaly');
    assert.equal(dlRecord.upstreamStatus, 500);

    // 4th request allowed (still inside limit=4), 5th triggers 429 rate limit
    failUpstream = false;
    const fourthRes = await fetch(`${bridgeUrl}/webhook/dify/ops_anomaly`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Bridge-Timestamp': ts, 'X-Bridge-Signature': sig },
      body: opsBody,
    });
    assert.equal(fourthRes.status, 200);

    const fifthRes = await fetch(`${bridgeUrl}/webhook/dify/ops_anomaly`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Bridge-Timestamp': ts, 'X-Bridge-Signature': sig },
      body: opsBody,
    });
    assert.equal(fifthRes.status, 429);
    assert.ok(Number(fifthRes.headers.get('retry-after')) >= 1);
  } finally {
    await closeServer(bridgeServer);
    await closeServer(mockFeishu);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Dry-run HTTP mode returns Feishu Interactive Card without external calls', async () => {
  const { server } = createBridgeServer({
    dryRun: true,
    bearerToken: 'dry-run-secret-token',
    requireHmac: false,
  });
  const baseUrl = await listenOnEphemeral(server);
  try {
    const res = await fetch(`${baseUrl}/webhook/dify/support_ticket`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer dry-run-secret-token',
      },
      body: JSON.stringify({
        workflow_type: 'support_ticket',
        ticket_id: 'TK-DRY-101',
        priority: 'P1_HIGH',
        store_name: '示范女装店',
        channel: '抖音电商',
        order_id: 'DY20261224001',
        confidence: 0.62,
        escalation_reason: '客户咨询定制团体订单折扣，超出知识库权限',
        customer_message: '我们要团购 50 件羽绒服，可以打折开专票吗？',
      }),
    });
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.ok, true);
    assert.equal(json.dryRun, true);
    assert.equal(json.feishuCard.msg_type, 'interactive');
    assert.equal(json.feishuCard.card.header.template, 'orange');
  } finally {
    await closeServer(server);
  }
});
