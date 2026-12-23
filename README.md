# B2B 企业级电商 AI 工作流私有化交付套件（Dify × 智谱 GLM-5.4 × 飞书闭环）

面向国内中小型企业与电商品牌团队的 **100% 开箱即用（Turnkey）私有化 AI 工作流交付栈**。  
采用 **客户自有智谱 `GLM-5.4` API Key（BYOK）私有化部署模式**：服务方仅交付工作流编排与工程部署，**不转售 Token、不托管业务数据、零 ICP/API 分销合规风险**。

- 在线 ROI 计算器与三大工作流实景演示页：[https://shah-limon.github.io/devcrypto-hub/b2b-ai/](https://shah-limon.github.io/devcrypto-hub/b2b-ai/)
- 爱发电自助套件与 48 小时代部署预约：[https://afdian.com/a/aiefficiencylab](https://afdian.com/a/aiefficiencylab)

---

## 系统架构概览

```text
[电商渠道咨询 / 竞品评价文本 / ERP每日经营指标]
                     │
                     ▼
┌──────────────────────────────────────────────────────────┐
│  Dify 0.10+ / 1.x 工作流编排层（dify-workflows/*.yml）    │
│  ├── 01 智能售前售后 Copilot（四意图分流 + RAG + 置信度门禁）│
│  ├── 02 竞品差评与小红书爆文矩阵（痛点提取 + 违禁词自检 + CSV）│
│  └── 03 每日经营异动巡检（确定性阈值计算 + 30秒管理层晨报） │
│          ▲ 直连客户自有智谱 GLM-5.4 OpenAI 兼容端点        │
└──────────────────────────┬───────────────────────────────┘
                           │ HTTPS / 内网 POST (HMAC-SHA256 / Bearer)
                           ▼
┌──────────────────────────────────────────────────────────┐
│  Node.js 22 零依赖飞书桥接网关（bridge/feishu-alert-bridge）│
│  ├── 双向 HMAC-SHA256 验签与防重放时间窗校验              │
│  ├── 按来源 IP + 场景路由限流（429 Retry-After）          │
│  ├── 飞书 Interactive Card JSON 格式化 + 机器人签名       │
│  ├── --dry-run 预演模式 & 死信队列 dead-letter.jsonl      │
└──────────────────────────┬───────────────────────────────┘
                           ▼
        [飞书客服工单群 / 运营多维表格 / 管理层经营告警群]
```

---

## 目录结构

| 路径 | 说明 |
| :--- | :--- |
| `dify-workflows/01-ecommerce-support-copilot.yml` | 电商智能售前售后 Copilot（物流查询 / 退换货政策 / 尺码推荐 / 投诉升级四意图分流 + 知识库检索 + 置信度低于阈值自动建单转人工） |
| `dify-workflows/02-competitor-review-matrix.yml` | 竞品差评与小红书爆文拆解矩阵（痛点/卖点提取 + 广告法违禁词风控自检 + 飞书多维表格 CSV/JSON 导出） |
| `dify-workflows/03-daily-ops-anomaly-alert.yml` | 电商每日经营异动巡检（GMV 环比 / 退款率 / 广告 ROI 阈值引擎 + 30 秒高管晨报 + 飞书卡片告警） |
| `bridge/feishu-alert-bridge.mjs` | Node.js 22 零第三方依赖飞书 Webhook 桥接网关（支持 `--dry-run`、HMAC 鉴权、限流、死信 JSONL 落盘） |
| `bridge/bridge.test.mjs` | `node --test` 自动化验证套件（鉴权拒绝、飞书卡片 Schema、异动阈值、本地 HTTP 端到端闭环） |
| `bridge/docker-compose.yml` / `Dockerfile` / `.env.example` | 生产级非 root 容器私有化部署清单（无任何真实密钥） |
| `docs/48H_DELIVERY_SOP.md` | 48 小时企业交付标准作业手册、量化验收标准与 BYOK 合规声明 |
| `docs/CLIENT_PROPOSAL_TEMPLATE.md` | 面向电商管理层的三阶商务报价单与 ROI 测算模板 |
| `scripts/verify_yaml.py` | 校验 Dify DSL YAML 语法、节点连线完整性与 `glm-5.4` 模型配置 |

---

## 5 分钟本地验证与私有化启动

### 1. 校验 3 套 Dify DSL 工作流
```bash
python3 scripts/verify_yaml.py
```

### 2. 运行 Node.js 22 桥接网关自动化测试
```bash
cd bridge
node --test bridge.test.mjs
```

### 3. 本地 Dry-Run 预演模式启动
```bash
cd bridge
cp .env.example .env
node feishu-alert-bridge.mjs --dry-run --port 8787
```

### 4. Docker Compose 生产私有化部署
```bash
cd bridge
# 填写客户自有 FEISHU_WEBHOOK_URL、BRIDGE_HMAC_SECRET 与 BRIDGE_BEARER_TOKEN，将 DRY_RUN 改为 false
docker compose up -d --build
curl -s http://127.0.0.1:8787/healthz
```

### 5. 导入 Dify 工作流并绑定客户自有智谱 GLM-5.4
1. 在 Dify 后台「模型供应商 -> OpenAI-API-compatible」中新增模型 `glm-5.4`，Base URL 填写客户智谱官方端点，API Key 填写客户自有密钥。
2. 依次导入 `dify-workflows/` 下 3 个 `.yml` 文件，并在环境变量中配置 `FEISHU_BRIDGE_URL` 与 `BRIDGE_BEARER_TOKEN`。
3. 上传店铺物流规则、退换货政策与尺码表至知识库并绑定至 `01-ecommerce-support-copilot.yml` 对应检索节点。

---

## 三阶标准化交付体系

| 交付档位 | 适用对象 | 价格 | 核心交付内容 |
| :--- | :--- | :--- | :--- |
| **Tier 1 · 自助套件版** | 技术团队 / 独立开发者 | **¥199** | 3 套 Dify DSL 源文件 + 飞书桥接源码 + 测试套件 + Docker 配置 + 交付文档（爱发电自助获取） |
| **Tier 2 · 48h 单场景代部署** | 成长型电商团队（主推） | **¥3,999** | 48 小时内 1 个核心场景端到端上线 + 知识库结构化清洗 + 飞书卡片联调 + 1 小时培训 + 14 天质保 |
| **Tier 3 · 私有化全栈 + 托管** | 品牌旗舰店 / 多店企业 | **¥12,800** | 全部 3 大场景私有化 Docker 全栈部署 + 订单/ERP Webhook 对接 + 自定义阈值规则 + 首月运维护航 |

> **合规声明**：本项目全部交付物均运行于客户自有服务器或云 VPC，模型请求直接连接客户自有智谱开放平台账号，服务商不转售 API 额度、不留存生产密钥与经营数据。
