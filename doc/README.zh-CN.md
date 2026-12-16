# KeyFingerprints

[English](../README.md) | 简体中文 | [日本語](README.ja.md)

自托管 Rust 设备指纹识别、防账号共享与持续行为风控引擎，原生支持 **Pocket ID**、**OIDC Risk Broker**、**L7 TLS JA4 反向代理**与 **`cloudflared`（Cloudflare Tunnel）**。

## 架构总览

- **`crates/kf-core`** — 无框架依赖的风控与无监督机器学习内核（`unsafe_code = "forbid"`）：
  - 服务端权威设备识别：一次性 nonce 防重放 + **Fellegi–Sunter** 概率模糊匹配（抗浏览器小幅漂移；低置信度 `review` 自动升级 `step_up`）。
  - 跨层信号交叉核验（UA ↔ 平台 ↔ 被动 TLS **JA4** ↔ `webdriver`/无头特征）。
  - 防共享与防盗号硬规则：单账号设备硬配额、持久化撤销换绑冷却、敏感操作未授信设备拦截、Haversine 不可能旅行、并发多设备冲突、以及 `(device_id, JA4, ASN/Country)` 会话绑定。
  - 纯 Rust 零 GPU 无监督 ML 与在线校准：
    - **EWMA 指数时间衰减**个人登录基线 + **Von Mises 圆周作息平滑** + 工作日/周末分布 + 时间衰减 1 阶 **Markov** 路由转移。
    - **Half-Space Trees** 流式异常检测 + 抗投毒单用户 **Conformal / MAD** 自适应阈值，输出真实墙钟 Netdata 式滚动 `anomaly_rate`。
    - **FTRL-Proximal** 在线逻辑回归校准器，吸收管理员反馈（`false_positive` / `confirmed_sharing` / `confirmed_takeover` / `confirmed_bot`）持续优化风险权重。
- **`crates/kf-geo`** — 本地离线 MaxMind GeoLite2 City & ASN（`.mmdb`）解析（适用于直连 TLS 部署或为 Cloudflare Free 补全 ASN）。
- **`crates/kf-store`** — 嵌入式 SQLite（`WAL` + `busy_timeout`）持久化，通过 `BEGIN IMMEDIATE` 事务保障 ML 状态更新、设备/会话级联撤销及反馈去重的原子性。
- **`crates/kf-pocketid`** — Pocket ID v3 适配器：消费 `AUDIT_LOG_STREAM_URL` 审计流（支持 `ndjson`/`json` 幂等去重）与调用 Admin REST API（`DELETE /api/admin/users/{id}/sessions`）全设备强踢。
- **`crates/kf-oidc-broker`** — 零侵入 OIDC Risk Broker（挂载在 `/oidc/*`）：ES256 JWK、PKCE S256、上游 RS256/ES256 JWKS ID Token 验签、单次消耗指纹挑战页、发 Token 前硬拦截、真实 `StepUp`（`prompt=login&max_age=0`）、`id_token`/`access_token` 隔离、按 scope 裁剪 `/userinfo`，以及带实时吊销校验的旋转 Refresh Token。
- **`crates/kf-proxy`** — L7 反向代理：
  - `mode = "tls"`：直连 TLS 终结并从原始 ClientHello 无损提取 **FoxIO JA4**（`PrefixedStream`），自动剥离伪造安全头。
  - `mode = "cloudflared"`：面向 Cloudflare Tunnel 的纯 HTTP 监听模式，按 CIDR 严格校验 `trusted_proxy_ips`，解析 `CF-Connecting-IP` / `CF-IPCountry` / `CF-IPCity` / `CF-IPLatitude` / `CF-IPLongitude` / `CF-IPASN` / `CF-JA4`。
  - 支持流式上游响应转发（`StreamBody`）、请求体大小限流、受保护路径拦截、以及自动 `Set-Cookie` 会话绑定（支持从 Pocket ID JSON 登录响应提取真实 `user_id`）。
- **`crates/kf-server`** — Axum API 服务（`kf-server`），内置零依赖浏览器指纹与隐私安全微行为 SDK（`GET /sdk/kf-collector.js`）、ForwardAuth 端点（`GET /v1/auth/forward-check`）、HMAC 签名 Webhook，以及内置 Web 管理控制台（`GET /admin`）。

## 快速开始

```bash
# 1. 复制示例配置并设置强密钥
cp kf.example.toml kf.toml
cp kf-proxy.example.toml kf-proxy.toml

# 2. 启动 API 服务 + OIDC Broker + Web 管理控制台 (/admin)
KF_SIGNING_SECRET="$(openssl rand -hex 32)" \
KF_API_KEY="kf_api_change_me" \
KF_ADMIN_KEY="kf_admin_change_me" \
cargo run --bin kf-server

# 3. 可选：在 Pocket ID 或业务 Web 应用前启动 L7 代理
KF_SIGNING_SECRET="<与 kf-server 相同的密钥>" \
cargo run --bin kf-proxy
```

## 核心端点一览

| 端点 | 鉴权方式 | 用途 |
| --- | --- | --- |
| `GET /admin` | 浏览器会话 Admin Key | 内置 Web 管理台（审计流、账号异常率可视化条、设备撤销、一键 FTRL 反馈标注、数据集导出） |
| `GET /sdk/kf-collector.js` | 公开 | 浏览器指纹采集与隐私安全微行为统计 SDK |
| `GET /v1/challenge`、`POST /v1/identify` | 公开 | 一次性挑战与服务端模糊设备识别 |
| `POST /v1/assess` | API Bearer | 登录 / 刷新 / 敏感操作同步风险裁决 |
| `POST /v1/sessions/bind`、`/v1/sessions/verify` | API Bearer | 绑定与校验 `(device_id, JA4, ASN/Country)` 会话 |
| `POST /v1/behavior/ingest` | API Bearer | 服务端宏观/微观行为事件摄入 |
| `POST /v1/behavior/heartbeat` | 签名 `kf_device` Cookie | 第一方浏览器持续行为心跳 |
| `GET /v1/auth/forward-check` | ForwardAuth | Traefik / Caddy / Nginx ForwardAuth 校验入口 |
| `POST /v1/adapters/pocket-id/audit-stream` | Stream Token | Pocket ID v3 `AUDIT_LOG_STREAM_URL` 审计流接收端点 |
| `/oidc/*` | OIDC | OIDC Risk Broker（Discovery、JWKS、Authorize、Callback、Token、UserInfo） |
| `/v1/admin/*` | Admin Bearer | 设备管理、账号异常率查询、审计日志、FTRL 反馈与样本导出 |

## 运行测试

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
