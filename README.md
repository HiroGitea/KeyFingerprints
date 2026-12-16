# KeyFingerprints

English | [简体中文](doc/README.zh-CN.md) | [日本語](doc/README.ja.md)

Self-hosted Rust device-fingerprinting, anti-account-sharing, and continuous behavioral risk engine with native **Pocket ID**, **OIDC Risk Broker**, **L7 TLS JA4 Reverse Proxy**, and **`cloudflared` (Cloudflare Tunnel)** support.

## Architecture

- **`crates/kf-core`** — Framework-free risk & unsupervised ML core (`unsafe_code = "forbid"`):
  - Server-authoritative device identification with one-time nonces and **Fellegi–Sunter** probabilistic fuzzy matching (drift-resistant, low-confidence `review` escalates to `step_up`).
  - Cross-layer signal checks (UA ↔ platform ↔ passive TLS **JA4** ↔ webdriver/headless hints).
  - Hard anti-sharing & anti-takeover rules: per-account device quota, persistent revocation replacement cooldown, sensitive-action device gating, Haversine impossible travel, concurrent multi-device overlap, and `(device_id, JA4, ASN/Country)` session binding.
  - Unsupervised ML & online calibration (pure Rust, zero GPU):
    - **EWMA time-decayed** personal login baseline + **Von Mises circular schedule** smoothing + weekday/weekend profile + decayed 1st-order **Markov** route transitions.
    - **Half-Space Trees** streaming anomaly detector + poison-resistant per-user **Conformal / MAD** adaptive threshold producing wall-clock Netdata-style rolling `anomaly_rate`.
    - **FTRL-Proximal** online logistic calibrator updated from admin feedback (`false_positive` / `confirmed_sharing` / `confirmed_takeover` / `confirmed_bot`).
- **`crates/kf-geo`** — Offline MaxMind GeoLite2 City & ASN (`.mmdb`) enrichment (fills missing GeoIP/ASN on direct-TLS deployments or Cloudflare Free plans).
- **`crates/kf-store`** — Embedded SQLite (`WAL` + `busy_timeout`) persistence with atomic `BEGIN IMMEDIATE` transactions for ML state, cascade device/session revocation, and deduplicated feedback samples.
- **`crates/kf-pocketid`** — Pocket ID v3 adapter: `AUDIT_LOG_STREAM_URL` consumer (`ndjson`/`json`, idempotent dedup) and Admin REST API client (`DELETE /api/admin/users/{id}/sessions`).
- **`crates/kf-oidc-broker`** — Zero-invasion OIDC Risk Broker mounted at `/oidc/*`: ES256 JWK, PKCE S256, upstream RS256/ES256 JWKS ID-token verification, single-use fingerprint challenge interstitial, pre-token hard blocking, real `StepUp` (`prompt=login&max_age=0`), separated `id_token`/`access_token`, scope-filtered `/userinfo`, and rotating refresh tokens with live revocation checks.
- **`crates/kf-proxy`** — L7 reverse proxy supporting:
  - `mode = "tls"`: direct TLS termination with raw ClientHello **FoxIO JA4** extraction (`PrefixedStream`) and spoofed-header stripping.
  - `mode = "cloudflared"`: plain HTTP listener behind Cloudflare Tunnel with CIDR `trusted_proxy_ips` enforcement and `CF-Connecting-IP` / `CF-IPCountry` / `CF-IPCity` / `CF-IPLatitude` / `CF-IPLongitude` / `CF-IPASN` / `CF-JA4` extraction.
  - Streaming upstream responses (`StreamBody`), request body limits, protected-path enforcement, and automatic `Set-Cookie` session binding (including Pocket ID JSON login `user_id` extraction).
- **`crates/kf-server`** — Axum API server (`kf-server`), embedded zero-dependency browser collector & privacy-safe micro-behavior SDK (`GET /sdk/kf-collector.js`), ForwardAuth endpoint (`GET /v1/auth/forward-check`), HMAC-signed webhooks, and built-in Web Admin Console (`GET /admin`).

## Quick Start

```bash
# 1. Copy example configs and set strong secrets
cp kf.example.toml kf.toml
cp kf-proxy.example.toml kf-proxy.toml

# 2. Run API server + OIDC Broker + Web Admin Console (/admin)
KF_SIGNING_SECRET="$(openssl rand -hex 32)" \
KF_API_KEY="kf_api_change_me" \
KF_ADMIN_KEY="kf_admin_change_me" \
cargo run --bin kf-server

# 3. Optional: run L7 proxy in front of Pocket ID / web apps
KF_SIGNING_SECRET="<same-secret>" \
cargo run --bin kf-proxy
```

## Key Endpoints

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /admin` | Browser session Admin key | Built-in Web Admin Console (audit feed, account anomaly strip, device revoke, one-click FTRL feedback, dataset export) |
| `GET /sdk/kf-collector.js` | Public | Browser fingerprint + privacy-safe micro-behavior SDK |
| `GET /v1/challenge`, `POST /v1/identify` | Public | One-time challenge & server-side fuzzy device identification |
| `POST /v1/assess` | API Bearer | Synchronous login / refresh / sensitive-action risk evaluation |
| `POST /v1/sessions/bind`, `/v1/sessions/verify` | API Bearer | Bind and verify sessions against `(device_id, JA4, ASN/Country)` |
| `POST /v1/behavior/ingest` | API Bearer | Server-side macro/micro behavior ingestion |
| `POST /v1/behavior/heartbeat` | Signed `kf_device` cookie | First-party browser continuous behavior heartbeat |
| `GET /v1/auth/forward-check` | ForwardAuth | Traefik / Caddy / Nginx ForwardAuth gate |
| `POST /v1/adapters/pocket-id/audit-stream` | Stream token | Pocket ID v3 `AUDIT_LOG_STREAM_URL` receiver |
| `/oidc/*` | OIDC | OIDC Risk Broker (Discovery, JWKS, Authorize, Callback, Token, UserInfo) |
| `/v1/admin/*` | Admin Bearer | Device management, account anomaly summary, audit log, FTRL feedback & dataset export |

## Testing

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
