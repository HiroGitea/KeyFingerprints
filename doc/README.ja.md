# KeyFingerprints

[English](../README.md) | [简体中文](README.zh-CN.md) | 日本語

セルフホスト型 Rust デバイスフィンガープリント・アカウント共有防止・継続的行動リスク検知エンジン。**Pocket ID**、**OIDC Risk Broker**、**L7 TLS JA4 リバースプロキシ**、**`cloudflared`（Cloudflare Tunnel）** をネイティブにサポートします。

## アーキテクチャ

- **`crates/kf-core`** — フレームワーク非依存のリスク評価・教師なし ML コア（`unsafe_code = "forbid"`）：
  - サーバー権威のデバイス識別：ワンタイム nonce によるリプレイ防止 ＋ **Fellegi–Sunter** 確率的ファジーマッチング（ブラウザ更新等の軽微なドリフトを吸収し、低信頼の `review` は `step_up` へ昇格）。
  - クロスレイヤー整合性チェック（UA ↔ プラットフォーム ↔ パッシブ TLS **JA4** ↔ `webdriver` / ヘッドレス兆候）。
  - アカウント共有・乗っ取り防止のハードルール：アカウント毎のデバイス数上限、永続的な解除クールダウン、機密操作時の未信頼デバイス遮断、Haversine 不可能移動検知、複数デバイス同時利用検知、および `(device_id, JA4, ASN/Country)` セッションバインディング。
  - Pure Rust・GPU 不要の教師なし ML ＆ オンライン較正：
    - **EWMA 時間減衰**パーソナルログインベースライン ＋ **Von Mises 円周スケジュール平滑化** ＋ 平日/週末プロファイル ＋ 時間減衰 1 次 **Markov** ルート遷移。
    - **Half-Space Trees** ストリーミング異常検知 ＋ ポイズニング耐性のあるユーザー別 **Conformal / MAD** 適応しきい値により、実時間ベースで Netdata 風のローリング `anomaly_rate` を算出。
    - **FTRL-Proximal** オンラインロジスティック較正器により、管理者のフィードバック（`false_positive` / `confirmed_sharing` / `confirmed_takeover` / `confirmed_bot`）からリスク重みを継続的に調整。
- **`crates/kf-geo`** — ローカルオフライン MaxMind GeoLite2 City & ASN（`.mmdb`）エンリッチメント（直接 TLS 構成や Cloudflare Free での ASN 補完に対応）。
- **`crates/kf-store`** — 組み込み SQLite（`WAL` ＋ `busy_timeout`）永続化。`BEGIN IMMEDIATE` トランザクションにより ML 状態更新、デバイス/セッションの連鎖失効、フィードバック重複排除をアトミックに実行。
- **`crates/kf-pocketid`** — Pocket ID v3 アダプター：`AUDIT_LOG_STREAM_URL` 監査ログストリーム受信（`ndjson`/`json`・冪等重複排除）および Admin REST API（`DELETE /api/admin/users/{id}/sessions`）による全セッション強制失効。
- **`crates/kf-oidc-broker`** — 既存 IdP への改修不要な OIDC Risk Broker（`/oidc/*`）：ES256 JWK、PKCE S256、上流 RS256/ES256 JWKS による ID トークン署名検証、ワンタイム消費のフィンガープリント検証画面、トークン発行前の強制ブロック、`StepUp`（`prompt=login&max_age=0`）、`id_token`/`access_token` の分離、スコープに応じた `/userinfo` フィルタリング、失効チェック付きローテーション Refresh Token。
- **`crates/kf-proxy`** — L7 リバースプロキシ：
  - `mode = "tls"`：直接 TLS 終端を行い、生の ClientHello から **FoxIO JA4** を非破壊抽出（`PrefixedStream`）、クライアント偽装ヘッダーを自動除去。
  - `mode = "cloudflared"`：Cloudflare Tunnel 向け HTTP リスナー。CIDR ベースの `trusted_proxy_ips` 検証を行い、`CF-Connecting-IP` / `CF-IPCountry` / `CF-IPCity` / `CF-IPLatitude` / `CF-IPLongitude` / `CF-IPASN` / `CF-JA4` を読み取り。
  - ストリーミング応答転送（`StreamBody`）、リクエストボディ上限、保護パス制御、および `Set-Cookie` 自動セッションバインディング（Pocket ID の JSON ログイン応答から実 `user_id` を抽出可能）。
- **`crates/kf-server`** — Axum API サーバー（`kf-server`）。依存ゼロのブラウザ収集・プライバシー保護マイクロ行動 SDK（`GET /sdk/kf-collector.js`）、ForwardAuth エンドポイント（`GET /v1/auth/forward-check`）、HMAC 署名付き Webhook、および組み込み Web 管理コンソール（`GET /admin`）を提供。

## クイックスタート

```bash
# 1. サンプル設定をコピーし強力なシークレットを設定
cp kf.example.toml kf.toml
cp kf-proxy.example.toml kf-proxy.toml

# 2. API サーバー + OIDC Broker + Web 管理コンソール (/admin) を起動
KF_SIGNING_SECRET="$(openssl rand -hex 32)" \
KF_API_KEY="kf_api_change_me" \
KF_ADMIN_KEY="kf_admin_change_me" \
cargo run --bin kf-server

# 3. 任意：Pocket ID や Web アプリの前段に L7 プロキシを起動
KF_SIGNING_SECRET="<kf-server と同一のシークレット>" \
cargo run --bin kf-proxy
```

## 主なエンドポイント

| エンドポイント | 認証 | 用途 |
| --- | --- | --- |
| `GET /admin` | ブラウザセッション Admin Key | 組み込み Web 管理コンソール（監査ログ、異常率ストリップ、デバイス失効、ワンクリック FTRL フィードバック、データセット出力） |
| `GET /sdk/kf-collector.js` | 公開 | ブラウザフィンガープリント ＆ プライバシー配慮マイクロ行動 SDK |
| `GET /v1/challenge`, `POST /v1/identify` | 公開 | ワンタイムチャレンジ ＆ サーバー側ファジーデバイス識別 |
| `POST /v1/assess` | API Bearer | ログイン / リフレッシュ / 機密操作の同期リスク判定 |
| `POST /v1/sessions/bind`, `/v1/sessions/verify` | API Bearer | `(device_id, JA4, ASN/Country)` セッションの紐付け・検証 |
| `POST /v1/behavior/ingest` | API Bearer | サーバー側マクロ/マイクロ行動イベント取り込み |
| `POST /v1/behavior/heartbeat` | 署名済み `kf_device` Cookie | ファーストパーティブラウザ継続行動ハートビート |
| `GET /v1/auth/forward-check` | ForwardAuth | Traefik / Caddy / Nginx ForwardAuth ゲート |
| `POST /v1/adapters/pocket-id/audit-stream` | Stream Token | Pocket ID v3 `AUDIT_LOG_STREAM_URL` 受信口 |
| `/oidc/*` | OIDC | OIDC Risk Broker（Discovery, JWKS, Authorize, Callback, Token, UserInfo） |
| `/v1/admin/*` | Admin Bearer | デバイス管理、アカウント異常率参照、監査ログ、FTRL フィードバック ＆ 出力 |

## テスト実行

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
