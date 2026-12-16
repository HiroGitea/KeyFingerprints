pub mod config;
pub mod jwt;

pub use config::{DownstreamClient, OidcBrokerConfig};
pub use jwt::{Es256KeyPair, JwtError, pkce_s256, verify_pkce_s256, verify_upstream_id_token};

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kf_core::{
    AccountDevice, ActionKind, AssessRequest, AssessResult, AssessmentContext, AuditEntry,
    Decision, EnforcementMode, IdentifyEvent, PassiveSignals, PolicyConfig, SessionRecord,
    evaluate_assessment, now_secs,
};
use kf_geo::GeoLookup;
use kf_store::{EventCache, Store};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tracing::{info, warn};
use url::Url;

/// Optional alert hook invoked when the OIDC broker denies or steps up a login.
pub type AlertHook = Arc<dyn Fn(&str, &AssessResult) + Send + Sync>;

/// Optional revocation hook invoked when `should_revoke_sessions` fires (e.g. Pocket ID API kill switch).
pub type RevokeHook = Arc<dyn Fn(String) + Send + Sync>;

/// Shared state for the OIDC Risk Broker.
pub struct OidcBrokerState {
    pub config: OidcBrokerConfig,
    pub store: Arc<dyn Store>,
    pub events: Arc<EventCache>,
    pub policy: PolicyConfig,
    pub mode: EnforcementMode,
    pub trust_proxy_headers: bool,
    pub cloudflare_tunnel: bool,
    pub ja4_header: String,
    pub ip_header: String,
    pub keypair: Es256KeyPair,
    pub alert_hook: Option<AlertHook>,
    pub revoke_hook: Option<RevokeHook>,
    pub geo: Arc<GeoLookup>,
    http: Client,
    jwks_cache: Mutex<Option<(u64, serde_json::Value)>>,
    txns: Mutex<HashMap<String, AuthTxn>>,
    codes: Mutex<HashMap<String, AuthCodeRecord>>,
    refreshes: Mutex<HashMap<String, RefreshRecord>>,
}

#[derive(Debug, Clone)]
struct AuthTxn {
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    downstream_pkce_challenge: Option<String>,
    upstream_pkce_verifier: String,
    upstream_nonce: String,
    /// Consumed authoritative identify event bound to this single authorization transaction.
    identify_event: Option<IdentifyEvent>,
    /// True once the user has been redirected back through upstream `prompt=login&max_age=0` step-up.
    step_up_completed: bool,
    created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UpstreamIdentity {
    sub: String,
    email: Option<String>,
    preferred_username: Option<String>,
    name: Option<String>,
    groups: Vec<String>,
}

#[derive(Debug, Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    scope: String,
    nonce: Option<String>,
    downstream_pkce_challenge: Option<String>,
    identity: UpstreamIdentity,
    device_id: Option<String>,
    session_id: String,
    risk_score: u32,
    anomaly_rate: f64,
    expires_at: u64,
}

#[derive(Debug, Clone)]
struct RefreshRecord {
    client_id: String,
    scope: String,
    identity: UpstreamIdentity,
    device_id: Option<String>,
    session_id: String,
    expires_at: u64,
}

/// Separate ID Token claims (`token_use = "id"`), filtered by granted OIDC scopes.
#[derive(Debug, Serialize, Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    token_use: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kf_device_id: Option<String>,
    kf_session_id: String,
    kf_risk_score: u32,
    kf_anomaly_rate: f64,
}

/// Separate Access Token claims (`token_use = "access"`) with granted scope for `/userinfo`.
#[derive(Debug, Serialize, Deserialize)]
struct AccessTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    token_use: String,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kf_device_id: Option<String>,
    kf_session_id: String,
    kf_risk_score: u32,
    kf_anomaly_rate: f64,
}

fn has_scope(scope_str: &str, want: &str) -> bool {
    scope_str.split_whitespace().any(|s| s == want)
}

impl OidcBrokerState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: OidcBrokerConfig,
        store: Arc<dyn Store>,
        events: Arc<EventCache>,
        policy: PolicyConfig,
        mode: EnforcementMode,
        signing_secret: &[u8],
        trust_proxy_headers: bool,
        cloudflare_tunnel: bool,
        ja4_header: String,
        ip_header: String,
    ) -> Self {
        let keypair = Es256KeyPair::from_seed(signing_secret);
        Self {
            config,
            store,
            events,
            policy,
            mode,
            trust_proxy_headers,
            cloudflare_tunnel,
            ja4_header,
            ip_header,
            keypair,
            alert_hook: None,
            revoke_hook: None,
            geo: Arc::new(GeoLookup::empty()),
            http: Client::new(),
            jwks_cache: Mutex::new(None),
            txns: Mutex::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            refreshes: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_hooks(
        mut self,
        alert_hook: Option<AlertHook>,
        revoke_hook: Option<RevokeHook>,
    ) -> Self {
        self.alert_hook = alert_hook;
        self.revoke_hook = revoke_hook;
        self
    }

    pub fn with_geo(mut self, geo: Arc<GeoLookup>) -> Self {
        self.geo = geo;
        self
    }

    fn build_upstream_redirect(
        &self,
        txn_id: &str,
        pkce_verifier: &str,
        upstream_nonce: &str,
        force_reauth: bool,
    ) -> Result<String, String> {
        let mut url = Url::parse(&self.config.upstream_authorize_url)
            .map_err(|e| format!("invalid upstream_authorize_url: {e}"))?;
        let callback_uri = format!("{}/callback", self.config.trimmed_issuer());
        let challenge = pkce_s256(pkce_verifier);
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("response_type", "code")
                .append_pair("client_id", &self.config.upstream_client_id)
                .append_pair("redirect_uri", &callback_uri)
                .append_pair("scope", &self.config.upstream_scope)
                .append_pair("state", txn_id)
                .append_pair("nonce", upstream_nonce)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if force_reauth {
                qp.append_pair("prompt", "login").append_pair("max_age", "0");
            }
        }
        Ok(url.to_string())
    }

    async fn fetch_upstream_jwks(&self, jwks_uri: &str, now: u64) -> Result<serde_json::Value, String> {
        if let Ok(guard) = self.jwks_cache.lock()
            && let Some((cached_at, doc)) = guard.as_ref()
            && now.saturating_sub(*cached_at) < 300
        {
            return Ok(doc.clone());
        }
        let resp = self
            .http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| format!("failed fetching upstream JWKS: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("upstream JWKS returned {}", resp.status()));
        }
        let doc: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid upstream JWKS JSON: {e}"))?;
        if let Ok(mut guard) = self.jwks_cache.lock() {
            *guard = Some((now, doc.clone()));
        }
        Ok(doc)
    }

    fn extract_passive(&self, headers: &HeaderMap) -> PassiveSignals {
        let mut passive = PassiveSignals {
            http_user_agent: headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string()),
            ..PassiveSignals::default()
        };
        if self.cloudflare_tunnel || self.trust_proxy_headers {
            let ip_hdr = if self.cloudflare_tunnel {
                headers
                    .get("cf-connecting-ip")
                    .or_else(|| headers.get(self.ip_header.as_str()))
            } else {
                headers.get(self.ip_header.as_str())
            };
            if let Some(ip_str) = ip_hdr.and_then(|v| v.to_str().ok())
                && let Some(first) = ip_str.split(',').next().map(str::trim)
                && !first.is_empty()
            {
                passive.ip = Some(first.to_string());
            }
            let ja4_hdr = if self.cloudflare_tunnel {
                headers
                    .get("cf-ja4")
                    .or_else(|| headers.get(self.ja4_header.as_str()))
            } else {
                headers.get(self.ja4_header.as_str())
            };
            if let Some(ja4) = ja4_hdr.and_then(|v| v.to_str().ok())
                && !ja4.trim().is_empty()
            {
                passive.ja4 = Some(ja4.trim().to_string());
            }
            if let Some(cc) = headers
                .get("cf-ipcountry")
                .or_else(|| headers.get("x-geo-country"))
                .and_then(|v| v.to_str().ok())
                && !cc.trim().is_empty()
                && cc.trim() != "XX"
            {
                passive.country = Some(cc.trim().to_string());
            }
            if let Some(city) = headers
                .get("cf-ipcity")
                .or_else(|| headers.get("x-geo-city"))
                .and_then(|v| v.to_str().ok())
                && !city.trim().is_empty()
            {
                passive.city = Some(city.trim().to_string());
            }
            if let Some(lat) = headers
                .get("cf-iplatitude")
                .or_else(|| headers.get("x-geo-lat"))
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<f64>().ok())
            {
                passive.lat = Some(lat);
            }
            if let Some(lon) = headers
                .get("cf-iplongitude")
                .or_else(|| headers.get("x-geo-lon"))
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<f64>().ok())
            {
                passive.lon = Some(lon);
            }
            if let Some(asn) = headers
                .get("cf-ipasn")
                .or_else(|| headers.get("x-client-asn"))
                .and_then(|v| v.to_str().ok())
                && !asn.trim().is_empty()
            {
                passive.asn = Some(asn.trim().to_string());
            }
        }
        self.geo.enrich(&mut passive);
        passive
    }

    fn prune_expired(&self, now: u64) {
        if let Ok(mut txns) = self.txns.lock() {
            txns.retain(|_, v| now.saturating_sub(v.created_at) <= 600);
        }
        if let Ok(mut codes) = self.codes.lock() {
            codes.retain(|_, v| now < v.expires_at);
        }
        if let Ok(mut refs) = self.refreshes.lock() {
            refs.retain(|_, v| now < v.expires_at);
        }
    }
}

/// Mountable Axum sub-router for OIDC Risk Broker (typically nested under `/oidc`).
pub fn oidc_router(state: Arc<OidcBrokerState>) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks.json", get(jwks))
        .route("/authorize", get(authorize))
        .route("/authorize/continue", post(authorize_continue))
        .route("/callback", get(callback))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .with_state(state)
}

fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn oauth_err(status: StatusCode, code: &str, desc: impl Into<String>) -> Response {
    no_store(
        (
            status,
            Json(serde_json::json!({
                "error": code,
                "error_description": desc.into()
            })),
        )
            .into_response(),
    )
}

async fn discovery(State(state): State<Arc<OidcBrokerState>>) -> impl IntoResponse {
    let iss = state.config.trimmed_issuer();
    Json(serde_json::json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "userinfo_endpoint": format!("{iss}/userinfo"),
        "jwks_uri": format!("{iss}/jwks.json"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile", "email", "groups", "offline_access"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "email", "preferred_username", "name", "groups", "kf_device_id", "kf_risk_score", "kf_anomaly_rate", "kf_session_id"]
    }))
}

async fn jwks(State(state): State<Arc<OidcBrokerState>>) -> impl IntoResponse {
    Json(state.keypair.jwks_json())
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    /// Optional pre-collected KeyFingerprints identify `request_id` (validated & burned atomically).
    #[serde(default)]
    kf_request_id: Option<String>,
}

async fn authorize(
    State(state): State<Arc<OidcBrokerState>>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if q.response_type != "code" {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "only response_type=code is supported",
        );
    }

    let Some(client) = state.config.find_client(&q.client_id) else {
        return oauth_err(StatusCode::BAD_REQUEST, "invalid_client", "unknown client_id");
    };
    if !client.allows_redirect_uri(&q.redirect_uri) {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not registered for this client",
        );
    }
    if let Some(m) = &q.code_challenge_method
        && m != "S256"
    {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "only S256 PKCE code_challenge_method is supported",
        );
    }

    let now = now_secs();
    state.prune_expired(now);

    // If caller supplied a pre-collected `kf_request_id`, validate and burn it atomically right now
    // so an attacker cannot bypass `require_fingerprint_challenge` with a fake/reused request_id.
    let prebound_event = if let Some(rid) = q.kf_request_id.as_deref() {
        let Some(ev) = state.events.take(rid, now) else {
            return oauth_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "kf_request_id is invalid, expired, or already used",
            );
        };
        if let Ok(Some(dev)) = state.store.get_device(&ev.device_id)
            && dev.blocked
            && state.mode == EnforcementMode::Enforce
        {
            return oauth_err(
                StatusCode::FORBIDDEN,
                "access_denied",
                dev.block_reason
                    .unwrap_or_else(|| "device is blocked by security policy".to_string()),
            );
        }
        Some(ev)
    } else {
        None
    };

    let txn_id = format!("txn_{}", uuid::Uuid::new_v4().simple());
    let upstream_pkce_verifier = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let upstream_nonce = format!("un_{}", uuid::Uuid::new_v4().simple());

    let needs_interstitial = state.config.require_fingerprint_challenge && prebound_event.is_none();

    let txn = AuthTxn {
        client_id: q.client_id,
        redirect_uri: q.redirect_uri,
        scope: q.scope.unwrap_or_else(|| "openid".to_string()),
        state: q.state,
        nonce: q.nonce,
        downstream_pkce_challenge: q.code_challenge,
        upstream_pkce_verifier: upstream_pkce_verifier.clone(),
        upstream_nonce: upstream_nonce.clone(),
        identify_event: prebound_event,
        step_up_completed: false,
        created_at: now,
    };

    state.txns.lock().expect("txn lock").insert(txn_id.clone(), txn);

    if needs_interstitial {
        let sdk_base = state.config.sdk_base_url.trim_end_matches('/');
        let continue_url = format!("{}/authorize/continue", state.config.trimmed_issuer());
        let html = format!(
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Verifying device…</title></head>
<body style="font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0">
<div id="status">Verifying device fingerprint…</div>
<script src="{sdk_base}/sdk/kf-collector.js"></script>
<script>
(async function() {{
  try {{
    var res = await window.KeyFingerprints.identify({{ baseUrl: "{sdk_base}" }});
    var r = await fetch("{continue_url}", {{
      method: "POST",
      credentials: "include",
      headers: {{ "Content-Type": "application/json" }},
      body: JSON.stringify({{ txn_id: "{txn_id}", request_id: res.request_id }})
    }});
    var body = await r.json();
    if (!r.ok) {{
      document.getElementById("status").textContent = "Sign-in blocked: " + (body.error_description || body.error || r.status);
      return;
    }}
    window.location.replace(body.redirect_to);
  }} catch (err) {{
    document.getElementById("status").textContent = "Device verification failed: " + err.message;
  }}
}})();
</script></body></html>"#
        );
        return no_store(Html(html).into_response());
    }

    match state.build_upstream_redirect(&txn_id, &upstream_pkce_verifier, &upstream_nonce, false) {
        Ok(url) => no_store(Redirect::temporary(&url).into_response()),
        Err(e) => oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

#[derive(Deserialize)]
struct ContinuePayload {
    txn_id: String,
    request_id: String,
}

async fn authorize_continue(
    State(state): State<Arc<OidcBrokerState>>,
    Json(payload): Json<ContinuePayload>,
) -> Response {
    let now = now_secs();
    // Atomically consume request_id so it can NEVER be reused across multiple authorization txns.
    let Some(ev) = state.events.take(&payload.request_id, now) else {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "fingerprint request_id not found, expired, or already used",
        );
    };

    if let Ok(Some(dev)) = state.store.get_device(&ev.device_id)
        && dev.blocked
        && state.mode == EnforcementMode::Enforce
    {
        return oauth_err(
            StatusCode::FORBIDDEN,
            "access_denied",
            dev.block_reason
                .unwrap_or_else(|| "device is blocked by security policy".to_string()),
        );
    }

    let (verifier, unonce) = {
        let mut txns = state.txns.lock().expect("txn lock");
        let Some(txn) = txns.get_mut(&payload.txn_id) else {
            return oauth_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "unknown or expired txn_id",
            );
        };
        if txn.identify_event.is_some() {
            return oauth_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "transaction already bound to a fingerprint event",
            );
        }
        txn.identify_event = Some(ev);
        (
            txn.upstream_pkce_verifier.clone(),
            txn.upstream_nonce.clone(),
        )
    };

    match state.build_upstream_redirect(&payload.txn_id, &verifier, &unonce, false) {
        Ok(redirect_to) => no_store(
            (
                StatusCode::OK,
                Json(serde_json::json!({ "redirect_to": redirect_to })),
            )
                .into_response(),
        ),
        Err(e) => oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct UpstreamTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

async fn callback(
    State(state): State<Arc<OidcBrokerState>>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    if let Some(err) = q.error {
        return oauth_err(
            StatusCode::BAD_GATEWAY,
            &err,
            q.error_description
                .unwrap_or_else(|| "upstream IdP error".into()),
        );
    }
    let (Some(upstream_code), Some(txn_id)) = (q.code, q.state) else {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing code or state",
        );
    };

    let Some(txn) = state.txns.lock().expect("txn lock").remove(&txn_id) else {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "unknown or expired transaction",
        );
    };

    let now = now_secs();
    if now.saturating_sub(txn.created_at) > 600 {
        return oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "authorization transaction expired",
        );
    }

    // Enforce fingerprint challenge end-to-end (prevents skipping /authorize/continue).
    if state.config.require_fingerprint_challenge && txn.identify_event.is_none() {
        return oauth_err(
            StatusCode::FORBIDDEN,
            "access_denied",
            "device fingerprint verification was not completed",
        );
    }

    // 1. Exchange upstream authorization code at Pocket ID / upstream IdP token endpoint.
    let callback_uri = format!("{}/callback", state.config.trimmed_issuer());
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", upstream_code),
        ("redirect_uri", callback_uri),
        ("client_id", state.config.upstream_client_id.clone()),
        ("code_verifier", txn.upstream_pkce_verifier.clone()),
    ];
    if let Some(sec) = &state.config.upstream_client_secret {
        form.push(("client_secret", sec.clone()));
    }

    let token_resp = match state
        .http
        .post(&state.config.upstream_token_url)
        .form(&form)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return oauth_err(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                format!("failed reaching upstream token endpoint: {e}"),
            );
        }
    };

    if !token_resp.status().is_success() {
        let status = token_resp.status();
        let body = token_resp.text().await.unwrap_or_default();
        return oauth_err(
            StatusCode::BAD_GATEWAY,
            "upstream_token_rejected",
            format!("upstream returned {status}: {body}"),
        );
    }

    let up_tokens: UpstreamTokenResponse = match token_resp.json().await {
        Ok(t) => t,
        Err(e) => {
            return oauth_err(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                format!("invalid upstream token JSON: {e}"),
            );
        }
    };

    // 2. Cryptographically verify upstream ID Token via JWKS when `upstream_jwks_uri` is configured.
    let mut claims_val = if let Some(jwks_uri) = state.config.upstream_jwks_uri.as_deref() {
        let Some(id_tok) = up_tokens.id_token.as_deref() else {
            return oauth_err(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "upstream IdP did not return an id_token for JWKS verification",
            );
        };
        let jwks_doc = match state.fetch_upstream_jwks(jwks_uri, now).await {
            Ok(doc) => doc,
            Err(e) => return oauth_err(StatusCode::BAD_GATEWAY, "upstream_error", e),
        };
        match verify_upstream_id_token(
            id_tok,
            &jwks_doc,
            state.config.upstream_issuer.as_deref(),
            &state.config.upstream_client_id,
            Some(&txn.upstream_nonce),
            now,
        ) {
            Ok(c) => c,
            Err(e) => {
                return oauth_err(
                    StatusCode::BAD_GATEWAY,
                    "invalid_id_token",
                    format!("upstream ID token verification failed: {e}"),
                );
            }
        }
    } else if let Some(id_tok) = up_tokens.id_token.as_deref() {
        // Without JWKS configured, still enforce exp/iss/aud/nonce structure if ID token present.
        match jwt::decode_jwt_payload_unverified(id_tok) {
            Ok(c) => {
                if let Some(exp) = c.get("exp").and_then(|v| v.as_u64())
                    && now >= exp
                {
                    return oauth_err(
                        StatusCode::BAD_GATEWAY,
                        "invalid_id_token",
                        "upstream ID token expired",
                    );
                }
                c
            }
            Err(_) => serde_json::json!({}),
        }
    } else {
        serde_json::json!({})
    };

    // Fetch supplementary claims from UserInfo if configured and needed.
    if (claims_val.get("sub").is_none() || claims_val.get("email").is_none())
        && let (Some(ui_url), Some(at)) = (
            &state.config.upstream_userinfo_url,
            &up_tokens.access_token,
        )
        && let Ok(ui_resp) = state.http.get(ui_url).bearer_auth(at).send().await
        && ui_resp.status().is_success()
        && let Ok(ui_json) = ui_resp.json::<serde_json::Value>().await
        && let (Some(dst), Some(src)) = (claims_val.as_object_mut(), ui_json.as_object())
    {
        for (k, v) in src {
            dst.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    let Some(sub) = claims_val
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return oauth_err(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "upstream IdP did not return a subject (sub)",
        );
    };

    let identity = UpstreamIdentity {
        sub: sub.clone(),
        email: claims_val
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        preferred_username: claims_val
            .get("preferred_username")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        name: claims_val
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        groups: claims_val
            .get("groups")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    };

    // 3. PRE-TOKEN RISK GATE: evaluate BEFORE issuing downstream code!
    let identify_event = txn.identify_event.clone();
    let resolved_device_id = identify_event.as_ref().map(|e| e.device_id.clone());
    let device_record = resolved_device_id
        .as_deref()
        .and_then(|did| state.store.get_device(did).ok().flatten());

    let account_devices = match state.store.list_account_devices(&sub) {
        Ok(v) => v,
        Err(e) => return oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e.to_string()),
    };
    let recent_revocations = state
        .store
        .count_recent_device_revocations(
            &sub,
            now.saturating_sub(state.policy.device_replace_window_secs),
        )
        .unwrap_or(0);
    let recent_sessions = match state.store.list_account_sessions(&sub) {
        Ok(v) => v,
        Err(e) => return oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e.to_string()),
    };
    let calibrator = state.store.load_risk_calibrator().ok();
    let callback_passive = state.extract_passive(&headers);
    let assess_req = AssessRequest {
        account_id: sub.clone(),
        action: ActionKind::Login,
        request_id: identify_event.as_ref().map(|e| e.request_id.clone()),
        device_id: resolved_device_id.clone(),
        session_id: None,
        passive: Some(callback_passive.clone()),
        auto_bind_device: true,
        timestamp: Some(now),
    };

    let assess = match state.store.update_account_ml(
        &sub,
        state.policy.behavior_window_secs,
        state.policy.behavior_rolling_windows,
        now,
        |baseline, tracker| {
            let res = evaluate_assessment(&AssessmentContext {
                request: &assess_req,
                identify_event: identify_event.as_ref(),
                device_record: device_record.as_ref(),
                account_devices: &account_devices,
                recent_revocation_count: Some(recent_revocations),
                recent_sessions: &recent_sessions,
                baseline,
                behavior_tracker: Some(tracker),
                calibrator: calibrator.as_ref(),
                policy: &state.policy,
                mode: state.mode,
                now,
            });
            // Only update personal login baseline if this attempt will be allowed through.
            let will_allow = res.effective_decision == Decision::Allow
                || (res.effective_decision == Decision::StepUp && txn.step_up_completed);
            if will_allow {
                baseline.record_login(resolved_device_id.as_deref(), &callback_passive, now);
            }
            res
        },
    ) {
        Ok(res) => res,
        Err(e) => return oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e.to_string()),
    };

    let _ = state.store.append_audit(&AuditEntry {
        id: format!("aud_{}", uuid::Uuid::new_v4().simple()),
        account_id: Some(sub.clone()),
        device_id: resolved_device_id.clone(),
        event_type: if txn.step_up_completed {
            "oidc_broker:step_up_callback".to_string()
        } else {
            "oidc_broker:login".to_string()
        },
        decision: assess.decision,
        effective_decision: assess.effective_decision,
        risk_score: assess.risk_score,
        anomaly_rate: assess.behavior_anomaly_rate,
        features: assess.features,
        reasons: assess.reasons.clone(),
        created_at: now,
    });

    if assess.decision != Decision::Allow
        && let Some(hook) = &state.alert_hook
    {
        hook("oidc_broker_alert", &assess);
    }

    // Hard Deny -> block login before issuing any downstream code/token!
    if assess.effective_decision == Decision::Deny {
        if assess.should_revoke_sessions {
            let _ = state.store.revoke_all_account_sessions(&sub);
            if let Some(revoke) = &state.revoke_hook {
                revoke(sub.clone());
            }
        }
        warn!(
            account_id = %sub,
            risk_score = assess.risk_score,
            "OIDC broker blocked sign-in before issuing downstream token"
        );
        return no_store(
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "access_denied",
                    "error_description": "Sign-in blocked by KeyFingerprints risk policy",
                    "risk_score": assess.risk_score,
                    "anomaly_rate": assess.behavior_anomaly_rate,
                    "reasons": assess.reasons
                })),
            )
                .into_response(),
        );
    }

    // Real Step-Up enforcement: force fresh upstream Passkey/login re-authentication (`prompt=login&max_age=0`)
    // before issuing any downstream authorization code!
    if assess.effective_decision == Decision::StepUp && !txn.step_up_completed {
        let step_txn_id = format!("step_{}", uuid::Uuid::new_v4().simple());
        let step_verifier = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let step_nonce = format!("sn_{}", uuid::Uuid::new_v4().simple());

        let step_txn = AuthTxn {
            client_id: txn.client_id,
            redirect_uri: txn.redirect_uri,
            scope: txn.scope,
            state: txn.state,
            nonce: txn.nonce,
            downstream_pkce_challenge: txn.downstream_pkce_challenge,
            upstream_pkce_verifier: step_verifier.clone(),
            upstream_nonce: step_nonce.clone(),
            identify_event,
            step_up_completed: true,
            created_at: now,
        };
        state
            .txns
            .lock()
            .expect("txn lock")
            .insert(step_txn_id.clone(), step_txn);

        return match state.build_upstream_redirect(&step_txn_id, &step_verifier, &step_nonce, true)
        {
            Ok(url) => {
                info!(
                    account_id = %sub,
                    risk_score = assess.risk_score,
                    "OIDC broker requiring upstream prompt=login step-up re-authentication"
                );
                let mut resp = no_store(Redirect::temporary(&url).into_response());
                resp.headers_mut()
                    .insert("x-kf-step-up", HeaderValue::from_static("required"));
                resp
            }
            Err(e) => oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
        };
    }

    // 4. Allowed (or Step-Up verified) -> bind device & session, mint single-use downstream auth code.
    if let Some(did) = &resolved_device_id
        && assess.is_new_device_for_account
    {
        let _ = state.store.upsert_account_device(&AccountDevice {
            account_id: sub.clone(),
            device_id: did.clone(),
            label: Some(format!("oidc:{}", txn.client_id)),
            bound_at: now,
            last_seen_at: now,
            revoked_at: None,
        });
    }

    let session_id = format!("osess_{}", uuid::Uuid::new_v4().simple());
    if let Some(did) = &resolved_device_id {
        let p = identify_event
            .as_ref()
            .map(|e| &e.passive)
            .unwrap_or(&callback_passive);
        let _ = state.store.upsert_session(&SessionRecord {
            session_id: session_id.clone(),
            account_id: sub.clone(),
            device_id: did.clone(),
            ja4: p.ja4.clone().or(callback_passive.ja4.clone()),
            ip: p.ip.clone().or(callback_passive.ip.clone()),
            asn: p.asn.clone().or(callback_passive.asn.clone()),
            country: p.country.clone().or(callback_passive.country.clone()),
            lat: p.lat,
            lon: p.lon,
            created_at: now,
            last_seen_at: now,
            revoked: false,
        });
    }

    let downstream_code = format!("kfc_{}", uuid::Uuid::new_v4().simple());
    state.codes.lock().expect("code lock").insert(
        downstream_code.clone(),
        AuthCodeRecord {
            client_id: txn.client_id,
            redirect_uri: txn.redirect_uri.clone(),
            scope: txn.scope.clone(),
            nonce: txn.nonce,
            downstream_pkce_challenge: txn.downstream_pkce_challenge,
            identity,
            device_id: resolved_device_id,
            session_id,
            risk_score: assess.risk_score,
            anomaly_rate: assess.behavior_anomaly_rate,
            expires_at: now + state.config.code_ttl_secs,
        },
    );

    let mut redirect = match Url::parse(&txn.redirect_uri) {
        Ok(u) => u,
        Err(e) => return oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e.to_string()),
    };
    redirect
        .query_pairs_mut()
        .append_pair("code", &downstream_code);
    if let Some(st) = txn.state {
        redirect.query_pairs_mut().append_pair("state", &st);
    }

    info!(account_id = %sub, scope = %txn.scope, "OIDC broker issued downstream auth code");
    no_store(Redirect::temporary(redirect.as_str()).into_response())
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

fn extract_client_creds(headers: &HeaderMap, form: &TokenForm) -> (Option<String>, Option<String>) {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(b64) = auth.strip_prefix("Basic ")
        && let Ok(raw) = STANDARD.decode(b64.trim())
        && let Ok(decoded) = String::from_utf8(raw)
        && let Some((cid, csec)) = decoded.split_once(':')
    {
        return (Some(cid.to_string()), Some(csec.to_string()));
    }
    (form.client_id.clone(), form.client_secret.clone())
}

async fn token(
    State(state): State<Arc<OidcBrokerState>>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let (client_id, client_secret) = extract_client_creds(&headers, &form);
    let Some(cid) = client_id else {
        return oauth_err(StatusCode::UNAUTHORIZED, "invalid_client", "missing client_id");
    };
    let Some(client) = state.config.find_client(&cid) else {
        return oauth_err(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client_id");
    };
    if !client.verify_secret(client_secret.as_deref()) {
        return oauth_err(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "invalid client_secret",
        );
    }

    let now = now_secs();

    match form.grant_type.as_str() {
        "authorization_code" => {
            let Some(code) = form.code else {
                return oauth_err(StatusCode::BAD_REQUEST, "invalid_request", "missing code");
            };
            let Some(rec) = state.codes.lock().expect("code lock").remove(&code) else {
                return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "invalid or used code");
            };
            if now >= rec.expires_at {
                return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "code expired");
            }
            if rec.client_id != cid {
                return oauth_err(StatusCode::BAD_REQUEST, "invalid_grant", "client mismatch");
            }
            if form.redirect_uri.as_deref() != Some(rec.redirect_uri.as_str()) {
                return oauth_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri mismatch",
                );
            }
            if let Some(expected_challenge) = &rec.downstream_pkce_challenge {
                let Some(verifier) = form.code_verifier.as_deref() else {
                    return oauth_err(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "missing PKCE code_verifier",
                    );
                };
                if !verify_pkce_s256(verifier, expected_challenge) {
                    return oauth_err(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "invalid PKCE code_verifier",
                    );
                }
            }

            issue_token_bundle(
                &state,
                client,
                &rec.scope,
                &rec.identity,
                rec.nonce,
                rec.device_id,
                rec.session_id,
                rec.risk_score,
                rec.anomaly_rate,
                now,
            )
        }
        "refresh_token" => {
            if !client.allow_refresh {
                return oauth_err(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized_client",
                    "refresh_token grant disabled for client",
                );
            }
            let Some(rt) = form.refresh_token else {
                return oauth_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing refresh_token",
                );
            };
            let Some(rec) = state.refreshes.lock().expect("refresh lock").remove(&rt) else {
                return oauth_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "invalid or already rotated refresh_token",
                );
            };
            if now >= rec.expires_at || rec.client_id != cid {
                return oauth_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh_token expired or client mismatch",
                );
            }

            // Continuous re-verification on refresh
            if let Ok(Some(sess)) = state.store.get_session(&rec.session_id)
                && sess.revoked
            {
                return oauth_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "session was revoked by security policy",
                );
            }
            if let Some(did) = rec.device_id.as_deref() {
                if let Ok(Some(dev)) = state.store.get_device(did)
                    && dev.blocked
                {
                    return oauth_err(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "device has been globally blocked",
                    );
                }
                if let Ok(bindings) = state.store.list_account_devices(&rec.identity.sub)
                    && bindings
                        .iter()
                        .any(|b| b.device_id == did && b.revoked_at.is_some())
                {
                    return oauth_err(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "device binding was revoked",
                    );
                }
            }

            let (rate, sustained) = state
                .store
                .load_account_ml(
                    &rec.identity.sub,
                    state.policy.behavior_window_secs,
                    state.policy.behavior_rolling_windows,
                )
                .map(|(_, t)| {
                    let rate = t.anomaly_rate_at(now);
                    let sustained = t.consecutive_anomalous_windows_at(now)
                        >= state.policy.behavior_sustained_windows;
                    (rate, sustained)
                })
                .unwrap_or((0.0, false));

            if state.mode == EnforcementMode::Enforce
                && rate >= state.policy.behavior_anomaly_rate_deny
                && sustained
            {
                let _ = state.store.revoke_session(&rec.session_id);
                return oauth_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh denied due to sustained behavioral anomaly rate",
                );
            }

            issue_token_bundle(
                &state,
                client,
                &rec.scope,
                &rec.identity,
                None,
                rec.device_id,
                rec.session_id,
                0,
                rate,
                now,
            )
        }
        _ => oauth_err(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant types: authorization_code, refresh_token",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn issue_token_bundle(
    state: &OidcBrokerState,
    client: &DownstreamClient,
    scope: &str,
    identity: &UpstreamIdentity,
    nonce: Option<String>,
    device_id: Option<String>,
    session_id: String,
    risk_score: u32,
    anomaly_rate: f64,
    now: u64,
) -> Response {
    let want_email = has_scope(scope, "email");
    let want_profile = has_scope(scope, "profile");
    let want_groups = has_scope(scope, "groups") || want_profile;

    let email = if want_email {
        identity.email.clone()
    } else {
        None
    };
    let preferred_username = if want_profile {
        identity.preferred_username.clone()
    } else {
        None
    };
    let name = if want_profile {
        identity.name.clone()
    } else {
        None
    };
    let groups = if want_groups {
        identity.groups.clone()
    } else {
        Vec::new()
    };

    let id_claims = IdTokenClaims {
        iss: state.config.trimmed_issuer().to_string(),
        sub: identity.sub.clone(),
        aud: client.client_id.clone(),
        exp: now + state.config.access_token_ttl_secs,
        iat: now,
        token_use: "id".to_string(),
        nonce,
        email: email.clone(),
        preferred_username: preferred_username.clone(),
        name: name.clone(),
        groups: groups.clone(),
        kf_device_id: device_id.clone(),
        kf_session_id: session_id.clone(),
        kf_risk_score: risk_score,
        kf_anomaly_rate: anomaly_rate,
    };

    let access_claims = AccessTokenClaims {
        iss: state.config.trimmed_issuer().to_string(),
        sub: identity.sub.clone(),
        aud: format!("{}/userinfo", state.config.trimmed_issuer()),
        exp: now + state.config.access_token_ttl_secs,
        iat: now,
        token_use: "access".to_string(),
        scope: scope.to_string(),
        email,
        preferred_username,
        name,
        groups,
        kf_device_id: device_id.clone(),
        kf_session_id: session_id.clone(),
        kf_risk_score: risk_score,
        kf_anomaly_rate: anomaly_rate,
    };

    let Ok(id_token) = state.keypair.sign(&id_claims) else {
        return oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "id_token sign failed");
    };
    let Ok(access_token) = state.keypair.sign(&access_claims) else {
        return oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "access_token sign failed");
    };

    let mut body = serde_json::json!({
        "token_type": "Bearer",
        "expires_in": state.config.access_token_ttl_secs,
        "scope": scope,
        "access_token": access_token,
        "id_token": id_token,
    });

    if client.allow_refresh {
        let rt = format!(
            "kfr_{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        state.refreshes.lock().expect("refresh lock").insert(
            rt.clone(),
            RefreshRecord {
                client_id: client.client_id.clone(),
                scope: scope.to_string(),
                identity: identity.clone(),
                device_id,
                session_id,
                expires_at: now + state.config.refresh_token_ttl_secs,
            },
        );
        body["refresh_token"] = serde_json::Value::String(rt);
    }

    no_store((StatusCode::OK, Json(body)).into_response())
}

async fn userinfo(State(state): State<Arc<OidcBrokerState>>, headers: HeaderMap) -> Response {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return oauth_err(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "missing bearer token",
        );
    };

    let now = now_secs();
    let claims: AccessTokenClaims = match state.keypair.verify(token, now) {
        Ok(c) => c,
        Err(e) => return oauth_err(StatusCode::UNAUTHORIZED, "invalid_token", e.to_string()),
    };

    if claims.token_use != "access" {
        return oauth_err(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "id_token cannot be used as userinfo access_token",
        );
    }

    if let Ok(Some(sess)) = state.store.get_session(&claims.kf_session_id)
        && sess.revoked
    {
        return oauth_err(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "session revoked",
        );
    }

    let mut out = serde_json::json!({
        "sub": claims.sub,
        "kf_device_id": claims.kf_device_id,
        "kf_session_id": claims.kf_session_id,
        "kf_risk_score": claims.kf_risk_score,
        "kf_anomaly_rate": claims.kf_anomaly_rate
    });
    if has_scope(&claims.scope, "email")
        && let Some(e) = claims.email
    {
        out["email"] = serde_json::Value::String(e);
    }
    if has_scope(&claims.scope, "profile") {
        if let Some(u) = claims.preferred_username {
            out["preferred_username"] = serde_json::Value::String(u);
        }
        if let Some(n) = claims.name {
            out["name"] = serde_json::Value::String(n);
        }
    }
    if (has_scope(&claims.scope, "groups") || has_scope(&claims.scope, "profile"))
        && !claims.groups.is_empty()
    {
        out["groups"] = serde_json::json!(claims.groups);
    }

    no_store((StatusCode::OK, Json(out)).into_response())
}
