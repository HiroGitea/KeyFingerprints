use crate::admin_ui::ADMIN_UI_HTML;
use crate::sdk::COLLECTOR_JS;
use crate::state::AppState;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use kf_core::fingerprint::mint_device_id;
use kf_core::{
    AccountDevice, AnomalySummary, AssessRequest, AssessmentContext, AuditEntry, BehaviorEvent,
    ClientSignals, Decision, DeviceRecord, EnforcementMode, FeedbackLabel, FeedbackSample,
    FingerprintComponents, IdentifyEvent, MatchDecision, PassiveSignals, RiskFeatureVector,
    SessionRecord, cross_check_signals, evaluate_assessment, match_device, now_secs,
    sign_device_token, verify_device_token, verify_session_binding,
};
use kf_core::types::ClientMicroBehavior;
use kf_oidc_broker::{AlertHook, OidcBrokerState, RevokeHook, oidc_router};
use kf_pocketid::{parse_audit_stream, process_audit_batch};
use kf_store::StoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

const DEVICE_COOKIE_NAME: &str = "kf_device";

pub fn build_router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        // Public, Browser SDK & Built-in Web Admin Console
        .route("/health", get(health))
        .route("/admin", get(serve_admin_ui))
        .route("/sdk/kf-collector.js", get(serve_sdk))
        .route("/v1/challenge", get(issue_challenge))
        .route("/v1/identify", post(identify))
        // Backend-to-Backend API (API key gated)
        .route("/v1/events/{request_id}", get(get_identify_event))
        .route("/v1/assess", post(assess))
        .route("/v1/sessions/bind", post(bind_session))
        .route("/v1/sessions/verify", post(verify_session))
        .route("/v1/behavior/ingest", post(ingest_behavior))
        .route("/v1/behavior/heartbeat", post(behavior_heartbeat))
        // Reverse-proxy ForwardAuth (Traefik / Caddy / Nginx)
        .route("/v1/auth/forward-check", get(forward_auth_check))
        // Admin API (Admin key gated)
        .route(
            "/v1/admin/accounts/{account_id}/devices",
            get(admin_list_account_devices),
        )
        .route(
            "/v1/admin/accounts/{account_id}/devices/{device_id}",
            delete(admin_revoke_account_device),
        )
        .route(
            "/v1/admin/devices/{device_id}/block",
            post(admin_block_device),
        )
        .route(
            "/v1/admin/accounts/{account_id}/anomaly",
            get(admin_account_anomaly),
        )
        .route("/v1/admin/audit", get(admin_list_audit))
        .route(
            "/v1/admin/feedback",
            get(admin_list_feedback).post(admin_submit_feedback),
        )
        // Pocket ID Adapter (SIEM Audit Log Stream)
        .route(
            "/v1/adapters/pocket-id/audit-stream",
            post(pocket_id_audit_stream),
        )
        .layer(RequestBodyLimitLayer::new(512 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state.clone());

    if state.config.oidc_broker.enabled {
        let alert_hook: Option<AlertHook> = state.webhook.clone().map(|wh| {
            let hook: AlertHook = Arc::new(move |ev_name, assess| {
                wh.emit_async(
                    if ev_name == "oidc_broker_alert" {
                        "oidc_broker_alert"
                    } else {
                        "assessment_alert"
                    },
                    assess,
                );
            });
            hook
        });
        let revoke_hook: Option<RevokeHook> = if state.config.pocket_id.auto_revoke_on_deny {
            state.pocket_id_client.clone().map(|pid| {
                let hook: RevokeHook = Arc::new(move |account_id: String| {
                    let pid = pid.clone();
                    tokio::spawn(async move {
                        if let Err(err) = pid.sign_out_everywhere(&account_id).await {
                            warn!(account_id = %account_id, error = %err, "failed to revoke Pocket ID sessions from OIDC broker");
                        } else {
                            info!(account_id = %account_id, "revoked Pocket ID sessions from OIDC broker");
                        }
                    });
                });
                hook
            })
        } else {
            None
        };

        let broker_state = Arc::new(
            OidcBrokerState::new(
                state.config.oidc_broker.clone(),
                state.store.clone(),
                state.events.clone(),
                state.config.policy.clone(),
                state.config.enforcement_mode,
                &state.signing_secret,
                state.config.trust_proxy_headers || state.config.cloudflare_tunnel,
                state.config.cloudflare_tunnel,
                state.config.ja4_header.clone(),
                state.config.ip_header.clone(),
            )
            .with_hooks(alert_hook, revoke_hook)
            .with_geo(state.geo.clone()),
        );
        router = router.nest("/oidc", oidc_router(broker_state));
    }

    router
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    no_store((status, Json(ErrorBody { error: msg.into() })).into_response())
}

/// Fail-closed Bearer token check: 404 if key is unconfigured, 401 if missing/mismatch.
fn check_bearer(expected: Option<&str>, headers: &HeaderMap) -> Result<(), Response> {
    let Some(exp) = expected.filter(|s| !s.is_empty()) else {
        return Err(json_err(
            StatusCode::NOT_FOUND,
            "endpoint disabled (key not configured)",
        ));
    };
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(json_err(
            StatusCode::UNAUTHORIZED,
            "missing authorization header",
        ));
    };
    let token = auth.strip_prefix("Bearer ").unwrap_or(auth);
    let ok: bool = exp.as_bytes().ct_eq(token.as_bytes()).into();
    if !ok {
        return Err(json_err(StatusCode::UNAUTHORIZED, "invalid bearer token"));
    }
    Ok(())
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{name}=")) {
            return Some(val.to_string());
        }
    }
    None
}

fn extract_passive(
    headers: &HeaderMap,
    state: &AppState,
    peer: Option<SocketAddr>,
) -> PassiveSignals {
    let mut passive = PassiveSignals {
        http_user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string()),
        ..PassiveSignals::default()
    };

    let peer_trusted = peer
        .map(|addr| state.config.is_trusted_proxy_peer(addr.ip()))
        .unwrap_or(true);

    if (state.config.cloudflare_tunnel || state.config.trust_proxy_headers) && peer_trusted {
        // When behind cloudflared, prefer CF-Connecting-IP over X-Forwarded-For.
        let ip_hdr = if state.config.cloudflare_tunnel {
            headers
                .get("cf-connecting-ip")
                .or_else(|| headers.get(state.config.ip_header.as_str()))
        } else {
            headers.get(state.config.ip_header.as_str())
        };
        if let Some(ip_str) = ip_hdr.and_then(|v| v.to_str().ok())
            && let Some(first_ip) = ip_str.split(',').next().map(str::trim)
            && !first_ip.is_empty()
        {
            passive.ip = Some(first_ip.to_string());
        }

        let ja4_hdr = if state.config.cloudflare_tunnel {
            headers
                .get("cf-ja4")
                .or_else(|| headers.get(state.config.ja4_header.as_str()))
        } else {
            headers.get(state.config.ja4_header.as_str())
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
    } else if let Some(addr) = peer {
        passive.ip = Some(addr.ip().to_string());
    }

    state.geo.enrich(&mut passive);
    passive
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn serve_admin_ui() -> Response {
    no_store(
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            )],
            ADMIN_UI_HTML,
        )
            .into_response(),
    )
}

async fn serve_sdk() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        COLLECTOR_JS,
    )
        .into_response()
}

#[derive(Serialize)]
struct ChallengeResponse {
    nonce: String,
    expires_in: u64,
    server_ts: u64,
}

async fn issue_challenge(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let now = now_secs();
    let ttl = state.config.policy.nonce_ttl_secs;
    let nonce = state.nonces.issue(now, ttl);
    Json(ChallengeResponse {
        nonce,
        expires_in: ttl,
        server_ts: now,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentifyPayload {
    nonce: String,
    ts: u64,
    components: FingerprintComponents,
    #[serde(default)]
    signals: ClientSignals,
}

#[derive(Serialize)]
struct IdentifyResponse {
    request_id: String,
    device_id: String,
    decision: String,
    confidence: f64,
    is_new_device: bool,
    signals: Vec<String>,
}

async fn identify(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(payload): Json<IdentifyPayload>,
) -> Response {
    let now = now_secs();
    if now.abs_diff(payload.ts) > state.config.policy.ts_skew_secs {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "request timestamp outside allowed skew window",
        );
    }
    if !state.nonces.consume(&payload.nonce, now) {
        return json_err(StatusCode::UNAUTHORIZED, "invalid or expired nonce");
    }

    let passive = extract_passive(&headers, &state, peer.map(|Extension(c)| c.0));
    let token_device_id = extract_cookie(&headers, DEVICE_COOKIE_NAME)
        .and_then(|tok| verify_device_token(&state.signing_secret, &tok).ok());

    let blocking_keys = payload.components.blocking_keys();
    let candidates = match state
        .store
        .recall_candidates(&blocking_keys, token_device_id.as_deref(), 256)
    {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let (match_out, freq_snapshot) = {
        let mut freq = state.freq.lock().expect("freq lock");
        let out = match_device(
            &payload.components,
            &candidates,
            &freq,
            token_device_id.as_deref(),
        );
        freq.observe(&payload.components);
        let snap = if freq.total_observations.is_multiple_of(10) || freq.total_observations <= 5 {
            Some(freq.clone())
        } else {
            None
        };
        (out, snap)
    };

    if let Some(snap) = freq_snapshot {
        let _ = state.store.save_frequency_tracker(&snap);
    }

    let (device_id, is_new_device) = match match_out.decision {
        MatchDecision::Match | MatchDecision::Review => {
            let did = match_out.matched_device_id.unwrap();
            if let Ok(Some(mut rec)) = state.store.get_device(&did) {
                if match_out.decision == MatchDecision::Match {
                    rec.components.merge_from(&payload.components);
                }
                rec.last_seen_at = now;
                rec.seen_count = rec.seen_count.saturating_add(1);
                let _ = state.store.upsert_device(&rec);
            }
            (did, false)
        }
        MatchDecision::NewDevice => {
            let did = mint_device_id(&state.signing_secret);
            let rec = DeviceRecord {
                device_id: did.clone(),
                components: payload.components.clone(),
                first_seen_at: now,
                last_seen_at: now,
                seen_count: 1,
                blocked: false,
                block_reason: None,
            };
            if let Err(e) = state.store.upsert_device(&rec) {
                return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            (did, true)
        }
    };

    let cross = cross_check_signals(&payload.components, &payload.signals, &passive);
    let request_id = format!("req_{}", uuid::Uuid::new_v4().simple());

    let event = IdentifyEvent {
        request_id: request_id.clone(),
        device_id: device_id.clone(),
        match_decision: match_out.decision.as_str().to_string(),
        confidence: match_out.confidence,
        is_new_device,
        token_matched_device: token_device_id,
        signal_flags: cross.flags.clone(),
        signal_risk_points: cross.risk_points,
        passive,
        created_at: now,
    };
    state.events.insert(event);

    let signed_cookie = sign_device_token(&state.signing_secret, &device_id, now);
    let secure_attr = if state.config.cloudflare_tunnel
        || headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|p| p.eq_ignore_ascii_case("https"))
    {
        "; Secure"
    } else {
        ""
    };
    let cookie_val = format!(
        "{DEVICE_COOKIE_NAME}={signed_cookie}; Path=/; HttpOnly{secure_attr}; SameSite=Lax; Max-Age=31536000"
    );

    let mut resp = (
        StatusCode::OK,
        Json(IdentifyResponse {
            request_id,
            device_id,
            decision: match_out.decision.as_str().to_string(),
            confidence: match_out.confidence,
            is_new_device,
            signals: cross.flags,
        }),
    )
        .into_response();

    // Do NOT mint/overwrite a trusted device cookie on uncertain `review` matches.
    if match_out.decision != MatchDecision::Review
        && let Ok(hv) = HeaderValue::from_str(&cookie_val)
    {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    no_store(resp)
}

async fn get_identify_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.api_key.as_deref(), &headers) {
        return resp;
    }
    let now = now_secs();
    match state.events.get(&request_id, now) {
        Some(ev) => (StatusCode::OK, Json(ev)).into_response(),
        None => json_err(StatusCode::NOT_FOUND, "identify event not found or expired"),
    }
}

async fn assess(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AssessRequest>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.api_key.as_deref(), &headers) {
        return resp;
    }
    if req.account_id.trim().is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "account_id must not be empty");
    }

    let now = req.timestamp.unwrap_or_else(now_secs);
    let identify_event = match &req.request_id {
        Some(rid) => match state.events.get(rid, now) {
            Some(ev) => Some(ev),
            None => {
                return json_err(
                    StatusCode::NOT_FOUND,
                    format!("identify request_id '{rid}' not found or expired"),
                );
            }
        },
        None => None,
    };

    let resolved_device_id = identify_event
        .as_ref()
        .map(|e| e.device_id.clone())
        .or_else(|| req.device_id.clone());

    let device_record = match &resolved_device_id {
        Some(did) => match state.store.get_device(did) {
            Ok(r) => r,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        None => None,
    };

    let account_devices = match state.store.list_account_devices(&req.account_id) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let recent_revocations = match state.store.count_recent_device_revocations(
        &req.account_id,
        now.saturating_sub(state.config.policy.device_replace_window_secs),
    ) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let recent_sessions = match state.store.list_account_sessions(&req.account_id) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let calibrator_snap = state.calibrator.lock().expect("calibrator lock").clone();
    let effective_passive = req
        .passive
        .clone()
        .or_else(|| identify_event.as_ref().map(|e| e.passive.clone()))
        .unwrap_or_default();

    let result = match state.store.update_account_ml(
        &req.account_id,
        state.config.policy.behavior_window_secs,
        state.config.policy.behavior_rolling_windows,
        now,
        |baseline, tracker| {
            let res = evaluate_assessment(&AssessmentContext {
                request: &req,
                identify_event: identify_event.as_ref(),
                device_record: device_record.as_ref(),
                account_devices: &account_devices,
                recent_revocation_count: Some(recent_revocations),
                recent_sessions: &recent_sessions,
                baseline,
                behavior_tracker: Some(tracker),
                calibrator: Some(&calibrator_snap),
                policy: &state.config.policy,
                mode: state.config.enforcement_mode,
                now,
            });
            if res.effective_decision != Decision::Deny {
                baseline.record_login(resolved_device_id.as_deref(), &effective_passive, now);
            }
            res
        },
    ) {
        Ok(res) => res,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    // Apply device binding updates for accepted outcomes.
    if result.effective_decision != Decision::Deny
        && let Some(did) = &resolved_device_id
    {
        if req.auto_bind_device && result.is_new_device_for_account {
            let _ = state.store.upsert_account_device(&AccountDevice {
                account_id: req.account_id.clone(),
                device_id: did.clone(),
                label: None,
                bound_at: now,
                last_seen_at: now,
                revoked_at: None,
            });
        } else if let Some(existing) = account_devices
            .iter()
            .find(|d| d.device_id == *did && d.revoked_at.is_none())
        {
            let mut updated = existing.clone();
            updated.last_seen_at = now;
            let _ = state.store.upsert_account_device(&updated);
        }
    }

    if result.should_revoke_sessions {
        let _ = state.store.revoke_all_account_sessions(&req.account_id);
        if let Some(pid) = &state.pocket_id_client
            && state.config.pocket_id.auto_revoke_on_deny
        {
            let pid = pid.clone();
            let acc = req.account_id.clone();
            tokio::spawn(async move {
                if let Err(err) = pid.sign_out_everywhere(&acc).await {
                    warn!(account_id = %acc, error = %err, "failed to revoke Pocket ID sessions");
                } else {
                    info!(account_id = %acc, "revoked Pocket ID sessions via API");
                }
            });
        }
    }

    let _ = state.store.append_audit(&AuditEntry {
        id: format!("aud_{}", uuid::Uuid::new_v4().simple()),
        account_id: Some(req.account_id.clone()),
        device_id: resolved_device_id,
        event_type: format!("assess:{:?}", req.action).to_ascii_lowercase(),
        decision: result.decision,
        effective_decision: result.effective_decision,
        risk_score: result.risk_score,
        anomaly_rate: result.behavior_anomaly_rate,
        features: result.features,
        reasons: result.reasons.clone(),
        created_at: now,
    });

    if result.decision != Decision::Allow
        && let Some(wh) = &state.webhook
    {
        wh.emit_async("assessment_alert", &result);
    }

    no_store((StatusCode::OK, Json(result)).into_response())
}

#[derive(Deserialize)]
struct BindSessionRequest {
    session_id: String,
    account_id: String,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    passive: Option<PassiveSignals>,
    #[serde(default)]
    timestamp: Option<u64>,
}

async fn bind_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BindSessionRequest>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.api_key.as_deref(), &headers) {
        return resp;
    }
    let now = req.timestamp.unwrap_or_else(now_secs);
    let ev = req
        .request_id
        .as_deref()
        .and_then(|rid| state.events.get(rid, now));
    let Some(device_id) = ev
        .as_ref()
        .map(|e| e.device_id.clone())
        .or(req.device_id.clone())
    else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "either request_id or device_id is required to bind a session",
        );
    };

    let p = req
        .passive
        .or_else(|| ev.map(|e| e.passive))
        .unwrap_or_default();

    let session = SessionRecord {
        session_id: req.session_id,
        account_id: req.account_id,
        device_id,
        ja4: p.ja4,
        ip: p.ip,
        asn: p.asn,
        country: p.country,
        lat: p.lat,
        lon: p.lon,
        created_at: now,
        last_seen_at: now,
        revoked: false,
    };

    if let Err(e) = state.store.upsert_session(&session) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    (StatusCode::OK, Json(session)).into_response()
}

#[derive(Deserialize)]
struct VerifySessionRequest {
    session_id: String,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    passive: PassiveSignals,
    #[serde(default)]
    timestamp: Option<u64>,
}

#[derive(Serialize)]
struct VerifySessionResponse {
    valid: bool,
    decision: Decision,
    effective_decision: Decision,
    anomaly_rate: f64,
    reasons: Vec<kf_core::RiskReason>,
}

async fn verify_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VerifySessionRequest>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.api_key.as_deref(), &headers) {
        return resp;
    }
    let now = req.timestamp.unwrap_or_else(now_secs);
    let Some(mut sess) = (match state.store.get_session(&req.session_id) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }) else {
        return json_err(StatusCode::NOT_FOUND, "session not found");
    };

    let outcome = verify_session_binding(&sess, req.device_id.as_deref(), &req.passive);
    let anomaly_rate = state
        .store
        .load_account_ml(
            &sess.account_id,
            state.config.policy.behavior_window_secs,
            state.config.policy.behavior_rolling_windows,
        )
        .map(|(_, t)| t.anomaly_rate_at(now))
        .unwrap_or(0.0);

    let decision = if !outcome.valid {
        if state.config.enforcement_mode == EnforcementMode::Enforce {
            let _ = state.store.revoke_session(&sess.session_id);
        }
        Decision::Deny
    } else {
        sess.last_seen_at = now;
        let _ = state.store.upsert_session(&sess);
        Decision::Allow
    };

    let effective_decision = match state.config.enforcement_mode {
        EnforcementMode::Shadow => Decision::Allow,
        EnforcementMode::Enforce => decision,
    };

    (
        StatusCode::OK,
        Json(VerifySessionResponse {
            valid: effective_decision != Decision::Deny,
            decision,
            effective_decision,
            anomaly_rate,
            reasons: outcome.reasons,
        }),
    )
        .into_response()
}

async fn ingest_behavior(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(event): Json<BehaviorEvent>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.api_key.as_deref(), &headers) {
        return resp;
    }
    if event.account_id.trim().is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "account_id must not be empty");
    }

    let now = event.timestamp.unwrap_or_else(now_secs);
    let res = match state.store.update_account_ml(
        &event.account_id,
        state.config.policy.behavior_window_secs,
        state.config.policy.behavior_rolling_windows,
        now,
        |baseline, tracker| {
            tracker.ingest(
                &event,
                baseline,
                &state.config.policy,
                state.config.enforcement_mode,
                now,
            )
        },
    ) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if res.decision != Decision::Allow {
        let _ = state.store.append_audit(&AuditEntry {
            id: format!("aud_{}", uuid::Uuid::new_v4().simple()),
            account_id: Some(event.account_id.clone()),
            device_id: event.device_id.clone(),
            event_type: "behavior_anomaly".to_string(),
            decision: res.decision,
            effective_decision: res.effective_decision,
            risk_score: (res.anomaly_rate * 100.0).round() as u32,
            anomaly_rate: res.anomaly_rate,
            features: RiskFeatureVector {
                behavior_anomaly_rate: res.anomaly_rate,
                ..RiskFeatureVector::default()
            },
            reasons: res.reasons.clone(),
            created_at: now,
        });

        if res.effective_decision == Decision::Deny {
            let _ = state.store.revoke_all_account_sessions(&event.account_id);
            if let Some(pid) = &state.pocket_id_client
                && state.config.pocket_id.auto_revoke_on_deny
            {
                let pid = pid.clone();
                let acc = event.account_id.clone();
                tokio::spawn(async move {
                    let _ = pid.sign_out_everywhere(&acc).await;
                });
            }
        }
        if let Some(wh) = &state.webhook {
            wh.emit_async("behavior_anomaly_alert", &res);
        }
    }

    no_store((StatusCode::OK, Json(res)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserHeartbeatRequest {
    #[serde(default)]
    session_id: Option<String>,
    route_group: String,
    #[serde(default)]
    sensitive: bool,
    #[serde(default)]
    micro_behavior: Option<ClientMicroBehavior>,
}

/// First-party browser behavior heartbeat endpoint (`POST /v1/behavior/heartbeat`).
///
/// Authenticates strictly via signed `kf_device` cookie + bound session (`X-KF-Session-Id` or body `session_id`).
/// Derives `account_id` and `device_id` server-side from the verified session — never trusts client account IDs.
async fn behavior_heartbeat(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(req): Json<BrowserHeartbeatRequest>,
) -> Response {
    let Some(device_id) = extract_cookie(&headers, DEVICE_COOKIE_NAME)
        .and_then(|tok| verify_device_token(&state.signing_secret, &tok).ok())
    else {
        return json_err(StatusCode::UNAUTHORIZED, "missing or invalid kf_device cookie");
    };

    let session_id = headers
        .get("x-kf-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(req.session_id);
    let Some(sid) = session_id else {
        return json_err(StatusCode::UNAUTHORIZED, "missing session_id");
    };

    let Some(sess) = (match state.store.get_session(&sid) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }) else {
        return json_err(StatusCode::UNAUTHORIZED, "unknown session");
    };

    let passive = extract_passive(&headers, &state, peer.map(|Extension(c)| c.0));
    let binding = verify_session_binding(&sess, Some(&device_id), &passive);
    if !binding.valid {
        if state.config.enforcement_mode == EnforcementMode::Enforce {
            let _ = state.store.revoke_session(&sess.session_id);
        }
        return json_err(StatusCode::FORBIDDEN, "session binding verification failed");
    }

    let now = now_secs();
    let ev = BehaviorEvent {
        account_id: sess.account_id.clone(),
        session_id: Some(sess.session_id.clone()),
        device_id: Some(device_id),
        route_group: req.route_group,
        sensitive: req.sensitive,
        ip: passive.ip,
        asn: passive.asn,
        micro_behavior: req.micro_behavior,
        timestamp: Some(now),
    };

    let res = match state.store.update_account_ml(
        &sess.account_id,
        state.config.policy.behavior_window_secs,
        state.config.policy.behavior_rolling_windows,
        now,
        |baseline, tracker| {
            tracker.ingest(
                &ev,
                baseline,
                &state.config.policy,
                state.config.enforcement_mode,
                now,
            )
        },
    ) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if res.decision != Decision::Allow {
        let _ = state.store.append_audit(&AuditEntry {
            id: format!("aud_{}", uuid::Uuid::new_v4().simple()),
            account_id: Some(sess.account_id.clone()),
            device_id: ev.device_id.clone(),
            event_type: "behavior_heartbeat".to_string(),
            decision: res.decision,
            effective_decision: res.effective_decision,
            risk_score: (res.anomaly_rate * 100.0).round() as u32,
            anomaly_rate: res.anomaly_rate,
            features: RiskFeatureVector {
                behavior_anomaly_rate: res.anomaly_rate,
                ..RiskFeatureVector::default()
            },
            reasons: res.reasons.clone(),
            created_at: now,
        });
        if res.effective_decision == Decision::Deny {
            let _ = state.store.revoke_all_account_sessions(&sess.account_id);
        }
        if let Some(wh) = &state.webhook {
            wh.emit_async("behavior_anomaly_alert", &res);
        }
    }

    no_store((StatusCode::OK, Json(res)).into_response())
}

/// Reverse-proxy ForwardAuth endpoint (Traefik / Caddy / Nginx `auth_request`).
///
/// Fail-closed: if `X-KF-Session-Id` is explicitly supplied but not found in store (when
/// `fail_closed_unknown_session` is enabled), returns `403 Forbidden`. Also enforces active
/// device authorization for the session's account and wall-clock rolling anomaly rate.
async fn forward_auth_check(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    let now = now_secs();
    let passive = extract_passive(&headers, &state, peer.map(|Extension(c)| c.0));
    let device_id = extract_cookie(&headers, DEVICE_COOKIE_NAME)
        .and_then(|tok| verify_device_token(&state.signing_secret, &tok).ok());

    let session_id = headers
        .get("x-kf-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut decision = Decision::Allow;
    let mut anomaly_rate = 0.0_f64;

    if let Some(sid) = session_id {
        match state.store.get_session(sid) {
            Ok(Some(sess)) => {
                let binding = verify_session_binding(&sess, device_id.as_deref(), &passive);
                if !binding.valid {
                    decision = Decision::Deny;
                }
                // Verify the session's bound device is still authorized (not revoked) for this account.
                if let Ok(bindings) = state.store.list_account_devices(&sess.account_id)
                    && bindings
                        .iter()
                        .any(|b| b.device_id == sess.device_id && b.revoked_at.is_some())
                {
                    decision = Decision::Deny;
                }
                if let Ok((_, tracker)) = state.store.load_account_ml(
                    &sess.account_id,
                    state.config.policy.behavior_window_secs,
                    state.config.policy.behavior_rolling_windows,
                ) {
                    anomaly_rate = tracker.anomaly_rate_at(now);
                    if anomaly_rate >= state.config.policy.behavior_anomaly_rate_deny
                        && tracker.consecutive_anomalous_windows_at(now)
                            >= state.config.policy.behavior_sustained_windows
                    {
                        decision = Decision::Deny;
                    }
                }
            }
            Ok(None) if state.config.fail_closed_unknown_session => {
                decision = Decision::Deny;
            }
            _ => {}
        }
    }

    // Check global device blocklist even before session exists.
    if let Some(did) = device_id.as_deref()
        && let Ok(Some(dev)) = state.store.get_device(did)
        && dev.blocked
    {
        decision = Decision::Deny;
    }

    let effective = match state.config.enforcement_mode {
        EnforcementMode::Shadow => Decision::Allow,
        EnforcementMode::Enforce => decision,
    };

    let status = if effective == Decision::Deny {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    };

    let mut resp = (
        status,
        Json(serde_json::json!({
            "decision": decision,
            "effective_decision": effective,
            "anomaly_rate": anomaly_rate,
            "device_id": device_id,
        })),
    )
        .into_response();

    let dec_str = match effective {
        Decision::Allow => "allow",
        Decision::StepUp => "step_up",
        Decision::Deny => "deny",
    };
    resp.headers_mut()
        .insert("x-kf-decision", HeaderValue::from_static(dec_str));
    if let Ok(hv) = HeaderValue::from_str(&format!("{anomaly_rate:.3}")) {
        resp.headers_mut().insert("x-kf-anomaly-rate", hv);
    }
    if let Some(did) = device_id
        && let Ok(hv) = HeaderValue::from_str(&did)
    {
        resp.headers_mut().insert("x-kf-device-id", hv);
    }
    no_store(resp)
}

async fn admin_list_account_devices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(account_id): Path<String>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.admin_key.as_deref(), &headers) {
        return resp;
    }
    match state.store.list_account_devices(&account_id) {
        Ok(devices) => (StatusCode::OK, Json(devices)).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn admin_revoke_account_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((account_id, device_id)): Path<(String, String)>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.admin_key.as_deref(), &headers) {
        return resp;
    }
    let now = now_secs();
    match state
        .store
        .revoke_account_device(&account_id, &device_id, now)
    {
        Ok(true) => (StatusCode::OK, Json(serde_json::json!({ "revoked": true }))).into_response(),
        Ok(false) => json_err(StatusCode::NOT_FOUND, "active device binding not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct BlockDeviceRequest {
    blocked: bool,
    #[serde(default)]
    reason: Option<String>,
}

async fn admin_block_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<BlockDeviceRequest>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.admin_key.as_deref(), &headers) {
        return resp;
    }
    match state
        .store
        .set_device_blocked(&device_id, req.blocked, req.reason.as_deref())
    {
        Ok(true) => (
            StatusCode::OK,
            Json(serde_json::json!({ "device_id": device_id, "blocked": req.blocked })),
        )
            .into_response(),
        Ok(false) => json_err(StatusCode::NOT_FOUND, "device not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn admin_account_anomaly(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(account_id): Path<String>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.admin_key.as_deref(), &headers) {
        return resp;
    }
    let (baseline, tracker) = match state.store.load_account_ml(
        &account_id,
        state.config.policy.behavior_window_secs,
        state.config.policy.behavior_rolling_windows,
    ) {
        Ok(ml) => ml,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let active_device_count = state
        .store
        .list_account_devices(&account_id)
        .map(|v| v.into_iter().filter(|d| d.revoked_at.is_none()).count())
        .unwrap_or(0);

    let mut known_asns: Vec<String> = baseline.asn_counts.keys().cloned().collect();
    known_asns.sort();

    let mut extra = BTreeMap::new();
    extra.insert(
        "total_behavior_events".to_string(),
        serde_json::json!(baseline.total_behavior_events),
    );
    extra.insert(
        "last_window_score".to_string(),
        serde_json::json!(tracker.last_window_score),
    );
    extra.insert(
        "adaptive_threshold".to_string(),
        serde_json::json!(tracker.adaptive_threshold),
    );
    extra.insert(
        "calibration_window_count".to_string(),
        serde_json::json!(tracker.window_score_history.len()),
    );

    let now = now_secs();
    let summary = AnomalySummary {
        account_id,
        baseline_events: baseline.total_logins,
        baseline_mature: baseline.total_logins >= state.config.policy.min_baseline_events,
        anomaly_rate: tracker.anomaly_rate_at(now),
        rolling_window_bits: tracker.rolling_bits_vec(),
        consecutive_anomalous_windows: tracker.consecutive_anomalous_windows_at(now),
        active_device_count,
        known_asns,
        extra,
    };
    (StatusCode::OK, Json(summary)).into_response()
}

#[derive(Deserialize)]
struct AuditQuery {
    account_id: Option<String>,
    limit: Option<usize>,
}

async fn admin_list_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.admin_key.as_deref(), &headers) {
        return resp;
    }
    match state
        .store
        .list_audit(q.account_id.as_deref(), q.limit.unwrap_or(50))
    {
        Ok(entries) => (StatusCode::OK, Json(entries)).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct FeedbackSubmitRequest {
    #[serde(default)]
    audit_id: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    features: Option<RiskFeatureVector>,
    label: FeedbackLabel,
    #[serde(default)]
    note: Option<String>,
}

async fn admin_submit_feedback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<FeedbackSubmitRequest>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.admin_key.as_deref(), &headers) {
        return resp;
    }

    let (features, account_id) = match (req.features, req.audit_id.as_deref()) {
        (Some(f), _) => (f, req.account_id),
        (None, Some(aid)) => match state.store.get_audit(aid) {
            Ok(Some(entry)) => (entry.features, req.account_id.or(entry.account_id)),
            Ok(None) => return json_err(StatusCode::NOT_FOUND, format!("audit entry '{aid}' not found")),
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        (None, None) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "either audit_id or features must be provided",
            );
        }
    };

    let now = now_secs();
    let sample = FeedbackSample {
        id: format!("fb_{}", uuid::Uuid::new_v4().simple()),
        audit_id: req.audit_id,
        account_id,
        label: req.label,
        features,
        note: req.note,
        created_at: now,
    };

    // Atomic deduplication + feedback persistence + FTRL calibrator update in one SQLite transaction.
    let updated_cal = match state.store.record_feedback_and_calibrate(&sample) {
        Ok(cal) => cal,
        Err(StoreError::DuplicateFeedback(aid)) => {
            return json_err(
                StatusCode::CONFLICT,
                format!("feedback already submitted for audit_id '{aid}'"),
            );
        }
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let weights = {
        let mut cal = state.calibrator.lock().expect("calibrator lock");
        *cal = updated_cal.clone();
        cal.named_weights()
    };

    no_store(
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "sample_id": sample.id,
                "label": sample.label,
                "labeled_samples": updated_cal.labeled_samples,
                "positive_samples": updated_cal.positive_samples,
                "negative_samples": updated_cal.negative_samples,
                "blend_weight": updated_cal.blend_weight(),
                "weights": weights,
            })),
        )
            .into_response(),
    )
}

#[derive(Deserialize)]
struct FeedbackListQuery {
    limit: Option<usize>,
}

async fn admin_list_feedback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<FeedbackListQuery>,
) -> Response {
    if let Err(resp) = check_bearer(state.config.admin_key.as_deref(), &headers) {
        return resp;
    }
    let samples = match state.store.list_feedback(q.limit.unwrap_or(200)) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let (labeled, pos, neg, weights) = {
        let cal = state.calibrator.lock().expect("calibrator lock");
        (
            cal.labeled_samples,
            cal.positive_samples,
            cal.negative_samples,
            cal.named_weights(),
        )
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "labeled_samples": labeled,
            "positive_samples": pos,
            "negative_samples": neg,
            "weights": weights,
            "samples": samples,
        })),
    )
        .into_response()
}

async fn pocket_id_audit_stream(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !state.config.pocket_id.enabled {
        return json_err(StatusCode::NOT_FOUND, "Pocket ID adapter disabled");
    }
    let auth_header_name = state
        .config
        .pocket_id
        .audit_stream_auth_header
        .to_ascii_lowercase();
    let provided = headers
        .get(auth_header_name.as_str())
        .and_then(|v| v.to_str().ok());
    if !state.config.pocket_id.verify_stream_auth(provided) {
        return json_err(StatusCode::UNAUTHORIZED, "invalid Pocket ID stream token");
    }

    let events = match parse_audit_stream(&body) {
        Ok(ev) => ev,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let now = now_secs();
    match process_audit_batch(
        state.store.as_ref(),
        state.pocket_id_client.as_ref(),
        &state.config.pocket_id,
        &state.config.policy,
        state.config.enforcement_mode,
        events,
        now,
    )
    .await
    {
        Ok(outcome) => {
            if let Some(wh) = &state.webhook {
                for item in &outcome.outcomes {
                    if item.decision != Decision::Allow {
                        wh.emit_async("pocket_id_audit_alert", item);
                    }
                }
            }
            no_store((StatusCode::OK, Json(outcome)).into_response())
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
