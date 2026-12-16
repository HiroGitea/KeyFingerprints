use kf_core::{
    AccountDevice, ActionKind, AssessRequest, AssessmentContext, AuditEntry, BehaviorEvent,
    Decision, EnforcementMode, PassiveSignals, PolicyConfig, SessionRecord, evaluate_assessment,
};
use kf_store::{Store, StoreError};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum PocketIdError {
    #[error("http error calling Pocket ID API: {0}")]
    Http(#[from] reqwest::Error),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("invalid audit payload: {0}")]
    InvalidPayload(String),
    #[error("Pocket ID API returned status {status}: {body}")]
    ApiStatus { status: u16, body: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PocketIdConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    /// Shared auth header value expected from Pocket ID `AUDIT_LOG_STREAM_KEY`.
    #[serde(default)]
    pub audit_stream_token: Option<String>,
    /// Header name configured in Pocket ID `AUDIT_LOG_STREAM_AUTH_HEADER` (default `authorization`).
    #[serde(default = "default_auth_header")]
    pub audit_stream_auth_header: String,
    #[serde(default = "default_true")]
    pub auto_revoke_on_deny: bool,
}

fn default_true() -> bool {
    true
}

fn default_auth_header() -> String {
    "authorization".to_string()
}

impl Default for PocketIdConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: None,
            api_key: None,
            audit_stream_token: None,
            audit_stream_auth_header: default_auth_header(),
            auto_revoke_on_deny: true,
        }
    }
}

impl PocketIdConfig {
    /// Constant-time check of the incoming audit stream authorization header.
    pub fn verify_stream_auth(&self, provided: Option<&str>) -> bool {
        let Some(expected) = self.audit_stream_token.as_deref() else {
            return false; // fail-closed
        };
        let Some(given) = provided else {
            return false;
        };
        expected.as_bytes().ct_eq(given.as_bytes()).into()
    }
}

/// REST API client for Pocket ID v3 administrative session revocation actions.
///
/// Matches Pocket ID v3.1.0 OpenAPI routes:
/// - `GET    /api/admin/users/{id}/sessions`
/// - `DELETE /api/admin/users/{id}/sessions`
/// - `DELETE /api/admin/users/{id}/sessions/{sessionId}`
#[derive(Clone)]
pub struct PocketIdClient {
    base_url: String,
    api_key: String,
    http: Client,
}

impl PocketIdClient {
    pub fn from_config(cfg: &PocketIdConfig) -> Option<Self> {
        let base_url = cfg.base_url.as_ref()?.trim_end_matches('/').to_string();
        let api_key = cfg.api_key.as_ref()?.clone();
        if base_url.is_empty() || api_key.is_empty() {
            return None;
        }
        Some(Self {
            base_url,
            api_key,
            http: Client::new(),
        })
    }

    /// Revoke all active sessions for a Pocket ID user ("Sign out everywhere").
    pub async fn sign_out_everywhere(&self, user_id: &str) -> Result<(), PocketIdError> {
        let url = format!("{}/api/admin/users/{user_id}/sessions", self.base_url);
        let resp = self
            .http
            .delete(&url)
            .header("X-API-KEY", &self.api_key)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(PocketIdError::ApiStatus { status, body });
        }
        Ok(())
    }

    /// Revoke a single Pocket ID session by ID.
    pub async fn revoke_session(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<(), PocketIdError> {
        let url = format!(
            "{}/api/admin/users/{user_id}/sessions/{session_id}",
            self.base_url
        );
        let resp = self
            .http
            .delete(&url)
            .header("X-API-KEY", &self.api_key)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(PocketIdError::ApiStatus { status, body });
        }
        Ok(())
    }

    /// List active sessions of a Pocket ID user.
    pub async fn list_user_sessions(
        &self,
        user_id: &str,
    ) -> Result<serde_json::Value, PocketIdError> {
        let url = format!("{}/api/admin/users/{user_id}/sessions", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header("X-API-KEY", &self.api_key)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(PocketIdError::ApiStatus { status, body });
        }
        Ok(resp.json().await?)
    }
}

/// Pocket ID v3 audit log entry pushed via `AUDIT_LOG_STREAM_URL` (supports flexible field aliases).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PocketIdAuditEvent {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(alias = "type", alias = "eventType", default)]
    pub event: String,
    #[serde(alias = "userId", alias = "user_id", default)]
    pub user_id: Option<String>,
    #[serde(alias = "username", default)]
    pub username: Option<String>,
    #[serde(alias = "ipAddress", alias = "ip_address", default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(alias = "userAgent", alias = "user_agent", default)]
    pub user_agent: Option<String>,
    #[serde(alias = "sessionId", alias = "session_id", default)]
    pub session_id: Option<String>,
    #[serde(alias = "createdAt", alias = "created_at", default)]
    pub created_at: Option<serde_json::Value>,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl PocketIdAuditEvent {
    /// Extract Unix timestamp in seconds from `created_at` (numeric or RFC-3339-like string),
    /// falling back to `fallback_now`.
    pub fn event_timestamp(&self, fallback_now: u64) -> u64 {
        let Some(val) = &self.created_at else {
            return fallback_now;
        };
        if let Some(n) = val.as_u64() {
            // Convert milliseconds to seconds if > year 2286 in seconds
            return if n > 10_000_000_000 { n / 1000 } else { n };
        }
        if let Some(s) = val.as_str()
            && let Some(ts) = parse_rfc3339_utc_secs(s)
        {
            return ts;
        }
        fallback_now
    }
}

/// Minimal zero-dependency parser for UTC ISO-8601 / RFC-3339 timestamps (`YYYY-MM-DDTHH:MM:SS...Z`).
fn parse_rfc3339_utc_secs(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.len() < 19 || !s.ends_with('Z') {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u64 = s.get(11..13)?.parse().ok()?;
    let min: u64 = s.get(14..16)?.parse().ok()?;
    let sec: u64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    // Howard Hinnant civil-from-days inverse algorithm (days since 1970-01-01).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

#[derive(Debug, Deserialize)]
struct AuditEnvelope {
    events: Vec<PocketIdAuditEvent>,
}

/// Parse Pocket ID audit log stream payload in either `json` (`{"events":[...]}` / `[...]`) or `ndjson` format.
pub fn parse_audit_stream(body: &str) -> Result<Vec<PocketIdAuditEvent>, PocketIdError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('[') {
        return serde_json::from_str::<Vec<PocketIdAuditEvent>>(trimmed)
            .map_err(|e| PocketIdError::InvalidPayload(e.to_string()));
    }
    if trimmed.starts_with('{') && !trimmed.contains('\n') {
        if let Ok(env) = serde_json::from_str::<AuditEnvelope>(trimmed) {
            return Ok(env.events);
        }
        let single = serde_json::from_str::<PocketIdAuditEvent>(trimmed)
            .map_err(|e| PocketIdError::InvalidPayload(e.to_string()))?;
        return Ok(vec![single]);
    }
    if let Ok(env) = serde_json::from_str::<AuditEnvelope>(trimmed) {
        return Ok(env.events);
    }

    let mut events = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let ev = serde_json::from_str::<PocketIdAuditEvent>(l)
            .map_err(|e| PocketIdError::InvalidPayload(format!("line {}: {e}", idx + 1)))?;
        events.push(ev);
    }
    Ok(events)
}

#[derive(Debug, Clone, Serialize)]
pub struct PocketIdEventOutcome {
    pub event_id: Option<String>,
    pub account_id: String,
    pub event_type: String,
    pub decision: Decision,
    pub effective_decision: Decision,
    pub risk_score: u32,
    pub anomaly_rate: f64,
    pub revoked_in_pocket_id: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditBatchOutcome {
    pub received: usize,
    pub processed: usize,
    pub deduplicated: usize,
    pub outcomes: Vec<PocketIdEventOutcome>,
}

/// Process a batch of Pocket ID audit log events through KeyFingerprints' post-login monitoring engine.
///
/// Note: Pocket ID streams audit logs asynchronously (seconds after login), so this adapter
/// provides continuous post-login monitoring and automatic session revocation rather than
/// pre-login blocking (use `kf-oidc-broker` or `kf-proxy` for pre-login interception).
pub async fn process_audit_batch(
    store: &dyn Store,
    client: Option<&PocketIdClient>,
    cfg: &PocketIdConfig,
    policy: &PolicyConfig,
    mode: EnforcementMode,
    events: Vec<PocketIdAuditEvent>,
    now: u64,
) -> Result<AuditBatchOutcome, PocketIdError> {
    let received = events.len();
    let mut processed = 0usize;
    let mut deduplicated = 0usize;
    let mut outcomes = Vec::new();

    for ev in events {
        let ev_ts = ev.event_timestamp(now);
        if let Some(ext_id) = ev.id.as_deref()
            && !store.mark_external_event_seen("pocket_id", ext_id, now)?
        {
            deduplicated += 1;
            continue;
        }

        let Some(account_id) = ev.user_id.clone().or_else(|| ev.username.clone()) else {
            continue;
        };

        let event_upper = ev.event.to_ascii_uppercase();
        let action = if event_upper.contains("PASSKEY") {
            ActionKind::AddPasskey
        } else if event_upper.contains("SIGN_IN") || event_upper.contains("LOGIN") {
            ActionKind::Login
        } else if event_upper.contains("API_KEY") || event_upper.contains("EMAIL") {
            ActionKind::SensitiveAction
        } else {
            ActionKind::TokenRefresh
        };

        let device_label = ev
            .device
            .clone()
            .or_else(|| ev.user_agent.clone())
            .unwrap_or_else(|| "unknown-browser".to_string());
        let pseudo_device_id = format!(
            "pid_{}",
            simple_stable_hash(&format!("{device_label}|{}", ev.country.as_deref().unwrap_or("")))
        );

        let passive = PassiveSignals {
            ip: ev.ip_address.clone(),
            country: ev.country.clone(),
            city: ev.city.clone(),
            http_user_agent: ev.user_agent.clone(),
            ..PassiveSignals::default()
        };

        let account_devices = store.list_account_devices(&account_id)?;
        let recent_sessions = store.list_account_sessions(&account_id)?;
        let recent_revocations = store.count_recent_device_revocations(
            &account_id,
            ev_ts.saturating_sub(policy.device_replace_window_secs),
        )?;
        let calibrator = store.load_risk_calibrator().ok();

        let assess_req = AssessRequest {
            account_id: account_id.clone(),
            action,
            request_id: None,
            device_id: Some(pseudo_device_id.clone()),
            session_id: ev.session_id.clone(),
            passive: Some(passive.clone()),
            auto_bind_device: true,
            timestamp: Some(ev_ts),
        };

        let (assess, behavior_res) = store.update_account_ml(
            &account_id,
            policy.behavior_window_secs,
            policy.behavior_rolling_windows,
            ev_ts,
            |baseline, tracker| {
                let assess = evaluate_assessment(&AssessmentContext {
                    request: &assess_req,
                    identify_event: None,
                    device_record: None,
                    account_devices: &account_devices,
                    recent_revocation_count: Some(recent_revocations),
                    recent_sessions: &recent_sessions,
                    baseline,
                    behavior_tracker: Some(tracker),
                    calibrator: calibrator.as_ref(),
                    policy,
                    mode,
                    now: ev_ts,
                });

                let behavior_res = tracker.ingest(
                    &BehaviorEvent {
                        account_id: account_id.clone(),
                        session_id: ev.session_id.clone(),
                        device_id: Some(pseudo_device_id.clone()),
                        route_group: format!("pocket_id.{}", ev.event.to_ascii_lowercase()),
                        sensitive: action.is_sensitive(),
                        ip: ev.ip_address.clone(),
                        asn: None,
                        micro_behavior: None,
                        timestamp: Some(ev_ts),
                    },
                    baseline,
                    policy,
                    mode,
                    ev_ts,
                );

                let final_eff = assess.effective_decision.max(behavior_res.effective_decision);
                if final_eff != Decision::Deny {
                    baseline.record_login(Some(&pseudo_device_id), &passive, ev_ts);
                }
                (assess, behavior_res)
            },
        )?;

        let final_decision = assess.decision.max(behavior_res.decision);
        let final_effective = assess.effective_decision.max(behavior_res.effective_decision);

        if final_effective != Decision::Deny {
            if assess.is_new_device_for_account {
                store.upsert_account_device(&AccountDevice {
                    account_id: account_id.clone(),
                    device_id: pseudo_device_id.clone(),
                    label: Some(device_label),
                    bound_at: ev_ts,
                    last_seen_at: ev_ts,
                    revoked_at: None,
                })?;
            }
            if let Some(sid) = &ev.session_id {
                store.upsert_session(&SessionRecord {
                    session_id: sid.clone(),
                    account_id: account_id.clone(),
                    device_id: pseudo_device_id.clone(),
                    ja4: None,
                    ip: ev.ip_address.clone(),
                    asn: None,
                    country: ev.country.clone(),
                    lat: None,
                    lon: None,
                    created_at: ev_ts,
                    last_seen_at: ev_ts,
                    revoked: false,
                })?;
            }
        }

        let mut all_reasons = assess.reasons;
        all_reasons.extend(behavior_res.reasons);

        store.append_audit(&AuditEntry {
            id: format!(
                "aud_{}",
                ev.id.clone().unwrap_or_else(|| format!("{ev_ts}_{processed}"))
            ),
            account_id: Some(account_id.clone()),
            device_id: Some(pseudo_device_id),
            event_type: format!("pocket_id:{}", ev.event),
            decision: final_decision,
            effective_decision: final_effective,
            risk_score: assess.risk_score,
            anomaly_rate: behavior_res.anomaly_rate,
            features: assess.features,
            reasons: all_reasons,
            created_at: ev_ts,
        })?;

        let mut revoked_in_pocket_id = false;
        if (assess.should_revoke_sessions || final_effective == Decision::Deny)
            && mode == EnforcementMode::Enforce
            && cfg.auto_revoke_on_deny
        {
            let _ = store.revoke_all_account_sessions(&account_id);
            if let Some(pid_client) = client {
                match pid_client.sign_out_everywhere(&account_id).await {
                    Ok(()) => {
                        revoked_in_pocket_id = true;
                        info!(account_id = %account_id, "revoked Pocket ID sessions via /api/admin/users/{{id}}/sessions");
                    }
                    Err(err) => {
                        warn!(account_id = %account_id, error = %err, "failed to revoke Pocket ID sessions");
                    }
                }
            }
        }

        processed += 1;
        outcomes.push(PocketIdEventOutcome {
            event_id: ev.id,
            account_id,
            event_type: ev.event,
            decision: final_decision,
            effective_decision: final_effective,
            risk_score: assess.risk_score,
            anomaly_rate: behavior_res.anomaly_rate,
            revoked_in_pocket_id,
        });
    }

    Ok(AuditBatchOutcome {
        received,
        processed,
        deduplicated,
        outcomes,
    })
}

fn simple_stable_hash(input: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}
