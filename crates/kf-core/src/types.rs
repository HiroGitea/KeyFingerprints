use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Closed-schema browser/device components collected on the client.
/// Server computes identity from these raw hashed/normalized traits, never trusting client IDs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FingerprintComponents {
    #[serde(default)]
    pub canvas: Option<String>,
    #[serde(default)]
    pub webgl: Option<String>,
    #[serde(default)]
    pub webgl_vendor: Option<String>,
    #[serde(default)]
    pub audio: Option<String>,
    #[serde(default)]
    pub fonts_hash: Option<String>,
    #[serde(default)]
    pub screen: Option<String>,
    #[serde(default)]
    pub color_depth: Option<u16>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub hardware_concurrency: Option<u16>,
    #[serde(default)]
    pub device_memory: Option<u16>,
    #[serde(default)]
    pub languages: Option<String>,
    #[serde(default)]
    pub touch_points: Option<u8>,
}

impl FingerprintComponents {
    /// Extract canonical `(component_name, value)` pairs present in this payload.
    pub fn entries(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::with_capacity(13);
        if let Some(v) = &self.canvas {
            out.push(("canvas", v.clone()));
        }
        if let Some(v) = &self.webgl {
            out.push(("webgl", v.clone()));
        }
        if let Some(v) = &self.webgl_vendor {
            out.push(("webgl_vendor", v.clone()));
        }
        if let Some(v) = &self.audio {
            out.push(("audio", v.clone()));
        }
        if let Some(v) = &self.fonts_hash {
            out.push(("fonts_hash", v.clone()));
        }
        if let Some(v) = &self.screen {
            out.push(("screen", v.clone()));
        }
        if let Some(v) = self.color_depth {
            out.push(("color_depth", v.to_string()));
        }
        if let Some(v) = &self.timezone {
            out.push(("timezone", v.clone()));
        }
        if let Some(v) = &self.platform {
            out.push(("platform", v.clone()));
        }
        if let Some(v) = self.hardware_concurrency {
            out.push(("hardware_concurrency", v.to_string()));
        }
        if let Some(v) = self.device_memory {
            out.push(("device_memory", v.to_string()));
        }
        if let Some(v) = &self.languages {
            out.push(("languages", v.clone()));
        }
        if let Some(v) = self.touch_points {
            out.push(("touch_points", v.to_string()));
        }
        out
    }

    /// Coarse blocking keys used to narrow candidate devices before Fellegi-Sunter scoring.
    pub fn blocking_keys(&self) -> Vec<String> {
        let mut keys = Vec::with_capacity(5);
        if let Some(v) = &self.canvas {
            keys.push(format!("canvas:{v}"));
        }
        if let Some(v) = &self.webgl {
            keys.push(format!("webgl:{v}"));
        }
        if let Some(v) = &self.fonts_hash {
            keys.push(format!("fonts:{v}"));
        }
        if let Some(v) = &self.audio {
            keys.push(format!("audio:{v}"));
        }
        if let (Some(p), Some(s)) = (&self.platform, &self.screen) {
            keys.push(format!("ps:{p}:{s}"));
        }
        keys
    }

    /// Merge non-empty incoming traits into an existing device record to absorb benign browser drift.
    pub fn merge_from(&mut self, incoming: &Self) {
        if incoming.canvas.is_some() {
            self.canvas = incoming.canvas.clone();
        }
        if incoming.webgl.is_some() {
            self.webgl = incoming.webgl.clone();
        }
        if incoming.webgl_vendor.is_some() {
            self.webgl_vendor = incoming.webgl_vendor.clone();
        }
        if incoming.audio.is_some() {
            self.audio = incoming.audio.clone();
        }
        if incoming.fonts_hash.is_some() {
            self.fonts_hash = incoming.fonts_hash.clone();
        }
        if incoming.screen.is_some() {
            self.screen = incoming.screen.clone();
        }
        if incoming.color_depth.is_some() {
            self.color_depth = incoming.color_depth;
        }
        if incoming.timezone.is_some() {
            self.timezone = incoming.timezone.clone();
        }
        if incoming.platform.is_some() {
            self.platform = incoming.platform.clone();
        }
        if incoming.hardware_concurrency.is_some() {
            self.hardware_concurrency = incoming.hardware_concurrency;
        }
        if incoming.device_memory.is_some() {
            self.device_memory = incoming.device_memory;
        }
        if incoming.languages.is_some() {
            self.languages = incoming.languages.clone();
        }
        if incoming.touch_points.is_some() {
            self.touch_points = incoming.touch_points;
        }
    }
}

/// Risk-only signals reported by the client (never used as identity anchor).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSignals {
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub webdriver: bool,
    #[serde(default)]
    pub integrity_noise: bool,
    #[serde(default)]
    pub headless_hint: bool,
}

/// Server-observed passive network/TLS signals (never accepted from untrusted client body).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PassiveSignals {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    #[serde(default)]
    pub ja4: Option<String>,
    #[serde(default)]
    pub http_user_agent: Option<String>,
}

/// Persisted device fingerprint profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub components: FingerprintComponents,
    pub first_seen_at: u64,
    pub last_seen_at: u64,
    pub seen_count: u64,
    pub blocked: bool,
    pub block_reason: Option<String>,
}

/// Authoritative server-side identify event stored under `request_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentifyEvent {
    pub request_id: String,
    pub device_id: String,
    pub match_decision: String,
    pub confidence: f64,
    pub is_new_device: bool,
    pub token_matched_device: Option<String>,
    pub signal_flags: Vec<String>,
    pub signal_risk_points: u32,
    pub passive: PassiveSignals,
    pub created_at: u64,
}

/// Binding between an account and a trusted/revoked device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDevice {
    pub account_id: String,
    pub device_id: String,
    pub label: Option<String>,
    pub bound_at: u64,
    pub last_seen_at: u64,
    pub revoked_at: Option<u64>,
}

/// Active session bound to a device and network context (defeats cookie export/replay).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub account_id: String,
    pub device_id: String,
    pub ja4: Option<String>,
    pub ip: Option<String>,
    pub asn: Option<String>,
    pub country: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub created_at: u64,
    pub last_seen_at: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    Shadow,
    #[default]
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    StepUp,
    Deny,
}

impl Decision {
    pub fn severity(self) -> u8 {
        match self {
            Decision::Allow => 0,
            Decision::StepUp => 1,
            Decision::Deny => 2,
        }
    }

    pub fn max(self, other: Self) -> Self {
        if self.severity() >= other.severity() {
            self
        } else {
            other
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    #[default]
    Login,
    TokenRefresh,
    AddPasskey,
    SensitiveAction,
    SessionVerify,
}

impl ActionKind {
    pub fn is_sensitive(self) -> bool {
        matches!(self, ActionKind::AddPasskey | ActionKind::SensitiveAction)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskReason {
    pub signal: String,
    pub contribution: u32,
    pub hard_rule: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub nonce_ttl_secs: u64,
    pub ts_skew_secs: u64,
    pub event_ttl_secs: u64,
    pub max_devices_per_account: usize,
    pub device_replace_window_secs: u64,
    pub max_device_replaces_per_window: usize,
    pub concurrency_window_secs: u64,
    pub max_concurrent_distinct_devices: usize,
    pub max_travel_speed_kmh: f64,
    pub min_baseline_events: u64,
    pub step_up_risk_threshold: u32,
    pub deny_risk_threshold: u32,
    pub behavior_window_secs: u64,
    pub behavior_rolling_windows: usize,
    pub behavior_anomaly_rate_warn: f64,
    pub behavior_anomaly_rate_deny: f64,
    pub behavior_sustained_windows: usize,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            nonce_ttl_secs: 60,
            ts_skew_secs: 30,
            event_ttl_secs: 3600,
            max_devices_per_account: 3,
            device_replace_window_secs: 30 * 86_400,
            max_device_replaces_per_window: 2,
            concurrency_window_secs: 600,
            max_concurrent_distinct_devices: 1,
            max_travel_speed_kmh: 900.0,
            min_baseline_events: 5,
            step_up_risk_threshold: 55,
            deny_risk_threshold: 80,
            behavior_window_secs: 60,
            behavior_rolling_windows: 15,
            behavior_anomaly_rate_warn: 0.45,
            behavior_anomaly_rate_deny: 0.70,
            behavior_sustained_windows: 3,
        }
    }
}

/// Request payload for synchronous `POST /v1/assess`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessRequest {
    pub account_id: String,
    #[serde(default)]
    pub action: ActionKind,
    /// Optional server-side identify `request_id` obtained from `/v1/identify`.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Optional explicit device_id when integrating from audit logs or trusted server flows.
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional explicit passive signals override (e.g., passed from backend/OIDC broker).
    #[serde(default)]
    pub passive: Option<PassiveSignals>,
    /// Whether an allowed new device within quota should automatically bind to the account.
    #[serde(default = "default_true")]
    pub auto_bind_device: bool,
    /// Optional timestamp override (defaults to server UTC now).
    #[serde(default)]
    pub timestamp: Option<u64>,
}

fn default_true() -> bool {
    true
}

/// Normalized `[0.0, 1.0]` interpretable risk feature vector persisted on audit entries
/// for online FTRL calibration and future offline GBDT/ONNX training export.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct RiskFeatureVector {
    /// Client/passive signal cross-check risk (JA4 mismatch, webdriver, UA spoofing, cookie mismatch).
    #[serde(default)]
    pub signal_risk: f64,
    /// Personal Empirical-Bayes login baseline surprisal (decayed device/ASN/country/JA4/circadian).
    #[serde(default)]
    pub login_baseline: f64,
    /// Netdata-style rolling behavior anomaly rate in `[0.0, 1.0]`.
    #[serde(default)]
    pub behavior_anomaly_rate: f64,
    /// 1.0 if device is new/unbound for the account, 0.0 if already trusted.
    #[serde(default)]
    pub device_novelty: f64,
    /// Concurrency / impossible travel / session binding pressure in `[0.0, 1.0]`.
    #[serde(default)]
    pub concurrency_travel: f64,
    /// 1.0 if sensitive action (e.g. add_passkey / export) on an untrusted device, else 0.0.
    #[serde(default)]
    pub sensitive_context: f64,
}

impl RiskFeatureVector {
    pub const DIM: usize = 6;
    pub const NAMES: [&'static str; Self::DIM] = [
        "signal_risk",
        "login_baseline",
        "behavior_anomaly_rate",
        "device_novelty",
        "concurrency_travel",
        "sensitive_context",
    ];

    pub fn as_array(&self) -> [f64; Self::DIM] {
        [
            self.signal_risk.clamp(0.0, 1.0),
            self.login_baseline.clamp(0.0, 1.0),
            self.behavior_anomaly_rate.clamp(0.0, 1.0),
            self.device_novelty.clamp(0.0, 1.0),
            self.concurrency_travel.clamp(0.0, 1.0),
            self.sensitive_context.clamp(0.0, 1.0),
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackLabel {
    FalsePositive,
    ConfirmedSharing,
    ConfirmedTakeover,
    ConfirmedBot,
}

impl FeedbackLabel {
    /// Binary target for online logistic calibration: `0.0` = benign/false positive, `1.0` = true risk.
    pub fn target(self) -> f64 {
        match self {
            FeedbackLabel::FalsePositive => 0.0,
            FeedbackLabel::ConfirmedSharing
            | FeedbackLabel::ConfirmedTakeover
            | FeedbackLabel::ConfirmedBot => 1.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackSample {
    pub id: String,
    pub audit_id: Option<String>,
    pub account_id: Option<String>,
    pub label: FeedbackLabel,
    pub features: RiskFeatureVector,
    pub note: Option<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessResult {
    /// Policy-computed decision before Shadow Mode masking.
    pub decision: Decision,
    /// Effective decision returned to caller (`Allow` in Shadow Mode).
    pub effective_decision: Decision,
    pub mode: EnforcementMode,
    pub risk_score: u32,
    pub login_anomaly_score: u32,
    pub behavior_anomaly_rate: f64,
    #[serde(default)]
    pub calibrated_probability: Option<f64>,
    #[serde(default)]
    pub features: RiskFeatureVector,
    pub device_id: Option<String>,
    pub is_new_device_for_account: bool,
    pub trusted_device_count: usize,
    pub should_revoke_sessions: bool,
    pub reasons: Vec<RiskReason>,
}

/// Privacy-safe micro-behavior summary computed on the client.
/// NEVER contains raw key codes, typed text, or exact DOM coordinates.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientMicroBehavior {
    /// Coefficient of variation of key dwell times (low -> robotic).
    #[serde(default)]
    pub key_dwell_cv: Option<f64>,
    /// Coefficient of variation of key flight times.
    #[serde(default)]
    pub key_flight_cv: Option<f64>,
    /// Pointer path straightness / curvature entropy (0 = perfectly linear robot, higher = organic).
    #[serde(default)]
    pub pointer_curvature_entropy: Option<f64>,
    /// Fraction of pointer moves with non-zero micro-acceleration jitter.
    #[serde(default)]
    pub pointer_jitter_ratio: Option<f64>,
    /// Sample counts so low-sample windows aren't over-weighted.
    #[serde(default)]
    pub sample_count: u32,
}

impl ClientMicroBehavior {
    /// Returns a normalized `[0.0, 1.0]` automation/bot suspicion score from privacy-safe stats.
    pub fn bot_suspicion_score(&self) -> f64 {
        if self.sample_count < 8 {
            return 0.0;
        }
        let mut score: f64 = 0.0;
        let mut signals: f64 = 0.0;

        if let Some(cv) = self.key_dwell_cv {
            signals += 1.0;
            if cv < 0.04 {
                score += 1.0;
            } else if cv < 0.08 {
                score += 0.5;
            }
        }
        if let Some(cv) = self.key_flight_cv {
            signals += 1.0;
            if cv < 0.05 {
                score += 1.0;
            } else if cv < 0.10 {
                score += 0.4;
            }
        }
        if let Some(ent) = self.pointer_curvature_entropy {
            signals += 1.0;
            if ent < 0.08 {
                score += 1.0;
            } else if ent < 0.20 {
                score += 0.4;
            }
        }
        if let Some(jitter) = self.pointer_jitter_ratio {
            signals += 1.0;
            if jitter < 0.05 {
                score += 1.0;
            } else if jitter < 0.15 {
                score += 0.4;
            }
        }

        if signals == 0.0 {
            0.0
        } else {
            (score / signals).clamp(0.0, 1.0)
        }
    }
}

/// Macro + optional micro behavior event sent asynchronously via `POST /v1/behavior/ingest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorEvent {
    pub account_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    /// Logical route group (e.g. "feed", "settings.passkeys", "api.export", "oidc.authorize").
    pub route_group: String,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default)]
    pub micro_behavior: Option<ClientMicroBehavior>,
    #[serde(default)]
    pub timestamp: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorIngestResult {
    pub account_id: String,
    pub anomaly_rate: f64,
    pub latest_window_anomalous: bool,
    pub consecutive_anomalous_windows: usize,
    pub markov_surprisal: f64,
    pub schedule_deviation: f64,
    pub decision: Decision,
    pub effective_decision: Decision,
    pub reasons: Vec<RiskReason>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalySummary {
    pub account_id: String,
    pub baseline_events: u64,
    pub baseline_mature: bool,
    pub anomaly_rate: f64,
    pub rolling_window_bits: Vec<u8>,
    pub consecutive_anomalous_windows: usize,
    pub active_device_count: usize,
    pub known_asns: Vec<String>,
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub account_id: Option<String>,
    pub device_id: Option<String>,
    pub event_type: String,
    pub decision: Decision,
    pub effective_decision: Decision,
    pub risk_score: u32,
    pub anomaly_rate: f64,
    #[serde(default)]
    pub features: RiskFeatureVector,
    pub reasons: Vec<RiskReason>,
    pub created_at: u64,
}
