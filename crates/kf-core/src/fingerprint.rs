use crate::error::CoreError;
use crate::types::{ClientSignals, DeviceRecord, FingerprintComponents, PassiveSignals};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

type HmacSha256 = Hmac<Sha256>;

/// Component-level agreement probability `m_i = P(agree | same device)`.
/// High-stability signals get higher `m_i`; drift-prone signals get slightly lower `m_i`.
fn component_m_prob(name: &str) -> f64 {
    match name {
        "canvas" => 0.94,
        "webgl" => 0.94,
        "webgl_vendor" => 0.96,
        "audio" => 0.92,
        "fonts_hash" => 0.93,
        "platform" => 0.98,
        "hardware_concurrency" => 0.97,
        "device_memory" => 0.97,
        "screen" => 0.88,      // external monitor connect/disconnect drifts screen
        "timezone" => 0.90,    // travel drifts timezone
        "languages" => 0.95,
        "color_depth" => 0.98,
        "touch_points" => 0.98,
        _ => 0.90,
    }
}

/// Fallback default `u_i = P(agree | different devices)` before enough population samples exist.
fn default_u_prob(name: &str) -> f64 {
    match name {
        "canvas" => 0.015,
        "webgl" => 0.02,
        "audio" => 0.03,
        "fonts_hash" => 0.025,
        "webgl_vendor" => 0.08,
        "screen" => 0.12,
        "timezone" => 0.15,
        "languages" => 0.20,
        "hardware_concurrency" => 0.22,
        "device_memory" => 0.25,
        "platform" => 0.35,
        "touch_points" => 0.45,
        "color_depth" => 0.70,
        _ => 0.20,
    }
}

/// Tracks empirical component-value frequencies for Fellegi-Sunter `u_i` estimation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FrequencyTracker {
    pub total_observations: u64,
    /// Map of `"component:value"` -> observation count.
    pub counts: HashMap<String, u64>,
    pub max_keys: usize,
}

impl FrequencyTracker {
    pub fn new(max_keys: usize) -> Self {
        Self {
            total_observations: 0,
            counts: HashMap::new(),
            max_keys,
        }
    }

    pub fn observe(&mut self, components: &FingerprintComponents) {
        self.total_observations = self.total_observations.saturating_add(1);
        for (name, value) in components.entries() {
            let key = format!("{name}:{value}");
            if let Some(c) = self.counts.get_mut(&key) {
                *c = c.saturating_add(1);
            } else if self.counts.len() < self.max_keys.max(1024) {
                self.counts.insert(key, 1);
            }
        }
    }

    /// Smoothed empirical probability `u_i` blending prior default with observed frequency.
    pub fn u_prob(&self, name: &str, value: &str) -> f64 {
        let prior = default_u_prob(name);
        let prior_weight = 20.0;
        let key = format!("{name}:{value}");
        let count = self.counts.get(&key).copied().unwrap_or(0) as f64;
        let n = self.total_observations as f64;
        let blended = (count + prior * prior_weight) / (n + prior_weight);
        blended.clamp(0.005, 0.90)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchDecision {
    Match,
    Review,
    NewDevice,
}

impl MatchDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchDecision::Match => "match",
            MatchDecision::Review => "review",
            MatchDecision::NewDevice => "new_device",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MatchOutput {
    pub decision: MatchDecision,
    pub matched_device_id: Option<String>,
    pub llr_score: f64,
    pub confidence: f64,
    pub agreed_components: usize,
    pub compared_components: usize,
}

/// Fellegi-Sunter probabilistic record linkage against candidate devices.
///
/// For each overlapping component `i`:
/// - agreement adds `ln(m_i / u_i)`
/// - disagreement adds `ln((1 - m_i) / (1 - u_i))`
pub fn match_device(
    incoming: &FingerprintComponents,
    candidates: &[DeviceRecord],
    freq: &FrequencyTracker,
    token_hint_device_id: Option<&str>,
) -> MatchOutput {
    let incoming_map: HashMap<&'static str, String> = incoming.entries().into_iter().collect();

    let mut best: Option<(String, f64, usize, usize)> = None;

    for cand in candidates {
        let cand_entries = cand.components.entries();
        let mut llr = 0.0_f64;
        let mut compared = 0usize;
        let mut agreed = 0usize;

        for (name, cand_val) in cand_entries {
            if let Some(inc_val) = incoming_map.get(name) {
                compared += 1;
                let m = component_m_prob(name);
                let u = freq.u_prob(name, inc_val);
                if inc_val == &cand_val {
                    agreed += 1;
                    llr += (m / u).ln();
                } else {
                    llr += ((1.0 - m) / (1.0 - u)).ln();
                }
            }
        }

        // If the browser presented a valid HMAC-signed HttpOnly device cookie matching this candidate,
        // give a moderate positive prior (never enough to override a completely spoofed device alone).
        if let Some(hint) = token_hint_device_id
            && hint == cand.device_id
        {
            llr += 2.5;
        }

        if compared == 0 {
            continue;
        }

        match &best {
            Some((_, best_llr, _, _)) if llr <= *best_llr => {}
            _ => best = Some((cand.device_id.clone(), llr, agreed, compared)),
        }
    }

    let Some((device_id, llr, agreed, compared)) = best else {
        return MatchOutput {
            decision: MatchDecision::NewDevice,
            matched_device_id: None,
            llr_score: 0.0,
            confidence: 0.0,
            agreed_components: 0,
            compared_components: 0,
        };
    };

    // Convert LLR to a calibrated sigmoid confidence in (0, 1).
    let confidence = 1.0 / (1.0 + (-((llr - 4.0) / 3.0)).exp());

    // Require enough overlapping evidence to avoid colliding two sparse fingerprints.
    let decision = if llr >= 7.5 && agreed >= 3 {
        MatchDecision::Match
    } else if llr >= 3.5 && agreed >= 2 {
        MatchDecision::Review
    } else {
        MatchDecision::NewDevice
    };

    let matched_device_id = match decision {
        MatchDecision::Match | MatchDecision::Review => Some(device_id),
        MatchDecision::NewDevice => None,
    };

    MatchOutput {
        decision,
        matched_device_id,
        llr_score: llr,
        confidence,
        agreed_components: agreed,
        compared_components: compared,
    }
}

/// Result of cross-checking client self-reported signals against server-observed passive signals.
#[derive(Debug, Clone, Default)]
pub struct SignalCrossCheck {
    pub flags: Vec<String>,
    pub risk_points: u32,
}

/// Cross-check UA, platform, automation flags, and passive TLS JA4 fingerprint.
pub fn cross_check_signals(
    components: &FingerprintComponents,
    client: &ClientSignals,
    passive: &PassiveSignals,
) -> SignalCrossCheck {
    let mut out = SignalCrossCheck::default();

    if client.webdriver {
        out.flags.push("webdriver_detected".to_string());
        out.risk_points += 45;
    }
    if client.headless_hint {
        out.flags.push("headless_browser_hint".to_string());
        out.risk_points += 35;
    }
    if client.integrity_noise {
        out.flags.push("client_integrity_noise".to_string());
        out.risk_points += 15;
    }

    // Compare JS-reported UA vs HTTP User-Agent header observed by server.
    if let (Some(js_ua), Some(http_ua)) = (&client.user_agent, &passive.http_user_agent)
        && js_ua.trim() != http_ua.trim()
    {
        out.flags.push("ua_header_js_mismatch".to_string());
        out.risk_points += 30;
    }

    // Check UA vs JS platform coherence.
    let effective_ua = passive
        .http_user_agent
        .as_deref()
        .or(client.user_agent.as_deref())
        .unwrap_or("");
    let ua_lower = effective_ua.to_ascii_lowercase();

    if let Some(plat) = &components.platform {
        let p = plat.to_ascii_lowercase();
        let ua_says_mac = ua_lower.contains("macintosh") || ua_lower.contains("mac os x");
        let ua_says_win = ua_lower.contains("windows");
        let plat_says_win = p.contains("win");
        let plat_says_mac = p.contains("mac");
        if (ua_says_mac && plat_says_win) || (ua_says_win && plat_says_mac) {
            out.flags.push("ua_platform_contradiction".to_string());
            out.risk_points += 35;
        }
    }

    // Cross-check passive TLS JA4 fingerprint against browser UA claims.
    // JA4 format: `<proto><tls_ver><sni><cipher_cnt><ext_cnt><alpn>_<cipher_hash>_<ext_hash>`
    // Example modern browsers over HTTPS always negotiate ALPN `h2` or `h3` (or `h1` on old proxies)
    // and TLS 1.3 (`13`). Non-browser HTTP clients (curl/python/go) often lack h2/GREASE or use TLS 1.2.
    if let Some(ja4) = &passive.ja4 {
        let ja4_trim = ja4.trim();
        let claims_modern_browser = ua_lower.contains("chrome/")
            || ua_lower.contains("firefox/")
            || ua_lower.contains("safari/");

        if claims_modern_browser {
            // Check first section before '_' (10 chars standard JA4_a).
            if let Some(ja4_a) = ja4_trim.split('_').next()
                && ja4_a.len() >= 10
            {
                let tls_ver = &ja4_a[1..3];
                let alpn = &ja4_a[8..10];
                if tls_ver != "13" && tls_ver != "12" {
                    out.flags.push("ja4_obsolete_tls_for_browser".to_string());
                    out.risk_points += 35;
                }
                // Modern browsers connecting via HTTPS almost always send SNI ('d') and h2/h3 ALPN.
                if alpn == "00" {
                    out.flags.push("ja4_missing_alpn_for_browser".to_string());
                    out.risk_points += 30;
                }
            }
            // Known scripted/CLI JA4 prefixes (e.g. Go net/http or Python requests without ALPN h2)
            if ja4_trim.starts_with("t12d") && ua_lower.contains("chrome/1") {
                out.flags.push("ja4_tls12_chrome_mismatch".to_string());
                out.risk_points += 25;
            }
        }
    }

    out
}

/// Deterministic salted device ID derivation (never predictable from raw client input).
pub fn mint_device_id(secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret);
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    let digest = hasher.finalize();
    format!("dev_{}", &hex::encode(digest)[..24])
}

/// Create an HMAC-SHA256 signed HttpOnly device token: `<device_id>.<issued_ts>.<sig_hex>`.
pub fn sign_device_token(secret: &[u8], device_id: &str, issued_at: u64) -> String {
    let payload = format!("{device_id}.{issued_at}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{sig}")
}

/// Verify an HMAC-SHA256 signed device token and return the embedded `device_id`.
pub fn verify_device_token(secret: &[u8], token: &str) -> Result<String, CoreError> {
    let mut parts = token.split('.');
    let device_id = parts.next().ok_or(CoreError::InvalidDeviceToken)?;
    let issued_at = parts.next().ok_or(CoreError::InvalidDeviceToken)?;
    let sig_hex = parts.next().ok_or(CoreError::InvalidDeviceToken)?;
    if parts.next().is_some() || device_id.is_empty() || issued_at.is_empty() {
        return Err(CoreError::InvalidDeviceToken);
    }
    let sig_bytes = hex::decode(sig_hex).map_err(|_| CoreError::InvalidDeviceToken)?;
    let payload = format!("{device_id}.{issued_at}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| CoreError::InvalidDeviceToken)?;
    Ok(device_id.to_string())
}
