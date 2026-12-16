use crate::anomaly::{OnlineRiskCalibrator, PersonalLoginBaseline, RollingBehaviorTracker};
use crate::types::{
    AccountDevice, AssessRequest, AssessResult, Decision, DeviceRecord, EnforcementMode,
    IdentifyEvent, PassiveSignals, PolicyConfig, RiskFeatureVector, RiskReason, SessionRecord,
};

/// Context gathered from the store for evaluating an `AssessRequest`.
pub struct AssessmentContext<'a> {
    pub request: &'a AssessRequest,
    pub identify_event: Option<&'a IdentifyEvent>,
    pub device_record: Option<&'a DeviceRecord>,
    pub account_devices: &'a [AccountDevice],
    /// Optional durable revocation count from `device_revocations` log (prevents revoke->rebind bypass).
    pub recent_revocation_count: Option<usize>,
    pub recent_sessions: &'a [SessionRecord],
    pub baseline: &'a PersonalLoginBaseline,
    pub behavior_tracker: Option<&'a RollingBehaviorTracker>,
    pub calibrator: Option<&'a OnlineRiskCalibrator>,
    pub policy: &'a PolicyConfig,
    pub mode: EnforcementMode,
    pub now: u64,
}

/// Deterministic hard-rule + unsupervised ML risk fusion engine.
///
/// Hard rules produce unambiguous `Deny` / `StepUp` with explicit reasons (device quota,
/// replacement cooldown, blocked device, impossible travel, concurrent multi-device overlap,
/// session-binding hijack). Unsupervised ML adds probabilistic scoring and Netdata-style
/// rolling behavior anomaly escalation.
pub fn evaluate_assessment(ctx: &AssessmentContext<'_>) -> AssessResult {
    let ts = ctx.request.timestamp.unwrap_or(ctx.now);
    let mut reasons: Vec<RiskReason> = Vec::new();
    let mut decision = Decision::Allow;
    let mut risk_score: u32 = 0;
    let mut signal_risk_accum: u32 = 0;
    let mut concurrency_travel_accum: u32 = 0;
    let mut sensitive_untrusted = false;
    let mut should_revoke_sessions = false;

    // Resolve effective device_id and passive signals.
    let device_id: Option<String> = ctx
        .identify_event
        .map(|e| e.device_id.clone())
        .or_else(|| ctx.request.device_id.clone());

    let passive = merge_passive(
        ctx.identify_event.map(|e| &e.passive),
        ctx.request.passive.as_ref(),
    );

    // 1. Globally blocked device fingerprint -> Hard Deny.
    if let Some(dev) = ctx.device_record
        && dev.blocked
    {
        decision = Decision::Deny;
        risk_score = risk_score.saturating_add(100);
        should_revoke_sessions = true;
        reasons.push(RiskReason {
            signal: "device_globally_blocked".to_string(),
            contribution: 100,
            hard_rule: true,
            detail: dev
                .block_reason
                .clone()
                .unwrap_or_else(|| "device is on global blocklist".to_string()),
        });
    }

    // 2. Client/Passive signal cross-check points from `/v1/identify` (JA4 mismatch, webdriver, UA spoofing).
    if let Some(ev) = ctx.identify_event {
        if ev.signal_risk_points > 0 {
            risk_score = risk_score.saturating_add(ev.signal_risk_points);
            signal_risk_accum = signal_risk_accum.saturating_add(ev.signal_risk_points);
            for flag in &ev.signal_flags {
                let hard = flag == "webdriver_detected" || flag == "ua_platform_contradiction";
                if hard {
                    decision = decision.max(Decision::Deny);
                }
                reasons.push(RiskReason {
                    signal: flag.clone(),
                    contribution: ev.signal_risk_points / ev.signal_flags.len().max(1) as u32,
                    hard_rule: hard,
                    detail: format!("signal cross-check flagged {flag}"),
                });
            }
        }

        // Low-confidence Fellegi-Sunter `review` match must NOT be silently trusted as a full Match.
        if ev.match_decision == "review" {
            risk_score = risk_score.saturating_add(35);
            signal_risk_accum = signal_risk_accum.saturating_add(35);
            decision = decision.max(Decision::StepUp);
            reasons.push(RiskReason {
                signal: "device_match_uncertain_review".to_string(),
                contribution: 35,
                hard_rule: false,
                detail: format!(
                    "device match confidence {:.2} fell in uncertain review band; step-up required",
                    ev.confidence
                ),
            });
        }

        // Cookie hijacking indicator: browser carried a valid HttpOnly device token for device A,
        // yet Fellegi-Sunter matched a completely different device B (or new device).
        if let Some(tok_dev) = &ev.token_matched_device
            && tok_dev != &ev.device_id
        {
            risk_score = risk_score.saturating_add(45);
            signal_risk_accum = signal_risk_accum.saturating_add(45);
            decision = decision.max(Decision::StepUp);
            reasons.push(RiskReason {
                signal: "device_cookie_fingerprint_mismatch".to_string(),
                contribution: 45,
                hard_rule: false,
                detail: format!(
                    "signed device cookie belongs to {tok_dev}, but fingerprint resolved to {}",
                    ev.device_id
                ),
            });
        }
    }

    // 3. Account device quota & replacement cooldown (core anti-account-sharing defense).
    let active_devices: Vec<&AccountDevice> = ctx
        .account_devices
        .iter()
        .filter(|d| d.revoked_at.is_none())
        .collect();
    let trusted_device_count = active_devices.len();

    let is_known_active_device = device_id
        .as_deref()
        .map(|did| active_devices.iter().any(|d| d.device_id == did))
        .unwrap_or(false);
    let is_new_device_for_account = device_id.is_some() && !is_known_active_device;

    if is_new_device_for_account {
        // 3a. Hard device quota exceeded
        if trusted_device_count >= ctx.policy.max_devices_per_account {
            decision = Decision::Deny;
            risk_score = risk_score.saturating_add(85);
            reasons.push(RiskReason {
                signal: "device_quota_exceeded".to_string(),
                contribution: 85,
                hard_rule: true,
                detail: format!(
                    "account already has {trusted_device_count}/{} active devices",
                    ctx.policy.max_devices_per_account
                ),
            });
        }

        // 3b. Device replacement / rotation abuse check (prevents sharing by unbinding & rebinding)
        let cooldown_cutoff = ts.saturating_sub(ctx.policy.device_replace_window_secs);
        let inline_revocations = ctx
            .account_devices
            .iter()
            .filter(|d| d.revoked_at.is_some_and(|rev_ts| rev_ts >= cooldown_cutoff))
            .count();
        let recent_revocations = ctx
            .recent_revocation_count
            .map(|c| c.max(inline_revocations))
            .unwrap_or(inline_revocations);

        if recent_revocations >= ctx.policy.max_device_replaces_per_window
            && trusted_device_count > 0
        {
            decision = Decision::Deny;
            risk_score = risk_score.saturating_add(80);
            reasons.push(RiskReason {
                signal: "device_replacement_cooldown".to_string(),
                contribution: 80,
                hard_rule: true,
                detail: format!(
                    "{recent_revocations} device revocations in cooldown window (max {})",
                    ctx.policy.max_device_replaces_per_window
                ),
            });
        }

        // 3c. Sensitive action (e.g. adding a new passkey) from an untrusted device -> Hard Deny/StepUp
        if ctx.request.action.is_sensitive() && trusted_device_count > 0 {
            decision = Decision::Deny;
            risk_score = risk_score.saturating_add(75);
            sensitive_untrusted = true;
            reasons.push(RiskReason {
                signal: "sensitive_action_untrusted_device".to_string(),
                contribution: 75,
                hard_rule: true,
                detail: format!(
                    "action {:?} attempted from unbound device",
                    ctx.request.action
                ),
            });
        }
    }

    // 4. Session binding check (if verifying an existing session).
    if let Some(sess_id) = &ctx.request.session_id
        && let Some(sess) = ctx
            .recent_sessions
            .iter()
            .find(|s| s.session_id == *sess_id)
    {
        let binding = verify_session_binding(sess, device_id.as_deref(), &passive);
        if !binding.valid {
            decision = Decision::Deny;
            risk_score = risk_score.saturating_add(90);
            concurrency_travel_accum = concurrency_travel_accum.saturating_add(90);
            should_revoke_sessions = true;
            reasons.extend(binding.reasons);
        }
    }

    // 5. Concurrent multi-device overlap & Impossible Travel across recent active sessions.
    let concurrency_cutoff = ts.saturating_sub(ctx.policy.concurrency_window_secs);
    let mut active_other_devices = std::collections::HashSet::new();

    for sess in ctx.recent_sessions.iter().filter(|s| !s.revoked) {
        if let Some(req_sid) = &ctx.request.session_id
            && sess.session_id == *req_sid
        {
            continue;
        }

        // Concurrent distinct device activity within concurrency window
        if sess.last_seen_at >= concurrency_cutoff
            && device_id
                .as_deref()
                .is_some_and(|did| did != sess.device_id)
        {
            active_other_devices.insert(sess.device_id.clone());
        }

        // Impossible travel check using Haversine speed
        if let (Some(lat1), Some(lon1), Some(lat2), Some(lon2)) =
            (sess.lat, sess.lon, passive.lat, passive.lon)
        {
            let dt_secs = ts.abs_diff(sess.last_seen_at);
            let dist_km = haversine_km(lat1, lon1, lat2, lon2);
            if dist_km > 150.0 {
                let hours = (dt_secs as f64 / 3600.0).max(1.0 / 60.0); // floor at 1 minute
                let speed_kmh = dist_km / hours;
                if speed_kmh > ctx.policy.max_travel_speed_kmh {
                    decision = Decision::Deny;
                    risk_score = risk_score.saturating_add(85);
                    concurrency_travel_accum = concurrency_travel_accum.saturating_add(85);
                    should_revoke_sessions = true;
                    reasons.push(RiskReason {
                        signal: "impossible_travel".to_string(),
                        contribution: 85,
                        hard_rule: true,
                        detail: format!(
                            "{dist_km:.0} km in {dt_secs}s ({speed_kmh:.0} km/h > {:.0} km/h)",
                            ctx.policy.max_travel_speed_kmh
                        ),
                    });
                    break;
                }
            }
        }
    }

    if !active_other_devices.is_empty()
        && active_other_devices.len() >= ctx.policy.max_concurrent_distinct_devices
    {
        decision = Decision::Deny;
        risk_score = risk_score.saturating_add(75);
        concurrency_travel_accum = concurrency_travel_accum.saturating_add(75);
        should_revoke_sessions = true;
        reasons.push(RiskReason {
            signal: "concurrent_multi_device_session".to_string(),
            contribution: 75,
            hard_rule: true,
            detail: format!(
                "{} other distinct device(s) active within {}s window",
                active_other_devices.len(),
                ctx.policy.concurrency_window_secs
            ),
        });
    }

    // 6. Track 1 ML: Personal Empirical-Bayes login anomaly baseline.
    let login_eval = ctx.baseline.score_login(
        device_id.as_deref(),
        &passive,
        ts,
        ctx.policy.min_baseline_events,
    );
    risk_score = risk_score.saturating_add(login_eval.score);
    reasons.extend(login_eval.reasons);

    // 7. Track 2 ML: Netdata-style wall-clock rolling behavior anomaly rate.
    let behavior_anomaly_rate = ctx
        .behavior_tracker
        .map(|t| t.anomaly_rate_at(ts))
        .unwrap_or(0.0);
    let sustained_streak = ctx
        .behavior_tracker
        .map(|t| t.consecutive_anomalous_windows_at(ts))
        .unwrap_or(0);

    if behavior_anomaly_rate >= ctx.policy.behavior_anomaly_rate_deny
        && sustained_streak >= ctx.policy.behavior_sustained_windows
    {
        let pts = 50u32;
        risk_score = risk_score.saturating_add(pts);
        decision = decision.max(Decision::Deny);
        should_revoke_sessions = true;
        reasons.push(RiskReason {
            signal: "behavior_anomaly_rate_critical".to_string(),
            contribution: pts,
            hard_rule: false,
            detail: format!(
                "rolling behavior anomaly rate {:.0}% sustained for {sustained_streak} windows",
                behavior_anomaly_rate * 100.0
            ),
        });
    } else if behavior_anomaly_rate >= ctx.policy.behavior_anomaly_rate_warn {
        let pts = 25u32;
        risk_score = risk_score.saturating_add(pts);
        decision = decision.max(Decision::StepUp);
        reasons.push(RiskReason {
            signal: "behavior_anomaly_rate_elevated".to_string(),
            contribution: pts,
            hard_rule: false,
            detail: format!(
                "rolling behavior anomaly rate {:.0}%",
                behavior_anomaly_rate * 100.0
            ),
        });
    }

    // 8. Build normalized RiskFeatureVector and apply online FTRL calibration when trained.
    let features = RiskFeatureVector {
        signal_risk: (signal_risk_accum as f64 / 100.0).clamp(0.0, 1.0),
        login_baseline: (login_eval.score as f64 / 100.0).clamp(0.0, 1.0),
        behavior_anomaly_rate: behavior_anomaly_rate.clamp(0.0, 1.0),
        device_novelty: if is_new_device_for_account { 1.0 } else { 0.0 },
        concurrency_travel: (concurrency_travel_accum as f64 / 100.0).clamp(0.0, 1.0),
        sensitive_context: if sensitive_untrusted { 1.0 } else { 0.0 },
    };

    let has_hard_rule = reasons.iter().any(|r| r.hard_rule);
    let mut calibrated_probability = None;
    let mut fused_score = risk_score.min(100);

    if let Some(cal) = ctx.calibrator {
        let prob = cal.predict_probability(&features);
        calibrated_probability = Some(prob);
        // Gradual ramp: blend_weight stays 0.0 until >= 20 balanced labels (>= 3 pos & >= 3 neg),
        // then ramps smoothly up to max 35% weight so cold-start labels never destabilize risk.
        let blend = cal.blend_weight();
        if blend > 0.0 && !has_hard_rule {
            let cal_score = prob * 100.0;
            fused_score = (((1.0 - blend) * (fused_score as f64) + blend * cal_score).round()
                as u32)
                .min(100);
            if (cal_score.round() as u32) >= ctx.policy.step_up_risk_threshold {
                reasons.push(RiskReason {
                    signal: "ftrl_calibrated_risk".to_string(),
                    contribution: (blend * cal_score).round() as u32,
                    hard_rule: false,
                    detail: format!(
                        "online FTRL calibrator risk probability={prob:.3} (blend={:.0}%, {} feedback samples)",
                        blend * 100.0,
                        cal.labeled_samples
                    ),
                });
            }
        }
    }

    // 9. Risk score threshold fusion (only upgrade decision, never downgrade a hard rule).
    if fused_score >= ctx.policy.deny_risk_threshold {
        if has_hard_rule || login_eval.mature {
            decision = decision.max(Decision::Deny);
        } else {
            decision = decision.max(Decision::StepUp);
        }
    } else if fused_score >= ctx.policy.step_up_risk_threshold {
        decision = decision.max(Decision::StepUp);
    }

    let effective_decision = match ctx.mode {
        EnforcementMode::Shadow => Decision::Allow,
        EnforcementMode::Enforce => decision,
    };

    AssessResult {
        decision,
        effective_decision,
        mode: ctx.mode,
        risk_score: fused_score,
        login_anomaly_score: login_eval.score,
        behavior_anomaly_rate,
        calibrated_probability,
        features,
        device_id,
        is_new_device_for_account,
        trusted_device_count,
        should_revoke_sessions: should_revoke_sessions && ctx.mode == EnforcementMode::Enforce,
        reasons,
    }
}

#[derive(Debug, Clone)]
pub struct SessionVerifyOutcome {
    pub valid: bool,
    pub reasons: Vec<RiskReason>,
}

/// Verify that a session is still used from its bound `(device_id, ja4, asn)`.
/// Defeats stolen/exported session cookies replayed from another machine.
pub fn verify_session_binding(
    session: &SessionRecord,
    presented_device_id: Option<&str>,
    passive: &PassiveSignals,
) -> SessionVerifyOutcome {
    let mut reasons = Vec::new();

    if session.revoked {
        reasons.push(RiskReason {
            signal: "session_revoked".to_string(),
            contribution: 100,
            hard_rule: true,
            detail: "session has been revoked".to_string(),
        });
        return SessionVerifyOutcome {
            valid: false,
            reasons,
        };
    }

    if let Some(dev) = presented_device_id
        && dev != session.device_id
    {
        reasons.push(RiskReason {
            signal: "session_device_mismatch".to_string(),
            contribution: 90,
            hard_rule: true,
            detail: format!(
                "session bound to {} but presented by {dev}",
                session.device_id
            ),
        });
    }

    if let (Some(bound_ja4), Some(cur_ja4)) = (&session.ja4, &passive.ja4)
        && bound_ja4 != cur_ja4
    {
        reasons.push(RiskReason {
            signal: "session_ja4_mismatch".to_string(),
            contribution: 80,
            hard_rule: true,
            detail: "TLS JA4 fingerprint diverged from bound session".to_string(),
        });
    }

    // ASN change alone on mobile can happen (Wi-Fi -> 5G), so only fail binding if BOTH ASN and
    // country changed (or if JA4/device already mismatched).
    if let (Some(b_asn), Some(c_asn), Some(b_cc), Some(c_cc)) =
        (&session.asn, &passive.asn, &session.country, &passive.country)
        && b_asn != c_asn
        && b_cc != c_cc
    {
        reasons.push(RiskReason {
            signal: "session_country_asn_jump".to_string(),
            contribution: 75,
            hard_rule: true,
            detail: format!(
                "session jumped from {b_cc}/{b_asn} to {c_cc}/{c_asn}"
            ),
        });
    }

    SessionVerifyOutcome {
        valid: reasons.is_empty(),
        reasons,
    }
}

fn merge_passive(
    from_identify: Option<&PassiveSignals>,
    override_passive: Option<&PassiveSignals>,
) -> PassiveSignals {
    let mut base = from_identify.cloned().unwrap_or_default();
    if let Some(ov) = override_passive {
        if ov.ip.is_some() {
            base.ip = ov.ip.clone();
        }
        if ov.asn.is_some() {
            base.asn = ov.asn.clone();
        }
        if ov.country.is_some() {
            base.country = ov.country.clone();
        }
        if ov.city.is_some() {
            base.city = ov.city.clone();
        }
        if ov.lat.is_some() {
            base.lat = ov.lat;
        }
        if ov.lon.is_some() {
            base.lon = ov.lon;
        }
        if ov.ja4.is_some() {
            base.ja4 = ov.ja4.clone();
        }
        if ov.http_user_agent.is_some() {
            base.http_user_agent = ov.http_user_agent.clone();
        }
    }
    base
}

/// Great-circle Haversine distance in kilometers between two WGS-84 coordinates.
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const EARTH_RADIUS_KM: f64 = 6371.0;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().asin();
    EARTH_RADIUS_KM * c
}
