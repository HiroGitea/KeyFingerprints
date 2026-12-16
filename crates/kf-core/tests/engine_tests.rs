use kf_core::anomaly::account_seed;
use kf_core::{
    AccountDevice, ActionKind, AssessRequest, AssessmentContext, BehaviorEvent,
    ClientMicroBehavior, ClientSignals, Decision, DeviceRecord, EnforcementMode, FeedbackLabel,
    FingerprintComponents, FrequencyTracker, MatchDecision, OnlineRiskCalibrator, PassiveSignals,
    PersonalLoginBaseline, PolicyConfig, RiskFeatureVector, RollingBehaviorTracker, SessionRecord,
    cross_check_signals, evaluate_assessment, match_device, sign_device_token, verify_device_token,
    verify_session_binding,
};

fn sample_mac_fp() -> FingerprintComponents {
    FingerprintComponents {
        canvas: Some("cnv_mac_a1b2c3d4".into()),
        webgl: Some("wgl_apple_m3_9988".into()),
        webgl_vendor: Some("Apple|Apple M3".into()),
        audio: Some("aud_mac_7766".into()),
        fonts_hash: Some("fnt_mac_zh_en_1122".into()),
        screen: Some("1512x982x2".into()),
        color_depth: Some(30),
        timezone: Some("Asia/Shanghai".into()),
        platform: Some("MacIntel".into()),
        hardware_concurrency: Some(8),
        device_memory: Some(8),
        languages: Some("zh-CN,en-US".into()),
        touch_points: Some(0),
    }
}

fn sample_win_fp() -> FingerprintComponents {
    FingerprintComponents {
        canvas: Some("cnv_win_ff00ee11".into()),
        webgl: Some("wgl_nvidia_4070_2211".into()),
        webgl_vendor: Some("NVIDIA|RTX 4070".into()),
        audio: Some("aud_win_3344".into()),
        fonts_hash: Some("fnt_win_5566".into()),
        screen: Some("2560x1440x1".into()),
        color_depth: Some(24),
        timezone: Some("America/New_York".into()),
        platform: Some("Win32".into()),
        hardware_concurrency: Some(16),
        device_memory: Some(16),
        languages: Some("en-US".into()),
        touch_points: Some(0),
    }
}

#[test]
fn fellegi_sunter_handles_benign_drift_and_rejects_different_device() {
    let mut freq = FrequencyTracker::new(10_000);
    let mac = sample_mac_fp();
    let win = sample_win_fp();
    freq.observe(&mac);
    freq.observe(&win);

    let existing = vec![DeviceRecord {
        device_id: "dev_mac_1".into(),
        components: mac.clone(),
        first_seen_at: 1000,
        last_seen_at: 1000,
        seen_count: 1,
        blocked: false,
        block_reason: None,
    }];

    // Same Mac plugged into an external 4K monitor and traveling in a new timezone -> still Match.
    let mut drifted_mac = mac;
    drifted_mac.screen = Some("3840x2160x2".into());
    drifted_mac.timezone = Some("Asia/Tokyo".into());

    let res = match_device(&drifted_mac, &existing, &freq, None);
    assert_eq!(res.decision, MatchDecision::Match);
    assert_eq!(res.matched_device_id.as_deref(), Some("dev_mac_1"));
    assert!(res.confidence > 0.85);

    // Completely different Windows machine -> NewDevice.
    let res_other = match_device(&win, &existing, &freq, None);
    assert_eq!(res_other.decision, MatchDecision::NewDevice);
    assert!(res_other.matched_device_id.is_none());
}

#[test]
fn signal_cross_check_detects_ja4_and_platform_contradictions() {
    let mac = sample_mac_fp();
    let client = ClientSignals {
        user_agent: Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0".into()),
        webdriver: true,
        integrity_noise: false,
        headless_hint: false,
    };
    let passive = PassiveSignals {
        http_user_agent: client.user_agent.clone(),
        ja4: Some("t12d151600_8daaf6152771_e5627efa2ab1".into()), // TLS 1.2 + missing ALPN `00`
        ..PassiveSignals::default()
    };

    let check = cross_check_signals(&mac, &client, &passive);
    assert!(check.flags.iter().any(|f| f == "webdriver_detected"));
    assert!(check.flags.iter().any(|f| f == "ua_platform_contradiction"));
    assert!(check.flags.iter().any(|f| f == "ja4_missing_alpn_for_browser"));
    assert!(check.risk_points >= 100);
}

#[test]
fn signed_device_token_roundtrip_and_tamper_rejection() {
    let secret = b"super-secret-signing-key-32bytes";
    let tok = sign_device_token(secret, "dev_abc123", 1_700_000_000);
    assert_eq!(verify_device_token(secret, &tok).unwrap(), "dev_abc123");

    let tampered = tok.replace("dev_abc123", "dev_evil99");
    assert!(verify_device_token(secret, &tampered).is_err());
    assert!(verify_device_token(b"wrong-secret", &tok).is_err());
}

#[test]
fn device_quota_and_replacement_cooldown_block_account_sharing() {
    let policy = PolicyConfig {
        max_devices_per_account: 2,
        max_device_replaces_per_window: 1,
        ..PolicyConfig::default()
    };
    let baseline = PersonalLoginBaseline::new();
    let now = 1_700_000_000;

    // Account already has 2 active devices; 3rd device must be hard-denied.
    let existing_devices = vec![
        AccountDevice {
            account_id: "u1".into(),
            device_id: "dev_1".into(),
            label: None,
            bound_at: now - 3600,
            last_seen_at: now - 100,
            revoked_at: None,
        },
        AccountDevice {
            account_id: "u1".into(),
            device_id: "dev_2".into(),
            label: None,
            bound_at: now - 1800,
            last_seen_at: now - 50,
            revoked_at: None,
        },
    ];

    let req = AssessRequest {
        account_id: "u1".into(),
        action: ActionKind::Login,
        request_id: None,
        device_id: Some("dev_3".into()),
        session_id: None,
        passive: None,
        auto_bind_device: true,
        timestamp: Some(now),
    };

    let res = evaluate_assessment(&AssessmentContext {
        request: &req,
        identify_event: None,
        device_record: None,
        account_devices: &existing_devices,
        recent_revocation_count: None,
        recent_sessions: &[],
        baseline: &baseline,
        behavior_tracker: None,
        calibrator: None,
        policy: &policy,
        mode: EnforcementMode::Enforce,
        now,
    });
    assert_eq!(res.decision, Decision::Deny);
    assert_eq!(res.effective_decision, Decision::Deny);
    assert!(res.reasons.iter().any(|r| r.signal == "device_quota_exceeded"));

    // Shadow mode reports Deny in `decision` but lets traffic through in `effective_decision`.
    let shadow_res = evaluate_assessment(&AssessmentContext {
        request: &req,
        identify_event: None,
        device_record: None,
        account_devices: &existing_devices,
        recent_revocation_count: None,
        recent_sessions: &[],
        baseline: &baseline,
        behavior_tracker: None,
        calibrator: None,
        policy: &policy,
        mode: EnforcementMode::Shadow,
        now,
    });
    assert_eq!(shadow_res.decision, Decision::Deny);
    assert_eq!(shadow_res.effective_decision, Decision::Allow);
    assert!(!shadow_res.should_revoke_sessions);

    // Revoking dev_2 frees a slot, but triggers replacement cooldown on the next new device!
    let devices_after_revoke = vec![
        existing_devices[0].clone(),
        AccountDevice {
            revoked_at: Some(now - 300),
            ..existing_devices[1].clone()
        },
    ];
    let cooldown_res = evaluate_assessment(&AssessmentContext {
        request: &req,
        identify_event: None,
        device_record: None,
        account_devices: &devices_after_revoke,
        recent_revocation_count: None,
        recent_sessions: &[],
        baseline: &baseline,
        behavior_tracker: None,
        calibrator: None,
        policy: &policy,
        mode: EnforcementMode::Enforce,
        now,
    });
    assert_eq!(cooldown_res.decision, Decision::Deny);
    assert!(
        cooldown_res
            .reasons
            .iter()
            .any(|r| r.signal == "device_replacement_cooldown")
    );
}

#[test]
fn impossible_travel_and_sensitive_passkey_add_are_denied() {
    let policy = PolicyConfig::default();
    let baseline = PersonalLoginBaseline::new();
    let now = 1_700_000_000;

    let active_sess = SessionRecord {
        session_id: "sess_tokyo".into(),
        account_id: "u1".into(),
        device_id: "dev_1".into(),
        ja4: Some("t13d1516h2_aaa_bbb".into()),
        ip: Some("203.0.113.10".into()),
        asn: Some("AS2516".into()),
        country: Some("JP".into()),
        lat: Some(35.6762),
        lon: Some(139.6503),
        created_at: now - 300,
        last_seen_at: now - 300,
        revoked: false,
    };

    // 5 minutes later, login from New York (~10,800 km away) -> impossible travel + concurrent device.
    let req = AssessRequest {
        account_id: "u1".into(),
        action: ActionKind::AddPasskey,
        request_id: None,
        device_id: Some("dev_2".into()),
        session_id: None,
        passive: Some(PassiveSignals {
            ip: Some("198.51.100.20".into()),
            asn: Some("AS701".into()),
            country: Some("US".into()),
            lat: Some(40.7128),
            lon: Some(-74.0060),
            ..PassiveSignals::default()
        }),
        auto_bind_device: true,
        timestamp: Some(now),
    };

    let bound_dev = vec![AccountDevice {
        account_id: "u1".into(),
        device_id: "dev_1".into(),
        label: None,
        bound_at: now - 86_400,
        last_seen_at: now - 300,
        revoked_at: None,
    }];

    let res = evaluate_assessment(&AssessmentContext {
        request: &req,
        identify_event: None,
        device_record: None,
        account_devices: &bound_dev,
        recent_revocation_count: None,
        recent_sessions: &[active_sess],
        baseline: &baseline,
        behavior_tracker: None,
        calibrator: None,
        policy: &policy,
        mode: EnforcementMode::Enforce,
        now,
    });
    assert_eq!(res.decision, Decision::Deny);
    assert!(res.should_revoke_sessions);
    assert!(res.reasons.iter().any(|r| r.signal == "impossible_travel"));
    assert!(
        res.reasons
            .iter()
            .any(|r| r.signal == "sensitive_action_untrusted_device")
    );
}

#[test]
fn session_binding_blocks_stolen_cookie_on_different_ja4_or_device() {
    let sess = SessionRecord {
        session_id: "sess_1".into(),
        account_id: "u1".into(),
        device_id: "dev_1".into(),
        ja4: Some("t13d1516h2_good_ja4".into()),
        ip: Some("203.0.113.10".into()),
        asn: Some("AS4134".into()),
        country: Some("CN".into()),
        lat: None,
        lon: None,
        created_at: 1000,
        last_seen_at: 1100,
        revoked: false,
    };

    // Legitimate replay from same device & JA4 (even if mobile switches ASN within same country).
    let ok = verify_session_binding(
        &sess,
        Some("dev_1"),
        &PassiveSignals {
            ja4: Some("t13d1516h2_good_ja4".into()),
            asn: Some("AS4837".into()),
            country: Some("CN".into()),
            ..PassiveSignals::default()
        },
    );
    assert!(ok.valid);

    // Exported cookie used from a different JA4 stack -> rejected.
    let bad = verify_session_binding(
        &sess,
        Some("dev_1"),
        &PassiveSignals {
            ja4: Some("t13d1516h2_attacker_ja4".into()),
            asn: Some("AS4134".into()),
            country: Some("CN".into()),
            ..PassiveSignals::default()
        },
    );
    assert!(!bad.valid);
    assert!(bad.reasons.iter().any(|r| r.signal == "session_ja4_mismatch"));
}

#[test]
fn netdata_style_behavior_anomaly_rate_escalates_on_sustained_anomalies() {
    let policy = PolicyConfig {
        behavior_window_secs: 60,
        behavior_rolling_windows: 6,
        behavior_anomaly_rate_warn: 0.40,
        behavior_anomaly_rate_deny: 0.60,
        behavior_sustained_windows: 3,
        ..PolicyConfig::default()
    };

    let mut baseline = PersonalLoginBaseline::new();
    let mut tracker = RollingBehaviorTracker::new(account_seed("u_stream"), 60, 6);

    // Warm up with 10 normal windows during daytime UTC 09:00 on a single device.
    let base_ts: u64 = 1_700_038_800; // aligned to hour
    for w in 0..10u64 {
        let win_ts = base_ts + w * 60;
        for step in 0..4u64 {
            let route = if step % 2 == 0 { "feed" } else { "item.view" };
            let ev = BehaviorEvent {
                account_id: "u_stream".into(),
                session_id: Some("s1".into()),
                device_id: Some("dev_owner".into()),
                route_group: route.into(),
                sensitive: false,
                ip: Some("203.0.113.1".into()),
                asn: Some("AS4134".into()),
                micro_behavior: Some(ClientMicroBehavior {
                    key_dwell_cv: Some(0.28),
                    key_flight_cv: Some(0.35),
                    pointer_curvature_entropy: Some(0.75),
                    pointer_jitter_ratio: Some(0.60),
                    sample_count: 30,
                }),
                timestamp: Some(win_ts + step * 12),
            };
            let _ = tracker.ingest(&ev, &mut baseline, &policy, EnforcementMode::Enforce, win_ts + step * 12);
        }
    }

    // Normal baseline should have low rolling anomaly rate.
    assert!(
        tracker.anomaly_rate() < 0.35,
        "expected low baseline anomaly rate, got {}",
        tracker.anomaly_rate()
    );

    // Now inject 5 consecutive anomalous windows (account shared concurrently across 2 devices/ASNs
    // + robotic micro-behavior + sensitive settings jump at an off-hour).
    let attack_base = base_ts + 12 * 3600; // 12 hours shifted (off-schedule)
    let mut last_res = None;
    for w in 0..5u64 {
        let win_ts = attack_base + w * 60;
        for (idx, (dev, asn, route, sens)) in [
            ("dev_owner", "AS4134", "feed", false),
            ("dev_sharer", "AS15169", "settings.passkeys", true),
            ("dev_sharer", "AS15169", "api.export", true),
        ]
        .into_iter()
        .enumerate()
        {
            let ev = BehaviorEvent {
                account_id: "u_stream".into(),
                session_id: Some("s_attack".into()),
                device_id: Some(dev.into()),
                route_group: route.into(),
                sensitive: sens,
                ip: Some("198.51.100.99".into()),
                asn: Some(asn.into()),
                micro_behavior: Some(ClientMicroBehavior {
                    key_dwell_cv: Some(0.01),
                    key_flight_cv: Some(0.01),
                    pointer_curvature_entropy: Some(0.02),
                    pointer_jitter_ratio: Some(0.01),
                    sample_count: 40,
                }),
                timestamp: Some(win_ts + idx as u64 * 5),
            };
            last_res = Some(tracker.ingest(
                &ev,
                &mut baseline,
                &policy,
                EnforcementMode::Enforce,
                win_ts + idx as u64 * 5,
            ));
        }
    }

    let final_res = last_res.unwrap();
    assert!(
        final_res.anomaly_rate >= 0.60,
        "expected sustained high anomaly_rate >= 0.60, got {}",
        final_res.anomaly_rate
    );
    assert!(final_res.consecutive_anomalous_windows >= 3);
    assert_eq!(final_res.decision, Decision::Deny);
    assert_eq!(final_res.effective_decision, Decision::Deny);
}

#[test]
fn empirical_bayes_login_baseline_scores_unusual_context() {
    let mut baseline = PersonalLoginBaseline::new();
    let normal_passive = PassiveSignals {
        asn: Some("AS4134".into()),
        country: Some("CN".into()),
        ja4: Some("t13d1516h2_normal".into()),
        ..PassiveSignals::default()
    };

    // 8 normal logins around 09:00 UTC.
    let base_ts: u64 = 1_700_038_800; // 09:00 UTC
    for i in 0..8u64 {
        baseline.record_login(Some("dev_1"), &normal_passive, base_ts + i * 86_400);
    }

    // Same context -> score 0.
    let normal_eval = baseline.score_login(Some("dev_1"), &normal_passive, base_ts + 9 * 86_400, 5);
    assert_eq!(normal_eval.score, 0);
    assert!(normal_eval.mature);

    // Unseen device + new ASN + new country + new JA4 + 21:00 UTC -> high score with full reasons.
    let weird_passive = PassiveSignals {
        asn: Some("AS14061".into()),
        country: Some("DE".into()),
        ja4: Some("t13d1516h2_other".into()),
        ..PassiveSignals::default()
    };
    let weird_eval =
        baseline.score_login(Some("dev_unknown"), &weird_passive, base_ts + 12 * 3600, 5);
    assert!(weird_eval.score >= 80, "expected score >= 80, got {}", weird_eval.score);
    assert!(weird_eval.reasons.len() >= 4);
}

#[test]
fn ewma_time_decay_and_circular_von_mises_handle_midnight_and_relocation() {
    let mut baseline = PersonalLoginBaseline::new();
    let old_loc = PassiveSignals {
        asn: Some("AS4134".into()),
        country: Some("CN".into()),
        ja4: Some("t13d1516h2_normal".into()),
        ..PassiveSignals::default()
    };

    // 10 logins at 23:00 UTC (23 * 3600 = 82800 past day boundary).
    let day0 = 1_700_006_400u64; // exact UTC 00:00:00
    let ts_23h = day0 + 23 * 3600;
    for d in 0..10u64 {
        baseline.record_login(Some("dev_1"), &old_loc, ts_23h + d * 86_400);
    }

    // 00:00 UTC (1 hour across midnight from 23:00!) must have high circular affinity and NOT flag unusual hour.
    let midnight_eval = baseline.score_login(Some("dev_1"), &old_loc, ts_23h + 10 * 86_400 + 3600, 5);
    assert!(
        !midnight_eval
            .reasons
            .iter()
            .any(|r| r.signal == "baseline_unusual_hour"),
        "midnight wrap-around falsely flagged: {:?}",
        midnight_eval.reasons
    );

    // 11:00 UTC (12 hours opposite) MUST flag unusual hour.
    let opposite_eval =
        baseline.score_login(Some("dev_1"), &old_loc, ts_23h + 10 * 86_400 + 12 * 3600, 5);
    assert!(
        opposite_eval
            .reasons
            .iter()
            .any(|r| r.signal == "baseline_unusual_hour")
    );

    // Simulate user relocating to Tokyo (JP / AS2516) 150 days later (5 half-lives -> old weights decayed ~3%).
    let new_loc = PassiveSignals {
        asn: Some("AS2516".into()),
        country: Some("JP".into()),
        ja4: Some("t13d1516h2_normal".into()),
        ..PassiveSignals::default()
    };
    let relocated_start = ts_23h + 160 * 86_400;
    for d in 0..3u64 {
        baseline.record_login(Some("dev_1"), &new_loc, relocated_start + d * 86_400);
    }
    // After just 3 logins in the new location, JP/AS2516 is accepted as normal (score 0),
    // while stale CN/AS4134 has faded.
    let new_loc_eval = baseline.score_login(Some("dev_1"), &new_loc, relocated_start + 3 * 86_400, 5);
    assert_eq!(new_loc_eval.score, 0);
    let old_weight = baseline.asn_counts.get("AS4134").copied().unwrap_or(0.0);
    let new_weight = baseline.asn_counts.get("AS2516").copied().unwrap_or(0.0);
    assert!(
        new_weight > old_weight * 5.0,
        "expected new ASN weight ({new_weight}) >> decayed old ASN weight ({old_weight})"
    );
}

#[test]
fn adaptive_conformal_threshold_calibrates_and_resists_attack_poisoning() {
    let policy = PolicyConfig::default();
    let mut baseline = PersonalLoginBaseline::new();
    let mut tracker = RollingBehaviorTracker::new(account_seed("u_calm"), 60, 12);

    // Feed 14 clean, calm single-device windows.
    let base_ts: u64 = 1_700_038_800;
    for w in 0..14u64 {
        let win_ts = base_ts + w * 60;
        for step in 0..3u64 {
            let ev = BehaviorEvent {
                account_id: "u_calm".into(),
                session_id: Some("s1".into()),
                device_id: Some("dev_owner".into()),
                route_group: if step % 2 == 0 { "home".into() } else { "docs".into() },
                sensitive: false,
                ip: Some("203.0.113.1".into()),
                asn: Some("AS4134".into()),
                micro_behavior: None,
                timestamp: Some(win_ts + step * 15),
            };
            let _ = tracker.ingest(&ev, &mut baseline, &policy, EnforcementMode::Enforce, win_ts + step * 15);
        }
    }

    assert_eq!(tracker.window_score_history.len(), 13);
    assert!(
        (0.42..=0.78).contains(&tracker.adaptive_threshold),
        "threshold out of safe bounds: {}",
        tracker.adaptive_threshold
    );

    // Inject 5 anomalous multi-device + bot windows: the first event closes normal window #14
    // (bringing benign calibration count to 14), and NONE of the finalized attack windows may enter!
    let attack_ts = base_ts + 12 * 3600;
    let mut threshold_after_normal_14 = None;
    for w in 0..5u64 {
        let win_ts = attack_ts + w * 60;
        for (i, dev) in ["dev_owner", "dev_attacker"].into_iter().enumerate() {
            let ev = BehaviorEvent {
                account_id: "u_calm".into(),
                session_id: Some("s_bad".into()),
                device_id: Some(dev.into()),
                route_group: "settings.passkeys".into(),
                sensitive: true,
                ip: Some("198.51.100.2".into()),
                asn: Some("AS14061".into()),
                micro_behavior: Some(ClientMicroBehavior {
                    key_dwell_cv: Some(0.01),
                    key_flight_cv: Some(0.01),
                    pointer_curvature_entropy: Some(0.02),
                    pointer_jitter_ratio: Some(0.01),
                    sample_count: 30,
                }),
                timestamp: Some(win_ts + i as u64 * 5),
            };
            let _ = tracker.ingest(&ev, &mut baseline, &policy, EnforcementMode::Enforce, win_ts + i as u64 * 5);
            if threshold_after_normal_14.is_none() {
                threshold_after_normal_14 = Some(tracker.adaptive_threshold);
            }
        }
    }

    assert_eq!(
        tracker.window_score_history.len(),
        14,
        "anomalous multi-device windows must not enter calibration history"
    );
    assert_eq!(
        tracker.adaptive_threshold,
        threshold_after_normal_14.unwrap()
    );
    assert!(
        tracker.consecutive_anomalous_windows() >= 4,
        "attack windows must still be flagged anomalous"
    );
}

#[test]
fn ftrl_online_calibrator_adapts_weights_from_admin_feedback() {
    let mut cal = OnlineRiskCalibrator::new();

    let fp_features = RiskFeatureVector {
        signal_risk: 0.0,
        login_baseline: 0.85,
        behavior_anomaly_rate: 0.1,
        device_novelty: 1.0,
        concurrency_travel: 0.0,
        sensitive_context: 0.0,
    };
    let attack_features = RiskFeatureVector {
        signal_risk: 0.5,
        login_baseline: 0.2,
        behavior_anomaly_rate: 0.9,
        device_novelty: 0.0,
        concurrency_travel: 0.9,
        sensitive_context: 0.0,
    };

    let p_fp_before = cal.predict_probability(&fp_features);
    let p_atk_before = cal.predict_probability(&attack_features);

    for _ in 0..8 {
        cal.update(&fp_features, FeedbackLabel::FalsePositive);
        cal.update(&attack_features, FeedbackLabel::ConfirmedSharing);
    }

    let p_fp_after = cal.predict_probability(&fp_features);
    let p_atk_after = cal.predict_probability(&attack_features);

    assert!(
        p_fp_after < p_fp_before,
        "expected false_positive probability to drop: {p_fp_before:.3} -> {p_fp_after:.3}"
    );
    assert!(
        p_atk_after > p_atk_before,
        "expected confirmed_sharing probability to rise: {p_atk_before:.3} -> {p_atk_after:.3}"
    );
    assert_eq!(cal.labeled_samples, 16);
    assert_eq!(cal.positive_samples, 8);
    assert_eq!(cal.negative_samples, 8);
    // Cold-start safety: below 20 labels, blend_weight stays 0.0; above 20 balanced labels it ramps smoothly.
    assert_eq!(cal.blend_weight(), 0.0);
    for _ in 0..4 {
        cal.update(&attack_features, FeedbackLabel::ConfirmedSharing);
    }
    assert!(cal.blend_weight() > 0.0 && cal.blend_weight() <= 0.35);
}

#[test]
fn review_match_forces_step_up_and_wall_clock_decays_stale_anomaly_rate() {
    let policy = PolicyConfig::default();
    let baseline = PersonalLoginBaseline::new();
    let now = 1_700_000_000u64;

    // 1. Uncertain Fellegi-Sunter `review` match must trigger StepUp (never blind Allow).
    let review_ev = kf_core::IdentifyEvent {
        request_id: "req_rev".into(),
        device_id: "dev_1".into(),
        match_decision: "review".into(),
        confidence: 0.61,
        is_new_device: false,
        token_matched_device: None,
        signal_flags: vec![],
        signal_risk_points: 0,
        passive: PassiveSignals::default(),
        created_at: now,
    };
    let req = AssessRequest {
        account_id: "u1".into(),
        action: ActionKind::Login,
        request_id: Some("req_rev".into()),
        device_id: None,
        session_id: None,
        passive: None,
        auto_bind_device: true,
        timestamp: Some(now),
    };
    let res = evaluate_assessment(&AssessmentContext {
        request: &req,
        identify_event: Some(&review_ev),
        device_record: None,
        account_devices: &[AccountDevice {
            account_id: "u1".into(),
            device_id: "dev_1".into(),
            label: None,
            bound_at: now - 3600,
            last_seen_at: now - 60,
            revoked_at: None,
        }],
        recent_revocation_count: None,
        recent_sessions: &[],
        baseline: &baseline,
        behavior_tracker: None,
        calibrator: None,
        policy: &policy,
        mode: EnforcementMode::Enforce,
        now,
    });
    assert_eq!(res.decision, Decision::StepUp);
    assert!(
        res.reasons
            .iter()
            .any(|r| r.signal == "device_match_uncertain_review")
    );

    // 2. Wall-clock rolling window: stale anomalies from 2 hours ago age out to 0.0
    //    AND anomalous multi-device events do NOT pollute Markov transitions.
    let mut b = PersonalLoginBaseline::new();
    let mut tracker = RollingBehaviorTracker::new(account_seed("u_clock"), 60, 10);
    let base_ts = 1_700_038_800u64;
    for w in 0..5u64 {
        let win_ts = base_ts + w * 60;
        for (i, dev) in ["dev_a", "dev_b"].into_iter().enumerate() {
            let ev = BehaviorEvent {
                account_id: "u_clock".into(),
                session_id: Some("s1".into()),
                device_id: Some(dev.into()),
                route_group: "settings.passkeys".into(),
                sensitive: true,
                ip: Some("198.51.100.1".into()),
                asn: Some("AS14061".into()),
                micro_behavior: Some(ClientMicroBehavior {
                    key_dwell_cv: Some(0.01),
                    key_flight_cv: Some(0.01),
                    pointer_curvature_entropy: Some(0.01),
                    pointer_jitter_ratio: Some(0.01),
                    sample_count: 25,
                }),
                timestamp: Some(win_ts + i as u64 * 5),
            };
            let _ = tracker.ingest(&ev, &mut b, &policy, EnforcementMode::Enforce, win_ts + i as u64 * 5);
        }
    }
    let right_after = base_ts + 4 * 60 + 10;
    assert!(tracker.anomaly_rate_at(right_after) > 0.5);
    assert!(tracker.consecutive_anomalous_windows_at(right_after) >= 3);

    // 20 minutes of idle time exceeds 10 * 60s rolling windows -> anomaly_rate_at decays cleanly to 0.0!
    let two_hours_later = right_after + 7200;
    assert_eq!(tracker.anomaly_rate_at(two_hours_later), 0.0);
    assert_eq!(tracker.consecutive_anomalous_windows_at(two_hours_later), 0);
    // Anomalous bot/multi-device events must NOT have polluted Markov transitions.
    assert!(b.markov_transitions.is_empty());
}
