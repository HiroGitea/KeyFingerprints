use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use kf_core::now_secs;
use kf_pocketid::PocketIdConfig;
use kf_server::{AppState, ServerConfig, build_router};
use kf_store::SqliteStore;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn test_app() -> axum::Router {
    let mut config = ServerConfig {
        api_key: Some("test_api_key".into()),
        admin_key: Some("test_admin_key".into()),
        signing_secret: Some("0123456789abcdef0123456789abcdef".into()),
        trust_proxy_headers: true,
        pocket_id: PocketIdConfig {
            enabled: true,
            audit_stream_token: Some("Bearer pid_stream_secret".into()),
            auto_revoke_on_deny: true,
            ..PocketIdConfig::default()
        },
        ..ServerConfig::default()
    };
    config.policy.max_devices_per_account = 2;

    let store = Arc::new(SqliteStore::open_in_memory().expect("in-memory sqlite"));
    let state = Arc::new(AppState::new(store, config).expect("app state"));
    build_router(state)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("valid json")
}

async fn challenge_and_identify(
    app: &axum::Router,
    canvas: &str,
    webgl: &str,
    ja4: &str,
) -> (Value, String) {
    let ch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/challenge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch = json_body(ch_resp).await;
    let nonce = ch["nonce"].as_str().unwrap().to_string();

    let id_body = json!({
        "nonce": nonce,
        "ts": now_secs(),
        "components": {
            "canvas": canvas,
            "webgl": webgl,
            "audio": format!("aud_{canvas}"),
            "fonts_hash": format!("fnt_{canvas}"),
            "screen": "1920x1080x2",
            "platform": "MacIntel",
            "timezone": "Asia/Shanghai"
        },
        "signals": {
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
            "webdriver": false
        }
    });

    let id_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/identify")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    header::USER_AGENT,
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
                )
                .header("x-ja4-fingerprint", ja4)
                .header("x-forwarded-for", "203.0.113.10")
                .header("x-client-asn", "AS4134")
                .header("cf-ipcountry", "CN")
                .body(Body::from(id_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(id_resp.status(), StatusCode::OK);
    let cookie = id_resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("kf_device cookie set")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    (json_body(id_resp).await, cookie)
}

#[tokio::test]
async fn full_identify_replay_protection_and_device_quota_flow() {
    let app = test_app();

    // 1. SDK & built-in Web Admin Console are served cleanly
    let sdk_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sdk/kf-collector.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sdk_resp.status(), StatusCode::OK);

    let admin_ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_ui_resp.status(), StatusCode::OK);
    assert_eq!(
        admin_ui_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    // 2. Nonce replay fails with 401
    let ch = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/challenge")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let nonce = ch["nonce"].as_str().unwrap();
    let payload = json!({
        "nonce": nonce,
        "ts": now_secs(),
        "components": { "canvas": "c1", "webgl": "w1", "fonts_hash": "f1" }
    })
    .to_string();

    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/identify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/identify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    // 3. Identify 3 distinct devices and test quota = 2 for account "alice"
    let (id1, cookie1) = challenge_and_identify(&app, "devA", "wglA", "t13d1516h2_aaa_111").await;
    let (id2, _) = challenge_and_identify(&app, "devB", "wglB", "t13d1516h2_bbb_222").await;
    let (id3, _) = challenge_and_identify(&app, "devC", "wglC", "t13d1516h2_ccc_333").await;

    // Missing API key -> 401
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/events/{}", id1["request_id"].as_str().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Device 1 & 2 allowed
    for rid in [
        id1["request_id"].as_str().unwrap(),
        id2["request_id"].as_str().unwrap(),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/assess")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer test_api_key")
                    .body(Body::from(
                        json!({
                            "account_id": "alice",
                            "action": "login",
                            "request_id": rid
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["effective_decision"], "allow");
    }

    // Device 3 denied by quota!
    let deny_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/assess")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test_api_key")
                .body(Body::from(
                    json!({
                        "account_id": "alice",
                        "action": "login",
                        "request_id": id3["request_id"].as_str().unwrap()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deny_resp.status(), StatusCode::OK);
    let deny_body = json_body(deny_resp).await;
    assert_eq!(deny_body["effective_decision"], "deny");

    // 4. Bind session to device 1 and verify ForwardAuth catches JA4 hijacking
    let bind_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions/bind")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test_api_key")
                .body(Body::from(
                    json!({
                        "session_id": "sess_alice_1",
                        "account_id": "alice",
                        "request_id": id1["request_id"].as_str().unwrap()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bind_resp.status(), StatusCode::OK);

    // Matching cookie + JA4 -> 200 OK
    let fwd_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/auth/forward-check")
                .header("x-kf-session-id", "sess_alice_1")
                .header(header::COOKIE, &cookie1)
                .header("x-ja4-fingerprint", "t13d1516h2_aaa_111")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_ok.status(), StatusCode::OK);
    assert_eq!(fwd_ok.headers().get("x-kf-decision").unwrap(), "allow");

    // Stolen cookie replayed with different JA4 -> 403 Forbidden
    let fwd_hijack = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/auth/forward-check")
                .header("x-kf-session-id", "sess_alice_1")
                .header(header::COOKIE, &cookie1)
                .header("x-ja4-fingerprint", "t13d1516h2_stolen_999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_hijack.status(), StatusCode::FORBIDDEN);
    assert_eq!(fwd_hijack.headers().get("x-kf-decision").unwrap(), "deny");
    assert_eq!(fwd_hijack.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");

    // 5. Fail-closed ForwardAuth on unknown explicit X-KF-Session-Id -> 403 Forbidden
    let fwd_unknown = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/auth/forward-check")
                .header("x-kf-session-id", "does_not_exist_session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_unknown.status(), StatusCode::FORBIDDEN);

    // 6. Browser first-party POST /v1/behavior/heartbeat authenticates via signed kf_device cookie + bound session
    let bind2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions/bind")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test_api_key")
                .body(Body::from(
                    json!({
                        "session_id": "sess_hb_1",
                        "account_id": "alice",
                        "request_id": id1["request_id"].as_str().unwrap()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bind2.status(), StatusCode::OK);

    let hb_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/behavior/heartbeat")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie1)
                .header("x-kf-session-id", "sess_hb_1")
                .header("x-ja4-fingerprint", "t13d1516h2_aaa_111")
                .body(Body::from(
                    json!({
                        "route_group": "/dashboard",
                        "micro_behavior": {
                            "key_dwell_cv": 0.25,
                            "pointer_curvature_entropy": 0.72,
                            "sample_count": 20
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hb_ok.status(), StatusCode::OK);
    assert_eq!(json_body(hb_ok).await["account_id"], "alice");

    // Missing kf_device cookie on /v1/behavior/heartbeat -> 401 Unauthorized
    let hb_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/behavior/heartbeat")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-kf-session-id", "sess_hb_1")
                .body(Body::from(json!({ "route_group": "/dashboard" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hb_unauth.status(), StatusCode::UNAUTHORIZED);

    // 7. Revoking alice's device via Admin API cascades to active sessions (ForwardAuth immediately returns 403!)
    let rev_dev = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!(
                    "/v1/admin/accounts/alice/devices/{}",
                    id1["device_id"].as_str().unwrap()
                ))
                .header(header::AUTHORIZATION, "Bearer test_admin_key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_dev.status(), StatusCode::OK);

    let fwd_after_revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/auth/forward-check")
                .header("x-kf-session-id", "sess_hb_1")
                .header(header::COOKIE, &cookie1)
                .header("x-ja4-fingerprint", "t13d1516h2_aaa_111")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_after_revoke.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pocket_id_audit_stream_ndjson_deduplication_and_anomaly_admin_view() {
    let app = test_app();

    let ndjson = concat!(
        r#"{"id":"evt_1","event":"SIGN_IN","userId":"bob","ipAddress":"203.0.113.1","country":"JP","device":"Chrome on macOS","sessionId":"ps1"}"#,
        "\n",
        r#"{"id":"evt_2","event":"PASSKEY_ADDED","userId":"bob","ipAddress":"198.51.100.5","country":"US","device":"Firefox on Linux","sessionId":"ps2"}"#,
        "\n"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/adapters/pocket-id/audit-stream")
                .header(header::AUTHORIZATION, "Bearer pid_stream_secret")
                .body(Body::from(ndjson))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["received"], 2);
    assert_eq!(body["processed"], 2);
    assert_eq!(body["deduplicated"], 0);
    // First sign-in allowed; adding a passkey immediately from a second untrusted device is denied!
    assert_eq!(body["outcomes"][0]["effective_decision"], "allow");
    assert_eq!(body["outcomes"][1]["effective_decision"], "deny");

    // Re-sending the same NDJSON batch deduplicates both events cleanly.
    let retry_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/adapters/pocket-id/audit-stream")
                .header(header::AUTHORIZATION, "Bearer pid_stream_secret")
                .body(Body::from(ndjson))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry_resp.status(), StatusCode::OK);
    let retry_body = json_body(retry_resp).await;
    assert_eq!(retry_body["processed"], 0);
    assert_eq!(retry_body["deduplicated"], 2);

    // Admin can inspect bob's anomaly profile and audit log.
    let anom_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/accounts/bob/anomaly")
                .header(header::AUTHORIZATION, "Bearer test_admin_key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anom_resp.status(), StatusCode::OK);
    let anom = json_body(anom_resp).await;
    assert_eq!(anom["account_id"], "bob");
    assert_eq!(anom["active_device_count"], 1);

    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/audit?account_id=bob")
                .header(header::AUTHORIZATION, "Bearer test_admin_key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit = json_body(audit_resp).await;
    let audit_arr = audit.as_array().unwrap();
    assert_eq!(audit_arr.len(), 2);
    assert!(anom["extra"].get("adaptive_threshold").is_some());

    // Submit admin feedback referencing an audit entry ID -> updates FTRL calibrator weights & stores dataset sample.
    let audit_id = audit_arr[0]["id"].as_str().unwrap();
    let fb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/admin/feedback")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test_admin_key")
                .body(Body::from(
                    json!({
                        "audit_id": audit_id,
                        "label": "confirmed_sharing",
                        "note": "verified shared passkey across two cities"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fb_resp.status(), StatusCode::OK);
    let fb = json_body(fb_resp).await;
    assert_eq!(fb["labeled_samples"], 1);
    assert_eq!(fb["positive_samples"], 1);
    assert!(fb["weights"].get("behavior_anomaly_rate").is_some());

    // Export labeled feedback dataset via GET /v1/admin/feedback
    let list_fb = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/admin/feedback")
                    .header(header::AUTHORIZATION, "Bearer test_admin_key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_fb["labeled_samples"], 1);
    assert_eq!(list_fb["samples"].as_array().unwrap().len(), 1);
    assert_eq!(list_fb["samples"][0]["audit_id"], audit_id);

    // Submitting duplicate feedback for the same audit_id -> 409 Conflict (prevents FTRL double-training!)
    let dup_fb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/admin/feedback")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer test_admin_key")
                .body(Body::from(
                    json!({
                        "audit_id": audit_id,
                        "label": "confirmed_sharing"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_fb.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn pocket_id_client_calls_official_v3_admin_sessions_revoke_endpoint() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_clone = hit_count.clone();

    let mock_pid = axum::Router::new().route(
        "/api/admin/users/{id}/sessions",
        axum::routing::delete(move |headers: axum::http::HeaderMap| {
            let hits = hit_clone.clone();
            async move {
                if headers.get("x-api-key").and_then(|v| v.to_str().ok()) == Some("pid_admin_key") {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_pid).await.unwrap();
    });

    let cfg = PocketIdConfig {
        enabled: true,
        base_url: Some(format!("http://{addr}")),
        api_key: Some("pid_admin_key".into()),
        audit_stream_token: Some("Bearer tok".into()),
        audit_stream_auth_header: "authorization".into(),
        auto_revoke_on_deny: true,
    };
    let client = kf_pocketid::PocketIdClient::from_config(&cfg).unwrap();
    client.sign_out_everywhere("user_42").await.unwrap();
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);
}
