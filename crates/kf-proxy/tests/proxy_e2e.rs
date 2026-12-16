use axum::http::HeaderMap;
use axum::routing::any;
use axum::{Json, Router};
use kf_core::{SessionRecord, now_secs, sign_device_token};
use kf_proxy::{ProxyConfig, ProxyListenerMode, ProxyState, build_tls_acceptor, serve_proxy};
use kf_store::{SqliteStore, Store};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::net::TcpListener;

async fn spawn_echo_upstream() -> String {
    let app = Router::new()
        .route(
            "/login",
            axum::routing::post(|| async {
                (
                    [
                        ("set-cookie", "__Host-access_token=secret_sess_val_123; Path=/; HttpOnly"),
                        ("x-kf-account-id", "alice"),
                    ],
                    Json(json!({ "ok": true })),
                )
            }),
        )
        .route(
            "/api/webauthn/login/finish",
            axum::routing::post(|| async {
                (
                    [(
                        "set-cookie",
                        "__Host-access_token=pocketid_sess_val_456; Path=/; HttpOnly",
                    )],
                    Json(json!({
                        "id": "pid_user_alice",
                        "username": "alice",
                        "email": "alice@example.com"
                    })),
                )
            }),
        )
        .fallback(any(|headers: HeaderMap| async move {
            let mut map = BTreeMap::new();
            for (k, v) in &headers {
                if let Ok(s) = v.to_str() {
                    map.insert(k.as_str().to_string(), s.to_string());
                }
            }
            Json(json!({ "headers": map }))
        }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn tls_proxy_extracts_real_ja4_strips_spoofed_headers_and_blocks_session_hijack() {
    let upstream = spawn_echo_upstream().await;
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let signing_secret = b"proxy-test-signing-secret-32byte".to_vec();

    let cfg = ProxyConfig {
        upstream_url: upstream,
        mode: ProxyListenerMode::Tls,
        tls_san_hosts: vec!["localhost".into(), "127.0.0.1".into()],
        ..ProxyConfig::default()
    };

    let (acceptor, cert_der) = build_tls_acceptor(&cfg).unwrap();
    let state = Arc::new(ProxyState::new(cfg, store.clone(), signing_secret.clone()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_proxy(listener, state, Some(acceptor)).await;
    });

    let cert = reqwest::Certificate::from_der(&cert_der).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(cert)
        .build()
        .unwrap();

    // 1. Send request with SPOOFED X-JA4-Fingerprint and CF-Connecting-IP over real TLS.
    let resp = client
        .get(format!("https://localhost:{}/hello", proxy_addr.port()))
        .header("x-ja4-fingerprint", "spoofed_attacker_ja4")
        .header("cf-connecting-ip", "1.2.3.4")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();

    let extracted_ja4 = body["headers"]["x-ja4-fingerprint"]
        .as_str()
        .expect("real JA4 injected by TLS proxy");
    assert_ne!(extracted_ja4, "spoofed_attacker_ja4");
    // FoxIO JA4 format: `<a:10>_<b:12>_<c:12>` starting with `t13d` (TLS 1.3 + SNI `localhost`)
    let parts: Vec<&str> = extracted_ja4.split('_').collect();
    assert_eq!(parts.len(), 3, "unexpected JA4 format: {extracted_ja4}");
    assert!(
        parts[0].starts_with("t13d"),
        "expected TLS 1.3 + SNI 'd', got {extracted_ja4}"
    );
    assert_eq!(parts[1].len(), 12);
    assert_eq!(parts[2].len(), 12);
    assert!(body["headers"].get("cf-connecting-ip").is_none());

    // 2. Bind a session to a DIFFERENT JA4 -> real TLS client replaying that session gets 403!
    let now = now_secs();
    store
        .upsert_session(&SessionRecord {
            session_id: "sess_hijack_test".into(),
            account_id: "alice".into(),
            device_id: "dev_1".into(),
            ja4: Some("t13d9999h2_different000_fingerprint1".into()),
            ip: Some("127.0.0.1".into()),
            asn: None,
            country: None,
            lat: None,
            lon: None,
            created_at: now,
            last_seen_at: now,
            revoked: false,
        })
        .unwrap();

    let device_cookie = sign_device_token(&signing_secret, "dev_1", now);
    let hijack_resp = client
        .get(format!("https://localhost:{}/dashboard", proxy_addr.port()))
        .header("x-kf-session-id", "sess_hijack_test")
        .header("cookie", format!("kf_device={device_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(hijack_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let hijack_body: Value = hijack_resp.json().await.unwrap();
    assert_eq!(hijack_body["error"], "access_denied");
    assert!(
        hijack_body["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["signal"] == "session_ja4_mismatch")
    );
}

#[tokio::test]
async fn cloudflared_mode_uses_cf_headers_protects_paths_and_rejects_untrusted_peers() {
    let upstream = spawn_echo_upstream().await;
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let signing_secret = b"cf-proxy-signing-secret-32bytes!".to_vec();

    // 1. Trusted cloudflared peer (127.0.0.1)
    let cfg = ProxyConfig {
        upstream_url: upstream.clone(),
        mode: ProxyListenerMode::Cloudflared,
        trusted_proxy_ips: vec!["127.0.0.1".into(), "::1".into()],
        protected_paths: vec!["/api/users/me/webauthn-credentials".into()],
        ..ProxyConfig::default()
    };
    let state = Arc::new(ProxyState::new(cfg, store.clone(), signing_secret.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_proxy(listener, state, None).await;
    });

    let client = reqwest::Client::new();

    // Cloudflare Free plan (no CF-JA4): must NOT synthesize a bogus cloudflared local JA4!
    let free_resp = client
        .get(format!("http://{addr}/app"))
        .header("cf-connecting-ip", "203.0.113.77")
        .header("cf-ipcountry", "JP")
        .header("cf-iplatitude", "35.6762")
        .header("cf-iplongitude", "139.6503")
        .send()
        .await
        .unwrap();
    assert_eq!(free_resp.status(), reqwest::StatusCode::OK);
    let free_body: Value = free_resp.json().await.unwrap();
    assert_eq!(free_body["headers"]["x-forwarded-for"], "203.0.113.77");
    assert!(free_body["headers"].get("x-ja4-fingerprint").is_none());

    // Cloudflare Transform Rule forwarding CF-JA4 -> propagated as authoritative X-JA4-Fingerprint
    let ja4_resp = client
        .get(format!("http://{addr}/app"))
        .header("cf-connecting-ip", "203.0.113.77")
        .header("cf-ja4", "t13d1516h2_cf_edge_1234_567890abcdef")
        .send()
        .await
        .unwrap();
    assert_eq!(ja4_resp.status(), reqwest::StatusCode::OK);
    let ja4_body: Value = ja4_resp.json().await.unwrap();
    assert_eq!(
        ja4_body["headers"]["x-ja4-fingerprint"],
        "t13d1516h2_cf_edge_1234_567890abcdef"
    );

    // Protected Pocket ID passkey-add endpoint without kf_device cookie -> 403
    let unverified_passkey = client
        .post(format!("http://{addr}/api/users/me/webauthn-credentials"))
        .header("cf-connecting-ip", "203.0.113.77")
        .send()
        .await
        .unwrap();
    assert_eq!(unverified_passkey.status(), reqwest::StatusCode::FORBIDDEN);

    // Same protected path with valid signed kf_device cookie -> 200 OK
    let valid_cookie = sign_device_token(&signing_secret, "dev_trusted_1", now_secs());
    let verified_passkey = client
        .post(format!("http://{addr}/api/users/me/webauthn-credentials"))
        .header("cf-connecting-ip", "203.0.113.77")
        .header("cookie", format!("kf_device={valid_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(verified_passkey.status(), reqwest::StatusCode::OK);

    // 2. Fail-closed test: direct access bypassing cloudflared from untrusted IP gets 403
    let strict_cfg = ProxyConfig {
        upstream_url: upstream,
        mode: ProxyListenerMode::Cloudflared,
        trusted_proxy_ips: vec!["10.99.0.1".into()], // excludes 127.0.0.1
        ..ProxyConfig::default()
    };
    let strict_state = Arc::new(ProxyState::new(strict_cfg, store, signing_secret));
    let strict_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strict_addr = strict_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_proxy(strict_listener, strict_state, None).await;
    });

    let bypass = client
        .get(format!("http://{strict_addr}/app"))
        .header("cf-connecting-ip", "8.8.8.8")
        .send()
        .await
        .unwrap();
    assert_eq!(bypass.status(), reqwest::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn proxy_auto_binds_session_cookie_enforces_unknown_session_revocation_and_body_limit() {
    let upstream = spawn_echo_upstream().await;
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let signing_secret = b"auto-bind-signing-secret-32byte!".to_vec();

    let cfg = ProxyConfig {
        upstream_url: upstream,
        mode: ProxyListenerMode::Cloudflared,
        trusted_proxy_ips: vec!["127.0.0.1".into()],
        session_cookie_name: Some("__Host-access_token".into()),
        auto_bind_session_on_set_cookie: true,
        fail_closed_unknown_session: true,
        max_request_body_bytes: 64,
        ..ProxyConfig::default()
    };
    let state = Arc::new(ProxyState::new(cfg, store.clone(), signing_secret.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_proxy(listener, state, None).await;
    });

    let client = reqwest::Client::new();
    let now = now_secs();
    let dev1_cookie = sign_device_token(&signing_secret, "dev_1", now);
    let dev2_cookie = sign_device_token(&signing_secret, "dev_2", now);

    // 1. Explicit unknown X-KF-Session-Id -> fail-closed 403 Forbidden
    let unknown_sess = client
        .get(format!("http://{addr}/app"))
        .header("cf-connecting-ip", "203.0.113.10")
        .header("x-kf-session-id", "nonexistent_session_999")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_sess.status(), reqwest::StatusCode::FORBIDDEN);

    // 2. Request body exceeding max_request_body_bytes (64 bytes) -> 413 Payload Too Large
    let too_big = client
        .post(format!("http://{addr}/upload"))
        .header("cf-connecting-ip", "203.0.113.10")
        .body(vec![b'A'; 200])
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Upstream /login emits Set-Cookie: __Host-access_token=... -> proxy auto-binds session to dev_1 + JA4!
    let login_resp = client
        .post(format!("http://{addr}/login"))
        .header("cf-connecting-ip", "203.0.113.10")
        .header("cf-ja4", "t13d1516h2_dev1_ja4")
        .header("cookie", format!("kf_device={dev1_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), reqwest::StatusCode::OK);

    // Same device & JA4 presenting the session cookie -> 200 OK
    let ok_req = client
        .get(format!("http://{addr}/profile"))
        .header("cf-connecting-ip", "203.0.113.10")
        .header("cf-ja4", "t13d1516h2_dev1_ja4")
        .header(
            "cookie",
            format!("kf_device={dev1_cookie}; __Host-access_token=secret_sess_val_123"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ok_req.status(), reqwest::StatusCode::OK);

    // Exporting __Host-access_token to dev_2 -> 403 Forbidden (session_device_mismatch)!
    let stolen_req = client
        .get(format!("http://{addr}/profile"))
        .header("cf-connecting-ip", "198.51.100.55")
        .header("cf-ja4", "t13d1516h2_dev1_ja4")
        .header(
            "cookie",
            format!("kf_device={dev2_cookie}; __Host-access_token=secret_sess_val_123"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stolen_req.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Pocket ID native JSON login response (no X-KF-Account-Id header) binds session to real JSON `id`
    let pid_login = client
        .post(format!("http://{addr}/api/webauthn/login/finish"))
        .header("cf-connecting-ip", "203.0.113.10")
        .header("cf-ja4", "t13d1516h2_dev1_ja4")
        .header("cookie", format!("kf_device={dev1_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(pid_login.status(), reqwest::StatusCode::OK);
    let pid_body: Value = pid_login.json().await.unwrap();
    assert_eq!(pid_body["id"], "pid_user_alice");
    let pid_sessions = store.list_account_sessions("pid_user_alice").unwrap();
    assert_eq!(pid_sessions.len(), 1);
    assert_eq!(pid_sessions[0].device_id, "dev_1");
    assert_eq!(pid_sessions[0].ja4.as_deref(), Some("t13d1516h2_dev1_ja4"));
}
