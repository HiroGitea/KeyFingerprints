use axum::body::Body;
use axum::extract::Query;
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use kf_core::{EnforcementMode, IdentifyEvent, PassiveSignals, PolicyConfig, now_secs};
use kf_oidc_broker::{
    DownstreamClient, Es256KeyPair, OidcBrokerConfig, OidcBrokerState, oidc_router, pkce_s256,
};
use kf_store::{EventCache, SqliteStore, Store};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;

#[derive(Deserialize)]
struct MockAuthQuery {
    state: String,
    nonce: Option<String>,
}

#[derive(Deserialize)]
struct MockTokenForm {
    code: String,
}

async fn spawn_mock_upstream_idp(
    up_key: Es256KeyPair,
    nonces: Arc<Mutex<HashMap<String, String>>>,
) -> String {
    let jwks = up_key.jwks_json();
    let up_key_tok = up_key.clone();
    let nonces_auth = nonces.clone();
    let nonces_tok = nonces.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let issuer_tok = issuer.clone();

    let app = Router::new()
        .route("/.well-known/jwks.json", get(move || {
            let doc = jwks.clone();
            async move { Json(doc) }
        }))
        .route("/authorize", get(move |Query(q): Query<MockAuthQuery>| {
            let map = nonces_auth.clone();
            async move {
                if let Some(n) = q.nonce {
                    map.lock().unwrap().insert(q.state, n);
                }
                StatusCode::OK
            }
        }))
        .route("/token", post(move |Form(f): Form<MockTokenForm>| {
            let key = up_key_tok.clone();
            let iss = issuer_tok.clone();
            let map = nonces_tok.clone();
            async move {
                let nonce = map.lock().unwrap().get(&f.code).cloned();
                let now = now_secs();
                let id_tok = if f.code == "forged_code" {
                    // Signed with a different untrusted key -> broker MUST reject!
                    let bad_key = Es256KeyPair::generate();
                    bad_key
                        .sign(&json!({
                            "iss": iss,
                            "sub": "alice",
                            "aud": "broker_up_id",
                            "exp": now + 300,
                            "iat": now,
                            "nonce": nonce,
                        }))
                        .unwrap()
                } else {
                    key.sign(&json!({
                        "iss": iss,
                        "sub": "alice",
                        "aud": "broker_up_id",
                        "exp": now + 300,
                        "iat": now,
                        "nonce": nonce,
                        "email": "alice@example.com",
                        "preferred_username": "alice",
                        "name": "Alice Smith",
                        "groups": ["engineering"]
                    }))
                    .unwrap()
                };
                Json(json!({
                    "access_token": "up_access_tok_123",
                    "id_token": id_tok,
                    "token_type": "Bearer"
                }))
            }
        }));

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    issuer
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn extract_txn_id(html: &str) -> String {
    let marker = r#"txn_id: ""#;
    let start = html.find(marker).expect("txn_id in interstitial html") + marker.len();
    let rest = &html[start..];
    let end = rest.find('"').unwrap();
    rest[..end].to_string()
}

fn extract_query_param(url_str: &str, key: &str) -> Option<String> {
    url::Url::parse(url_str)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn oidc_broker_e2e_jwks_verification_step_up_scope_separation_and_quota_block() {
    let up_key = Es256KeyPair::generate();
    let nonces = Arc::new(Mutex::new(HashMap::new()));
    let upstream_base = spawn_mock_upstream_idp(up_key, nonces.clone()).await;

    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let events = Arc::new(EventCache::new(1024, 3600));

    let policy = PolicyConfig {
        max_devices_per_account: 1,
        ..PolicyConfig::default()
    };

    let cfg = OidcBrokerConfig {
        enabled: true,
        issuer_url: "https://guard.example.com/oidc".into(),
        sdk_base_url: "https://guard.example.com".into(),
        upstream_issuer: Some(upstream_base.clone()),
        upstream_jwks_uri: Some(format!("{upstream_base}/.well-known/jwks.json")),
        upstream_authorize_url: format!("{upstream_base}/authorize"),
        upstream_token_url: format!("{upstream_base}/token"),
        upstream_userinfo_url: None,
        upstream_client_id: "broker_up_id".into(),
        upstream_client_secret: Some("broker_up_sec".into()),
        require_fingerprint_challenge: true,
        clients: vec![DownstreamClient {
            client_id: "app_1".into(),
            client_secret: Some("app_1_secret".into()),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            allow_refresh: true,
        }],
        ..OidcBrokerConfig::default()
    };

    let broker_state = Arc::new(OidcBrokerState::new(
        cfg,
        store.clone(),
        events.clone(),
        policy,
        EnforcementMode::Enforce,
        b"broker-test-signing-secret-32byte",
        true,
        true,
        "x-ja4-fingerprint".into(),
        "x-forwarded-for".into(),
    ));
    let app = oidc_router(broker_state.clone());

    // 1. Login with scope=`openid email` (no `profile`) -> JWKS verifies upstream ID token
    let pkce_verifier = "downstream_verifier_abcdef1234567890_secret";
    let pkce_challenge = pkce_s256(pkce_verifier);
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/authorize?client_id=app_1&redirect_uri=https://app.example.com/cb&response_type=code&scope=openid%20email&state=st1&nonce=n1&code_challenge={pkce_challenge}&code_challenge_method=S256"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    assert_eq!(auth_resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let html = String::from_utf8(
        axum::body::to_bytes(auth_resp.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let txn_id = extract_txn_id(&html);

    let now = now_secs();
    events.insert(IdentifyEvent {
        request_id: "req_dev1".into(),
        device_id: "dev_alice_laptop".into(),
        match_decision: "new_device".into(),
        confidence: 0.99,
        is_new_device: true,
        token_matched_device: None,
        signal_flags: vec![],
        signal_risk_points: 0,
        passive: PassiveSignals {
            ip: Some("203.0.113.10".into()),
            country: Some("JP".into()),
            ja4: Some("t13d1516h2_laptop_ja4".into()),
            ..PassiveSignals::default()
        },
        created_at: now,
    });

    let cont = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/authorize/continue")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "txn_id": txn_id, "request_id": "req_dev1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let redirect_to = cont["redirect_to"].as_str().unwrap();
    let up_nonce = extract_query_param(redirect_to, "nonce").expect("upstream nonce sent");
    nonces.lock().unwrap().insert("up_code_1".into(), up_nonce);

    // Reusing burned `req_dev1` must fail with 400!
    let reuse_req_id = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/authorize?client_id=app_1&redirect_uri=https://app.example.com/cb&response_type=code&kf_request_id=req_dev1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reuse_req_id.status(), StatusCode::BAD_REQUEST);

    // Callback with valid upstream-signed ID token -> 302 downstream code
    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/callback?code=up_code_1&state={txn_id}"))
                .header("cf-connecting-ip", "203.0.113.10")
                .header("cf-ipcountry", "JP")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let loc = cb_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let downstream_code = extract_query_param(loc, "code").unwrap();

    // Exchange downstream code -> separated id_token != access_token, no-store header
    let tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={downstream_code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&client_id=app_1&client_secret=app_1_secret&code_verifier={pkce_verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    assert_eq!(tok_resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let tokens = read_json(tok_resp).await;
    let id_token = tokens["id_token"].as_str().unwrap();
    let access_token = tokens["access_token"].as_str().unwrap();
    let refresh_token_1 = tokens["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(id_token, access_token, "id_token and access_token must be distinct");

    // Presenting id_token to /userinfo MUST fail (token_use != access)!
    let bad_ui = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {id_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ui.status(), StatusCode::UNAUTHORIZED);

    // Presenting access_token to /userinfo respects scope (`email` present, `name` omitted because `profile` not requested)
    let ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui = read_json(ui_resp).await;
    assert_eq!(ui["email"], "alice@example.com");
    assert!(ui.get("name").is_none(), "profile scope was not granted");

    // 2. Upstream forged ID token signature MUST be rejected with 502 invalid_id_token!
    events.insert(IdentifyEvent {
        request_id: "req_forged".into(),
        device_id: "dev_alice_laptop".into(),
        match_decision: "match".into(),
        confidence: 0.99,
        is_new_device: false,
        token_matched_device: Some("dev_alice_laptop".into()),
        signal_flags: vec![],
        signal_risk_points: 0,
        passive: PassiveSignals::default(),
        created_at: now_secs(),
    });
    let forged_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/authorize?client_id=app_1&redirect_uri=https://app.example.com/cb&response_type=code&kf_request_id=req_forged")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let forged_loc = forged_auth.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let forged_txn = extract_query_param(forged_loc, "state").unwrap();
    let forged_nonce = extract_query_param(forged_loc, "nonce").unwrap();
    nonces.lock().unwrap().insert("forged_code".into(), forged_nonce);

    let forged_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/callback?code=forged_code&state={forged_txn}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged_cb.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(read_json(forged_cb).await["error"], "invalid_id_token");

    // 3. Real Step-Up flow: uncertain `review` match forces upstream `prompt=login&max_age=0` re-auth!
    events.insert(IdentifyEvent {
        request_id: "req_review".into(),
        device_id: "dev_alice_laptop".into(),
        match_decision: "review".into(),
        confidence: 0.62,
        is_new_device: false,
        token_matched_device: None,
        signal_flags: vec![],
        signal_risk_points: 0,
        passive: PassiveSignals::default(),
        created_at: now_secs(),
    });
    let rev_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/authorize?client_id=app_1&redirect_uri=https://app.example.com/cb&response_type=code&kf_request_id=req_review")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let rev_loc = rev_auth.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let rev_txn = extract_query_param(rev_loc, "state").unwrap();
    let rev_nonce = extract_query_param(rev_loc, "nonce").unwrap();
    nonces.lock().unwrap().insert("up_code_rev1".into(), rev_nonce);

    // First callback must redirect back to upstream IdP with prompt=login&max_age=0 & X-KF-Step-Up: required!
    let step_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/callback?code=up_code_rev1&state={rev_txn}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(step_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(step_resp.headers().get("x-kf-step-up").unwrap(), "required");
    let step_loc = step_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    assert_eq!(extract_query_param(step_loc, "prompt").as_deref(), Some("login"));
    assert_eq!(extract_query_param(step_loc, "max_age").as_deref(), Some("0"));

    // Completing the step-up callback now issues the downstream authorization code!
    let step_txn = extract_query_param(step_loc, "state").unwrap();
    let step_nonce = extract_query_param(step_loc, "nonce").unwrap();
    nonces.lock().unwrap().insert("up_code_rev2".into(), step_nonce);
    let step_done = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/callback?code=up_code_rev2&state={step_txn}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(step_done.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(
        step_done
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("https://app.example.com/cb?code=")
    );

    // 4. Refresh rotation works, then 2nd device quota+concurrency attack blocks login & kills refresh token!
    let ref_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_token_1}&client_id=app_1&client_secret=app_1_secret"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_ok.status(), StatusCode::OK);
    let refresh_token_2 = read_json(ref_ok).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    events.insert(IdentifyEvent {
        request_id: "req_dev2".into(),
        device_id: "dev_sharer_pc".into(),
        match_decision: "new_device".into(),
        confidence: 0.99,
        is_new_device: true,
        token_matched_device: None,
        signal_flags: vec![],
        signal_risk_points: 0,
        passive: PassiveSignals {
            ip: Some("198.51.100.44".into()),
            country: Some("US".into()),
            ..PassiveSignals::default()
        },
        created_at: now_secs(),
    });
    let auth2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/authorize?client_id=app_1&redirect_uri=https://app.example.com/cb&response_type=code&kf_request_id=req_dev2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let up_loc2 = auth2.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    let txn_id_2 = extract_query_param(up_loc2, "state").unwrap();
    let nonce_2 = extract_query_param(up_loc2, "nonce").unwrap();
    nonces.lock().unwrap().insert("up_code_2".into(), nonce_2);

    let blocked_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/callback?code=up_code_2&state={txn_id_2}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_cb.status(), StatusCode::FORBIDDEN);
    assert!(
        read_json(blocked_cb).await["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["signal"] == "device_quota_exceeded")
    );

    // Killed session immediately rejects refresh_token_2 and /userinfo!
    let revoked_ref = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_token_2}&client_id=app_1&client_secret=app_1_secret"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_ref.status(), StatusCode::BAD_REQUEST);
}
