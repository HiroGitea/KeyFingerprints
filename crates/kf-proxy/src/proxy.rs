use crate::config::{ProxyConfig, ProxyListenerMode};
use crate::ja4::{ClientHelloInfo, PrefixedStream, read_client_hello_prefix};
use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use kf_core::{
    BehaviorEvent, Decision, EnforcementMode, PassiveSignals, SessionRecord, now_secs,
    verify_device_token, verify_session_binding,
};
use kf_geo::GeoLookup;
use kf_store::Store;
use reqwest::Client;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

const DEVICE_COOKIE_NAME: &str = "kf_device";

type ProxyBody = BoxBody<Bytes, io::Error>;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("tls config error: {0}")]
    Tls(String),
}

pub struct ProxyState {
    pub config: ProxyConfig,
    pub store: Arc<dyn Store>,
    pub geo: Arc<GeoLookup>,
    pub signing_secret: Vec<u8>,
    pub http_client: Client,
}

impl ProxyState {
    pub fn new(config: ProxyConfig, store: Arc<dyn Store>, signing_secret: Vec<u8>) -> Self {
        let geo = GeoLookup::from_paths(
            config.geolite_city_db_path.as_deref(),
            config.geolite_asn_db_path.as_deref(),
        )
        .unwrap_or_else(|err| {
            warn!(error = %err, "failed loading GeoLite2 MMDB; continuing without offline GeoIP");
            GeoLookup::empty()
        });
        Self::with_geo(config, store, Arc::new(geo), signing_secret)
    }

    pub fn with_geo(
        config: ProxyConfig,
        store: Arc<dyn Store>,
        geo: Arc<GeoLookup>,
        signing_secret: Vec<u8>,
    ) -> Self {
        let http_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest proxy client");
        Self {
            config,
            store,
            geo,
            signing_secret,
            http_client,
        }
    }
}

/// Build a rustls `ServerConfig` (with `h2` + `http/1.1` ALPN) from PEM files or an auto-generated
/// self-signed ECDSA certificate (useful for dev/tests). Also returns the DER cert for test clients.
pub fn build_tls_acceptor(config: &ProxyConfig) -> Result<(TlsAcceptor, Vec<u8>), ProxyError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let (certs, key, leaf_der): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, Vec<u8>) =
        if let (Some(cert_path), Some(key_path)) = (&config.tls_cert_path, &config.tls_key_path) {
            let cert_file = std::fs::read(cert_path)?;
            let mut cert_reader = io::Cursor::new(&cert_file);
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ProxyError::Tls(format!("parse cert PEM: {e}")))?;
            if certs.is_empty() {
                return Err(ProxyError::Tls("no certificates found in PEM".into()));
            }
            let leaf_der = certs[0].as_ref().to_vec();

            let key_file = std::fs::read(key_path)?;
            let mut key_reader = io::Cursor::new(&key_file);
            let key = rustls_pemfile::private_key(&mut key_reader)
                .map_err(|e| ProxyError::Tls(format!("parse key PEM: {e}")))?
                .ok_or_else(|| ProxyError::Tls("no private key found in PEM".into()))?;
            (certs, key, leaf_der)
        } else {
            let certified = rcgen::generate_simple_self_signed(config.tls_san_hosts.clone())
                .map_err(|e| ProxyError::Tls(format!("rcgen self-signed cert: {e}")))?;
            let cert_der = certified.cert.der().to_vec();
            let key_der = certified.key_pair.serialize_der();
            (
                vec![CertificateDer::from(cert_der.clone())],
                PrivateKeyDer::try_from(key_der)
                    .map_err(|e| ProxyError::Tls(format!("private key der: {e}")))?,
                cert_der,
            )
        };

    let mut tls_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ProxyError::Tls(e.to_string()))?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok((TlsAcceptor::from(Arc::new(tls_cfg)), leaf_der))
}

/// Serve the L7 proxy on a bound `TcpListener` in either `Tls` (real JA4 extraction)
/// or `Cloudflared` (plain HTTP tunnel with `CF-*` headers) mode.
pub async fn serve_proxy(
    listener: TcpListener,
    state: Arc<ProxyState>,
    tls_acceptor: Option<TlsAcceptor>,
) -> Result<(), ProxyError> {
    info!(
        addr = %listener.local_addr()?,
        mode = ?state.config.mode,
        upstream = %state.config.upstream_url,
        "KeyFingerprints L7 proxy listening"
    );

    loop {
        let (mut tcp, peer) = listener.accept().await?;
        let state = state.clone();
        let acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            match state.config.mode {
                ProxyListenerMode::Tls => {
                    let Some(acceptor) = acceptor else {
                        warn!("TLS mode enabled without TlsAcceptor");
                        return;
                    };
                    let (prefix, ch_info) = match read_client_hello_prefix(&mut tcp).await {
                        Ok(res) => res,
                        Err(err) => {
                            debug!(peer = %peer, error = %err, "failed reading TLS ClientHello prefix");
                            return;
                        }
                    };
                    let prefixed = PrefixedStream::new(prefix, tcp);
                    let tls_stream = match acceptor.accept(prefixed).await {
                        Ok(s) => s,
                        Err(err) => {
                            debug!(peer = %peer, error = %err, "TLS handshake failed");
                            return;
                        }
                    };

                    let conn_meta = Arc::new(ConnMeta {
                        peer,
                        client_hello: ch_info,
                    });
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req| {
                        handle_request(req, state.clone(), conn_meta.clone())
                    });
                    if let Err(err) = AutoHttpBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await
                    {
                        debug!(peer = %peer, error = %err, "TLS HTTP connection ended");
                    }
                }
                ProxyListenerMode::Cloudflared => {
                    let conn_meta = Arc::new(ConnMeta {
                        peer,
                        client_hello: None,
                    });
                    let io = TokioIo::new(tcp);
                    let svc = service_fn(move |req| {
                        handle_request(req, state.clone(), conn_meta.clone())
                    });
                    if let Err(err) = AutoHttpBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await
                    {
                        debug!(peer = %peer, error = %err, "cloudflared HTTP connection ended");
                    }
                }
            }
        });
    }
}

struct ConnMeta {
    peer: SocketAddr,
    client_hello: Option<ClientHelloInfo>,
}

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}

fn json_response(status: StatusCode, val: serde_json::Value) -> Response<ProxyBody> {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::PRAGMA, "no-cache")
        .body(full_body(Bytes::from(body)))
        .expect("static response")
}

fn extract_cookie_val(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{name}=")) {
            return Some(val.to_string());
        }
    }
    None
}

fn hash_session_cookie(raw: &str) -> String {
    format!("ck_{}", &hex::encode(Sha256::digest(raw.as_bytes()))[..24])
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    conn: Arc<ConnMeta>,
) -> Result<Response<ProxyBody>, hyper::Error> {
    // 1. In Cloudflared mode, reject direct connections from untrusted non-tunnel IPs (fail-closed).
    if state.config.mode == ProxyListenerMode::Cloudflared
        && !state.config.is_trusted_proxy_peer(conn.peer.ip())
    {
        warn!(peer = %conn.peer, "rejected untrusted peer on cloudflared listener");
        return Ok(json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": "untrusted_proxy_peer",
                "detail": "direct access bypassing cloudflared tunnel is forbidden"
            }),
        ));
    }

    let now = now_secs();
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let path_only = req.uri().path().to_string();

    // 2. Derive authoritative PassiveSignals according to listener mode and enrich via local MMDB.
    let mut passive = match state.config.mode {
        ProxyListenerMode::Tls => PassiveSignals {
            ip: Some(conn.peer.ip().to_string()),
            ja4: conn.client_hello.as_ref().map(|c| c.ja4.clone()),
            http_user_agent: req
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            ..PassiveSignals::default()
        },
        ProxyListenerMode::Cloudflared => {
            let h = req.headers();
            PassiveSignals {
                ip: h
                    .get("cf-connecting-ip")
                    .or_else(|| h.get("x-forwarded-for"))
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(',').next())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| Some(conn.peer.ip().to_string())),
                ja4: h
                    .get("cf-ja4")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                country: h
                    .get("cf-ipcountry")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s != "XX"),
                city: h
                    .get("cf-ipcity")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                lat: h
                    .get("cf-iplatitude")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<f64>().ok()),
                lon: h
                    .get("cf-iplongitude")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<f64>().ok()),
                asn: h
                    .get("cf-ipasn")
                    .or_else(|| h.get("x-client-asn"))
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                http_user_agent: h
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
            }
        }
    };

    state.geo.enrich(&mut passive);

    // 3. Verify signed HttpOnly `kf_device` cookie if present.
    let device_id = extract_cookie_val(req.headers(), DEVICE_COOKIE_NAME)
        .and_then(|tok| verify_device_token(&state.signing_secret, &tok).ok());

    let mut decision = Decision::Allow;
    let mut anomaly_rate = 0.0_f64;
    let mut deny_reasons = Vec::new();

    // 4. Global device blocklist check.
    if let Some(did) = device_id.as_deref()
        && let Ok(Some(dev)) = state.store.get_device(did)
        && dev.blocked
    {
        decision = Decision::Deny;
        deny_reasons.push(serde_json::json!({
            "signal": "device_globally_blocked",
            "detail": dev.block_reason.unwrap_or_else(|| "device is blocked".into())
        }));
    }

    // 5. Protected path enforcement (e.g. Pocket ID `/api/users/me/webauthn-credentials`).
    let is_protected = state
        .config
        .protected_paths
        .iter()
        .any(|prefix| path_only.starts_with(prefix));
    if is_protected && device_id.is_none() {
        decision = Decision::Deny;
        deny_reasons.push(serde_json::json!({
            "signal": "missing_verified_device_token",
            "detail": format!("protected path '{path_only}' requires a verified kf_device cookie")
        }));
    }

    // 6. Session binding, active device authorization, & atomic Netdata-style behavior stream check.
    let explicit_session_id = req
        .headers()
        .get("x-kf-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let session_id = explicit_session_id.clone().or_else(|| {
        state
            .config
            .session_cookie_name
            .as_deref()
            .and_then(|cname| extract_cookie_val(req.headers(), cname))
            .map(|raw| hash_session_cookie(&raw))
    });

    if let Some(sid) = session_id.as_deref() {
        match state.store.get_session(sid) {
            Ok(Some(mut sess)) => {
                let binding = verify_session_binding(&sess, device_id.as_deref(), &passive);
                let device_revoked_for_account = state
                    .store
                    .list_account_devices(&sess.account_id)
                    .map(|bindings| {
                        let check_dev = device_id.as_deref().unwrap_or(&sess.device_id);
                        bindings
                            .iter()
                            .any(|b| b.device_id == check_dev && b.revoked_at.is_some())
                    })
                    .unwrap_or(false);

                if !binding.valid || device_revoked_for_account {
                    decision = Decision::Deny;
                    for r in binding.reasons {
                        deny_reasons.push(serde_json::json!({
                            "signal": r.signal,
                            "detail": r.detail
                        }));
                    }
                    if device_revoked_for_account {
                        deny_reasons.push(serde_json::json!({
                            "signal": "device_binding_revoked",
                            "detail": "device authorization was revoked for this account"
                        }));
                    }
                    if state.config.enforcement_mode == EnforcementMode::Enforce {
                        let _ = state.store.revoke_session(&sess.session_id);
                    }
                } else {
                    sess.last_seen_at = now;
                    let _ = state.store.upsert_session(&sess);

                    if let Ok(b_res) = state.store.update_account_ml(
                        &sess.account_id,
                        state.config.policy.behavior_window_secs,
                        state.config.policy.behavior_rolling_windows,
                        now,
                        |baseline, tracker| {
                            tracker.ingest(
                                &BehaviorEvent {
                                    account_id: sess.account_id.clone(),
                                    session_id: Some(sess.session_id.clone()),
                                    device_id: device_id
                                        .clone()
                                        .or_else(|| Some(sess.device_id.clone())),
                                    route_group: normalize_route_group(&path_only),
                                    sensitive: is_protected,
                                    ip: passive.ip.clone(),
                                    asn: passive.asn.clone(),
                                    micro_behavior: None,
                                    timestamp: Some(now),
                                },
                                baseline,
                                &state.config.policy,
                                state.config.enforcement_mode,
                                now,
                            )
                        },
                    ) {
                        anomaly_rate = b_res.anomaly_rate;
                        if b_res.decision == Decision::Deny {
                            decision = Decision::Deny;
                            for r in b_res.reasons {
                                deny_reasons.push(serde_json::json!({
                                    "signal": r.signal,
                                    "detail": r.detail
                                }));
                            }
                            if state.config.enforcement_mode == EnforcementMode::Enforce {
                                let _ = state.store.revoke_all_account_sessions(&sess.account_id);
                            }
                        }
                    }
                }
            }
            Ok(None) if explicit_session_id.is_some() && state.config.fail_closed_unknown_session => {
                decision = Decision::Deny;
                deny_reasons.push(serde_json::json!({
                    "signal": "unknown_session",
                    "detail": "explicit X-KF-Session-Id is not registered in store"
                }));
            }
            _ => {}
        }
    }

    let effective = match state.config.enforcement_mode {
        EnforcementMode::Shadow => Decision::Allow,
        EnforcementMode::Enforce => decision,
    };

    if effective == Decision::Deny {
        return Ok(json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": "access_denied",
                "decision": "deny",
                "anomaly_rate": anomaly_rate,
                "reasons": deny_reasons
            }),
        ));
    }

    // 7. Enforce request body size limit before forwarding upstream.
    let upstream_target = format!(
        "{}{}",
        state.config.upstream_url.trim_end_matches('/'),
        path_and_query
    );

    let (parts, body) = req.into_parts();
    let limited = Limited::new(body, state.config.max_request_body_bytes);
    let body_bytes = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return Ok(json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({
                    "error": "payload_too_large",
                    "max_bytes": state.config.max_request_body_bytes
                }),
            ));
        }
    };

    let mut out_req = state
        .http_client
        .request(
            reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET),
            &upstream_target,
        )
        .body(body_bytes);

    // Strip hop-by-hop and spoofable security headers before copying client headers.
    for (name, val) in &parts.headers {
        let lower = name.as_str().to_ascii_lowercase();
        let strip = matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "x-ja4-fingerprint"
                | "x-kf-decision"
                | "x-kf-anomaly-rate"
                | "x-kf-device-id"
        ) || (state.config.mode == ProxyListenerMode::Tls
            && matches!(
                lower.as_str(),
                "x-forwarded-for"
                    | "x-forwarded-proto"
                    | "cf-connecting-ip"
                    | "cf-ipcountry"
                    | "cf-ipcity"
                    | "cf-iplatitude"
                    | "cf-iplongitude"
                    | "cf-ipasn"
                    | "cf-ja4"
            ));
        if !strip {
            out_req = out_req.header(name.as_str(), val.as_bytes());
        }
    }

    // Inject authoritative headers derived from the TLS connection or trusted cloudflared headers.
    if let Some(ip) = &passive.ip {
        out_req = out_req.header("x-forwarded-for", ip);
    }
    out_req = out_req.header("x-forwarded-proto", "https");
    if let Some(ja4) = &passive.ja4 {
        out_req = out_req.header("x-ja4-fingerprint", ja4);
    }
    if let Some(did) = &device_id {
        out_req = out_req.header("x-kf-device-id", did);
    }
    out_req = out_req
        .header("x-kf-decision", "allow")
        .header("x-kf-anomaly-rate", format!("{anomaly_rate:.3}"));

    let upstream_resp = match out_req.send().await {
        Ok(r) => r,
        Err(err) => {
            warn!(upstream = %upstream_target, error = %err, "upstream request failed");
            return Ok(json_response(
                StatusCode::BAD_GATEWAY,
                serde_json::json!({ "error": "bad_gateway", "detail": err.to_string() }),
            ));
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    let mut has_cache_control = false;
    for (k, v) in upstream_resp.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "transfer-encoding" | "keep-alive" | "content-length" | "x-kf-account-id"
        ) {
            continue;
        }
        if lower == "cache-control" {
            has_cache_control = true;
        }
        if let (Ok(hk), Ok(hv)) = (
            HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            builder = builder.header(hk, hv);
        }
    }

    // 8. Automatic session binding when upstream issues `Set-Cookie: <session_cookie_name>=...`
    //    and the browser already holds a verified `kf_device` cookie.
    let matching_set_cookies: Vec<String> = if state.config.auto_bind_session_on_set_cookie
        && let Some(cookie_name) = &state.config.session_cookie_name
    {
        upstream_resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|val| val.to_str().ok())
            .filter_map(|sc| sc.split(';').next())
            .filter_map(|pair| pair.trim().strip_prefix(&format!("{cookie_name}=")))
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };

    let header_account_hint = upstream_resp
        .headers()
        .get("x-kf-account-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let is_login_json = !matching_set_cookies.is_empty()
        && status.is_success()
        && header_account_hint.is_none()
        && state
            .config
            .login_account_id_paths
            .iter()
            .any(|p| path_only.starts_with(p))
        && upstream_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"))
        && upstream_resp.content_length().unwrap_or(0) <= 65_536;

    if (is_protected || is_login_json) && !has_cache_control {
        builder = builder.header(header::CACHE_CONTROL, "no-store");
    }

    // For small JSON login responses (e.g. Pocket ID `/api/webauthn/login/finish`), extract the
    // real user `id`/`sub` so the auto-bound session links to the real account instead of a fallback.
    // All other responses stream directly in O(1) memory via `StreamBody`.
    let (json_account_id, body): (Option<String>, ProxyBody) = if is_login_json {
        let bytes = upstream_resp.bytes().await.unwrap_or_default();
        let acc_id = extract_account_id_from_json(&bytes);
        (acc_id, Full::new(bytes).map_err(io::Error::other).boxed())
    } else {
        let stream = upstream_resp
            .bytes_stream()
            .map_ok(Frame::data)
            .map_err(io::Error::other);
        (None, StreamBody::new(stream).boxed())
    };

    if !matching_set_cookies.is_empty()
        && let Some(did) = &device_id
    {
        let acc = header_account_hint
            .or(json_account_id)
            .unwrap_or_else(|| format!("dev_acct:{did}"));

        for raw_cookie_val in &matching_set_cookies {
            let sid = hash_session_cookie(raw_cookie_val);
            let _ = state.store.upsert_session(&SessionRecord {
                session_id: sid,
                account_id: acc.clone(),
                device_id: did.clone(),
                ja4: passive.ja4.clone(),
                ip: passive.ip.clone(),
                asn: passive.asn.clone(),
                country: passive.country.clone(),
                lat: passive.lat,
                lon: passive.lon,
                created_at: now,
                last_seen_at: now,
                revoked: false,
            });
        }
    }
    Ok(builder.body(body).expect("proxied streaming response"))
}

fn extract_account_id_from_json(body: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    val.get("id")
        .or_else(|| val.get("userId"))
        .or_else(|| val.get("user_id"))
        .or_else(|| val.get("sub"))
        .or_else(|| val.get("user").and_then(|u| u.get("id")))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn normalize_route_group(path: &str) -> String {
    let mut segs = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()).take(4) {
        if seg.len() >= 16 || seg.chars().all(|c| c.is_ascii_digit()) {
            segs.push(":id");
        } else {
            segs.push(seg);
        }
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}
