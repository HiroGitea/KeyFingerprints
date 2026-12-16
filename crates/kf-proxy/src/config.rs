use kf_core::{EnforcementMode, PolicyConfig};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProxyListenerMode {
    /// Terminate TLS directly and extract real browser JA4 from raw TLS ClientHello bytes.
    #[default]
    Tls,
    /// Listen on plain HTTP behind `cloudflared` (Cloudflare Tunnel).
    /// Reads `CF-Connecting-IP`, `CF-IPCountry`, `CF-IPCity`, `CF-IPLatitude`, `CF-IPLongitude`,
    /// `CF-IPASN`, and optional `CF-JA4` ONLY when TCP peer IP is in `trusted_proxy_ips`.
    /// Never fingerprints `cloudflared`'s own local connection TLS stack.
    Cloudflared,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    /// Upstream backend URL (e.g. `http://127.0.0.1:1411` for Pocket ID or any web app).
    #[serde(default = "default_upstream_url")]
    pub upstream_url: String,
    #[serde(default = "default_db_path")]
    pub database_path: String,
    #[serde(default)]
    pub mode: ProxyListenerMode,
    #[serde(default)]
    pub enforcement_mode: EnforcementMode,
    #[serde(default)]
    pub signing_secret: Option<String>,
    /// PEM certificate & private key paths (used in `mode = "tls"`).
    /// When omitted in `tls` mode, generates an ephemeral self-signed dev certificate via `rcgen`.
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    #[serde(default)]
    pub tls_key_path: Option<String>,
    #[serde(default = "default_san_hosts")]
    pub tls_san_hosts: Vec<String>,
    /// Allowed TCP source IPs for `mode = "cloudflared"` (fail-closed: untrusted peers get 403).
    #[serde(default = "default_trusted_proxy_ips")]
    pub trusted_proxy_ips: Vec<String>,
    /// Optional upstream session cookie name (e.g. `access_token` or `__Host-access_token`)
    /// hashed into a session key for automatic session binding when `X-KF-Session-Id` is absent.
    #[serde(default)]
    pub session_cookie_name: Option<String>,
    /// Automatically bind new upstream `Set-Cookie: <session_cookie_name>=...` to the verified `kf_device`.
    #[serde(default = "default_true")]
    pub auto_bind_session_on_set_cookie: bool,
    /// Reject requests carrying an explicit `X-KF-Session-Id` that does not exist in store.
    #[serde(default = "default_true")]
    pub fail_closed_unknown_session: bool,
    /// Maximum proxied request body size in bytes (default 16 MiB).
    #[serde(default = "default_max_body_bytes")]
    pub max_request_body_bytes: usize,
    /// Optional local MaxMind GeoLite2 City & ASN MMDB paths for direct-TLS GeoIP/ASN enrichment.
    #[serde(default)]
    pub geolite_city_db_path: Option<String>,
    #[serde(default)]
    pub geolite_asn_db_path: Option<String>,
    /// Upstream login JSON response path prefixes from which `kf-proxy` extracts the real
    /// account ID (`id`, `user.id`, or `sub`) alongside `Set-Cookie` for session binding.
    #[serde(default = "default_login_account_id_paths")]
    pub login_account_id_paths: Vec<String>,
    /// Path prefixes that require a valid signed `kf_device` cookie and non-blocked device.
    /// Example for Pocket ID: `["/api/users/me/webauthn-credentials"]`.
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub policy: PolicyConfig,
}

fn default_true() -> bool {
    true
}

fn default_max_body_bytes() -> usize {
    16 * 1024 * 1024
}

fn default_bind_addr() -> String {
    "127.0.0.1:8443".to_string()
}
fn default_upstream_url() -> String {
    "http://127.0.0.1:1411".to_string()
}
fn default_db_path() -> String {
    "keyfingerprints.db".to_string()
}
fn default_san_hosts() -> Vec<String> {
    vec!["localhost".to_string(), "127.0.0.1".to_string()]
}
fn default_trusted_proxy_ips() -> Vec<String> {
    vec!["127.0.0.1".to_string(), "::1".to_string()]
}
fn default_login_account_id_paths() -> Vec<String> {
    vec![
        "/api/webauthn/login/finish".to_string(),
        "/api/one-time-access-token".to_string(),
    ]
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            upstream_url: default_upstream_url(),
            database_path: default_db_path(),
            mode: ProxyListenerMode::Tls,
            enforcement_mode: EnforcementMode::Enforce,
            signing_secret: None,
            tls_cert_path: None,
            tls_key_path: None,
            tls_san_hosts: default_san_hosts(),
            trusted_proxy_ips: default_trusted_proxy_ips(),
            session_cookie_name: None,
            auto_bind_session_on_set_cookie: true,
            fail_closed_unknown_session: true,
            max_request_body_bytes: default_max_body_bytes(),
            geolite_city_db_path: None,
            geolite_asn_db_path: None,
            login_account_id_paths: default_login_account_id_paths(),
            protected_paths: Vec::new(),
            policy: PolicyConfig::default(),
        }
    }
}

impl ProxyConfig {
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let mut cfg = if let Some(p) = path {
            if p.exists() {
                let raw = std::fs::read_to_string(p)
                    .map_err(|e| format!("failed to read proxy config {}: {e}", p.display()))?;
                toml::from_str::<ProxyConfig>(&raw)
                    .map_err(|e| format!("failed to parse proxy config {}: {e}", p.display()))?
            } else {
                Self::default()
            }
        } else if Path::new("kf-proxy.toml").exists() {
            let raw = std::fs::read_to_string("kf-proxy.toml")
                .map_err(|e| format!("failed to read kf-proxy.toml: {e}"))?;
            toml::from_str::<ProxyConfig>(&raw)
                .map_err(|e| format!("failed to parse kf-proxy.toml: {e}"))?
        } else {
            Self::default()
        };
        cfg.apply_env();
        Ok(cfg)
    }

    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("KF_PROXY_BIND_ADDR") {
            self.bind_addr = v;
        }
        if let Ok(v) = std::env::var("KF_PROXY_UPSTREAM_URL") {
            self.upstream_url = v;
        }
        if let Ok(v) = std::env::var("KF_DATABASE_PATH") {
            self.database_path = v;
        }
        if let Ok(v) = std::env::var("KF_SIGNING_SECRET") {
            self.signing_secret = Some(v);
        }
        if let Ok(v) = std::env::var("KF_PROXY_MODE") {
            match v.to_ascii_lowercase().as_str() {
                "cloudflared" | "cloudflare" => self.mode = ProxyListenerMode::Cloudflared,
                "tls" => self.mode = ProxyListenerMode::Tls,
                _ => {}
            }
        }
        if let Ok(v) = std::env::var("KF_ENFORCEMENT_MODE") {
            match v.to_ascii_lowercase().as_str() {
                "shadow" => self.enforcement_mode = EnforcementMode::Shadow,
                "enforce" => self.enforcement_mode = EnforcementMode::Enforce,
                _ => {}
            }
        }
        if let Ok(v) = std::env::var("KF_PROXY_TRUSTED_IPS") {
            self.trusted_proxy_ips = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("KF_GEOLITE_CITY_DB") {
            self.geolite_city_db_path = Some(v);
        }
        if let Ok(v) = std::env::var("KF_GEOLITE_ASN_DB") {
            self.geolite_asn_db_path = Some(v);
        }
    }

    /// Check whether a TCP peer IP is permitted to inject Cloudflare Tunnel headers.
    pub fn is_trusted_proxy_peer(&self, peer: IpAddr) -> bool {
        if self.trusted_proxy_ips.is_empty() {
            return peer.is_loopback();
        }
        let peer_str = peer.to_string();
        self.trusted_proxy_ips.iter().any(|entry| {
            entry == "*"
                || entry == &peer_str
                || ip_matches_cidr(peer, entry)
        })
    }
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (ip, net_str.parse::<IpAddr>()) {
        (IpAddr::V4(addr), Ok(IpAddr::V4(net))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(addr) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(addr), Ok(IpAddr::V6(net))) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(addr) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}
