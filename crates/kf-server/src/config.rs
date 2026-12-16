use kf_core::{EnforcementMode, PolicyConfig};
use kf_oidc_broker::OidcBrokerConfig;
use kf_pocketid::PocketIdConfig;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebhookConfig {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_db_path")]
    pub database_path: String,
    #[serde(default)]
    pub enforcement_mode: EnforcementMode,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub admin_key: Option<String>,
    #[serde(default)]
    pub trust_proxy_headers: bool,
    /// Enable when deployed behind `cloudflared` (Cloudflare Tunnel).
    /// Reads `CF-Connecting-IP`, `CF-IPCountry`, `CF-IPCity`, `CF-IPLatitude`, `CF-IPLongitude`,
    /// `CF-JA4` (when forwarded via Cloudflare Transform Rules), and marks cookies `Secure`.
    #[serde(default)]
    pub cloudflare_tunnel: bool,
    /// Allowed TCP peer IPs/CIDRs permitted to supply proxy/Cloudflare headers when ConnectInfo is present.
    #[serde(default = "default_trusted_proxy_ips")]
    pub trusted_proxy_ips: Vec<String>,
    /// Reject requests in `/v1/auth/forward-check` when an explicit `X-KF-Session-Id` is not found in store.
    #[serde(default = "default_true")]
    pub fail_closed_unknown_session: bool,
    #[serde(default = "default_ja4_header")]
    pub ja4_header: String,
    #[serde(default = "default_ip_header")]
    pub ip_header: String,
    /// Optional local MaxMind GeoLite2 City & ASN MMDB paths for offline GeoIP/ASN enrichment.
    #[serde(default)]
    pub geolite_city_db_path: Option<String>,
    #[serde(default)]
    pub geolite_asn_db_path: Option<String>,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub pocket_id: PocketIdConfig,
    #[serde(default)]
    pub oidc_broker: OidcBrokerConfig,
    #[serde(default)]
    pub webhook: WebhookConfig,
}

fn default_bind_addr() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_db_path() -> String {
    "keyfingerprints.db".to_string()
}

fn default_ja4_header() -> String {
    "x-ja4-fingerprint".to_string()
}

fn default_ip_header() -> String {
    "x-forwarded-for".to_string()
}

fn default_trusted_proxy_ips() -> Vec<String> {
    vec!["127.0.0.1".to_string(), "::1".to_string()]
}

fn default_true() -> bool {
    true
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            database_path: default_db_path(),
            enforcement_mode: EnforcementMode::Enforce,
            signing_secret: None,
            api_key: None,
            admin_key: None,
            trust_proxy_headers: false,
            cloudflare_tunnel: false,
            trusted_proxy_ips: default_trusted_proxy_ips(),
            fail_closed_unknown_session: true,
            ja4_header: default_ja4_header(),
            ip_header: default_ip_header(),
            geolite_city_db_path: None,
            geolite_asn_db_path: None,
            policy: PolicyConfig::default(),
            pocket_id: PocketIdConfig::default(),
            oidc_broker: OidcBrokerConfig::default(),
            webhook: WebhookConfig::default(),
        }
    }
}

impl ServerConfig {
    /// Load from optional TOML path, then apply `KF_*` environment variable overrides.
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let mut cfg = if let Some(p) = path {
            if p.exists() {
                let raw = std::fs::read_to_string(p)
                    .map_err(|e| format!("failed to read config {}: {e}", p.display()))?;
                toml::from_str::<ServerConfig>(&raw)
                    .map_err(|e| format!("failed to parse config {}: {e}", p.display()))?
            } else {
                Self::default()
            }
        } else if Path::new("kf.toml").exists() {
            let raw = std::fs::read_to_string("kf.toml")
                .map_err(|e| format!("failed to read kf.toml: {e}"))?;
            toml::from_str::<ServerConfig>(&raw)
                .map_err(|e| format!("failed to parse kf.toml: {e}"))?
        } else {
            Self::default()
        };

        cfg.apply_env();
        Ok(cfg)
    }

    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("KF_BIND_ADDR") {
            self.bind_addr = v;
        }
        if let Ok(v) = std::env::var("KF_DATABASE_PATH") {
            self.database_path = v;
        }
        if let Ok(v) = std::env::var("KF_ENFORCEMENT_MODE") {
            match v.to_ascii_lowercase().as_str() {
                "shadow" => self.enforcement_mode = EnforcementMode::Shadow,
                "enforce" => self.enforcement_mode = EnforcementMode::Enforce,
                _ => {}
            }
        }
        if let Ok(v) = std::env::var("KF_SIGNING_SECRET") {
            self.signing_secret = Some(v);
        }
        if let Ok(v) = std::env::var("KF_API_KEY") {
            self.api_key = Some(v);
        }
        if let Ok(v) = std::env::var("KF_ADMIN_KEY") {
            self.admin_key = Some(v);
        }
        if let Ok(v) = std::env::var("KF_TRUST_PROXY_HEADERS") {
            self.trust_proxy_headers = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("KF_CLOUDFLARE_TUNNEL") {
            self.cloudflare_tunnel = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("KF_TRUSTED_PROXY_IPS") {
            self.trusted_proxy_ips = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("KF_OIDC_BROKER_ENABLED") {
            self.oidc_broker.enabled = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("KF_JA4_HEADER") {
            self.ja4_header = v.to_ascii_lowercase();
        }
        if let Ok(v) = std::env::var("KF_IP_HEADER") {
            self.ip_header = v.to_ascii_lowercase();
        }
        if let Ok(v) = std::env::var("KF_GEOLITE_CITY_DB") {
            self.geolite_city_db_path = Some(v);
        }
        if let Ok(v) = std::env::var("KF_GEOLITE_ASN_DB") {
            self.geolite_asn_db_path = Some(v);
        }
        if let Ok(v) = std::env::var("KF_POCKET_ID_ENABLED") {
            self.pocket_id.enabled = matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("KF_POCKET_ID_BASE_URL") {
            self.pocket_id.base_url = Some(v);
        }
        if let Ok(v) = std::env::var("KF_POCKET_ID_API_KEY") {
            self.pocket_id.api_key = Some(v);
        }
        if let Ok(v) = std::env::var("KF_POCKET_ID_AUDIT_STREAM_TOKEN") {
            self.pocket_id.audit_stream_token = Some(v);
        }
        if let Ok(v) = std::env::var("KF_WEBHOOK_URL") {
            self.webhook.url = Some(v);
        }
        if let Ok(v) = std::env::var("KF_WEBHOOK_SECRET") {
            self.webhook.secret = Some(v);
        }
    }

    /// Check whether a TCP peer IP is trusted to inject reverse-proxy / Cloudflare Tunnel headers.
    pub fn is_trusted_proxy_peer(&self, peer: IpAddr) -> bool {
        if self.trusted_proxy_ips.is_empty() {
            return peer.is_loopback();
        }
        let peer_str = peer.to_string();
        self.trusted_proxy_ips
            .iter()
            .any(|entry| entry == "*" || entry == &peer_str || ip_matches_cidr(peer, entry))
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
