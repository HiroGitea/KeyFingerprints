use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownstreamClient {
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_refresh: bool,
}

impl DownstreamClient {
    pub fn allows_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|u| u == uri)
    }

    pub fn verify_secret(&self, provided: Option<&str>) -> bool {
        match &self.client_secret {
            None => true, // Public PKCE client
            Some(expected) => match provided {
                Some(given) => expected.as_bytes().ct_eq(given.as_bytes()).into(),
                None => false,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcBrokerConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Public base URL where this broker is mounted (e.g. `https://guard.example.com/oidc`).
    #[serde(default = "default_issuer")]
    pub issuer_url: String,
    /// Base URL where `/sdk/kf-collector.js`, `/v1/challenge`, `/v1/identify` are served.
    /// Defaults to same origin (`""`).
    #[serde(default)]
    pub sdk_base_url: String,
    /// Expected upstream OIDC `iss` claim (e.g. `https://id.example.com`).
    #[serde(default)]
    pub upstream_issuer: Option<String>,
    /// Upstream JWKS URI (e.g. `https://id.example.com/.well-known/jwks.json`) for RS256/ES256 ID token verification.
    #[serde(default)]
    pub upstream_jwks_uri: Option<String>,
    /// Upstream OIDC IdP authorization endpoint (e.g. `https://id.example.com/authorize`).
    #[serde(default)]
    pub upstream_authorize_url: String,
    /// Upstream OIDC IdP token endpoint (e.g. `https://id.example.com/api/oidc/token`).
    #[serde(default)]
    pub upstream_token_url: String,
    /// Optional upstream UserInfo endpoint (used if upstream ID token lacks email/name).
    #[serde(default)]
    pub upstream_userinfo_url: Option<String>,
    #[serde(default)]
    pub upstream_client_id: String,
    #[serde(default)]
    pub upstream_client_secret: Option<String>,
    #[serde(default = "default_upstream_scope")]
    pub upstream_scope: String,
    /// Require browser fingerprint challenge interstitial before redirecting to upstream IdP.
    #[serde(default = "default_true")]
    pub require_fingerprint_challenge: bool,
    #[serde(default = "default_code_ttl")]
    pub code_ttl_secs: u64,
    #[serde(default = "default_access_ttl")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_ttl")]
    pub refresh_token_ttl_secs: u64,
    #[serde(default)]
    pub clients: Vec<DownstreamClient>,
}

fn default_true() -> bool {
    true
}
fn default_issuer() -> String {
    "http://127.0.0.1:8080/oidc".to_string()
}
fn default_upstream_scope() -> String {
    "openid profile email".to_string()
}
fn default_code_ttl() -> u64 {
    120
}
fn default_access_ttl() -> u64 {
    3600
}
fn default_refresh_ttl() -> u64 {
    30 * 86_400
}

impl Default for OidcBrokerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer_url: default_issuer(),
            sdk_base_url: String::new(),
            upstream_issuer: None,
            upstream_jwks_uri: None,
            upstream_authorize_url: String::new(),
            upstream_token_url: String::new(),
            upstream_userinfo_url: None,
            upstream_client_id: String::new(),
            upstream_client_secret: None,
            upstream_scope: default_upstream_scope(),
            require_fingerprint_challenge: true,
            code_ttl_secs: default_code_ttl(),
            access_token_ttl_secs: default_access_ttl(),
            refresh_token_ttl_secs: default_refresh_ttl(),
            clients: Vec::new(),
        }
    }
}

impl OidcBrokerConfig {
    pub fn find_client(&self, client_id: &str) -> Option<&DownstreamClient> {
        self.clients.iter().find(|c| c.client_id == client_id)
    }

    pub fn trimmed_issuer(&self) -> &str {
        self.issuer_url.trim_end_matches('/')
    }
}
