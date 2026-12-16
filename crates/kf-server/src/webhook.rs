use crate::config::WebhookConfig;
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::Serialize;
use sha2::Sha256;
use std::time::Duration;
use tracing::warn;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct WebhookDispatcher {
    url: String,
    secret: Option<String>,
    client: Client,
}

impl WebhookDispatcher {
    pub fn from_config(cfg: &WebhookConfig) -> Option<Self> {
        let url = cfg.url.as_ref()?.trim().to_string();
        if url.is_empty() {
            return None;
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .ok()?;
        Some(Self {
            url,
            secret: cfg.secret.clone(),
            client,
        })
    }

    /// Spawn non-blocking signed webhook delivery so alert fan-out never stalls auth latency.
    pub fn emit_async<T: Serialize>(&self, event_name: &'static str, payload: &T) {
        let Ok(body) = serde_json::to_vec(&serde_json::json!({
            "event": event_name,
            "data": payload,
        })) else {
            return;
        };

        let url = self.url.clone();
        let secret = self.secret.clone();
        let client = self.client.clone();

        tokio::spawn(async move {
            let mut req = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("X-KF-Event", event_name);

            if let Some(sec) = secret {
                let mut mac =
                    HmacSha256::new_from_slice(sec.as_bytes()).expect("HMAC accepts any key size");
                mac.update(&body);
                let sig = hex::encode(mac.finalize().into_bytes());
                req = req.header("X-KF-Signature", format!("sha256={sig}"));
            }

            if let Err(err) = req.body(body).send().await {
                warn!(event = event_name, error = %err, "failed to deliver KeyFingerprints webhook");
            }
        });
    }
}
