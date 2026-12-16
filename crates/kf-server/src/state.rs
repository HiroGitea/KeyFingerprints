use crate::config::ServerConfig;
use crate::webhook::WebhookDispatcher;
use kf_core::{FrequencyTracker, OnlineRiskCalibrator};
use kf_geo::GeoLookup;
use kf_pocketid::PocketIdClient;
use kf_store::{EventCache, NonceStore, Store};
use rand::RngCore;
use std::sync::{Arc, Mutex};

pub struct AppState {
    pub store: Arc<dyn Store>,
    pub geo: Arc<GeoLookup>,
    pub nonces: Arc<NonceStore>,
    pub events: Arc<EventCache>,
    pub freq: Mutex<FrequencyTracker>,
    pub calibrator: Mutex<OnlineRiskCalibrator>,
    pub config: ServerConfig,
    pub signing_secret: Vec<u8>,
    pub pocket_id_client: Option<PocketIdClient>,
    pub webhook: Option<WebhookDispatcher>,
}

impl AppState {
    pub fn new(store: Arc<dyn Store>, config: ServerConfig) -> Result<Self, kf_store::StoreError> {
        let freq = store.load_frequency_tracker()?;
        let calibrator = store.load_risk_calibrator()?;
        let geo = GeoLookup::from_paths(
            config.geolite_city_db_path.as_deref(),
            config.geolite_asn_db_path.as_deref(),
        )
        .unwrap_or_else(|err| {
            tracing::warn!(error = %err, "failed loading GeoLite2 MMDB; continuing without offline GeoIP");
            GeoLookup::empty()
        });
        let signing_secret = match &config.signing_secret {
            Some(s) if !s.is_empty() => s.as_bytes().to_vec(),
            _ => {
                let mut buf = vec![0u8; 32];
                rand::thread_rng().fill_bytes(&mut buf);
                buf
            }
        };

        let pocket_id_client = if config.pocket_id.enabled {
            PocketIdClient::from_config(&config.pocket_id)
        } else {
            None
        };
        let webhook = WebhookDispatcher::from_config(&config.webhook);
        let event_ttl = config.policy.event_ttl_secs;

        Ok(Self {
            store,
            geo: Arc::new(geo),
            nonces: Arc::new(NonceStore::new(200_000)),
            events: Arc::new(EventCache::new(100_000, event_ttl)),
            freq: Mutex::new(freq),
            calibrator: Mutex::new(calibrator),
            config,
            signing_secret,
            pocket_id_client,
            webhook,
        })
    }
}
