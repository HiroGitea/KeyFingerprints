pub mod anomaly;
pub mod error;
pub mod fingerprint;
pub mod risk;
pub mod types;

pub use anomaly::{
    HalfSpaceForest, OnlineRiskCalibrator, PersonalLoginBaseline, RollingBehaviorTracker,
};
pub use error::CoreError;
pub use fingerprint::{
    FrequencyTracker, MatchDecision, MatchOutput, cross_check_signals, match_device,
    sign_device_token, verify_device_token,
};
pub use risk::{
    AssessmentContext, SessionVerifyOutcome, evaluate_assessment, haversine_km,
    verify_session_binding,
};
pub use types::*;

use std::time::{SystemTime, UNIX_EPOCH};

/// Current UTC Unix timestamp in seconds.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
