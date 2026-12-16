use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid or expired nonce")]
    InvalidNonce,
    #[error("request timestamp outside allowed skew window")]
    TimestampSkew,
    #[error("identify event not found: {0}")]
    EventNotFound(String),
    #[error("invalid device token")]
    InvalidDeviceToken,
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
