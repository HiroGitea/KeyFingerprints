use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("internal lock poisoned")]
    LockPoisoned,
    #[error("feedback already submitted for audit_id '{0}'")]
    DuplicateFeedback(String),
}
