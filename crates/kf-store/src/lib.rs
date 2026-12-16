pub mod error;

pub use error::StoreError;

use kf_core::{
    AccountDevice, AuditEntry, DeviceRecord, FeedbackLabel, FeedbackSample, FrequencyTracker,
    IdentifyEvent, OnlineRiskCalibrator, PersonalLoginBaseline, RiskFeatureVector,
    RollingBehaviorTracker,
};
use kf_core::anomaly::account_seed;
use kf_core::types::SessionRecord;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Mutex;

/// Thread-safe ephemeral nonce store (single-use, TTL + bounded capacity).
pub struct NonceStore {
    inner: Mutex<NonceInner>,
    max_live: usize,
}

struct NonceInner {
    expires: HashMap<String, u64>,
    order: VecDeque<String>,
}

impl NonceStore {
    pub fn new(max_live: usize) -> Self {
        Self {
            inner: Mutex::new(NonceInner {
                expires: HashMap::new(),
                order: VecDeque::new(),
            }),
            max_live: max_live.max(1024),
        }
    }

    /// Issue a fresh random nonce valid until `now + ttl_secs`.
    pub fn issue(&self, now: u64, ttl_secs: u64) -> String {
        let nonce = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let exp = now.saturating_add(ttl_secs);
        let mut guard = self.inner.lock().expect("nonce lock");
        while guard.expires.len() >= self.max_live {
            if let Some(oldest) = guard.order.pop_front() {
                guard.expires.remove(&oldest);
            } else {
                break;
            }
        }
        guard.expires.insert(nonce.clone(), exp);
        guard.order.push_back(nonce.clone());
        nonce
    }

    /// Atomically verify and burn a one-time nonce. Returns true only if valid & unexpired.
    pub fn consume(&self, nonce: &str, now: u64) -> bool {
        let mut guard = self.inner.lock().expect("nonce lock");
        match guard.expires.remove(nonce) {
            Some(exp) => now <= exp,
            None => false,
        }
    }
}

/// Bounded in-memory cache of recent `/v1/identify` events keyed by `request_id`.
pub struct EventCache {
    inner: Mutex<EventCacheInner>,
    max_events: usize,
    ttl_secs: u64,
}

struct EventCacheInner {
    events: HashMap<String, IdentifyEvent>,
    order: VecDeque<String>,
}

impl EventCache {
    pub fn new(max_events: usize, ttl_secs: u64) -> Self {
        Self {
            inner: Mutex::new(EventCacheInner {
                events: HashMap::new(),
                order: VecDeque::new(),
            }),
            max_events: max_events.max(1024),
            ttl_secs,
        }
    }

    pub fn insert(&self, event: IdentifyEvent) {
        let mut guard = self.inner.lock().expect("event cache lock");
        while guard.events.len() >= self.max_events {
            if let Some(oldest) = guard.order.pop_front() {
                guard.events.remove(&oldest);
            } else {
                break;
            }
        }
        let id = event.request_id.clone();
        guard.events.insert(id.clone(), event);
        guard.order.push_back(id);
    }

    pub fn get(&self, request_id: &str, now: u64) -> Option<IdentifyEvent> {
        let mut guard = self.inner.lock().expect("event cache lock");
        if let Some(ev) = guard.events.get(request_id) {
            if now.saturating_sub(ev.created_at) <= self.ttl_secs {
                return Some(ev.clone());
            }
            guard.events.remove(request_id);
        }
        None
    }

    /// Atomically consume a `request_id` (prevents reusing one identify event across multiple logins).
    pub fn take(&self, request_id: &str, now: u64) -> Option<IdentifyEvent> {
        let mut guard = self.inner.lock().expect("event cache lock");
        if let Some(ev) = guard.events.remove(request_id)
            && now.saturating_sub(ev.created_at) <= self.ttl_secs
        {
            return Some(ev);
        }
        None
    }
}

/// Persistence abstraction for KeyFingerprints core state.
pub trait Store: Send + Sync {
    fn recall_candidates(
        &self,
        blocking_keys: &[String],
        hint_device_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeviceRecord>, StoreError>;
    fn get_device(&self, device_id: &str) -> Result<Option<DeviceRecord>, StoreError>;
    fn upsert_device(&self, device: &DeviceRecord) -> Result<(), StoreError>;
    fn set_device_blocked(
        &self,
        device_id: &str,
        blocked: bool,
        reason: Option<&str>,
    ) -> Result<bool, StoreError>;

    fn load_frequency_tracker(&self) -> Result<FrequencyTracker, StoreError>;
    fn save_frequency_tracker(&self, tracker: &FrequencyTracker) -> Result<(), StoreError>;

    fn list_account_devices(&self, account_id: &str) -> Result<Vec<AccountDevice>, StoreError>;
    fn upsert_account_device(&self, binding: &AccountDevice) -> Result<(), StoreError>;
    fn revoke_account_device(
        &self,
        account_id: &str,
        device_id: &str,
        revoked_at: u64,
    ) -> Result<bool, StoreError>;
    fn count_recent_device_revocations(
        &self,
        account_id: &str,
        since_ts: u64,
    ) -> Result<usize, StoreError>;

    fn upsert_session(&self, session: &SessionRecord) -> Result<(), StoreError>;
    fn get_session(&self, session_id: &str) -> Result<Option<SessionRecord>, StoreError>;
    fn list_account_sessions(&self, account_id: &str) -> Result<Vec<SessionRecord>, StoreError>;
    fn revoke_session(&self, session_id: &str) -> Result<bool, StoreError>;
    fn revoke_device_sessions(
        &self,
        account_id: Option<&str>,
        device_id: &str,
    ) -> Result<usize, StoreError>;
    fn revoke_all_account_sessions(&self, account_id: &str) -> Result<usize, StoreError>;

    fn load_account_ml(
        &self,
        account_id: &str,
        window_secs: u64,
        max_rolling_windows: usize,
    ) -> Result<(PersonalLoginBaseline, RollingBehaviorTracker), StoreError>;
    fn save_account_ml(
        &self,
        account_id: &str,
        baseline: &PersonalLoginBaseline,
        tracker: &RollingBehaviorTracker,
        updated_at: u64,
    ) -> Result<(), StoreError>;

    /// Atomic read-modify-write for account ML state under a `BEGIN IMMEDIATE` transaction
    /// so concurrent requests cannot clobber each other's baselines or rolling behavior windows.
    fn update_account_ml_dyn(
        &self,
        account_id: &str,
        window_secs: u64,
        max_rolling_windows: usize,
        updated_at: u64,
        f: &mut dyn FnMut(&mut PersonalLoginBaseline, &mut RollingBehaviorTracker),
    ) -> Result<(), StoreError>;

    fn append_audit(&self, entry: &AuditEntry) -> Result<(), StoreError>;
    fn get_audit(&self, audit_id: &str) -> Result<Option<AuditEntry>, StoreError>;
    fn list_audit(&self, account_id: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>, StoreError>;

    fn load_risk_calibrator(&self) -> Result<OnlineRiskCalibrator, StoreError>;
    fn save_risk_calibrator(&self, calibrator: &OnlineRiskCalibrator) -> Result<(), StoreError>;
    fn append_feedback(&self, sample: &FeedbackSample) -> Result<(), StoreError>;
    /// Atomically deduplicates `sample.audit_id`, inserts feedback, updates calibrator, and persists both.
    fn record_feedback_and_calibrate(
        &self,
        sample: &FeedbackSample,
    ) -> Result<OnlineRiskCalibrator, StoreError>;
    fn list_feedback(&self, limit: usize) -> Result<Vec<FeedbackSample>, StoreError>;

    /// Returns `true` if newly recorded, `false` if already seen (idempotent deduplication).
    fn mark_external_event_seen(
        &self,
        source: &str,
        external_id: &str,
        now: u64,
    ) -> Result<bool, StoreError>;
}

impl dyn Store + '_ {
    /// Typed helper over `update_account_ml_dyn` for atomic account ML read-modify-write.
    pub fn update_account_ml<R, F>(
        &self,
        account_id: &str,
        window_secs: u64,
        max_rolling_windows: usize,
        updated_at: u64,
        mut f: F,
    ) -> Result<R, StoreError>
    where
        F: FnMut(&mut PersonalLoginBaseline, &mut RollingBehaviorTracker) -> R,
    {
        let mut out: Option<R> = None;
        self.update_account_ml_dyn(
            account_id,
            window_secs,
            max_rolling_windows,
            updated_at,
            &mut |b, t| {
                out = Some(f(b, t));
            },
        )?;
        Ok(out.expect("update_account_ml closure always executes"))
    }
}

/// Embedded SQLite store (WAL mode, zero external runtime dependencies).
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                components_json TEXT NOT NULL,
                first_seen_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                seen_count INTEGER NOT NULL,
                blocked INTEGER NOT NULL DEFAULT 0,
                block_reason TEXT
            );

            CREATE TABLE IF NOT EXISTS device_blocks (
                block_key TEXT NOT NULL,
                device_id TEXT NOT NULL,
                PRIMARY KEY (block_key, device_id),
                FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_device_blocks_key ON device_blocks(block_key);

            CREATE TABLE IF NOT EXISTS kv_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS account_devices (
                account_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                label TEXT,
                bound_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                revoked_at INTEGER,
                PRIMARY KEY (account_id, device_id)
            );
            CREATE INDEX IF NOT EXISTS idx_account_devices_acc ON account_devices(account_id);

            CREATE TABLE IF NOT EXISTS device_revocations (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                revoked_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_dev_revocations_acc
                ON device_revocations(account_id, revoked_at DESC);

            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                ja4 TEXT,
                ip TEXT,
                asn TEXT,
                country TEXT,
                lat REAL,
                lon REAL,
                created_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_acc ON sessions(account_id, last_seen_at);

            CREATE TABLE IF NOT EXISTS account_ml (
                account_id TEXT PRIMARY KEY,
                baseline_json TEXT NOT NULL,
                tracker_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                account_id TEXT,
                device_id TEXT,
                event_type TEXT NOT NULL,
                decision TEXT NOT NULL,
                effective_decision TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                anomaly_rate REAL NOT NULL,
                features_json TEXT NOT NULL DEFAULT '{}',
                reasons_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_acc ON audit_events(account_id, created_at DESC);

            CREATE TABLE IF NOT EXISTS feedback_samples (
                id TEXT PRIMARY KEY,
                audit_id TEXT,
                account_id TEXT,
                label TEXT NOT NULL,
                features_json TEXT NOT NULL,
                note TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback_samples(created_at DESC);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_feedback_unique_audit
                ON feedback_samples(audit_id) WHERE audit_id IS NOT NULL;

            CREATE TABLE IF NOT EXISTS processed_external_events (
                source TEXT NOT NULL,
                external_id TEXT NOT NULL,
                processed_at INTEGER NOT NULL,
                PRIMARY KEY (source, external_id)
            );
            ",
        )?;

        // Idempotent migration for pre-existing databases created before `features_json`.
        let _ = conn.execute(
            "ALTER TABLE audit_events ADD COLUMN features_json TEXT NOT NULL DEFAULT '{}'",
            [],
        );

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }
}

fn row_to_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRecord> {
    let comp_json: String = row.get(1)?;
    let components = serde_json::from_str(&comp_json).unwrap_or_default();
    Ok(DeviceRecord {
        device_id: row.get(0)?,
        components,
        first_seen_at: row.get::<_, i64>(2)? as u64,
        last_seen_at: row.get::<_, i64>(3)? as u64,
        seen_count: row.get::<_, i64>(4)? as u64,
        blocked: row.get::<_, i64>(5)? != 0,
        block_reason: row.get(6)?,
    })
}

fn row_to_audit(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    let dec_s: String = r.get(4)?;
    let eff_s: String = r.get(5)?;
    let feat_s: String = r.get(8)?;
    let reasons_s: String = r.get(9)?;
    Ok(AuditEntry {
        id: r.get(0)?,
        account_id: r.get(1)?,
        device_id: r.get(2)?,
        event_type: r.get(3)?,
        decision: serde_json::from_str(&dec_s).unwrap_or(kf_core::Decision::Allow),
        effective_decision: serde_json::from_str(&eff_s).unwrap_or(kf_core::Decision::Allow),
        risk_score: r.get::<_, i64>(6)? as u32,
        anomaly_rate: r.get(7)?,
        features: serde_json::from_str(&feat_s).unwrap_or_default(),
        reasons: serde_json::from_str(&reasons_s).unwrap_or_default(),
        created_at: r.get::<_, i64>(10)? as u64,
    })
}

fn row_to_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        session_id: row.get(0)?,
        account_id: row.get(1)?,
        device_id: row.get(2)?,
        ja4: row.get(3)?,
        ip: row.get(4)?,
        asn: row.get(5)?,
        country: row.get(6)?,
        lat: row.get(7)?,
        lon: row.get(8)?,
        created_at: row.get::<_, i64>(9)? as u64,
        last_seen_at: row.get::<_, i64>(10)? as u64,
        revoked: row.get::<_, i64>(11)? != 0,
    })
}

impl Store for SqliteStore {
    fn recall_candidates(
        &self,
        blocking_keys: &[String],
        hint_device_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeviceRecord>, StoreError> {
        let conn = self.lock()?;
        let mut ids: HashSet<String> = HashSet::new();
        if let Some(hint) = hint_device_id {
            ids.insert(hint.to_string());
        }

        let mut stmt =
            conn.prepare_cached("SELECT device_id FROM device_blocks WHERE block_key = ?1 LIMIT ?2")?;
        for key in blocking_keys {
            let rows = stmt.query_map(params![key, limit as i64], |r| r.get::<_, String>(0))?;
            for id in rows.flatten() {
                ids.insert(id);
                if ids.len() >= limit {
                    break;
                }
            }
            if ids.len() >= limit {
                break;
            }
        }

        let mut out = Vec::with_capacity(ids.len());
        let mut dev_stmt = conn.prepare_cached(
            "SELECT device_id, components_json, first_seen_at, last_seen_at, seen_count, blocked, block_reason
             FROM devices WHERE device_id = ?1",
        )?;
        for id in ids {
            if let Some(dev) = dev_stmt.query_row(params![id], row_to_device).optional()? {
                out.push(dev);
            }
        }
        Ok(out)
    }

    fn get_device(&self, device_id: &str) -> Result<Option<DeviceRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT device_id, components_json, first_seen_at, last_seen_at, seen_count, blocked, block_reason
             FROM devices WHERE device_id = ?1",
        )?;
        Ok(stmt.query_row(params![device_id], row_to_device).optional()?)
    }

    fn upsert_device(&self, device: &DeviceRecord) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let comp_json = serde_json::to_string(&device.components)?;
        tx.execute(
            "INSERT INTO devices (device_id, components_json, first_seen_at, last_seen_at, seen_count, blocked, block_reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(device_id) DO UPDATE SET
                components_json = excluded.components_json,
                last_seen_at = excluded.last_seen_at,
                seen_count = excluded.seen_count,
                blocked = excluded.blocked,
                block_reason = excluded.block_reason",
            params![
                device.device_id,
                comp_json,
                device.first_seen_at as i64,
                device.last_seen_at as i64,
                device.seen_count as i64,
                i64::from(device.blocked),
                device.block_reason
            ],
        )?;

        {
            let mut blk = tx.prepare_cached(
                "INSERT OR IGNORE INTO device_blocks (block_key, device_id) VALUES (?1, ?2)",
            )?;
            for key in device.components.blocking_keys() {
                blk.execute(params![key, device.device_id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn set_device_blocked(
        &self,
        device_id: &str,
        blocked: bool,
        reason: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE devices SET blocked = ?2, block_reason = ?3 WHERE device_id = ?1",
            params![device_id, i64::from(blocked), reason],
        )?;
        if blocked && n > 0 {
            tx.execute(
                "UPDATE sessions SET revoked = 1 WHERE device_id = ?1 AND revoked = 0",
                params![device_id],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    fn load_frequency_tracker(&self) -> Result<FrequencyTracker, StoreError> {
        let conn = self.lock()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT v FROM kv_meta WHERE k = 'frequency_tracker'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Ok(FrequencyTracker::new(100_000)),
        }
    }

    fn save_frequency_tracker(&self, tracker: &FrequencyTracker) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let raw = serde_json::to_string(tracker)?;
        conn.execute(
            "INSERT INTO kv_meta (k, v) VALUES ('frequency_tracker', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![raw],
        )?;
        Ok(())
    }

    fn list_account_devices(&self, account_id: &str) -> Result<Vec<AccountDevice>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT account_id, device_id, label, bound_at, last_seen_at, revoked_at
             FROM account_devices WHERE account_id = ?1 ORDER BY bound_at ASC",
        )?;
        let rows = stmt.query_map(params![account_id], |r| {
            Ok(AccountDevice {
                account_id: r.get(0)?,
                device_id: r.get(1)?,
                label: r.get(2)?,
                bound_at: r.get::<_, i64>(3)? as u64,
                last_seen_at: r.get::<_, i64>(4)? as u64,
                revoked_at: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn upsert_account_device(&self, binding: &AccountDevice) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO account_devices (account_id, device_id, label, bound_at, last_seen_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(account_id, device_id) DO UPDATE SET
                label = COALESCE(excluded.label, account_devices.label),
                last_seen_at = excluded.last_seen_at,
                revoked_at = excluded.revoked_at",
            params![
                binding.account_id,
                binding.device_id,
                binding.label,
                binding.bound_at as i64,
                binding.last_seen_at as i64,
                binding.revoked_at.map(|v| v as i64),
            ],
        )?;
        Ok(())
    }

    fn revoke_account_device(
        &self,
        account_id: &str,
        device_id: &str,
        revoked_at: u64,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE account_devices SET revoked_at = ?3
             WHERE account_id = ?1 AND device_id = ?2 AND revoked_at IS NULL",
            params![account_id, device_id, revoked_at as i64],
        )?;
        if n > 0 {
            let rev_id = format!("rev_{}", uuid::Uuid::new_v4().simple());
            tx.execute(
                "INSERT INTO device_revocations (id, account_id, device_id, revoked_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![rev_id, account_id, device_id, revoked_at as i64],
            )?;
            // Cascade revocation to all active sessions bound to this account+device.
            tx.execute(
                "UPDATE sessions SET revoked = 1
                 WHERE account_id = ?1 AND device_id = ?2 AND revoked = 0",
                params![account_id, device_id],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    fn count_recent_device_revocations(
        &self,
        account_id: &str,
        since_ts: u64,
    ) -> Result<usize, StoreError> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM device_revocations WHERE account_id = ?1 AND revoked_at >= ?2",
            params![account_id, since_ts as i64],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    fn upsert_session(&self, s: &SessionRecord) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sessions (session_id, account_id, device_id, ja4, ip, asn, country, lat, lon, created_at, last_seen_at, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(session_id) DO UPDATE SET
                ja4 = COALESCE(excluded.ja4, sessions.ja4),
                ip = COALESCE(excluded.ip, sessions.ip),
                asn = COALESCE(excluded.asn, sessions.asn),
                country = COALESCE(excluded.country, sessions.country),
                lat = COALESCE(excluded.lat, sessions.lat),
                lon = COALESCE(excluded.lon, sessions.lon),
                last_seen_at = excluded.last_seen_at,
                revoked = excluded.revoked",
            params![
                s.session_id,
                s.account_id,
                s.device_id,
                s.ja4,
                s.ip,
                s.asn,
                s.country,
                s.lat,
                s.lon,
                s.created_at as i64,
                s.last_seen_at as i64,
                i64::from(s.revoked),
            ],
        )?;
        Ok(())
    }

    fn get_session(&self, session_id: &str) -> Result<Option<SessionRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT session_id, account_id, device_id, ja4, ip, asn, country, lat, lon, created_at, last_seen_at, revoked
             FROM sessions WHERE session_id = ?1",
        )?;
        Ok(stmt.query_row(params![session_id], row_to_session).optional()?)
    }

    fn list_account_sessions(&self, account_id: &str) -> Result<Vec<SessionRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT session_id, account_id, device_id, ja4, ip, asn, country, lat, lon, created_at, last_seen_at, revoked
             FROM sessions WHERE account_id = ?1 ORDER BY last_seen_at DESC LIMIT 64",
        )?;
        let rows = stmt.query_map(params![account_id], row_to_session)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn revoke_session(&self, session_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE sessions SET revoked = 1 WHERE session_id = ?1 AND revoked = 0",
            params![session_id],
        )?;
        Ok(n > 0)
    }

    fn revoke_device_sessions(
        &self,
        account_id: Option<&str>,
        device_id: &str,
    ) -> Result<usize, StoreError> {
        let conn = self.lock()?;
        let n = if let Some(acc) = account_id {
            conn.execute(
                "UPDATE sessions SET revoked = 1
                 WHERE account_id = ?1 AND device_id = ?2 AND revoked = 0",
                params![acc, device_id],
            )?
        } else {
            conn.execute(
                "UPDATE sessions SET revoked = 1 WHERE device_id = ?1 AND revoked = 0",
                params![device_id],
            )?
        };
        Ok(n)
    }

    fn revoke_all_account_sessions(&self, account_id: &str) -> Result<usize, StoreError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE sessions SET revoked = 1 WHERE account_id = ?1 AND revoked = 0",
            params![account_id],
        )?;
        Ok(n)
    }

    fn load_account_ml(
        &self,
        account_id: &str,
        window_secs: u64,
        max_rolling_windows: usize,
    ) -> Result<(PersonalLoginBaseline, RollingBehaviorTracker), StoreError> {
        let conn = self.lock()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT baseline_json, tracker_json FROM account_ml WHERE account_id = ?1",
                params![account_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((b_json, t_json)) => Ok((
                serde_json::from_str(&b_json)?,
                serde_json::from_str(&t_json)?,
            )),
            None => Ok((
                PersonalLoginBaseline::new(),
                RollingBehaviorTracker::new(
                    account_seed(account_id),
                    window_secs,
                    max_rolling_windows,
                ),
            )),
        }
    }

    fn save_account_ml(
        &self,
        account_id: &str,
        baseline: &PersonalLoginBaseline,
        tracker: &RollingBehaviorTracker,
        updated_at: u64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let b_json = serde_json::to_string(baseline)?;
        let t_json = serde_json::to_string(tracker)?;
        conn.execute(
            "INSERT INTO account_ml (account_id, baseline_json, tracker_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id) DO UPDATE SET
                baseline_json = excluded.baseline_json,
                tracker_json = excluded.tracker_json,
                updated_at = excluded.updated_at",
            params![account_id, b_json, t_json, updated_at as i64],
        )?;
        Ok(())
    }

    fn update_account_ml_dyn(
        &self,
        account_id: &str,
        window_secs: u64,
        max_rolling_windows: usize,
        updated_at: u64,
        f: &mut dyn FnMut(&mut PersonalLoginBaseline, &mut RollingBehaviorTracker),
    ) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT baseline_json, tracker_json FROM account_ml WHERE account_id = ?1",
                params![account_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let (mut baseline, mut tracker) = match row {
            Some((b_json, t_json)) => (
                serde_json::from_str(&b_json)?,
                serde_json::from_str(&t_json)?,
            ),
            None => (
                PersonalLoginBaseline::new(),
                RollingBehaviorTracker::new(
                    account_seed(account_id),
                    window_secs,
                    max_rolling_windows,
                ),
            ),
        };

        f(&mut baseline, &mut tracker);

        let b_json = serde_json::to_string(&baseline)?;
        let t_json = serde_json::to_string(&tracker)?;
        tx.execute(
            "INSERT INTO account_ml (account_id, baseline_json, tracker_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id) DO UPDATE SET
                baseline_json = excluded.baseline_json,
                tracker_json = excluded.tracker_json,
                updated_at = excluded.updated_at",
            params![account_id, b_json, t_json, updated_at as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn append_audit(&self, entry: &AuditEntry) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let decision = serde_json::to_string(&entry.decision)?;
        let effective = serde_json::to_string(&entry.effective_decision)?;
        let features_json = serde_json::to_string(&entry.features)?;
        let reasons_json = serde_json::to_string(&entry.reasons)?;
        conn.execute(
            "INSERT INTO audit_events (id, account_id, device_id, event_type, decision, effective_decision, risk_score, anomaly_rate, features_json, reasons_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                entry.id,
                entry.account_id,
                entry.device_id,
                entry.event_type,
                decision,
                effective,
                entry.risk_score as i64,
                entry.anomaly_rate,
                features_json,
                reasons_json,
                entry.created_at as i64,
            ],
        )?;
        Ok(())
    }

    fn get_audit(&self, audit_id: &str) -> Result<Option<AuditEntry>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, account_id, device_id, event_type, decision, effective_decision, risk_score, anomaly_rate, features_json, reasons_json, created_at
             FROM audit_events WHERE id = ?1",
        )?;
        Ok(stmt.query_row(params![audit_id], row_to_audit).optional()?)
    }

    fn list_audit(&self, account_id: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self.lock()?;
        let limit = limit.clamp(1, 500) as i64;
        let mut out = Vec::new();
        if let Some(acc) = account_id {
            let mut stmt = conn.prepare_cached(
                "SELECT id, account_id, device_id, event_type, decision, effective_decision, risk_score, anomaly_rate, features_json, reasons_json, created_at
                 FROM audit_events WHERE account_id = ?1 ORDER BY created_at DESC LIMIT ?2",
            )?;
            for row in stmt.query_map(params![acc, limit], row_to_audit)? {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "SELECT id, account_id, device_id, event_type, decision, effective_decision, risk_score, anomaly_rate, features_json, reasons_json, created_at
                 FROM audit_events ORDER BY created_at DESC LIMIT ?1",
            )?;
            for row in stmt.query_map(params![limit], row_to_audit)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    fn load_risk_calibrator(&self) -> Result<OnlineRiskCalibrator, StoreError> {
        let conn = self.lock()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT v FROM kv_meta WHERE k = 'risk_calibrator'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Ok(OnlineRiskCalibrator::new()),
        }
    }

    fn save_risk_calibrator(&self, calibrator: &OnlineRiskCalibrator) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let raw = serde_json::to_string(calibrator)?;
        conn.execute(
            "INSERT INTO kv_meta (k, v) VALUES ('risk_calibrator', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![raw],
        )?;
        Ok(())
    }

    fn append_feedback(&self, sample: &FeedbackSample) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let label = serde_json::to_string(&sample.label)?;
        let features_json = serde_json::to_string(&sample.features)?;
        conn.execute(
            "INSERT INTO feedback_samples (id, audit_id, account_id, label, features_json, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                sample.id,
                sample.audit_id,
                sample.account_id,
                label,
                features_json,
                sample.note,
                sample.created_at as i64,
            ],
        )?;
        Ok(())
    }

    fn record_feedback_and_calibrate(
        &self,
        sample: &FeedbackSample,
    ) -> Result<OnlineRiskCalibrator, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(aid) = &sample.audit_id {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM feedback_samples WHERE audit_id = ?1 LIMIT 1",
                    params![aid],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Err(StoreError::DuplicateFeedback(aid.clone()));
            }
        }

        let label = serde_json::to_string(&sample.label)?;
        let features_json = serde_json::to_string(&sample.features)?;
        tx.execute(
            "INSERT INTO feedback_samples (id, audit_id, account_id, label, features_json, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                sample.id,
                sample.audit_id,
                sample.account_id,
                label,
                features_json,
                sample.note,
                sample.created_at as i64,
            ],
        )?;

        let raw: Option<String> = tx
            .query_row(
                "SELECT v FROM kv_meta WHERE k = 'risk_calibrator'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let mut cal: OnlineRiskCalibrator = match raw {
            Some(s) => serde_json::from_str(&s)?,
            None => OnlineRiskCalibrator::new(),
        };
        cal.update(&sample.features, sample.label);

        let updated_raw = serde_json::to_string(&cal)?;
        tx.execute(
            "INSERT INTO kv_meta (k, v) VALUES ('risk_calibrator', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![updated_raw],
        )?;
        tx.commit()?;
        Ok(cal)
    }

    fn list_feedback(&self, limit: usize) -> Result<Vec<FeedbackSample>, StoreError> {
        let conn = self.lock()?;
        let limit = limit.clamp(1, 2000) as i64;
        let mut stmt = conn.prepare_cached(
            "SELECT id, audit_id, account_id, label, features_json, note, created_at
             FROM feedback_samples ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            let label_s: String = r.get(3)?;
            let feat_s: String = r.get(4)?;
            Ok(FeedbackSample {
                id: r.get(0)?,
                audit_id: r.get(1)?,
                account_id: r.get(2)?,
                label: serde_json::from_str(&label_s).unwrap_or(FeedbackLabel::FalsePositive),
                features: serde_json::from_str::<RiskFeatureVector>(&feat_s).unwrap_or_default(),
                note: r.get(5)?,
                created_at: r.get::<_, i64>(6)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn mark_external_event_seen(
        &self,
        source: &str,
        external_id: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "INSERT OR IGNORE INTO processed_external_events (source, external_id, processed_at)
             VALUES (?1, ?2, ?3)",
            params![source, external_id, now as i64],
        )?;
        Ok(n > 0)
    }
}
