use crate::types::{
    BehaviorEvent, BehaviorIngestResult, Decision, EnforcementMode, FeedbackLabel, PassiveSignals,
    PolicyConfig, RiskFeatureVector, RiskReason,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::f64::consts::PI;

/// Number of continuous behavioral dimensions fed into Half-Space Trees.
pub const FEATURE_DIM: usize = 7;

/// Default exponential decay half-life (30 days in seconds) so moved cities/new ISPs fade gracefully.
pub const DEFAULT_HALF_LIFE_SECS: u64 = 30 * 86_400;

/// Compute exponential decay factor `2^(-dt / half_life)` for elapsed time.
pub fn decay_factor(last_ts: Option<u64>, now: u64, half_life_secs: u64) -> f64 {
    let Some(prev) = last_ts else {
        return 1.0;
    };
    if now <= prev || half_life_secs == 0 {
        return 1.0;
    }
    let dt = (now - prev) as f64;
    2.0_f64.powf(-dt / half_life_secs as f64)
}

/// Von Mises circular kernel on a 24-hour clock (`kappa = 3.0`), normalized to `(0, 1]`.
fn circular_hour_kernel(h1: usize, h2: usize, kappa: f64) -> f64 {
    let diff = (h1 as f64 - h2 as f64) * (2.0 * PI / 24.0);
    (kappa * (diff.cos() - 1.0)).exp()
}

/// Empirical-Bayes personal login & behavior baseline for a single account.
///
/// Design invariants:
/// - **Unconditional EWMA time decay**: every forward timestamp step decays historical weights by
///   `2^(-dt / half_life)` without skipping short intervals, preventing high-frequency drift lock-in.
/// - **Circular Von Mises circadian + weekday/weekend profile**: combines smooth 24h wrap-around
///   affinity with weekday-vs-weekend activity preference from the 168-slot week histogram.
/// - **Poison-free Markov & schedule updates**: `score_behavior` is strictly read-only;
///   `record_behavior` is only called on non-anomalous single-device events so attacks cannot
///   normalize themselves into the baseline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonalLoginBaseline {
    pub total_logins: u64,
    #[serde(default)]
    pub total_login_weight: f64,
    #[serde(default)]
    pub last_login_ts: Option<u64>,
    #[serde(default = "default_half_life")]
    pub half_life_secs: u64,
    #[serde(default)]
    pub device_counts: HashMap<String, f64>,
    #[serde(default)]
    pub asn_counts: HashMap<String, f64>,
    #[serde(default)]
    pub country_counts: HashMap<String, f64>,
    #[serde(default)]
    pub ja4_counts: HashMap<String, f64>,
    /// Exponentially decayed 24-hour UTC circadian weights (`0..24`).
    #[serde(default)]
    pub hour_counts: [f64; 24],
    /// Exponentially decayed 7-day × 24-hour activity weights (`day_of_week * 24 + hour`).
    #[serde(default)]
    pub week_hour_counts: Vec<f64>,
    pub total_behavior_events: u64,
    #[serde(default)]
    pub total_behavior_weight: f64,
    #[serde(default)]
    pub last_behavior_ts: Option<u64>,
    /// Time-decayed 1st-order Markov transitions: `prev_route -> (next_route -> weight)`.
    #[serde(default)]
    pub markov_transitions: HashMap<String, HashMap<String, f64>>,
    #[serde(default)]
    pub last_route: Option<String>,
}

fn default_half_life() -> u64 {
    DEFAULT_HALF_LIFE_SECS
}

impl Default for PersonalLoginBaseline {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Default)]
pub struct LoginAnomalyEval {
    pub score: u32,
    pub mature: bool,
    pub reasons: Vec<RiskReason>,
}

impl PersonalLoginBaseline {
    pub fn new() -> Self {
        Self {
            total_logins: 0,
            total_login_weight: 0.0,
            last_login_ts: None,
            half_life_secs: DEFAULT_HALF_LIFE_SECS,
            device_counts: HashMap::new(),
            asn_counts: HashMap::new(),
            country_counts: HashMap::new(),
            ja4_counts: HashMap::new(),
            hour_counts: [0.0; 24],
            week_hour_counts: vec![0.0; 168],
            total_behavior_events: 0,
            total_behavior_weight: 0.0,
            last_behavior_ts: None,
            markov_transitions: HashMap::new(),
            last_route: None,
        }
    }

    fn ensure_week_vec(&mut self) {
        if self.week_hour_counts.len() != 168 {
            self.week_hour_counts.resize(168, 0.0);
        }
    }

    /// Circular Von Mises circadian affinity in `[0.0, 1.0]` at UTC `hour`.
    pub fn circular_hour_affinity(&self, hour: usize) -> f64 {
        let total: f64 = self.hour_counts.iter().sum();
        if total <= 1e-6 {
            return 1.0;
        }
        let weighted: f64 = self
            .hour_counts
            .iter()
            .enumerate()
            .map(|(h, &w)| w * circular_hour_kernel(hour, h, 3.0))
            .sum();
        (weighted / total).clamp(0.0, 1.0)
    }

    /// Evaluate how surprising a login attempt is against this account's time-decayed history.
    pub fn score_login(
        &self,
        device_id: Option<&str>,
        passive: &PassiveSignals,
        timestamp: u64,
        min_baseline_events: u64,
    ) -> LoginAnomalyEval {
        let mature = self.total_logins >= min_baseline_events;
        if self.total_logins == 0 {
            return LoginAnomalyEval {
                score: 0,
                mature: false,
                reasons: Vec::new(),
            };
        }

        let decay = decay_factor(self.last_login_ts, timestamp, self.half_life_secs);
        let eff_total = (self.total_login_weight * decay).max(1e-6);

        let recency_confidence = (eff_total / (eff_total + 0.75)).clamp(0.25, 1.0);
        let maturity_factor = if mature {
            recency_confidence
        } else {
            (self.total_logins as f64 / min_baseline_events.max(1) as f64).clamp(0.25, 1.0)
                * recency_confidence
        };

        let mut total_points = 0.0_f64;
        let mut reasons = Vec::new();

        // 1. Decayed device rarity
        if let Some(dev) = device_id {
            let w = self.device_counts.get(dev).copied().unwrap_or(0.0) * decay;
            let share = w / eff_total;
            if w < 0.15 {
                let prob =
                    (w + 0.5) / (eff_total + (self.device_counts.len().max(1) as f64 + 1.0));
                let pts = (24.0 * maturity_factor).round() as u32;
                total_points += pts as f64;
                reasons.push(RiskReason {
                    signal: "baseline_unseen_device".to_string(),
                    contribution: pts,
                    hard_rule: false,
                    detail: format!(
                        "device absent or faded from decayed login history (share={share:.3}, posterior={prob:.3})"
                    ),
                });
            }
        }

        // 2. Decayed ASN rarity
        if let Some(asn) = &passive.asn {
            let w = self.asn_counts.get(asn).copied().unwrap_or(0.0) * decay;
            if w < 0.15 && !self.asn_counts.is_empty() {
                let pts = (22.0 * maturity_factor).round() as u32;
                total_points += pts as f64;
                reasons.push(RiskReason {
                    signal: "baseline_new_asn".to_string(),
                    contribution: pts,
                    hard_rule: false,
                    detail: format!("ASN {asn} rare/unseen in decayed account history"),
                });
            }
        }

        // 3. Decayed Country rarity
        if let Some(country) = &passive.country {
            let w = self.country_counts.get(country).copied().unwrap_or(0.0) * decay;
            if w < 0.15 && !self.country_counts.is_empty() {
                let pts = (20.0 * maturity_factor).round() as u32;
                total_points += pts as f64;
                reasons.push(RiskReason {
                    signal: "baseline_new_country".to_string(),
                    contribution: pts,
                    hard_rule: false,
                    detail: format!("country {country} rare/unseen in decayed account history"),
                });
            }
        }

        // 4. Decayed TLS JA4 rarity
        if let Some(ja4) = &passive.ja4 {
            let w = self.ja4_counts.get(ja4).copied().unwrap_or(0.0) * decay;
            if w < 0.15 && !self.ja4_counts.is_empty() {
                let pts = (18.0 * maturity_factor).round() as u32;
                total_points += pts as f64;
                reasons.push(RiskReason {
                    signal: "baseline_new_ja4".to_string(),
                    contribution: pts,
                    hard_rule: false,
                    detail: "TLS JA4 fingerprint unseen in decayed account history".to_string(),
                });
            }
        }

        // 5. Circular Von Mises circadian deviation
        if mature {
            let hour = ((timestamp / 3600) % 24) as usize;
            let affinity = self.circular_hour_affinity(hour);
            if affinity < 0.12 {
                let pts = ((1.0 - affinity / 0.12) * 16.0 * recency_confidence)
                    .round()
                    .max(6.0) as u32;
                total_points += pts as f64;
                reasons.push(RiskReason {
                    signal: "baseline_unusual_hour".to_string(),
                    contribution: pts,
                    hard_rule: false,
                    detail: format!(
                        "UTC {hour:02}:00 has low circular circadian affinity ({affinity:.3})"
                    ),
                });
            }
        }

        LoginAnomalyEval {
            score: (total_points.round() as u32).min(100),
            mature,
            reasons,
        }
    }

    /// Apply unconditional exponential time-decay and record an accepted login.
    pub fn record_login(
        &mut self,
        device_id: Option<&str>,
        passive: &PassiveSignals,
        timestamp: u64,
    ) {
        let decay = decay_factor(self.last_login_ts, timestamp, self.half_life_secs);
        if decay < 1.0 {
            self.total_login_weight *= decay;
            decay_map(&mut self.device_counts, decay);
            decay_map(&mut self.asn_counts, decay);
            decay_map(&mut self.country_counts, decay);
            decay_map(&mut self.ja4_counts, decay);
            for h in &mut self.hour_counts {
                *h *= decay;
            }
        }

        self.total_logins = self.total_logins.saturating_add(1);
        self.total_login_weight += 1.0;
        self.last_login_ts = Some(
            self.last_login_ts
                .map(|prev| prev.max(timestamp))
                .unwrap_or(timestamp),
        );

        if let Some(dev) = device_id {
            add_weight_bounded(&mut self.device_counts, dev, 1.0, 64);
        }
        if let Some(asn) = &passive.asn {
            add_weight_bounded(&mut self.asn_counts, asn, 1.0, 64);
        }
        if let Some(country) = &passive.country {
            add_weight_bounded(&mut self.country_counts, country, 1.0, 64);
        }
        if let Some(ja4) = &passive.ja4 {
            add_weight_bounded(&mut self.ja4_counts, ja4, 1.0, 64);
        }
        let hour = ((timestamp / 3600) % 24) as usize;
        self.hour_counts[hour] += 1.0;
    }

    /// Read-only scoring of 1st-order Markov transition surprisal and circadian + weekday/weekend
    /// schedule deviation. Does NOT mutate baseline (poison-free).
    pub fn score_behavior(&self, route_group: &str, sensitive: bool, timestamp: u64) -> (f64, f64) {
        let decay = decay_factor(self.last_behavior_ts, timestamp, self.half_life_secs);
        let eff_weight = self.total_behavior_weight * decay;

        // 1. Combined 24h circadian Von Mises + weekday/weekend affinity (Unix epoch 1970-01-01 was Thursday)
        let total_hours = timestamp / 3600;
        let hour_of_day = (total_hours % 24) as usize;
        // 0=Mon..4=Fri, 5=Sat, 6=Sun
        let day_of_week = (((total_hours / 24) + 3) % 7) as usize;
        let is_weekend = day_of_week >= 5;

        let schedule_dev =
            if self.total_behavior_events >= 20 && eff_weight > 1.0 && self.week_hour_counts.len() == 168 {
                let mut circadian = [0.0_f64; 24];
                let mut weekday_mass = 0.0_f64;
                let mut weekend_mass = 0.0_f64;

                for (slot, &raw_w) in self.week_hour_counts.iter().enumerate() {
                    let w = raw_w * decay;
                    circadian[slot % 24] += w;
                    let slot_dow = slot / 24;
                    if slot_dow >= 5 {
                        weekend_mass += w;
                    } else {
                        weekday_mass += w;
                    }
                }
                let sum: f64 = circadian.iter().sum();
                let circadian_affinity = if sum > 1e-6 {
                    circadian
                        .iter()
                        .enumerate()
                        .map(|(h, &w)| w * circular_hour_kernel(hour_of_day, h, 3.0))
                        .sum::<f64>()
                        / sum
                } else {
                    1.0
                };

                // Weekday-vs-weekend deviation (e.g. strictly weekday enterprise user active on Sunday)
                let week_total = (weekday_mass + weekend_mass).max(1e-6);
                let day_type_share = if is_weekend {
                    weekend_mass / week_total
                } else {
                    weekday_mass / week_total
                };
                // Expected uniform share: 2/7 ≈ 0.286 for weekend, 5/7 ≈ 0.714 for weekday.
                let expected = if is_weekend { 2.0 / 7.0 } else { 5.0 / 7.0 };
                let day_type_dev = if day_type_share < expected * 0.12 {
                    0.70
                } else {
                    0.0
                };

                let circadian_dev = (1.0 - circadian_affinity).powf(2.0).clamp(0.0, 0.98);
                (0.75 * circadian_dev + 0.25 * day_type_dev).clamp(0.0, 0.98)
            } else {
                0.0
            };

        // 2. Time-decayed 1st-order Markov transition surprisal
        let markov_surprisal = if let Some(prev_route) = &self.last_route {
            if let Some(next_map) = self.markov_transitions.get(prev_route) {
                let total_from_prev: f64 = next_map.values().sum::<f64>() * decay;
                if total_from_prev >= 4.0 {
                    let count = next_map.get(route_group).copied().unwrap_or(0.0) * decay;
                    let vocab = (next_map.len() as f64 + 1.0).max(2.0);
                    let prob = (count + 0.25) / (total_from_prev + 0.25 * vocab);
                    let raw = (-prob.ln() / (vocab * 4.0).ln().max(1.0)).clamp(0.0, 1.0);
                    if sensitive && count < 0.1 {
                        (raw + 0.35).clamp(0.0, 1.0)
                    } else {
                        raw
                    }
                } else {
                    0.0
                }
            } else {
                0.0
            }
        } else {
            0.0
        };

        (markov_surprisal, schedule_dev)
    }

    /// Record a clean, non-anomalous behavior event with unconditional EWMA decay.
    pub fn record_behavior(&mut self, route_group: &str, timestamp: u64) {
        self.ensure_week_vec();

        let decay = decay_factor(self.last_behavior_ts, timestamp, self.half_life_secs);
        if decay < 1.0 {
            self.total_behavior_weight *= decay;
            for w in &mut self.week_hour_counts {
                *w *= decay;
            }
            self.markov_transitions.retain(|_, inner| {
                decay_map(inner, decay);
                !inner.is_empty()
            });
        }

        let total_hours = timestamp / 3600;
        let hour_of_day = (total_hours % 24) as usize;
        let day_of_week = (((total_hours / 24) + 3) % 7) as usize;
        let week_slot = day_of_week * 24 + hour_of_day;

        self.total_behavior_events = self.total_behavior_events.saturating_add(1);
        self.total_behavior_weight += 1.0;
        self.last_behavior_ts = Some(
            self.last_behavior_ts
                .map(|prev| prev.max(timestamp))
                .unwrap_or(timestamp),
        );
        self.week_hour_counts[week_slot] += 1.0;

        if let Some(prev_route) = self.last_route.clone()
            && (self.markov_transitions.len() < 128
                || self.markov_transitions.contains_key(&prev_route))
        {
            let inner = self.markov_transitions.entry(prev_route).or_default();
            add_weight_bounded(inner, route_group, 1.0, 64);
        }
        self.last_route = Some(route_group.to_string());
    }

    /// Convenience helper combining score + record for trusted callers.
    pub fn observe_behavior(
        &mut self,
        route_group: &str,
        sensitive: bool,
        timestamp: u64,
    ) -> (f64, f64) {
        let scores = self.score_behavior(route_group, sensitive, timestamp);
        self.record_behavior(route_group, timestamp);
        scores
    }
}

fn decay_map(map: &mut HashMap<String, f64>, factor: f64) {
    map.retain(|_, v| {
        *v *= factor;
        *v >= 1e-4
    });
}

fn add_weight_bounded(map: &mut HashMap<String, f64>, key: &str, delta: f64, max_entries: usize) {
    if let Some(v) = map.get_mut(key) {
        *v += delta;
    } else if map.len() < max_entries {
        map.insert(key.to_string(), delta);
    } else if let Some(min_key) = map
        .iter()
        .min_by(|a, b| a.1.total_cmp(b.1))
        .map(|(k, _)| k.clone())
    {
        map.remove(&min_key);
        map.insert(key.to_string(), delta);
    }
}

/// A single Half-Space Tree node stored in a compact flat heap array.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct HsNode {
    split_dim: usize,
    split_val: f64,
    r_mass: u32,
    l_mass: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HsTree {
    depth: usize,
    nodes: Vec<HsNode>,
}

impl HsTree {
    fn new(depth: usize, rng: &mut StdRng) -> Self {
        let count = (1usize << (depth + 1)) - 1;
        let mut nodes = Vec::with_capacity(count);
        let mut mins = vec![[0.0_f64; FEATURE_DIM]; count];
        let mut maxs = vec![[1.0_f64; FEATURE_DIM]; count];

        for i in 0..count {
            let split_dim = rng.gen_range(0..FEATURE_DIM);
            let lo = mins[i][split_dim];
            let hi = maxs[i][split_dim];
            let split_val = lo + rng.gen_range(0.2..0.8) * (hi - lo);

            let left = 2 * i + 1;
            let right = 2 * i + 2;
            if right < count {
                mins[left] = mins[i];
                maxs[left] = maxs[i];
                maxs[left][split_dim] = split_val;

                mins[right] = mins[i];
                maxs[right] = maxs[i];
                mins[right][split_dim] = split_val;
            }

            nodes.push(HsNode {
                split_dim,
                split_val,
                r_mass: 0,
                l_mass: 0,
            });
        }

        Self { depth, nodes }
    }

    fn score(&self, x: &[f64; FEATURE_DIM], size_limit: u32) -> f64 {
        let mut idx = 0usize;
        for level in 0..=self.depth {
            let node = &self.nodes[idx];
            if level == self.depth || node.r_mass <= size_limit {
                return (node.r_mass as f64) * ((1u64 << level) as f64);
            }
            idx = if x[node.split_dim] < node.split_val {
                2 * idx + 1
            } else {
                2 * idx + 2
            };
        }
        0.0
    }

    fn update_latest(&mut self, x: &[f64; FEATURE_DIM]) {
        let mut idx = 0usize;
        for level in 0..=self.depth {
            self.nodes[idx].l_mass = self.nodes[idx].l_mass.saturating_add(1);
            if level == self.depth {
                break;
            }
            let node = &self.nodes[idx];
            idx = if x[node.split_dim] < node.split_val {
                2 * idx + 1
            } else {
                2 * idx + 2
            };
        }
    }

    fn rotate(&mut self) {
        for n in &mut self.nodes {
            n.r_mass = n.l_mass;
            n.l_mass = 0;
        }
    }
}

/// Streaming Half-Space Trees ensemble with separated read-only `score` and poison-guarded `update`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HalfSpaceForest {
    trees: Vec<HsTree>,
    window_size: usize,
    samples_in_ref: usize,
    samples_in_latest: usize,
    size_limit: u32,
}

impl HalfSpaceForest {
    pub fn new(seed: u64, num_trees: usize, depth: usize, window_size: usize) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let trees = (0..num_trees)
            .map(|_| HsTree::new(depth, &mut rng))
            .collect();
        Self {
            trees,
            window_size: window_size.max(8),
            samples_in_ref: 0,
            samples_in_latest: 0,
            size_limit: 2,
        }
    }

    /// Read-only anomaly score in `[0.0, 1.0]` (0.0 during warmup before 6 reference samples).
    pub fn score(&self, x: &[f64; FEATURE_DIM]) -> f64 {
        if self.samples_in_ref < 6 {
            return 0.0;
        }
        let raw_mass: f64 = self
            .trees
            .iter()
            .map(|t| t.score(x, self.size_limit))
            .sum::<f64>()
            / (self.trees.len().max(1) as f64);

        let expected = (self.samples_in_ref as f64).max(1.0) * 1.5;
        let normality = (raw_mass / expected).clamp(0.0, 1.0);
        (1.0 - normality).clamp(0.0, 1.0)
    }

    /// Update streaming forest with a verified non-anomalous sample.
    pub fn update(&mut self, x: &[f64; FEATURE_DIM]) {
        for t in &mut self.trees {
            t.update_latest(x);
        }
        self.samples_in_latest += 1;

        if self.samples_in_ref < 6 && self.samples_in_latest >= 6 {
            for t in &mut self.trees {
                for n in &mut t.nodes {
                    n.r_mass = n.l_mass;
                }
            }
            self.samples_in_ref = self.samples_in_latest;
        } else if self.samples_in_latest >= self.window_size {
            for t in &mut self.trees {
                t.rotate();
            }
            self.samples_in_ref = self.samples_in_latest;
            self.samples_in_latest = 0;
        }
    }

    pub fn score_and_update(&mut self, x: &[f64; FEATURE_DIM]) -> f64 {
        let s = self.score(x);
        self.update(x);
        s
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ActiveWindow {
    start_ts: u64,
    event_count: u32,
    sensitive_count: u32,
    routes: HashSet<String>,
    devices: HashSet<String>,
    asns: HashSet<String>,
    timestamps: Vec<u64>,
    max_markov_surprisal: f64,
    max_schedule_dev: f64,
    max_micro_bot: f64,
}

impl ActiveWindow {
    fn new(start_ts: u64) -> Self {
        Self {
            start_ts,
            ..Self::default()
        }
    }

    fn to_feature_vector(&self) -> [f64; FEATURE_DIM] {
        let count = self.event_count.max(1) as f64;
        let req_rate_norm = (count / 60.0).min(1.0);
        let unique_route_ratio = (self.routes.len() as f64 / count).clamp(0.0, 1.0);
        let sensitive_ratio = (self.sensitive_count as f64 / count).clamp(0.0, 1.0);
        let inter_arrival_cv_norm = (inter_arrival_cv(&self.timestamps) / 2.0).clamp(0.0, 1.0);
        let schedule_dev = self.max_schedule_dev.clamp(0.0, 1.0);
        let concurrent_dev_norm =
            (self.devices.len().saturating_sub(1) as f64 / 3.0).clamp(0.0, 1.0);
        let micro_bot = self.max_micro_bot.clamp(0.0, 1.0);

        [
            req_rate_norm,
            unique_route_ratio,
            sensitive_ratio,
            inter_arrival_cv_norm,
            schedule_dev,
            concurrent_dev_norm,
            micro_bot,
        ]
    }
}

fn inter_arrival_cv(ts: &[u64]) -> f64 {
    if ts.len() < 3 {
        return 0.5;
    }
    let mut deltas = Vec::with_capacity(ts.len() - 1);
    for pair in ts.windows(2) {
        deltas.push(pair[1].saturating_sub(pair[0]) as f64);
    }
    let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
    if mean <= 1e-6 {
        return 0.0;
    }
    let var = deltas
        .iter()
        .map(|d| {
            let diff = d - mean;
            diff * diff
        })
        .sum::<f64>()
        / deltas.len() as f64;
    var.sqrt() / mean
}

const DEFAULT_ADAPTIVE_THRESHOLD: f64 = 0.58;
const SCORE_HISTORY_CAP: usize = 64;

fn default_adaptive_threshold() -> f64 {
    DEFAULT_ADAPTIVE_THRESHOLD
}

/// Netdata-style rolling behavior anomaly tracker with:
/// - **True wall-clock rolling windows** (idle gaps advance `0` bits so yesterday's anomalies decay)
/// - **Poison-free HS-Trees & calibration updates** (anomalous/multi-device/bot windows are never trained)
/// - **Per-user adaptive quantile/MAD thresholding** clamped to `[0.42, 0.78]`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollingBehaviorTracker {
    pub forest: HalfSpaceForest,
    pub rolling_bits: VecDeque<u8>,
    pub max_rolling_windows: usize,
    pub window_secs: u64,
    active: Option<ActiveWindow>,
    #[serde(default)]
    pub last_finalized_window_start: Option<u64>,
    pub last_window_score: f64,
    pub latest_window_anomalous: bool,
    #[serde(default)]
    pub window_score_history: VecDeque<f64>,
    #[serde(default = "default_adaptive_threshold")]
    pub adaptive_threshold: f64,
}

impl RollingBehaviorTracker {
    pub fn new(account_seed: u64, window_secs: u64, max_rolling_windows: usize) -> Self {
        Self {
            forest: HalfSpaceForest::new(account_seed, 16, 5, 24),
            rolling_bits: VecDeque::with_capacity(max_rolling_windows),
            max_rolling_windows: max_rolling_windows.max(3),
            window_secs: window_secs.max(10),
            active: None,
            last_finalized_window_start: None,
            last_window_score: 0.0,
            latest_window_anomalous: false,
            window_score_history: VecDeque::with_capacity(SCORE_HISTORY_CAP),
            adaptive_threshold: DEFAULT_ADAPTIVE_THRESHOLD,
        }
    }

    /// Raw rolling anomaly rate over currently stored bits.
    pub fn anomaly_rate(&self) -> f64 {
        if self.rolling_bits.is_empty() {
            return 0.0;
        }
        let ones: u64 = self.rolling_bits.iter().map(|&b| b as u64).sum();
        ones as f64 / self.rolling_bits.len() as f64
    }

    /// Wall-clock-accurate rolling anomaly rate at `now`, accounting for idle gaps since the
    /// last finalized window (idle windows count as `0` so stale anomalies age out naturally).
    pub fn anomaly_rate_at(&self, now: u64) -> f64 {
        if self.rolling_bits.is_empty() {
            return 0.0;
        }
        let idle = self.idle_windows_since_last(now);
        if idle >= self.max_rolling_windows {
            return 0.0;
        }
        if idle == 0 {
            return self.anomaly_rate();
        }
        let total = (self.rolling_bits.len() + idle).min(self.max_rolling_windows);
        let drop_old = (self.rolling_bits.len() + idle).saturating_sub(self.max_rolling_windows);
        let ones: u64 = self
            .rolling_bits
            .iter()
            .skip(drop_old)
            .map(|&b| b as u64)
            .sum();
        ones as f64 / total.max(1) as f64
    }

    pub fn consecutive_anomalous_windows(&self) -> usize {
        self.rolling_bits
            .iter()
            .rev()
            .take_while(|&&b| b == 1)
            .count()
    }

    /// Wall-clock-accurate consecutive anomalous window streak at `now`.
    /// Any idle window gap breaks the consecutive streak immediately.
    pub fn consecutive_anomalous_windows_at(&self, now: u64) -> usize {
        if self.idle_windows_since_last(now) > 0 {
            return 0;
        }
        self.consecutive_anomalous_windows()
    }

    fn idle_windows_since_last(&self, now: u64) -> usize {
        let Some(last) = self.last_finalized_window_start else {
            return 0;
        };
        let current_win = (now / self.window_secs) * self.window_secs;
        // One window difference (`current_win == last + window_secs`) is the normal active window;
        // gaps > 1 window mean full idle windows passed with zero activity.
        let diff_windows = current_win.saturating_sub(last) / self.window_secs;
        diff_windows.saturating_sub(1) as usize
    }

    pub fn rolling_bits_vec(&self) -> Vec<u8> {
        self.rolling_bits.iter().copied().collect()
    }

    fn push_rolling_bit(&mut self, bit: u8) {
        if self.rolling_bits.len() >= self.max_rolling_windows {
            self.rolling_bits.pop_front();
        }
        self.rolling_bits.push_back(bit);
    }

    fn advance_idle_gap(&mut self, new_window_start: u64) {
        if let Some(last) = self.last_finalized_window_start
            && new_window_start > last + self.window_secs
        {
            let missed = ((new_window_start - last) / self.window_secs).saturating_sub(1) as usize;
            let fill = missed.min(self.max_rolling_windows);
            for _ in 0..fill {
                self.push_rolling_bit(0);
            }
        }
    }

    fn recompute_adaptive_threshold(&mut self) {
        let n = self.window_score_history.len();
        if n < 8 {
            self.adaptive_threshold = DEFAULT_ADAPTIVE_THRESHOLD;
            return;
        }
        let mut sorted: Vec<f64> = self.window_score_history.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);

        let p95_idx = (((n as f64) * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        let q95 = sorted[p95_idx];

        let median = sorted[n / 2];
        let mut abs_devs: Vec<f64> = sorted.iter().map(|&v| (v - median).abs()).collect();
        abs_devs.sort_by(f64::total_cmp);
        let mad = abs_devs[n / 2].max(0.03);
        let mad_thresh = median + 2.5 * 1.4826 * mad;

        let blended = 0.5 * (q95 + 0.08) + 0.5 * mad_thresh;
        self.adaptive_threshold = blended.clamp(0.42, 0.78);
    }

    pub fn ingest(
        &mut self,
        event: &BehaviorEvent,
        baseline: &mut PersonalLoginBaseline,
        policy: &PolicyConfig,
        mode: EnforcementMode,
        now: u64,
    ) -> BehaviorIngestResult {
        let ts = event.timestamp.unwrap_or(now);

        // Score first (read-only) before deciding whether to train baseline!
        let (markov_surprisal, schedule_dev) =
            baseline.score_behavior(&event.route_group, event.sensitive, ts);

        let micro_bot = event
            .micro_behavior
            .as_ref()
            .map(|m| m.bot_suspicion_score())
            .unwrap_or(0.0);

        let window_start = (ts / self.window_secs) * self.window_secs;

        let mut reasons = Vec::new();
        if let Some(prev) = &self.active
            && prev.start_ts != window_start
        {
            let finalized = self.active.take().unwrap();
            self.finalize_window(&finalized, &mut reasons);
            self.advance_idle_gap(window_start);
        }

        let win = self
            .active
            .get_or_insert_with(|| ActiveWindow::new(window_start));
        win.event_count = win.event_count.saturating_add(1);
        if event.sensitive {
            win.sensitive_count = win.sensitive_count.saturating_add(1);
        }
        if win.routes.len() < 128 {
            win.routes.insert(event.route_group.clone());
        }
        if let Some(dev) = &event.device_id
            && win.devices.len() < 32
        {
            win.devices.insert(dev.clone());
        }
        if let Some(asn) = &event.asn
            && win.asns.len() < 32
        {
            win.asns.insert(asn.clone());
        }
        if win.timestamps.len() < 256 {
            win.timestamps.push(ts);
        }
        win.max_markov_surprisal = win.max_markov_surprisal.max(markov_surprisal);
        win.max_schedule_dev = win.max_schedule_dev.max(schedule_dev);
        win.max_micro_bot = win.max_micro_bot.max(micro_bot);

        let multi_device_overlap = win.devices.len() > policy.max_concurrent_distinct_devices;
        let multi_asn_overlap = win.asns.len() > 1 && win.devices.len() > 1;
        let immediate_sensitive_jump = event.sensitive && markov_surprisal >= 0.78;
        let immediate_bot = micro_bot >= 0.80;

        // Poison-free baseline update: only train Markov & 168h schedule on clean single-device, non-bot events.
        if !multi_device_overlap && !immediate_bot && !immediate_sensitive_jump {
            baseline.record_behavior(&event.route_group, ts);
        }

        if multi_device_overlap {
            reasons.push(RiskReason {
                signal: "behavior_concurrent_devices".to_string(),
                contribution: 45,
                hard_rule: true,
                detail: format!(
                    "{} distinct devices active in same {}s window",
                    win.devices.len(),
                    self.window_secs
                ),
            });
        }
        if multi_asn_overlap {
            reasons.push(RiskReason {
                signal: "behavior_concurrent_asns".to_string(),
                contribution: 35,
                hard_rule: false,
                detail: format!("{} distinct ASNs active concurrently", win.asns.len()),
            });
        }
        if immediate_sensitive_jump {
            reasons.push(RiskReason {
                signal: "markov_sensitive_jump".to_string(),
                contribution: 30,
                hard_rule: false,
                detail: format!(
                    "unusual transition to sensitive route '{}' (surprisal={markov_surprisal:.2})",
                    event.route_group
                ),
            });
        }
        if immediate_bot {
            reasons.push(RiskReason {
                signal: "micro_behavior_automation".to_string(),
                contribution: 35,
                hard_rule: false,
                detail: format!("client micro-behavior automation score={micro_bot:.2}"),
            });
        }

        let instant_anomaly = multi_device_overlap || immediate_bot || immediate_sensitive_jump;

        let anomaly_rate = self.anomaly_rate_at(ts);
        let streak = self.consecutive_anomalous_windows_at(ts);

        let mut decision = Decision::Allow;
        if anomaly_rate >= policy.behavior_anomaly_rate_deny
            && streak >= policy.behavior_sustained_windows
        {
            decision = Decision::Deny;
            reasons.push(RiskReason {
                signal: "sustained_behavior_anomaly_rate".to_string(),
                contribution: 60,
                hard_rule: false,
                detail: format!(
                    "rolling anomaly rate {:.0}% sustained for {streak} consecutive windows (threshold={:.2})",
                    anomaly_rate * 100.0,
                    self.adaptive_threshold
                ),
            });
        } else if multi_device_overlap && multi_asn_overlap {
            decision = Decision::Deny;
        } else if anomaly_rate >= policy.behavior_anomaly_rate_warn || instant_anomaly {
            decision = Decision::StepUp;
        }

        let effective_decision = match mode {
            EnforcementMode::Shadow => Decision::Allow,
            EnforcementMode::Enforce => decision,
        };

        BehaviorIngestResult {
            account_id: event.account_id.clone(),
            anomaly_rate,
            latest_window_anomalous: self.latest_window_anomalous || instant_anomaly,
            consecutive_anomalous_windows: streak,
            markov_surprisal,
            schedule_deviation: schedule_dev,
            decision,
            effective_decision,
            reasons,
        }
    }

    fn finalize_window(&mut self, win: &ActiveWindow, reasons: &mut Vec<RiskReason>) {
        // Fill any idle gap before this window first.
        self.advance_idle_gap(win.start_ts);

        let feat = win.to_feature_vector();
        // Score read-only BEFORE updating HS-Trees (prevents anomaly poisoning!)
        let hs_score = self.forest.score(&feat);

        let combined = (0.45 * hs_score
            + 0.20 * win.max_markov_surprisal
            + 0.15 * win.max_schedule_dev
            + 0.25 * win.max_micro_bot
            + if win.devices.len() > 1 { 0.45 } else { 0.0 })
        .clamp(0.0, 1.0);

        let threshold = self.adaptive_threshold;
        let is_anomalous = combined >= threshold;
        self.last_window_score = combined;
        self.latest_window_anomalous = is_anomalous;
        self.last_finalized_window_start = Some(win.start_ts);

        // Poison-free training: ONLY update HS-Trees and conformal threshold buffer on clean windows!
        if !is_anomalous && win.devices.len() <= 1 && win.max_micro_bot < 0.50 {
            self.forest.update(&feat);
            if self.window_score_history.len() >= SCORE_HISTORY_CAP {
                self.window_score_history.pop_front();
            }
            self.window_score_history.push_back(combined);
            self.recompute_adaptive_threshold();
        }

        self.push_rolling_bit(u8::from(is_anomalous));

        if is_anomalous {
            reasons.push(RiskReason {
                signal: "window_ml_anomaly".to_string(),
                contribution: (combined * 40.0).round() as u32,
                hard_rule: false,
                detail: format!(
                    "window anomaly score={combined:.2} >= adaptive_threshold={threshold:.2} (hs_trees={hs_score:.2}, markov={:.2}, schedule={:.2})",
                    win.max_markov_surprisal, win.max_schedule_dev
                ),
            });
        }
    }
}

/// FTRL-Proximal (McMahan et al., 2013) online logistic risk calibrator.
///
/// Cold-start safe: blend weight remains 0.0 until `labeled_samples >= 20` AND both
/// `positive_samples >= 3` and `negative_samples >= 3`, then ramps smoothly up to max `0.35`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlineRiskCalibrator {
    pub z: [f64; RiskFeatureVector::DIM],
    pub n: [f64; RiskFeatureVector::DIM],
    pub bias_z: f64,
    pub bias_n: f64,
    pub alpha: f64,
    pub beta: f64,
    pub l1: f64,
    pub l2: f64,
    pub labeled_samples: u64,
    pub positive_samples: u64,
    pub negative_samples: u64,
}

const PRIOR_WEIGHTS: [f64; RiskFeatureVector::DIM] = [
    1.5, // signal_risk
    1.3, // login_baseline
    1.4, // behavior_anomaly_rate
    0.7, // device_novelty
    2.0, // concurrency_travel
    1.6, // sensitive_context
];
const PRIOR_BIAS: f64 = -2.1;

impl Default for OnlineRiskCalibrator {
    fn default() -> Self {
        Self::new()
    }
}

impl OnlineRiskCalibrator {
    pub fn new() -> Self {
        Self {
            z: [0.0; RiskFeatureVector::DIM],
            n: [0.0; RiskFeatureVector::DIM],
            bias_z: 0.0,
            bias_n: 0.0,
            alpha: 0.45,
            beta: 1.0,
            l1: 0.015,
            l2: 0.4,
            labeled_samples: 0,
            positive_samples: 0,
            negative_samples: 0,
        }
    }

    /// Gradual blend weight in `[0.0, 0.35]`. Requires >= 20 total labels and >= 3 per class.
    pub fn blend_weight(&self) -> f64 {
        if self.labeled_samples < 20 || self.positive_samples < 3 || self.negative_samples < 3 {
            return 0.0;
        }
        let ramp = ((self.labeled_samples - 20) as f64 / 80.0).clamp(0.10, 1.0);
        0.35 * ramp
    }

    fn ftrl_delta(&self, z: f64, n: f64) -> f64 {
        if z.abs() <= self.l1 {
            0.0
        } else {
            let sign = if z < 0.0 { -1.0 } else { 1.0 };
            -((self.beta + n.sqrt()) / self.alpha + self.l2).recip() * (z - sign * self.l1)
        }
    }

    pub fn effective_weights(&self) -> ([f64; RiskFeatureVector::DIM], f64) {
        let mut w = [0.0; RiskFeatureVector::DIM];
        for i in 0..RiskFeatureVector::DIM {
            let delta = self.ftrl_delta(self.z[i], self.n[i]);
            w[i] = (PRIOR_WEIGHTS[i] + delta).clamp(0.15, 4.0);
        }
        let bias = (PRIOR_BIAS + self.ftrl_delta(self.bias_z, self.bias_n)).clamp(-4.0, 0.5);
        (w, bias)
    }

    pub fn named_weights(&self) -> BTreeMap<String, f64> {
        let (w, bias) = self.effective_weights();
        let mut map = BTreeMap::new();
        for (i, &name) in RiskFeatureVector::NAMES.iter().enumerate() {
            map.insert(name.to_string(), (w[i] * 1000.0).round() / 1000.0);
        }
        map.insert("bias".to_string(), (bias * 1000.0).round() / 1000.0);
        map
    }

    pub fn predict_probability(&self, features: &RiskFeatureVector) -> f64 {
        let (w, bias) = self.effective_weights();
        let x = features.as_array();
        let mut logit = bias;
        for i in 0..RiskFeatureVector::DIM {
            logit += w[i] * x[i];
        }
        1.0 / (1.0 + (-logit).exp())
    }

    pub fn update(&mut self, features: &RiskFeatureVector, label: FeedbackLabel) {
        let y = label.target();
        let p = self.predict_probability(features);
        let grad_err = p - y;
        let x = features.as_array();

        for i in 0..RiskFeatureVector::DIM {
            let g = grad_err * x[i];
            if g.abs() < 1e-9 {
                continue;
            }
            let sigma = ((self.n[i] + g * g).sqrt() - self.n[i].sqrt()) / self.alpha;
            let delta_w = self.ftrl_delta(self.z[i], self.n[i]);
            self.z[i] += g - sigma * delta_w;
            self.n[i] += g * g;
        }

        let g_b = grad_err;
        let sigma_b = ((self.bias_n + g_b * g_b).sqrt() - self.bias_n.sqrt()) / self.alpha;
        let delta_b = self.ftrl_delta(self.bias_z, self.bias_n);
        self.bias_z += g_b - sigma_b * delta_b;
        self.bias_n += g_b * g_b;

        self.labeled_samples = self.labeled_samples.saturating_add(1);
        if y >= 0.5 {
            self.positive_samples = self.positive_samples.saturating_add(1);
        } else {
            self.negative_samples = self.negative_samples.saturating_add(1);
        }
    }
}

pub fn account_seed(account_id: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in account_id.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}
