use crate::schema::{ClientKind, DecisionExplain, DecisionTier, Reason, RequestEvent};
use ahash::{AHashMap, RandomState};
use chrono::{DateTime, NaiveDate};
use ipnet::IpNet;
use lru::LruCache;
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Deserialize an optional YAML mapping section directly into a typed `serde::Deserialize` struct.
pub fn parse_yaml_section<T: DeserializeOwned + Default>(val: Option<&serde_yaml::Value>) -> T {
    match val {
        Some(v) if !v.is_null() => serde_yaml::from_value(v.clone()).unwrap_or_default(),
        _ => T::default(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum CapabilityKey {
    StaticRules = 0,
    BurstAbuse = 1,
    Protocol = 2,
    PayloadMl = 3,
    CapabilityBola = 4,
    Cohort = 5,
    ActiveDefense = 6,
    Ueba = 7,
}

impl CapabilityKey {
    pub const COUNT: usize = 8;

    #[inline]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "static_rules" => Some(Self::StaticRules),
            "burst_abuse" => Some(Self::BurstAbuse),
            "protocol" => Some(Self::Protocol),
            "payload_ml" => Some(Self::PayloadMl),
            "capability_bola" => Some(Self::CapabilityBola),
            "cohort" => Some(Self::Cohort),
            "active_defense" => Some(Self::ActiveDefense),
            "ueba" => Some(Self::Ueba),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaticRules => "static_rules",
            Self::BurstAbuse => "burst_abuse",
            Self::Protocol => "protocol",
            Self::PayloadMl => "payload_ml",
            Self::CapabilityBola => "capability_bola",
            Self::Cohort => "cohort",
            Self::ActiveDefense => "active_defense",
            Self::Ueba => "ueba",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilityMode {
    Off,
    Shadow,
    StepUp,
    #[default]
    Enforce,
}

impl CapabilityMode {
    #[inline]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "shadow" => Some(Self::Shadow),
            "step_up" => Some(Self::StepUp),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
            Self::StepUp => "step_up",
            Self::Enforce => "enforce",
        }
    }
}

/// Compact 10-slot stack-allocated capability mode table (zero heap allocations on clone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilityTable([Option<CapabilityMode>; CapabilityKey::COUNT]);

impl CapabilityTable {
    #[inline]
    pub const fn is_empty(&self) -> bool {
        let a = &self.0;
        a[0].is_none()
            && a[1].is_none()
            && a[2].is_none()
            && a[3].is_none()
            && a[4].is_none()
            && a[5].is_none()
            && a[6].is_none()
            && a[7].is_none()
    }

    #[inline]
    pub const fn get(&self, key: CapabilityKey) -> Option<CapabilityMode> {
        self.0[key as usize]
    }

    #[inline]
    pub fn mode_or_enforce(&self, key: Option<CapabilityKey>) -> CapabilityMode {
        key.and_then(|k| self.0[k as usize]).unwrap_or(CapabilityMode::Enforce)
    }

    #[inline]
    pub fn insert(&mut self, key: CapabilityKey, mode: CapabilityMode) {
        self.0[key as usize] = Some(mode);
    }

    #[inline]
    pub fn clear(&mut self) {
        self.0 = [None; CapabilityKey::COUNT];
    }

    #[inline]
    pub fn merge_from(&mut self, other: &CapabilityTable) {
        for i in 0..CapabilityKey::COUNT {
            if let Some(m) = other.0[i] {
                self.0[i] = Some(m);
            }
        }
    }

    #[inline]
    pub fn any_step_up(&self) -> bool {
        self.0.iter().any(|&m| m == Some(CapabilityMode::StepUp))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileMode {
    Shadow,
    StepUp,
    Enforce,
}

impl ProfileMode {
    #[inline]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "shadow" => Some(Self::Shadow),
            "step_up" => Some(Self::StepUp),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::StepUp => "step_up",
            Self::Enforce => "enforce",
        }
    }
}

/// Compact bitmask representing `Option<set[DecisionTier]>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TierMask(u8);

impl TierMask {
    #[inline]
    pub const fn insert(&mut self, tier: DecisionTier) {
        self.0 |= 1u8 << (tier as u8);
    }

    #[inline]
    pub const fn contains(self, tier: DecisionTier) -> bool {
        (self.0 & (1u8 << (tier as u8))) != 0
    }
}

pub const KNOWN_TOP_LEVEL_KEYS: &[&str] = &[
    "shadow_mode",
    "state_db_path",
    "internal_cidrs",
    "overrides_dir",
    "policy",
    "ext_proc",
    "shadow",
    "victorialogs",
    "geo",
    "burst_abuse",
    "ueba",
    "payload_ml",
    "protocol",
    "body_limits",
    "capability",
    "active_defense",
    "cohort",
    "backtest",
    "summarizer",
    "exceptions",
    "profiles",
];

pub const CAPABILITY_KEYS: &[&str] = &[
    "static_rules",
    "burst_abuse",
    "protocol",
    "payload_ml",
    "capability_bola",
    "cohort",
    "active_defense",
    "ueba",
];

const VALID_EXCEPTION_ACTIONS: &[&str] = &["suppress_reasons", "downgrade_to_watch", "allow"];
const PROFILE_CACHE_MAX: usize = 2048;
pub const DEFAULT_THROTTLE_PACE_PER_MIN: f64 = 30.0;

#[derive(Clone, Copy, Debug)]
pub struct PresetDef {
    pub capabilities: [(CapabilityKey, CapabilityMode); CapabilityKey::COUNT],
    pub block: f64,
    pub throttle: f64,
    pub step_up: f64,
    pub alert: f64,
    pub watch: f64,
    pub allow_single_ueba_block: bool,
}

pub fn get_preset(name: &str) -> Option<PresetDef> {
    use CapabilityKey as K;
    use CapabilityMode as M;
    match name {
        "permissive" => Some(PresetDef {
            capabilities: [
                (K::StaticRules, M::Enforce),
                (K::BurstAbuse, M::Shadow),
                (K::Protocol, M::Shadow),
                (K::PayloadMl, M::Shadow),
                (K::CapabilityBola, M::Shadow),
                (K::Cohort, M::Shadow),
                (K::ActiveDefense, M::Shadow),
                (K::Ueba, M::Shadow),
            ],
            block: 0.90,
            throttle: 0.75,
            step_up: 0.58,
            alert: 0.38,
            watch: 0.22,
            allow_single_ueba_block: false,
        }),
        "balanced" => Some(PresetDef {
            capabilities: [
                (K::StaticRules, M::Enforce),
                (K::BurstAbuse, M::Enforce),
                (K::Protocol, M::Enforce),
                (K::PayloadMl, M::Enforce),
                (K::CapabilityBola, M::Enforce),
                (K::Cohort, M::Enforce),
                (K::ActiveDefense, M::Enforce),
                (K::Ueba, M::Enforce),
            ],
            block: 0.85,
            throttle: 0.68,
            step_up: 0.52,
            alert: 0.38,
            watch: 0.22,
            allow_single_ueba_block: false,
        }),
        "strict" => Some(PresetDef {
            capabilities: [
                (K::StaticRules, M::Enforce),
                (K::BurstAbuse, M::Enforce),
                (K::Protocol, M::Enforce),
                (K::PayloadMl, M::Enforce),
                (K::CapabilityBola, M::Enforce),
                (K::Cohort, M::Enforce),
                (K::ActiveDefense, M::Enforce),
                (K::Ueba, M::Enforce),
            ],
            block: 0.78,
            throttle: 0.60,
            step_up: 0.45,
            alert: 0.32,
            watch: 0.18,
            allow_single_ueba_block: true,
        }),
        _ => None,
    }
}

fn parse_expiry_ts(val: Option<&str>) -> Option<f64> {
    let s = val?.trim();
    if s.is_empty() {
        return None;
    }
    if s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-' {
        let d = NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
        let dt = d.and_hms_opt(23, 59, 59)?.and_utc();
        return Some(dt.timestamp() as f64);
    }
    let normalized = if s.ends_with('Z') {
        format!("{}+00:00", &s[..s.len() - 1])
    } else {
        s.to_string()
    };
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|dt| dt.timestamp() as f64)
}

#[inline]
pub fn fnmatch_simple(text: &str, pat: &str) -> bool {
    if !pat.contains('*') && !pat.contains('?') {
        return text == pat;
    }
    let t = text.as_bytes();
    let p = pat.as_bytes();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut match_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[inline]
fn match_any_glob(val: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| fnmatch_simple(val, p))
}

#[inline]
fn pattern_rank(patterns: &[String]) -> i32 {
    if patterns.is_empty() {
        0
    } else if patterns.iter().any(|p| !p.contains('*') && !p.contains('?')) {
        2
    } else {
        1
    }
}

#[inline]
pub fn reason_capability_key(reason: &Reason) -> Option<CapabilityKey> {
    match reason.code.as_ref() {
        "STATIC_DISALLOWED_METHOD"
        | "STATIC_UNSUPPORTED_ENCODING"
        | "STATIC_PROBE_BLOCK"
        | "PROTOCOL_BODY_LIMIT_EXCEEDED" => Some(CapabilityKey::StaticRules),
        _ => match reason.engine.as_ref() {
            "capability" => Some(CapabilityKey::CapabilityBola),
            other => CapabilityKey::from_str_strict(other),
        },
    }
}

#[inline]
fn tier_rank(t: DecisionTier) -> u8 {
    match t {
        DecisionTier::Allow => 0,
        DecisionTier::Watch => 1,
        DecisionTier::Alert => 2,
        DecisionTier::StepUp => 3,
        DecisionTier::Throttle => 4,
        DecisionTier::Block => 5,
    }
}

#[derive(Clone, Debug)]
pub struct ExceptionRule {
    pub name: String,
    pub hosts: Vec<String>,
    pub routes: Vec<String>,
    pub prev_routes: Vec<String>,
    pub cidrs: Vec<IpNet>,
    pub has_client_kind_filter: bool,
    pub client_kinds: Vec<ClientKind>,
    pub actors: Vec<String>,
    pub reason_codes: Vec<String>,
    pub attack_families: Vec<String>,
    pub action: String,
    pub expires_ts: Option<f64>,
    pub expires_raw: String,
    pub rationale: String,
    pub source: String,
}

impl ExceptionRule {
    pub fn from_yaml(raw: &serde_yaml::Mapping, source: &str, strict: bool) -> Result<Self, String> {
        let get_str = |k: &str| raw.get(serde_yaml::Value::String(k.into())).and_then(|v| v.as_str());
        let get_list = |k: &str| -> Vec<String> {
            raw.get(serde_yaml::Value::String(k.into()))
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|x| {
                            x.as_str()
                                .map(String::from)
                                .or_else(|| x.as_i64().map(|n| n.to_string()))
                        })
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let name = get_str("name").unwrap_or("unnamed-exception").to_string();
        let hosts: Vec<String> = get_list("hosts").into_iter().map(|s| s.to_ascii_lowercase()).collect();
        let routes = get_list("routes");
        let prev_routes = get_list("prev_routes");
        let mut cidrs = Vec::new();
        for c in get_list("cidrs") {
            match c.parse::<IpNet>() {
                Ok(n) => cidrs.push(n),
                Err(_) => match c.parse::<IpAddr>() {
                    Ok(ip) => cidrs.push(IpNet::from(ip)),
                    Err(e) => return Err(format!("Exception {name:?}: invalid cidr {c:?}: {e}")),
                },
            }
        }
        let raw_client_kinds = get_list("client_kinds");
        let has_client_kind_filter = !raw_client_kinds.is_empty();
        let client_kinds: Vec<ClientKind> = raw_client_kinds
            .iter()
            .filter_map(|s| ClientKind::from_str_opt(s))
            .collect();
        let actors: Vec<String> = get_list("actors").into_iter().map(|s| s.to_ascii_lowercase()).collect();
        let reason_codes = get_list("reason_codes");
        let attack_families: Vec<String> = get_list("attack_families")
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let mut action = get_str("action").unwrap_or("suppress_reasons").to_ascii_lowercase();
        if !VALID_EXCEPTION_ACTIONS.contains(&action.as_str()) {
            if strict {
                return Err(format!("Exception {name:?}: invalid action {action:?}"));
            }
            action = "suppress_reasons".into();
        }
        let expires_raw = get_str("expires").unwrap_or("").trim().to_string();
        let expires_ts = if expires_raw.is_empty() {
            None
        } else {
            parse_expiry_ts(Some(&expires_raw))
        };
        Ok(Self {
            name,
            hosts,
            routes,
            prev_routes,
            cidrs,
            has_client_kind_filter,
            client_kinds,
            actors,
            reason_codes,
            attack_families,
            action,
            expires_ts,
            expires_raw,
            rationale: get_str("rationale").unwrap_or("").trim().to_string(),
            source: source.to_string(),
        })
    }

    pub fn matches(&self, event: &RequestEvent, prev_route: &str, now_ts: f64) -> bool {
        if let Some(exp) = self.expires_ts {
            if now_ts > exp {
                return false;
            }
        }
        if !self.hosts.is_empty() && !match_any_glob(&event.host.to_ascii_lowercase(), &self.hosts) {
            return false;
        }
        if !self.routes.is_empty() && !match_any_glob(&event.route_template, &self.routes) {
            return false;
        }
        if !self.prev_routes.is_empty() && !match_any_glob(prev_route, &self.prev_routes) {
            return false;
        }
        if self.has_client_kind_filter && !self.client_kinds.contains(&event.client_kind) {
            return false;
        }
        if !self.actors.is_empty() {
            let act = event.actor_id.as_deref().unwrap_or("").to_ascii_lowercase();
            if act.is_empty() || !match_any_glob(&act, &self.actors) {
                return false;
            }
        }
        if !self.cidrs.is_empty() {
            let Ok(addr) = event.client_ip.parse::<IpAddr>() else {
                return false;
            };
            if !self.cidrs.iter().any(|net| net.contains(&addr)) {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct PolicyProfile {
    pub name: String,
    pub hosts: Vec<String>,
    pub routes: Vec<String>,
    pub methods: Vec<String>,
    pub priority: i32,
    pub mode: Option<ProfileMode>,
    pub preset: Option<String>,
    pub capabilities: CapabilityTable,
    pub enforce_tiers: Option<TierMask>,
    pub block_score_threshold: Option<f64>,
    pub throttle_score_threshold: Option<f64>,
    pub step_up_score_threshold: Option<f64>,
    pub alert_score_threshold: Option<f64>,
    pub watch_score_threshold: Option<f64>,
    pub allow_single_ueba_block: Option<bool>,
    pub source: String,
}

impl PolicyProfile {
    pub fn from_yaml(raw: &serde_yaml::Mapping, source: &str) -> Result<Self, String> {
        let get = |k: &str| raw.get(serde_yaml::Value::String(k.into()));
        let name = get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            return Err("PolicyProfile requires a non-empty 'name'".into());
        }
        let get_list = |k: &str| -> Vec<String> {
            get(k)
                .and_then(|v| v.as_sequence())
                .map(|seq| seq.iter().filter_map(|x| x.as_str()).filter(|s| !s.is_empty()).map(String::from).collect())
                .unwrap_or_default()
        };
        let hosts: Vec<String> = get_list("hosts").into_iter().map(|s| s.to_ascii_lowercase()).collect();
        let routes = get_list("routes");
        let methods: Vec<String> = get_list("methods").into_iter().map(|s| s.to_ascii_uppercase()).collect();
        if hosts.is_empty() && routes.is_empty() && methods.is_empty() {
            return Err(format!("PolicyProfile {name:?} must specify hosts, routes, or methods"));
        }
        let mode = match get("mode").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase()) {
            Some(m) if !m.is_empty() => {
                let pm = ProfileMode::from_str_strict(&m)
                    .ok_or_else(|| format!("PolicyProfile {name:?}: invalid mode {m:?}"))?;
                Some(pm)
            }
            _ => None,
        };
        let preset = match get("preset").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase()) {
            Some(p) if !p.is_empty() => {
                if get_preset(&p).is_none() {
                    return Err(format!("PolicyProfile {name:?}: unknown preset {p:?}"));
                }
                Some(p)
            }
            _ => None,
        };
        let mut capabilities = CapabilityTable::default();
        if let Some(cmap) = get("capabilities") {
            let m = cmap
                .as_mapping()
                .ok_or_else(|| format!("PolicyProfile {name:?}: capabilities must be a mapping"))?;
            for (k, v) in m {
                let key = k.as_str().unwrap_or("").trim().to_ascii_lowercase();
                let ck = CapabilityKey::from_str_strict(&key)
                    .ok_or_else(|| format!("PolicyProfile {name:?}: unknown capability {key:?}"))?;
                let cm_s = v.as_str().unwrap_or("").trim().to_ascii_lowercase();
                let cm = CapabilityMode::from_str_strict(&cm_s)
                    .ok_or_else(|| format!("PolicyProfile {name:?}: invalid mode {cm_s:?} for capability {key:?}"))?;
                capabilities.insert(ck, cm);
            }
        }
        let enforce_tiers = match get("enforce_tiers") {
            Some(serde_yaml::Value::Null) | None => None,
            Some(seq_v) => {
                let seq = seq_v
                    .as_sequence()
                    .ok_or_else(|| format!("PolicyProfile {name:?}: enforce_tiers must be a list"))?;
                let mut mask = TierMask::default();
                for item in seq {
                    let tv = item.as_str().unwrap_or("").trim().to_ascii_lowercase();
                    if tv.is_empty() {
                        continue;
                    }
                    let dt = DecisionTier::from_str_name(&tv)
                        .ok_or_else(|| format!("PolicyProfile {name:?}: invalid enforce_tiers entry {tv:?}"))?;
                    mask.insert(dt);
                }
                Some(mask)
            }
        };
        let opt_f = |k: &str| get(k).and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|n| n as f64)));
        Ok(Self {
            name,
            hosts,
            routes,
            methods,
            priority: get("priority").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
            mode,
            preset,
            capabilities,
            enforce_tiers,
            block_score_threshold: opt_f("block_score_threshold"),
            throttle_score_threshold: opt_f("throttle_score_threshold"),
            step_up_score_threshold: opt_f("step_up_score_threshold"),
            alert_score_threshold: opt_f("alert_score_threshold"),
            watch_score_threshold: opt_f("watch_score_threshold"),
            allow_single_ueba_block: get("allow_single_ueba_block").and_then(|v| v.as_bool()),
            source: source.to_string(),
        })
    }

    pub fn matches(&self, host: &str, route_template: &str, method: &str) -> bool {
        if !self.hosts.is_empty() && !match_any_glob(&host.to_ascii_lowercase(), &self.hosts) {
            return false;
        }
        if !self.routes.is_empty() && !match_any_glob(route_template, &self.routes) {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m == &method.to_ascii_uppercase()) {
            return false;
        }
        true
    }

    pub fn specificity_key(&self) -> (i32, i32, i32, i32) {
        (
            pattern_rank(&self.hosts),
            pattern_rank(&self.routes),
            if self.methods.is_empty() { 0 } else { 1 },
            self.priority,
        )
    }
}

pub struct PolicyConfig {
    pub shadow_mode: bool,
    pub state_db_path: String,
    pub internal_cidrs: Vec<String>,
    pub geo: Option<serde_yaml::Value>,
    pub burst_abuse: Option<serde_yaml::Value>,
    pub ueba: Option<serde_yaml::Value>,
    pub payload_ml: Option<serde_yaml::Value>,
    pub protocol: Option<serde_yaml::Value>,
    pub body_limits: Option<serde_yaml::Value>,
    pub capability: Option<serde_yaml::Value>,
    pub active_defense: Option<serde_yaml::Value>,
    pub cohort: Option<serde_yaml::Value>,
    pub backtest: Option<serde_yaml::Value>,
    pub summarizer: Option<serde_yaml::Value>,
    pub ext_proc: Option<serde_yaml::Value>,
    pub exceptions: Vec<ExceptionRule>,
    pub profiles: Vec<PolicyProfile>,
    pub overrides_dir: Option<String>,
    pub config_sha256: String,
    pub overrides_count: usize,
    pub active_profile_name: String,
    pub profile_mode: Option<ProfileMode>,
    pub enforce_tiers: Option<TierMask>,
    pub preset: Option<String>,
    pub capabilities: CapabilityTable,
    pub block_score_threshold: f64,
    pub throttle_score_threshold: f64,
    pub step_up_score_threshold: f64,
    pub alert_score_threshold: f64,
    pub watch_score_threshold: f64,
    pub allow_single_ueba_block: bool,
    /// Requests per minute a throttled client without attack evidence may still send (0 = every
    /// throttled request gets 429, as before v0.10.1).
    pub throttle_pace_per_min: f64,
    profile_cache: Mutex<LruCache<(String, String, String), Option<usize>, RandomState>>,
    resolved_profiles: Mutex<Vec<Option<Arc<PolicyConfig>>>>,
}

impl Clone for PolicyConfig {
    fn clone(&self) -> Self {
        Self {
            shadow_mode: self.shadow_mode,
            state_db_path: self.state_db_path.clone(),
            internal_cidrs: self.internal_cidrs.clone(),
            geo: self.geo.clone(),
            burst_abuse: self.burst_abuse.clone(),
            ueba: self.ueba.clone(),
            payload_ml: self.payload_ml.clone(),
            protocol: self.protocol.clone(),
            body_limits: self.body_limits.clone(),
            capability: self.capability.clone(),
            active_defense: self.active_defense.clone(),
            cohort: self.cohort.clone(),
            backtest: self.backtest.clone(),
            summarizer: self.summarizer.clone(),
            ext_proc: self.ext_proc.clone(),
            exceptions: self.exceptions.clone(),
            profiles: self.profiles.clone(),
            overrides_dir: self.overrides_dir.clone(),
            config_sha256: self.config_sha256.clone(),
            overrides_count: self.overrides_count,
            active_profile_name: self.active_profile_name.clone(),
            profile_mode: self.profile_mode,
            enforce_tiers: self.enforce_tiers,
            preset: self.preset.clone(),
            capabilities: self.capabilities,
            block_score_threshold: self.block_score_threshold,
            throttle_score_threshold: self.throttle_score_threshold,
            step_up_score_threshold: self.step_up_score_threshold,
            alert_score_threshold: self.alert_score_threshold,
            watch_score_threshold: self.watch_score_threshold,
            allow_single_ueba_block: self.allow_single_ueba_block,
            throttle_pace_per_min: self.throttle_pace_per_min,
            profile_cache: Mutex::new(LruCache::with_hasher(
                NonZeroUsize::new(PROFILE_CACHE_MAX).unwrap(),
                RandomState::new(),
            )),
            resolved_profiles: Mutex::new(Vec::new()),
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            shadow_mode: false,
            state_db_path: ":memory:".into(),
            internal_cidrs: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into(), "192.168.0.0/16".into()],
            geo: None,
            burst_abuse: None,
            ueba: None,
            payload_ml: None,
            protocol: None,
            body_limits: None,
            capability: None,
            active_defense: None,
            cohort: None,
            backtest: None,
            summarizer: None,
            ext_proc: None,
            exceptions: Vec::new(),
            profiles: Vec::new(),
            overrides_dir: None,
            config_sha256: String::new(),
            overrides_count: 0,
            active_profile_name: String::new(),
            profile_mode: None,
            enforce_tiers: None,
            preset: None,
            capabilities: CapabilityTable::default(),
            block_score_threshold: 0.85,
            throttle_score_threshold: 0.68,
            step_up_score_threshold: 0.52,
            alert_score_threshold: 0.38,
            watch_score_threshold: 0.22,
            allow_single_ueba_block: false,
            throttle_pace_per_min: DEFAULT_THROTTLE_PACE_PER_MIN,
            profile_cache: Mutex::new(LruCache::with_hasher(
                NonZeroUsize::new(PROFILE_CACHE_MAX).unwrap(),
                RandomState::new(),
            )),
            resolved_profiles: Mutex::new(Vec::new()),
        }
    }
}

impl PolicyConfig {
    #[inline]
    pub fn capability_mode(&self, key: Option<CapabilityKey>) -> CapabilityMode {
        if self.shadow_mode {
            CapabilityMode::Shadow
        } else {
            self.capabilities.mode_or_enforce(key)
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        crate::protocol::static_probe_patterns_from_yaml(self.protocol.as_ref())?;
        if !(self.throttle_pace_per_min >= 0.0 && self.throttle_pace_per_min <= 6000.0) {
            return Err(format!("policy.throttle_pace_per_min must be 0..6000, got {}", self.throttle_pace_per_min));
        }
        let (w, a, s, t, b) = (
            self.watch_score_threshold,
            self.alert_score_threshold,
            self.step_up_score_threshold,
            self.throttle_score_threshold,
            self.block_score_threshold,
        );
        if !(w > 0.0 && w <= a && a <= s && s <= t && t <= b && b <= 1.0) {
            return Err(format!(
                "Invalid score thresholds ordering: expected 0 < watch ({w}) <= alert ({a}) <= step_up ({s}) <= throttle ({t}) <= block ({b}) <= 1.0"
            ));
        }
        for cidr in &self.internal_cidrs {
            if cidr.parse::<IpNet>().is_err() && cidr.parse::<IpAddr>().is_err() {
                return Err(format!("Invalid internal CIDR: {cidr:?}"));
            }
        }
        Ok(())
    }

    fn build_resolved_profile(&self, prof: &PolicyProfile) -> Arc<PolicyConfig> {
        // Strip raw YAML ASTs & nested profiles: effective configs are only read by
        // combine_decision/apply_exceptions, never engine constructors.
        let mut res = PolicyConfig {
            shadow_mode: self.shadow_mode,
            state_db_path: String::new(),
            internal_cidrs: Vec::new(),
            geo: None,
            burst_abuse: None,
            ueba: None,
            payload_ml: None,
            protocol: None,
            body_limits: None,
            capability: None,
            active_defense: None,
            cohort: None,
            backtest: None,
            summarizer: None,
            ext_proc: None,
            exceptions: self.exceptions.clone(),
            profiles: Vec::new(),
            overrides_dir: None,
            config_sha256: String::new(),
            overrides_count: self.overrides_count,
            active_profile_name: prof.name.clone(),
            profile_mode: prof.mode,
            enforce_tiers: self.enforce_tiers,
            preset: self.preset.clone(),
            capabilities: self.capabilities,
            block_score_threshold: self.block_score_threshold,
            throttle_score_threshold: self.throttle_score_threshold,
            step_up_score_threshold: self.step_up_score_threshold,
            alert_score_threshold: self.alert_score_threshold,
            watch_score_threshold: self.watch_score_threshold,
            allow_single_ueba_block: self.allow_single_ueba_block,
            throttle_pace_per_min: self.throttle_pace_per_min,
            profile_cache: Mutex::new(LruCache::with_hasher(
                NonZeroUsize::new(1).unwrap(),
                RandomState::new(),
            )),
            resolved_profiles: Mutex::new(Vec::new()),
        };
        if let Some(ref p_name) = prof.preset {
            res.preset = Some(p_name.clone());
            if let Some(pdef) = get_preset(p_name) {
                res.capabilities.clear();
                for &(k, v) in &pdef.capabilities {
                    res.capabilities.insert(k, v);
                }
                res.block_score_threshold = prof.block_score_threshold.unwrap_or(pdef.block);
                res.throttle_score_threshold = prof.throttle_score_threshold.unwrap_or(pdef.throttle);
                res.step_up_score_threshold = prof.step_up_score_threshold.unwrap_or(pdef.step_up);
                res.alert_score_threshold = prof.alert_score_threshold.unwrap_or(pdef.alert);
                res.watch_score_threshold = prof.watch_score_threshold.unwrap_or(pdef.watch);
                res.allow_single_ueba_block = prof
                    .allow_single_ueba_block
                    .unwrap_or(pdef.allow_single_ueba_block);
            }
        } else {
            if let Some(v) = prof.block_score_threshold {
                res.block_score_threshold = v;
            }
            if let Some(v) = prof.throttle_score_threshold {
                res.throttle_score_threshold = v;
            }
            if let Some(v) = prof.step_up_score_threshold {
                res.step_up_score_threshold = v;
            }
            if let Some(v) = prof.alert_score_threshold {
                res.alert_score_threshold = v;
            }
            if let Some(v) = prof.watch_score_threshold {
                res.watch_score_threshold = v;
            }
            if let Some(v) = prof.allow_single_ueba_block {
                res.allow_single_ueba_block = v;
            }
        }
        res.capabilities.merge_from(&prof.capabilities);
        if let Some(et) = prof.enforce_tiers {
            res.enforce_tiers = Some(et);
        }
        if let Some(m) = prof.mode {
            match m {
                ProfileMode::Shadow => res.shadow_mode = true,
                ProfileMode::StepUp | ProfileMode::Enforce => res.shadow_mode = false,
            }
        }
        Arc::new(res)
    }

    fn match_profile_index(&self, event: &RequestEvent) -> Option<usize> {
        let ck = (
            event.host.to_ascii_lowercase(),
            event.route_template.clone(),
            event.method.to_ascii_uppercase(),
        );
        {
            let mut cache = self.profile_cache.lock();
            if let Some(&hit) = cache.get(&ck) {
                return hit;
            }
        }
        let mut best_idx: Option<usize> = None;
        let mut best_spec = (-1, -1, -1, -1);
        for (idx, prof) in self.profiles.iter().enumerate() {
            if !prof.matches(&ck.0, &ck.1, &ck.2) {
                continue;
            }
            let spec = prof.specificity_key();
            if spec > best_spec {
                best_spec = spec;
                best_idx = Some(idx);
            }
        }
        self.profile_cache.lock().put(ck, best_idx);
        best_idx
    }

    fn get_or_build_resolved_profile(&self, idx: usize) -> Arc<PolicyConfig> {
        let mut rp = self.resolved_profiles.lock();
        if rp.len() < self.profiles.len() {
            rp.resize(self.profiles.len(), None);
        }
        if let Some(ref existing) = rp[idx] {
            if existing.active_profile_name == self.profiles[idx].name {
                return Arc::clone(existing);
            }
        }
        let built = self.build_resolved_profile(&self.profiles[idx]);
        rp[idx] = Some(Arc::clone(&built));
        built
    }

    pub fn effective_for_arc(self: &Arc<PolicyConfig>, event: &RequestEvent) -> Arc<PolicyConfig> {
        if self.profiles.is_empty() {
            return Arc::clone(self);
        }
        match self.match_profile_index(event) {
            None => Arc::clone(self),
            Some(idx) => {
                if idx < self.profiles.len() {
                    self.get_or_build_resolved_profile(idx)
                } else {
                    Arc::clone(self)
                }
            }
        }
    }

    pub fn effective_for(&self, event: &RequestEvent) -> PolicyConfig {
        if self.profiles.is_empty() {
            return self.clone();
        }
        match self.match_profile_index(event) {
            None => self.clone(),
            Some(idx) if idx < self.profiles.len() => (*self.get_or_build_resolved_profile(idx)).clone(),
            Some(_) => self.clone(),
        }
    }

    pub fn from_yaml_value(
        raw: &serde_yaml::Value,
        config_sha256: String,
        overrides_count: usize,
        strict: bool,
    ) -> Result<Self, String> {
        let map = raw
            .as_mapping()
            .ok_or("top-level config YAML must be a mapping")?;
        let get = |k: &str| map.get(serde_yaml::Value::String(k.into()));
        let pol_map = match get("policy") {
            Some(serde_yaml::Value::Mapping(m)) => Some(m),
            Some(serde_yaml::Value::Null) | None => None,
            Some(_) => return Err("policy must be a mapping".into()),
        };
        let pget = |k: &str| pol_map.and_then(|m| m.get(serde_yaml::Value::String(k.into())));

        let mut exceptions = Vec::new();
        if let Some(exc_v) = get("exceptions") {
            if !exc_v.is_null() {
                let seq = exc_v.as_sequence().ok_or("exceptions must be a list")?;
                for item in seq {
                    if let Some(em) = item.as_mapping() {
                        let src = em
                            .get(serde_yaml::Value::String("_source".into()))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        exceptions.push(ExceptionRule::from_yaml(em, src, strict)?);
                    }
                }
            }
        }

        let mut profiles = Vec::new();
        let prof_src = pget("profiles").or_else(|| get("profiles"));
        if let Some(pv) = prof_src {
            if !pv.is_null() {
                let seq = pv.as_sequence().ok_or("policy.profiles must be a list")?;
                for item in seq {
                    if let Some(pm) = item.as_mapping() {
                        let src = pm
                            .get(serde_yaml::Value::String("_source".into()))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        profiles.push(PolicyProfile::from_yaml(pm, src)?);
                    }
                }
            }
        }

        let enforce_tiers = match pget("enforce_tiers") {
            Some(serde_yaml::Value::Null) | None => None,
            Some(seq_v) => {
                let seq = seq_v.as_sequence().ok_or("policy.enforce_tiers must be a list")?;
                let mut mask = TierMask::default();
                for t in seq {
                    if let Some(s) = t.as_str() {
                        let tl = s.trim().to_ascii_lowercase();
                        if !tl.is_empty() {
                            let dt = DecisionTier::from_str_name(&tl)
                                .ok_or_else(|| format!("Invalid enforce_tiers value {tl:?}"))?;
                            mask.insert(dt);
                        }
                    }
                }
                Some(mask)
            }
        };

        let preset = match pget("preset").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase()) {
            Some(p) if !p.is_empty() => {
                if get_preset(&p).is_none() {
                    return Err(format!("Unknown policy preset {p:?}"));
                }
                Some(p)
            }
            _ => None,
        };
        let pdef = preset.as_deref().and_then(get_preset);

        let mut capabilities = CapabilityTable::default();
        if let Some(pd) = pdef {
            for &(k, v) in &pd.capabilities {
                capabilities.insert(k, v);
            }
        }
        if let Some(cv) = pget("capabilities") {
            if !cv.is_null() {
                let cm = cv.as_mapping().ok_or("policy.capabilities must be a mapping")?;
                for (k, v) in cm {
                    let key = k.as_str().unwrap_or("").trim().to_ascii_lowercase();
                    let ck = CapabilityKey::from_str_strict(&key)
                        .ok_or_else(|| format!("Unknown policy capability {key:?}"))?;
                    let mode_s = v.as_str().unwrap_or("").trim().to_ascii_lowercase();
                    let mode = CapabilityMode::from_str_strict(&mode_s)
                        .ok_or_else(|| format!("Invalid mode {mode_s:?} for capability {key:?}"))?;
                    capabilities.insert(ck, mode);
                }
            }
        }

        let pf = |k: &str, d: f64| -> f64 {
            pget(k)
                .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|n| n as f64)))
                .unwrap_or(d)
        };
        let internal_cidrs = get("internal_cidrs")
            .and_then(|v| v.as_sequence())
            .map(|seq| seq.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_else(|| vec!["10.0.0.0/8".into(), "172.16.0.0/12".into(), "192.168.0.0/16".into()]);

        let cfg = Self {
            shadow_mode: get("shadow_mode").and_then(|v| v.as_bool()).unwrap_or(false),
            state_db_path: get("state_db_path")
                .and_then(|v| v.as_str())
                .unwrap_or(":memory:")
                .to_string(),
            internal_cidrs,
            geo: get("geo").cloned(),
            burst_abuse: get("burst_abuse").cloned(),
            ueba: get("ueba").cloned(),
            payload_ml: get("payload_ml").cloned(),
            protocol: get("protocol").cloned(),
            body_limits: get("body_limits").cloned(),
            capability: get("capability").cloned(),
            active_defense: get("active_defense").cloned(),
            cohort: get("cohort").cloned(),
            backtest: get("backtest").cloned(),
            summarizer: get("summarizer").cloned(),
            ext_proc: get("ext_proc").cloned(),
            exceptions,
            profiles,
            overrides_dir: get("overrides_dir").and_then(|v| v.as_str()).map(String::from),
            config_sha256,
            overrides_count,
            active_profile_name: String::new(),
            profile_mode: None,
            enforce_tiers,
            preset,
            capabilities,
            block_score_threshold: pf("block_score_threshold", pdef.map_or(0.85, |p| p.block)),
            throttle_score_threshold: pf("throttle_score_threshold", pdef.map_or(0.68, |p| p.throttle)),
            step_up_score_threshold: pf("step_up_score_threshold", pdef.map_or(0.52, |p| p.step_up)),
            alert_score_threshold: pf("alert_score_threshold", pdef.map_or(0.38, |p| p.alert)),
            watch_score_threshold: pf("watch_score_threshold", pdef.map_or(0.22, |p| p.watch)),
            allow_single_ueba_block: pget("allow_single_ueba_block")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| pdef.map_or(false, |p| p.allow_single_ueba_block)),
            throttle_pace_per_min: pf("throttle_pace_per_min", DEFAULT_THROTTLE_PACE_PER_MIN),
            profile_cache: Mutex::new(LruCache::with_hasher(
                NonZeroUsize::new(PROFILE_CACHE_MAX).unwrap(),
                RandomState::new(),
            )),
            resolved_profiles: Mutex::new(Vec::new()),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_yaml_file(
        path: &Path,
        overrides_dir: Option<&Path>,
        strict: bool,
    ) -> Result<Self, String> {
        let (merged, sha, ov_files) = load_merged_config_dict(path, overrides_dir, strict)?;
        Self::from_yaml_value(&merged, sha, ov_files.len(), strict)
    }
}

fn deep_merge_yaml(base: serde_yaml::Value, ov: serde_yaml::Value) -> serde_yaml::Value {
    match (base, ov) {
        (serde_yaml::Value::Mapping(mut bm), serde_yaml::Value::Mapping(om)) => {
            for (k, v) in om {
                if let Some(existing) = bm.remove(&k) {
                    let merged = deep_merge_yaml(existing, v);
                    bm.insert(k, merged);
                } else {
                    bm.insert(k, v);
                }
            }
            serde_yaml::Value::Mapping(bm)
        }
        (_, new_v) => new_v,
    }
}

fn merge_named_list_yaml(
    base: Vec<serde_yaml::Value>,
    override_list: Vec<serde_yaml::Value>,
    source: &str,
) -> Result<Vec<serde_yaml::Value>, String> {
    let mut result: Vec<serde_yaml::Value> = Vec::new();
    let mut idx_by_name: AHashMap<String, usize> = AHashMap::new();
    for item in base {
        if let serde_yaml::Value::Mapping(m) = item {
            let name = m
                .get(serde_yaml::Value::String("name".into()))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let v = serde_yaml::Value::Mapping(m);
            if !name.is_empty() {
                if let Some(&idx) = idx_by_name.get(&name) {
                    result[idx] = v;
                    continue;
                }
                idx_by_name.insert(name, result.len());
            }
            result.push(v);
        }
    }
    for item in override_list {
        let serde_yaml::Value::Mapping(mut m) = item else {
            return Err(format!("Expected mapping entry in list in {source}"));
        };
        m.entry(serde_yaml::Value::String("_source".into()))
            .or_insert_with(|| serde_yaml::Value::String(source.to_string()));
        let name = m
            .get(serde_yaml::Value::String("name".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let v = serde_yaml::Value::Mapping(m);
        if !name.is_empty() {
            if let Some(&idx) = idx_by_name.get(&name) {
                result[idx] = v;
                continue;
            }
            idx_by_name.insert(name, result.len());
        }
        result.push(v);
    }
    Ok(result)
}

pub fn resolve_overrides_dir(
    config_path: &Path,
    raw_base: Option<&serde_yaml::Mapping>,
    explicit_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(d) = explicit_dir {
        let mut p = d.to_path_buf();
        if !p.is_absolute() && !p.exists() {
            if let Some(parent) = config_path.parent() {
                let sib = parent.join(&p);
                if sib.exists() {
                    p = sib;
                }
            }
        }
        return Some(p);
    }
    if let Some(yd) = raw_base
        .and_then(|m| m.get(serde_yaml::Value::String("overrides_dir".into())))
        .and_then(|v| v.as_str())
    {
        let p = PathBuf::from(yd);
        if p.is_absolute() {
            return Some(p);
        }
        return config_path.parent().map(|par| par.join(p));
    }
    let sib = config_path.parent()?.join("overrides.d");
    if sib.is_dir() {
        Some(sib)
    } else {
        None
    }
}

pub fn list_override_files(overrides_dir: Option<&Path>) -> Vec<PathBuf> {
    let Some(od) = overrides_dir else {
        return Vec::new();
    };
    if !od.is_dir() {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(od) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            if !p.is_file() {
                return false;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            if name.starts_with('.') {
                return false;
            }
            matches!(
                p.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
                Some("yaml" | "yml")
            )
        })
        .collect();
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    files
}

pub fn compute_bundle_sha256(config_path: &Path, override_files: &[PathBuf]) -> Result<String, String> {
    let mut h = Sha256::new();
    h.update(b"BASE\0");
    h.update(std::fs::read(config_path).map_err(|e| format!("reading {:?}: {e}", config_path))?);
    for fp in override_files {
        h.update(b"\0FILE:");
        h.update(fp.file_name().and_then(|n| n.to_str()).unwrap_or("").as_bytes());
        h.update(b"\0");
        h.update(std::fs::read(fp).map_err(|e| format!("reading {:?}: {e}", fp))?);
    }
    Ok(hex::encode(h.finalize()))
}

pub fn load_merged_config_dict(
    config_path: &Path,
    overrides_dir: Option<&Path>,
    _strict: bool,
) -> Result<(serde_yaml::Value, String, Vec<PathBuf>), String> {
    let base_bytes = std::fs::read(config_path).map_err(|e| format!("reading {:?}: {e}", config_path))?;
    let base_str = std::str::from_utf8(&base_bytes).map_err(|e| format!("utf8 {:?}: {e}", config_path))?;
    let mut raw_base: serde_yaml::Value = if base_str.trim().is_empty() {
        serde_yaml::Value::Mapping(serde_yaml::Mapping::new())
    } else {
        serde_yaml::from_str(base_str).map_err(|e| format!("{:?}: {e}", config_path))?
    };
    if raw_base.is_null() {
        raw_base = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
    }
    let Some(base_map) = raw_base.as_mapping() else {
        return Err(format!("{:?}: top-level YAML must be a mapping", config_path));
    };
    // Unknown top-level sections (e.g. retired ones) are ignored, never an error.
    let od = resolve_overrides_dir(config_path, Some(base_map), overrides_dir);
    if overrides_dir.is_some() && od.as_deref().map_or(true, |p| !p.is_dir()) {
        return Err(format!("overrides_dir does not exist or is not a directory: {:?}", overrides_dir));
    }
    let ov_files = list_override_files(od.as_deref());
    let cfg_src = config_path.to_string_lossy().into_owned();

    let mut merged = raw_base.as_mapping().cloned().unwrap_or_default();
    if let Some(serde_yaml::Value::Sequence(seq)) = merged.get_mut(serde_yaml::Value::String("exceptions".into())) {
        for item in seq.iter_mut() {
            if let serde_yaml::Value::Mapping(m) = item {
                m.entry(serde_yaml::Value::String("_source".into()))
                    .or_insert_with(|| serde_yaml::Value::String(cfg_src.clone()));
            }
        }
    }
    if let Some(serde_yaml::Value::Sequence(top_profs)) = merged.remove(serde_yaml::Value::String("profiles".into())) {
        let pol_key = serde_yaml::Value::String("policy".into());
        let mut pol_map = match merged.remove(&pol_key) {
            Some(serde_yaml::Value::Mapping(m)) => m,
            _ => serde_yaml::Mapping::new(),
        };
        let prof_key = serde_yaml::Value::String("profiles".into());
        let cur_p = match pol_map.remove(&prof_key) {
            Some(serde_yaml::Value::Sequence(s)) => s,
            _ => Vec::new(),
        };
        let merged_p = merge_named_list_yaml(cur_p, top_profs, &cfg_src)?;
        pol_map.insert(prof_key, serde_yaml::Value::Sequence(merged_p));
        merged.insert(pol_key, serde_yaml::Value::Mapping(pol_map));
    }

    let mut h = Sha256::new();
    h.update(b"BASE\0");
    h.update(&base_bytes);

    for fp in &ov_files {
        let f_bytes = std::fs::read(fp).map_err(|e| format!("reading {:?}: {e}", fp))?;
        let fname = fp.file_name().and_then(|n| n.to_str()).unwrap_or("");
        h.update(b"\0FILE:");
        h.update(fname.as_bytes());
        h.update(b"\0");
        h.update(&f_bytes);
        let f_str = std::str::from_utf8(&f_bytes).map_err(|e| format!("utf8 {:?}: {e}", fp))?;
        let ov_val: serde_yaml::Value = if f_str.trim().is_empty() {
            continue;
        } else {
            serde_yaml::from_str(f_str).map_err(|e| format!("{:?}: {e}", fp))?
        };
        if ov_val.is_null() {
            continue;
        }
        let serde_yaml::Value::Mapping(mut ov_map) = ov_val else {
            return Err(format!("{:?}: override YAML must be a mapping", fp));
        };
        let fp_src = fp.to_string_lossy().into_owned();
        let exc_key = serde_yaml::Value::String("exceptions".into());
        if let Some(ev) = ov_map.remove(&exc_key) {
            let serde_yaml::Value::Sequence(ov_exc) = ev else {
                return Err(format!("{:?}: exceptions must be a list", fp));
            };
            let cur_exc = match merged.remove(&exc_key) {
                Some(serde_yaml::Value::Sequence(s)) => s,
                _ => Vec::new(),
            };
            let merged_exc = merge_named_list_yaml(cur_exc, ov_exc, &fp_src)?;
            merged.insert(exc_key, serde_yaml::Value::Sequence(merged_exc));
        }
        let prof_key = serde_yaml::Value::String("profiles".into());
        let pol_key = serde_yaml::Value::String("policy".into());
        if let Some(pv) = ov_map.remove(&prof_key) {
            let serde_yaml::Value::Sequence(ov_p) = pv else {
                return Err(format!("{:?}: profiles must be a list", fp));
            };
            let mut cur_pol = match merged.remove(&pol_key) {
                Some(serde_yaml::Value::Mapping(m)) => m,
                _ => serde_yaml::Mapping::new(),
            };
            let cur_p = match cur_pol.remove(&prof_key) {
                Some(serde_yaml::Value::Sequence(s)) => s,
                _ => Vec::new(),
            };
            cur_pol.insert(prof_key.clone(), serde_yaml::Value::Sequence(merge_named_list_yaml(cur_p, ov_p, &fp_src)?));
            merged.insert(pol_key.clone(), serde_yaml::Value::Mapping(cur_pol));
        }
        if let Some(ov_pol_v) = ov_map.remove(&pol_key) {
            let serde_yaml::Value::Mapping(mut ov_pol) = ov_pol_v else {
                return Err(format!("{:?}: policy must be a mapping", fp));
            };
            let mut cur_pol = match merged.remove(&pol_key) {
                Some(serde_yaml::Value::Mapping(m)) => m,
                _ => serde_yaml::Mapping::new(),
            };
            if let Some(pv) = ov_pol.remove(&prof_key) {
                let serde_yaml::Value::Sequence(ov_p) = pv else {
                    return Err(format!("{:?}: policy.profiles must be a list", fp));
                };
                let cur_p = match cur_pol.remove(&prof_key) {
                    Some(serde_yaml::Value::Sequence(s)) => s,
                    _ => Vec::new(),
                };
                cur_pol.insert(prof_key.clone(), serde_yaml::Value::Sequence(merge_named_list_yaml(cur_p, ov_p, &fp_src)?));
            }
            let merged_pol = deep_merge_yaml(serde_yaml::Value::Mapping(cur_pol), serde_yaml::Value::Mapping(ov_pol));
            merged.insert(pol_key.clone(), merged_pol);
        }
        let next = deep_merge_yaml(serde_yaml::Value::Mapping(merged), serde_yaml::Value::Mapping(ov_map));
        merged = match next {
            serde_yaml::Value::Mapping(m) => m,
            _ => serde_yaml::Mapping::new(),
        };
    }

    Ok((serde_yaml::Value::Mapping(merged), hex::encode(h.finalize()), ov_files))
}

#[inline]
fn resolve_enforced(cfg: &PolicyConfig, intended: DecisionTier) -> DecisionTier {
    if let Some(et) = cfg.enforce_tiers {
        if et.contains(intended) {
            intended
        } else {
            DecisionTier::Allow
        }
    } else if cfg.shadow_mode {
        DecisionTier::Allow
    } else {
        intended
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_tier_tree(
    cfg: &PolicyConfig,
    event: &RequestEvent,
    burst_score: f64,
    ueba_score: f64,
    payload_score: f64,
    is_compound_ueba: bool,
    is_corroborated_recon_ueba: bool,
    protocol_score: f64,
    soft_protocol_score: f64,
    capability_score: f64,
    active_defense_score: f64,
    soft_active_defense_score: f64,
    content_evidence: f64,
) -> (DecisionTier, &'static str, &'static str, f64, Option<f64>, &'static str, DecisionTier, f64, [(&'static str, f64); 8]) {
    let risk_score = burst_score
        .max(ueba_score)
        .max(payload_score)
        .max(protocol_score)
        .max(soft_protocol_score)
        .max(capability_score)
        .max(active_defense_score)
        .max(soft_active_defense_score);
    let exploit_max = payload_score
        .max(protocol_score)
        .max(capability_score)
        .max(active_defense_score);
    let soft_burst = if burst_score < cfg.throttle_score_threshold {
        burst_score
    } else {
        0.0
    };
    let behavioral_max = ueba_score
        .max(soft_protocol_score)
        .max(soft_active_defense_score)
        .max(soft_burst);

    let scores = [
        ("burst_abuse", burst_score),
        ("ueba", ueba_score),
        ("payload_ml", payload_score),
        ("protocol", protocol_score),
        ("protocol_soft", soft_protocol_score),
        ("capability", capability_score),
        ("active_defense", active_defense_score),
        ("active_defense_soft", soft_active_defense_score),
    ];
    let top_of = |slice: &[(&'static str, f64)]| -> &'static str {
        let mut best_k = slice[0].0;
        let mut best_v = slice[0].1;
        for &(k, v) in &slice[1..] {
            if v > best_v {
                best_k = k;
                best_v = v;
            }
        }
        best_k
    };
    let exp_arr = [
        ("payload_ml", payload_score),
        ("protocol", protocol_score),
        ("capability", capability_score),
        ("active_defense", active_defense_score),
    ];
    let beh_arr = [
        ("ueba", ueba_score),
        ("protocol_soft", soft_protocol_score),
        ("active_defense_soft", soft_active_defense_score),
        ("burst_abuse", soft_burst),
    ];

    let (mut intended, rule, driver, value, thr) = if exploit_max >= cfg.block_score_threshold || (is_compound_ueba && ueba_score >= cfg.block_score_threshold) {
        if exploit_max >= cfg.block_score_threshold {
            (DecisionTier::Block, "exploit_ge_block", top_of(&exp_arr), exploit_max, Some(cfg.block_score_threshold))
        } else {
            (DecisionTier::Block, "compound_ueba_ge_block", "ueba", ueba_score, Some(cfg.block_score_threshold))
        }
    } else if burst_score >= cfg.throttle_score_threshold && burst_score >= exploit_max {
        (DecisionTier::Throttle, "burst_ge_throttle", "burst_abuse", burst_score, Some(cfg.throttle_score_threshold))
    } else if is_corroborated_recon_ueba && ueba_score >= exploit_max {
        (DecisionTier::Throttle, "ueba_recon_ge_throttle", "ueba", ueba_score, Some(cfg.throttle_score_threshold))
    } else if exploit_max >= cfg.throttle_score_threshold {
        (DecisionTier::Block, "exploit_ge_throttle", top_of(&exp_arr), exploit_max, Some(cfg.throttle_score_threshold))
    } else if behavioral_max >= cfg.step_up_score_threshold && (!cfg.allow_single_ueba_block || !is_compound_ueba) {
        (DecisionTier::StepUp, "behavioral_ge_step_up", top_of(&beh_arr), behavioral_max, Some(cfg.step_up_score_threshold))
    } else if risk_score >= cfg.alert_score_threshold {
        (DecisionTier::Alert, "risk_ge_alert", top_of(&scores), risk_score, Some(cfg.alert_score_threshold))
    } else if risk_score >= cfg.watch_score_threshold {
        (DecisionTier::Watch, "risk_ge_watch", top_of(&scores), risk_score, Some(cfg.watch_score_threshold))
    } else {
        (DecisionTier::Allow, "below_watch", top_of(&scores), risk_score, Some(cfg.watch_score_threshold))
    };

    let mut cap = "";
    let before_cap = intended;
    // Internal networks are capped for behavioral and inferred reasons (bursts, UEBA, novelty,
    // capability, active defense): our own tools and CI look odd there. Attack evidence in the
    // request itself (payload model, static rules, hard protocol findings, not body size) at the
    // block threshold blocks internal clients too: an internal address is a trusted network,
    // not a trusted request.
    if event.client_kind == ClientKind::Internal {
        if matches!(intended, DecisionTier::Block | DecisionTier::Throttle)
            && content_evidence < cfg.block_score_threshold
        {
            intended = DecisionTier::Alert;
            cap = "internal_capped_at_alert";
        }
    } else if event.client_kind == ClientKind::Regular && intended == DecisionTier::Throttle && exploit_max < cfg.alert_score_threshold {
        intended = DecisionTier::Alert;
        cap = "regular_throttle_capped_at_alert";
    }

    (intended, rule, driver, value, thr, cap, before_cap, risk_score, scores)
}

#[allow(clippy::too_many_arguments)]
pub fn combine_decision(
    cfg: &PolicyConfig,
    event: &RequestEvent,
    burst_score: f64,
    ueba_score: f64,
    payload_score: f64,
    reasons: &[Reason],
    protocol_score: f64,
    soft_protocol_score: f64,
    capability_score: f64,
    active_defense_score: f64,
    soft_active_defense_score: f64,
    cohort_score: f64,
    soft_cohort_score: f64,
    waf_body_score: f64,
    mut explain: Option<&mut DecisionExplain>,
) -> (DecisionTier, DecisionTier, f64) {
    let is_compound_ueba = reasons
        .iter()
        .any(|r| matches!(r.code.as_ref(), "ACCOUNT_TAKEOVER_COMPOUND" | "WORKFLOW_EXFIL_COMPOUND"));
    let is_corroborated_recon_ueba = reasons.iter().any(|r| {
        r.code.as_ref() == "AGENTIC_RECON_SEQUENCE_ML"
            && r.score >= cfg.throttle_score_threshold
            && r.evidence
                .get("corroborated_recon")
                .and_then(Value::as_bool)
                .unwrap_or(false)
    });

    let (mut enforced, intended, rule, driver, value, thr, cap, before_cap, risk_score, scores, not_enforced_reason): (
        DecisionTier,
        DecisionTier,
        &'static str,
        &'static str,
        f64,
        Option<f64>,
        &'static str,
        DecisionTier,
        f64,
        [(&'static str, f64); 8],
        Cow<'static, str>,
    );

    if cfg.capabilities.is_empty() {
        let res = eval_tier_tree(
            cfg,
            event,
            burst_score,
            ueba_score,
            payload_score,
            is_compound_ueba,
            is_corroborated_recon_ueba,
            protocol_score.max(waf_body_score),
            soft_protocol_score,
            capability_score,
            active_defense_score.max(cohort_score),
            soft_active_defense_score.max(soft_cohort_score),
            payload_score.max(protocol_score),
        );
        intended = res.0;
        rule = res.1;
        driver = res.2;
        value = res.3;
        thr = res.4;
        cap = res.5;
        before_cap = res.6;
        risk_score = res.7;
        scores = res.8;
        enforced = resolve_enforced(cfg, intended);
        not_enforced_reason = if cfg.profile_mode == Some(ProfileMode::Shadow) && enforced != intended {
            Cow::Owned(format!("profile={}:shadow", cfg.active_profile_name))
        } else if cfg.enforce_tiers.is_none() {
            Cow::Borrowed("shadow_mode")
        } else {
            Cow::Owned(format!("{} not in enforce_tiers", intended.as_str()))
        };
    } else {
        use CapabilityKey as K;
        use CapabilityMode as M;
        let is_static_code = |c: &str| {
            matches!(
                c,
                "STATIC_DISALLOWED_METHOD" | "STATIC_UNSUPPORTED_ENCODING" | "STATIC_PROBE_BLOCK"
            )
        };
        let static_rule_score = reasons
            .iter()
            .filter(|r| is_static_code(r.code.as_ref()))
            .map(|r| r.score)
            .fold(0.0_f64, f64::max);
        let pure_proto_score = if static_rule_score > 0.0 {
            reasons
                .iter()
                .filter(|r| r.engine.as_ref() == "protocol" && !is_static_code(r.code.as_ref()))
                .map(|r| r.score)
                .fold(0.0_f64, f64::max)
        } else {
            protocol_score
        };
        let cm = |k: K| cfg.capabilities.mode_or_enforce(Some(k));
        let project = |allow_shadow: bool, allow_step_up: bool| {
            let ok = |k: K| match cm(k) {
                M::Enforce => true,
                M::StepUp => allow_step_up,
                M::Shadow => allow_shadow,
                M::Off => false,
            };
            let b_sc = if ok(K::BurstAbuse) { burst_score } else { 0.0 };
            let u_sc = if ok(K::Ueba) { ueba_score } else { 0.0 };
            let p_sc = if ok(K::PayloadMl) { payload_score } else { 0.0 };
            let wb_sc = if ok(K::StaticRules) {
                waf_body_score
            } else {
                0.0
            };
            let sr_sc = if ok(K::StaticRules) { static_rule_score } else { 0.0 };
            let pr_sc = (if ok(K::Protocol) { pure_proto_score } else { 0.0 })
                .max(wb_sc)
                .max(sr_sc);
            let spr_sc = if ok(K::Protocol) { soft_protocol_score } else { 0.0 };
            let cap_sc = if ok(K::CapabilityBola) { capability_score } else { 0.0 };
            let ad_sc = (if ok(K::ActiveDefense) { active_defense_score } else { 0.0 })
                .max(if ok(K::Cohort) { cohort_score } else { 0.0 });
            let sad_sc = (if ok(K::ActiveDefense) {
                soft_active_defense_score
            } else {
                0.0
            })
            .max(if ok(K::Cohort) { soft_cohort_score } else { 0.0 });
            let content_sc = p_sc
                .max(if ok(K::Protocol) { pure_proto_score } else { 0.0 })
                .max(sr_sc);
            (b_sc, u_sc, p_sc, pr_sc, spr_sc, cap_sc, ad_sc, sad_sc, content_sc)
        };

        let ia = project(true, true);
        let res = eval_tier_tree(
            cfg,
            event,
            ia.0,
            ia.1,
            ia.2,
            is_compound_ueba && cm(K::Ueba) != M::Off,
            is_corroborated_recon_ueba && cm(K::Ueba) != M::Off,
            ia.3,
            ia.4,
            ia.5,
            ia.6,
            ia.7,
            ia.8,
        );
        intended = res.0;
        rule = res.1;
        driver = res.2;
        value = res.3;
        thr = res.4;
        cap = res.5;
        before_cap = res.6;
        risk_score = res.7;
        scores = res.8;

        if cfg.shadow_mode {
            enforced = DecisionTier::Allow;
            not_enforced_reason = Cow::Borrowed("shadow_mode");
        } else {
            let ea = project(false, false);
            enforced = eval_tier_tree(
                cfg,
                event,
                ea.0,
                ea.1,
                ea.2,
                is_compound_ueba && cm(K::Ueba) == M::Enforce,
                is_corroborated_recon_ueba && cm(K::Ueba) == M::Enforce,
                ea.3,
                ea.4,
                ea.5,
                ea.6,
                ea.7,
                ea.8,
            )
            .0;
            if cfg.capabilities.any_step_up() {
                let sa = project(false, true);
                let mut tier_su = eval_tier_tree(
                    cfg,
                    event,
                    sa.0,
                    sa.1,
                    sa.2,
                    is_compound_ueba && matches!(cm(K::Ueba), M::Enforce | M::StepUp),
                    is_corroborated_recon_ueba && matches!(cm(K::Ueba), M::Enforce | M::StepUp),
                    sa.3,
                    sa.4,
                    sa.5,
                    sa.6,
                    sa.7,
                    sa.8,
                )
                .0;
                if tier_rank(tier_su) > tier_rank(DecisionTier::StepUp) {
                    tier_su = DecisionTier::StepUp;
                }
                if tier_rank(tier_su) > tier_rank(enforced) {
                    enforced = tier_su;
                }
            }
            if cfg.enforce_tiers.is_some() {
                enforced = resolve_enforced(cfg, enforced);
            }
            not_enforced_reason = match cfg.preset {
                Some(ref p) => Cow::Owned(format!("preset={p}")),
                None => Cow::Borrowed("capability_shadow"),
            };
        }
    }

    let mut final_ne = not_enforced_reason;
    if cfg.profile_mode == Some(ProfileMode::StepUp) && tier_rank(enforced) > tier_rank(DecisionTier::StepUp) {
        enforced = DecisionTier::StepUp;
        final_ne = Cow::Owned(format!("profile={}:step_up", cfg.active_profile_name));
    } else if cfg.profile_mode == Some(ProfileMode::Shadow) && enforced != intended {
        final_ne = Cow::Owned(format!("profile={}:shadow", cfg.active_profile_name));
    }

    if let Some(ref mut ex) = explain {
        ex.populated = true;
        ex.rule = rule;
        ex.driver = driver;
        ex.value = value;
        ex.threshold = thr;
        ex.rule_tier = before_cap;
        ex.client_kind = event.client_kind;
        ex.scores = scores;
        ex.profile.clear();
        if !cfg.active_profile_name.is_empty() {
            ex.profile.push_str(&cfg.active_profile_name);
        }
        ex.cap = cap;
        ex.not_enforced = if enforced != intended {
            Some(final_ne)
        } else {
            None
        };
    }
    (enforced, intended, risk_score)
}

#[allow(clippy::too_many_arguments)]
pub fn apply_exceptions(
    cfg: &PolicyConfig,
    event: &RequestEvent,
    prev_route: &str,
    burst_score: f64,
    ueba_score: f64,
    payload_score: f64,
    reasons: Vec<Reason>,
    mut enforced: DecisionTier,
    mut intended: DecisionTier,
    mut risk_score: f64,
    protocol_score: f64,
    soft_protocol_score: f64,
    capability_score: f64,
    active_defense_score: f64,
    soft_active_defense_score: f64,
    cohort_score: f64,
    soft_cohort_score: f64,
    waf_body_score: f64,
    mut explain: Option<&mut DecisionExplain>,
) -> (DecisionTier, DecisionTier, f64, Vec<Reason>, Vec<String>) {
    if cfg.exceptions.is_empty() || intended == DecisionTier::Allow {
        return (enforced, intended, risk_score, reasons, Vec::new());
    }
    let mut matched_names = Vec::new();
    let mut cur_reasons = reasons;
    let (mut b_sc, mut u_sc, mut p_sc) = (burst_score, ueba_score, payload_score);
    let (mut pr_sc, mut spr_sc) = (protocol_score, soft_protocol_score);
    let (mut cap_sc, mut ad_sc, mut sad_sc) = (capability_score, active_defense_score, soft_active_defense_score);
    let (mut co_sc, mut sco_sc, mut wb_sc) = (cohort_score, soft_cohort_score, waf_body_score);

    for rule in &cfg.exceptions {
        if !rule.matches(event, prev_route, event.ts) {
            continue;
        }
        let r_match = |r: &Reason| -> bool {
            if !rule.reason_codes.is_empty()
                && !rule.reason_codes.iter().any(|rc| rc == r.code.as_ref())
            {
                return false;
            }
            if !rule.attack_families.is_empty() {
                let fam = r
                    .evidence
                    .get("attack_family")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if fam.is_empty() || !rule.attack_families.iter().any(|af| af == &fam) {
                    return false;
                }
            }
            true
        };
        if (!rule.reason_codes.is_empty() || !rule.attack_families.is_empty())
            && !cur_reasons.iter().any(r_match)
        {
            continue;
        }
        matched_names.push(rule.name.clone());
        if let Some(ref mut ex) = explain {
            let extra = ex.extra_mut();
            if !extra.contains_key("tier_before_exceptions") {
                extra.insert("tier_before_exceptions".into(), Value::from(intended.as_str()));
            }
            let mut supp: Vec<String> = cur_reasons
                .iter()
                .filter(|r| r_match(r))
                .map(|r| r.code.as_ref().to_string())
                .collect();
            supp.sort_unstable();
            supp.dedup();
            let mut ent = Map::new();
            ent.insert("name".into(), Value::from(rule.name.clone()));
            ent.insert("action".into(), Value::from(rule.action.clone()));
            ent.insert("suppressed".into(), Value::from(supp));
            if !rule.rationale.is_empty() {
                ent.insert("rationale".into(), Value::from(rule.rationale.clone()));
            }
            let arr = extra
                .entry("exceptions".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(vec) = arr {
                vec.push(Value::Object(ent));
            }
        }
        if rule.action == "allow" {
            return (DecisionTier::Allow, DecisionTier::Allow, 0.0, Vec::new(), matched_names);
        }
        if rule.action == "downgrade_to_watch" {
            intended = DecisionTier::Watch;
            enforced = resolve_enforced(cfg, intended);
            continue;
        }
        if !rule.reason_codes.is_empty() || !rule.attack_families.is_empty() {
            cur_reasons.retain(|r| !r_match(r));
        } else {
            cur_reasons.clear();
        }
        let has_eng = |e: &str| cur_reasons.iter().any(|r| r.engine.as_ref() == e);
        let has_code = |c: &str| cur_reasons.iter().any(|r| r.code.as_ref() == c);
        if !has_eng("burst_abuse") {
            b_sc = 0.0;
        }
        if !has_eng("ueba") {
            u_sc = 0.0;
        }
        if !has_eng("payload_ml") {
            p_sc = 0.0;
        }
        if !has_eng("protocol") {
            pr_sc = 0.0;
            spr_sc = 0.0;
            wb_sc = 0.0;
        } else if !has_code("PROTOCOL_BODY_LIMIT_EXCEEDED") {
            wb_sc = 0.0;
        }
        if !has_eng("capability") {
            cap_sc = 0.0;
        }
        if !has_eng("active_defense") {
            ad_sc = 0.0;
            sad_sc = 0.0;
        }
        if !has_eng("cohort") && !has_code("ACTIVE_COHORT_MITIGATION") {
            co_sc = 0.0;
        }
        if !has_eng("cohort") && !has_code("ACTIVE_COHORT_STEP_UP") {
            sco_sc = 0.0;
        }
        let prev_extra = explain.as_mut().and_then(|ex| ex.extra.take());
        let (ne, ni, nr) = combine_decision(
            cfg,
            event,
            b_sc,
            u_sc,
            p_sc,
            &cur_reasons,
            pr_sc,
            spr_sc,
            cap_sc,
            ad_sc,
            sad_sc,
            co_sc,
            sco_sc,
            wb_sc,
            explain.as_deref_mut(),
        );
        enforced = ne;
        intended = ni;
        risk_score = nr;
        if let Some(ref mut ex) = explain {
            ex.extra = prev_extra;
        }
    }
    (enforced, intended, risk_score, cur_reasons, matched_names)
}
