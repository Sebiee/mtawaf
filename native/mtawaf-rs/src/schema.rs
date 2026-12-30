//! Canonical telemetry, Coraza signal, reason, and decision schemas matching `src/mtawaf/schema.py`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeSet;

pub const MTAWAF_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ClientKind {
    #[default]
    Other,
    Regular,
    Internal,
}

impl ClientKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            ClientKind::Other => "other",
            ClientKind::Regular => "regular",
            ClientKind::Internal => "internal",
        }
    }

    #[inline]
    pub fn from_str_lossy(s: &str) -> Self {
        let t = s.trim();
        if t.eq_ignore_ascii_case("internal") {
            ClientKind::Internal
        } else if t.eq_ignore_ascii_case("regular") {
            ClientKind::Regular
        } else {
            ClientKind::Other
        }
    }

    #[inline]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        let t = s.trim();
        if t.eq_ignore_ascii_case("internal") {
            Some(ClientKind::Internal)
        } else if t.eq_ignore_ascii_case("regular") {
            Some(ClientKind::Regular)
        } else if t.eq_ignore_ascii_case("other") {
            Some(ClientKind::Other)
        } else {
            None
        }
    }

    #[inline]
    pub const fn is_trusted(self) -> bool {
        matches!(self, ClientKind::Regular | ClientKind::Internal)
    }
}

impl Serialize for ClientKind {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ClientKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = Option::<String>::deserialize(deserializer)?;
        Ok(s.as_deref().map_or(ClientKind::Other, ClientKind::from_str_lossy))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WafBodiesMode {
    Off,
    #[default]
    Log,
    Reject,
}

impl WafBodiesMode {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            WafBodiesMode::Off => "off",
            WafBodiesMode::Log => "log",
            WafBodiesMode::Reject => "reject",
        }
    }

    #[inline]
    pub fn from_str_lossy(s: &str) -> Self {
        let t = s.trim();
        if t.eq_ignore_ascii_case("off") {
            WafBodiesMode::Off
        } else if t.eq_ignore_ascii_case("reject") {
            WafBodiesMode::Reject
        } else {
            WafBodiesMode::Log
        }
    }
}

impl Serialize for WafBodiesMode {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for WafBodiesMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = Option::<String>::deserialize(deserializer)?;
        Ok(s.as_deref().map_or(WafBodiesMode::Log, WafBodiesMode::from_str_lossy))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionTier {
    Allow = 0,
    Watch = 1,
    Alert = 2,
    StepUp = 3,
    Throttle = 4,
    Block = 5,
}

impl DecisionTier {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            DecisionTier::Allow => "allow",
            DecisionTier::Watch => "watch",
            DecisionTier::Alert => "alert",
            DecisionTier::StepUp => "step_up",
            DecisionTier::Throttle => "throttle",
            DecisionTier::Block => "block",
        }
    }

    #[inline]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    #[inline]
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(DecisionTier::Allow),
            "watch" => Some(DecisionTier::Watch),
            "alert" => Some(DecisionTier::Alert),
            "step_up" => Some(DecisionTier::StepUp),
            "throttle" => Some(DecisionTier::Throttle),
            "block" => Some(DecisionTier::Block),
            _ => None,
        }
    }

    #[inline]
    pub const fn all() -> [DecisionTier; 6] {
        [
            DecisionTier::Allow,
            DecisionTier::Watch,
            DecisionTier::Alert,
            DecisionTier::StepUp,
            DecisionTier::Throttle,
            DecisionTier::Block,
        ]
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CorazaSignal {
    #[serde(default)]
    pub total_score: i32,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub listed_block: bool,
    #[serde(default)]
    pub matched_rules: Vec<(i64, String)>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub paranoia_levels: Vec<i32>,
    #[serde(default)]
    pub matched_vars: Vec<String>,
    #[serde(default)]
    pub matched_data: Vec<String>,
    #[serde(default)]
    pub body_errors: Vec<String>,
    #[serde(default)]
    pub pl1_score: i32,
    #[serde(default)]
    pub evaluated: bool,
}

impl CorazaSignal {
    #[inline]
    pub fn max_paranoia(&self) -> i32 {
        self.paranoia_levels.iter().copied().max().unwrap_or(0)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.matched_rules.is_empty()
            && self.total_score == 0
            && !self.blocked
            && !self.listed_block
            && self.body_errors.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GeoInfo {
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub is_vpn_or_dc: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestEvent {
    #[serde(default)]
    pub ts: f64,
    #[serde(default)]
    pub client_ip: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub query: String,
    #[serde(default = "default_status")]
    pub status: i32,
    #[serde(default)]
    pub bytes_sent: i64,
    #[serde(default)]
    pub bytes_received: i64,
    #[serde(default)]
    pub duration_ms: f64,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub tls_ja4: String,
    #[serde(default)]
    pub tls_version: String,
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub bearer_principal: Option<String>,
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub trace_id: String,
    /// Preserves insertion order / case-preserving header names like Python dicts.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    #[serde(skip)]
    pub raw_body: Vec<u8>,
    #[serde(default)]
    pub response_body: String,
    #[serde(default)]
    pub coraza: CorazaSignal,
    #[serde(default)]
    pub geo: Option<GeoInfo>,
    #[serde(default)]
    pub client_kind: ClientKind,
    #[serde(default)]
    pub route_template: String,
    #[serde(default)]
    pub extracted_resource_id: String,
    /// Same-stream correlation populated by `evaluate_request` and consumed by `observe_response`
    /// without taking a lock when `request_id` is empty.
    #[serde(skip)]
    pub last_had_env_dev: Option<bool>,
    #[serde(skip)]
    pub last_eff_crs: Option<i32>,
}

#[inline]
fn default_status() -> i32 {
    200
}

impl RequestEvent {
    /// Hierarchical entity key: verified actor_id, else hashed session_id, else ip+ja4.
    #[inline]
    pub fn entity_key(&self) -> String {
        if let Some(ref actor) = self.actor_id {
            if !actor.is_empty() {
                let mut s = String::with_capacity(6 + actor.len());
                s.push_str("actor:");
                s.push_str(actor);
                return s;
            }
        }
        if let Some(ref sess) = self.session_id {
            if !sess.is_empty() {
                let mut s = String::with_capacity(8 + sess.len());
                s.push_str("session:");
                s.push_str(sess);
                return s;
            }
        }
        let ja4 = if self.tls_ja4.is_empty() {
            "noja4"
        } else {
            self.tls_ja4.as_str()
        };
        let mut s = String::with_capacity(8 + self.client_ip.len() + ja4.len());
        s.push_str("client:");
        s.push_str(&self.client_ip);
        s.push(':');
        s.push_str(ja4);
        s
    }

    #[inline]
    pub fn header_ci(&self, name_lower: &str) -> Option<&str> {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name_lower) {
                return Some(v.as_str());
            }
        }
        None
    }

    #[inline]
    pub fn has_header_ci(&self, name_lower: &str) -> bool {
        self.header_ci(name_lower).is_some()
    }
}

#[inline]
pub fn round_n(val: f64, decimals: i32) -> f64 {
    let p = 10_f64.powi(decimals);
    let r = (val * p).round_ties_even() / p;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reason {
    pub engine: Cow<'static, str>,
    pub code: Cow<'static, str>,
    pub score: f64,
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sample: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub evidence: Map<String, Value>,
}

impl Reason {
    #[inline]
    pub fn new(
        engine: impl Into<Cow<'static, str>>,
        code: impl Into<Cow<'static, str>>,
        score: f64,
        detail: impl Into<String>,
        sample: impl Into<String>,
        evidence: Map<String, Value>,
    ) -> Self {
        Self {
            engine: engine.into(),
            code: code.into(),
            score,
            detail: detail.into(),
            sample: sample.into(),
            evidence,
        }
    }

    #[inline]
    pub fn with_evidence(
        engine: impl Into<Cow<'static, str>>,
        code: impl Into<Cow<'static, str>>,
        score: f64,
        detail: impl Into<String>,
        evidence: Map<String, Value>,
    ) -> Self {
        Self::new(engine, code, score, detail, "", evidence)
    }

    #[inline]
    pub fn with_sample(
        engine: impl Into<Cow<'static, str>>,
        code: impl Into<Cow<'static, str>>,
        score: f64,
        detail: impl Into<String>,
        sample: impl Into<String>,
        evidence: Map<String, Value>,
    ) -> Self {
        Self::new(engine, code, score, detail, sample, evidence)
    }

    #[inline]
    pub fn engine_str(&self) -> &str {
        self.engine.as_ref()
    }

    #[inline]
    pub fn code_str(&self) -> &str {
        self.code.as_ref()
    }

    pub fn to_json_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("engine".into(), Value::String(self.engine.as_ref().to_string()));
        m.insert("code".into(), Value::String(self.code.as_ref().to_string()));
        m.insert("score".into(), Value::from(round_n(self.score, 4)));
        m.insert("detail".into(), Value::String(self.detail.clone()));
        if !self.sample.is_empty() {
            m.insert("sample".into(), Value::String(self.sample.clone()));
        }
        if !self.evidence.is_empty() {
            m.insert("evidence".into(), Value::Object(self.evidence.clone()));
        }
        Value::Object(m)
    }
}

/// Zero-allocation explain payload populated on the hot path and materialized to JSON only
/// when `to_dict()` / `to_ocsf_json()` is actually called (e.g. non-Allow emission).
#[derive(Debug, Clone)]
pub struct DecisionExplain {
    pub populated: bool,
    pub rule: &'static str,
    pub driver: &'static str,
    pub value: f64,
    pub threshold: Option<f64>,
    pub rule_tier: DecisionTier,
    pub client_kind: ClientKind,
    pub scores: [(&'static str, f64); 9],
    pub profile: String,
    pub cap: &'static str,
    pub not_enforced: Option<Cow<'static, str>>,
    pub override_msg: Option<String>,
    pub extra: Option<Box<Map<String, Value>>>,
}

impl Default for DecisionExplain {
    fn default() -> Self {
        Self {
            populated: false,
            rule: "",
            driver: "",
            value: 0.0,
            threshold: None,
            rule_tier: DecisionTier::Allow,
            client_kind: ClientKind::Other,
            scores: [("", 0.0); 9],
            profile: String::new(),
            cap: "",
            not_enforced: None,
            override_msg: None,
            extra: None,
        }
    }
}

impl DecisionExplain {
    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.populated && self.override_msg.is_none() && self.extra.is_none()
    }

    pub fn clear(&mut self) {
        self.populated = false;
        self.rule = "";
        self.driver = "";
        self.value = 0.0;
        self.threshold = None;
        self.rule_tier = DecisionTier::Allow;
        self.client_kind = ClientKind::Other;
        self.scores = [("", 0.0); 9];
        self.profile.clear();
        self.cap = "";
        self.not_enforced = None;
        self.override_msg = None;
        self.extra = None;
    }

    #[inline]
    pub fn extra_mut(&mut self) -> &mut Map<String, Value> {
        self.extra.get_or_insert_with(|| Box::new(Map::new()))
    }

    pub fn to_json_map(&self) -> Map<String, Value> {
        let mut ex = Map::new();
        if self.populated {
            ex.insert("rule".into(), Value::from(self.rule));
            ex.insert("driver".into(), Value::from(self.driver));
            ex.insert("value".into(), Value::from(round_n(self.value, 4)));
            ex.insert(
                "threshold".into(),
                self.threshold.map_or(Value::Null, |t| Value::from(round_n(t, 4))),
            );
            ex.insert("rule_tier".into(), Value::from(self.rule_tier.as_str()));
            ex.insert("client_kind".into(), Value::from(self.client_kind.as_str()));
            let mut sc_map = Map::new();
            for &(k, v) in &self.scores {
                if !k.is_empty() && v != 0.0 {
                    sc_map.insert(k.into(), Value::from(round_n(v, 4)));
                }
            }
            ex.insert("scores".into(), Value::Object(sc_map));
            if !self.profile.is_empty() {
                ex.insert("profile".into(), Value::from(self.profile.clone()));
            }
            if !self.cap.is_empty() {
                ex.insert("cap".into(), Value::from(self.cap));
            }
            if let Some(ref ne) = self.not_enforced {
                ex.insert("not_enforced".into(), Value::from(ne.as_ref()));
            }
        }
        if let Some(ref extra) = self.extra {
            for (k, v) in extra.iter() {
                ex.insert(k.clone(), v.clone());
            }
        }
        if let Some(ref ov) = self.override_msg {
            ex.insert("override".into(), Value::from(ov.clone()));
        }
        ex
    }
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub tier: DecisionTier,
    pub intended_tier: DecisionTier,
    pub risk_score: f64,
    pub crs_score: f64,
    pub burst_score: f64,
    pub ueba_score: f64,
    pub payload_score: f64,
    pub entity_key: String,
    pub host: String,
    pub route_template: String,
    pub reasons: Vec<Reason>,
    pub shadow_mode: bool,
    pub latency_ms: f64,
    pub event_ts: f64,
    pub client_ip: String,
    pub actor_id: Option<String>,
    pub request_id: String,
    pub protocol_score: f64,
    pub geo: Option<GeoInfo>,
    pub method: String,
    pub user_agent: String,
    pub client_kind: ClientKind,
    pub capability_score: f64,
    pub active_defense_score: f64,
    pub trace_id: String,
    pub raw_path: String,
    pub raw_query: String,
    pub coraza_rules: Vec<i64>,
    pub coraza_matched_data: String,
    pub explain: DecisionExplain,
}

/// Struct with `level` strictly FIRST so OTel's non-greedy regex matches `"level"` before OCSF `"severity"`.
#[derive(Serialize)]
struct OcsfFinding<'a> {
    level: &'static str,
    msg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<&'a str>,
    class_uid: u32,
    class_name: &'static str,
    category_uid: u32,
    category_name: &'static str,
    activity_id: u32,
    type_uid: u32,
    time: i64,
    severity_id: u32,
    severity: &'static str,
    action_id: u32,
    action: &'static str,
    metadata: Value,
    finding_info: Value,
    actor: Value,
    src_endpoint: Value,
    http_request: Value,
    resources: Value,
    evidences: Vec<Value>,
    unmapped: Value,
}

#[inline]
fn is_valid_trace_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[inline]
fn truncate_chars(s: &str, max_chars: usize) -> &str {
    if s.len() <= max_chars {
        return s;
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

impl Decision {
    pub fn to_dict(&self) -> Value {
        use crate::normalizer::safe_log_snippet;

        let mut scores = Map::new();
        scores.insert("crs_disambiguator".into(), Value::from(round_n(self.crs_score, 4)));
        scores.insert("burst_abuse".into(), Value::from(round_n(self.burst_score, 4)));
        scores.insert("ueba".into(), Value::from(round_n(self.ueba_score, 4)));
        scores.insert("payload_ml".into(), Value::from(round_n(self.payload_score, 4)));
        scores.insert("protocol".into(), Value::from(round_n(self.protocol_score, 4)));
        scores.insert("capability".into(), Value::from(round_n(self.capability_score, 4)));
        scores.insert("active_defense".into(), Value::from(round_n(self.active_defense_score, 4)));

        let mut d = Map::new();
        d.insert("tier".into(), Value::String(self.tier.as_str().into()));
        d.insert("intended_tier".into(), Value::String(self.intended_tier.as_str().into()));
        d.insert("shadow_mode".into(), Value::Bool(self.shadow_mode));
        d.insert("risk_score".into(), Value::from(round_n(self.risk_score, 4)));
        d.insert("scores".into(), Value::Object(scores));
        d.insert("entity_key".into(), Value::String(self.entity_key.clone()));
        d.insert("host".into(), Value::String(self.host.clone()));
        d.insert("route_template".into(), Value::String(self.route_template.clone()));
        d.insert("client_ip".into(), Value::String(self.client_ip.clone()));
        d.insert(
            "actor_id".into(),
            self.actor_id.clone().map(Value::String).unwrap_or(Value::Null),
        );
        d.insert("request_id".into(), Value::String(self.request_id.clone()));
        d.insert("latency_ms".into(), Value::from(round_n(self.latency_ms, 3)));
        d.insert(
            "reasons".into(),
            Value::Array(self.reasons.iter().map(Reason::to_json_value).collect()),
        );
        if !self.trace_id.is_empty() {
            d.insert("trace_id".into(), Value::String(self.trace_id.clone()));
        }
        if !self.raw_path.is_empty() {
            d.insert("raw_path".into(), Value::String(safe_log_snippet(&self.raw_path, 240)));
        }
        if !self.raw_query.is_empty() {
            d.insert("raw_query".into(), Value::String(safe_log_snippet(&self.raw_query, 240)));
        }
        if !self.explain.is_empty() {
            d.insert("explain".into(), Value::Object(self.explain.to_json_map()));
        }
        Value::Object(d)
    }

    /// Lightweight summary JSON for non-emitted (`Allow`/`Watch`) batched replay events.
    pub fn to_fast_replay_summary(&self) -> Value {
        let mut d = Map::new();
        d.insert("tier".into(), Value::String(self.tier.as_str().into()));
        d.insert("intended_tier".into(), Value::String(self.intended_tier.as_str().into()));
        d.insert("risk_score".into(), Value::from(round_n(self.risk_score, 4)));
        d.insert("route_template".into(), Value::String(self.route_template.clone()));
        d.insert("client_kind".into(), Value::String(self.client_kind.as_str().into()));
        if !self.reasons.is_empty() {
            let rs: Vec<Value> = self
                .reasons
                .iter()
                .map(|r| {
                    let mut m = Map::new();
                    m.insert("engine".into(), Value::String(r.engine.as_ref().to_string()));
                    m.insert("code".into(), Value::String(r.code.as_ref().to_string()));
                    m.insert("score".into(), Value::from(round_n(r.score, 4)));
                    m.insert("detail".into(), Value::String(r.detail.clone()));
                    Value::Object(m)
                })
                .collect();
            d.insert("reasons".into(), Value::Array(rs));
        }
        Value::Object(d)
    }

    pub fn to_ocsf_json(&self) -> String {
        use crate::normalizer::safe_log_snippet;

        let (sev_id, sev_name) = match self.intended_tier {
            DecisionTier::Allow => (1, "Informational"),
            DecisionTier::Watch => (2, "Low"),
            DecisionTier::Alert => (3, "Medium"),
            DecisionTier::StepUp => (3, "Medium"),
            DecisionTier::Throttle => (4, "High"),
            DecisionTier::Block => (5, "Critical"),
        };
        let log_level = match self.intended_tier {
            DecisionTier::Allow | DecisionTier::Watch => "info",
            _ => "warn",
        };
        let act_id = if self.tier == DecisionTier::Block {
            2
        } else if self.tier == DecisionTier::Allow {
            1
        } else {
            99
        };

        let p_in = if !self.raw_path.is_empty() {
            &self.raw_path
        } else {
            &self.route_template
        };
        let redacted_path = safe_log_snippet(p_in, 240);
        let redacted_query = safe_log_snippet(&self.raw_query, 240);
        let full_url = if redacted_query.is_empty() {
            redacted_path.clone()
        } else {
            format!("{redacted_path}?{redacted_query}")
        };

        let driver_engine = if self.explain.populated {
            self.explain.driver
        } else {
            ""
        };

        let mut ordered: Vec<&Reason> = self.reasons.iter().collect();
        ordered.sort_by(|a, b| {
            let ka = (a.score, if !driver_engine.is_empty() && a.engine.as_ref() == driver_engine { 1u8 } else { 0u8 });
            let kb = (b.score, if !driver_engine.is_empty() && b.engine.as_ref() == driver_engine { 1u8 } else { 0u8 });
            kb.0.total_cmp(&ka.0).then_with(|| kb.1.cmp(&ka.1))
        });

        let top_reason = ordered.first().copied();
        let matched_sample = ordered
            .iter()
            .find(|r| !r.sample.is_empty())
            .map(|r| r.sample.clone())
            .unwrap_or_else(|| {
                if !self.coraza_matched_data.is_empty() {
                    safe_log_snippet(&self.coraza_matched_data, 180)
                } else {
                    String::new()
                }
            });

        let prefix = if self.shadow_mode {
            format!("[shadow:{}]", self.intended_tier.as_str())
        } else {
            format!("[{}]", self.tier.as_str())
        };
        let geo_tag = self
            .geo
            .as_ref()
            .filter(|g| !g.country.is_empty())
            .map(|g| format!(" ({})", g.country))
            .unwrap_or_default();
        let top_summary = top_reason
            .map(|r| format!(" | {}: {}", r.code, truncate_chars(&r.detail, 240)))
            .unwrap_or_default();

        let mut why = String::new();
        if self.explain.populated && !self.explain.rule.is_empty() {
            let thr = match self.explain.threshold {
                Some(t) => format!(">={}", round_n(t, 4)),
                None => String::new(),
            };
            let val_s = round_n(self.explain.value, 4);
            why = format!(
                " | why={}({} {val_s}{thr})",
                self.explain.rule, self.explain.driver
            );
            if !self.explain.cap.is_empty() {
                why.push(' ');
                why.push_str(self.explain.cap);
            }
        }

        let meth = if self.method.is_empty() {
            "HTTP"
        } else {
            &self.method
        };
        let msg = format!(
            "{prefix} {}{geo_tag} {meth} {}{full_url} risk={:.2}{why}{top_summary}",
            self.client_ip, self.host, self.risk_score
        );

        let mut src_ep = Map::new();
        src_ep.insert("ip".into(), Value::String(self.client_ip.clone()));
        if let Some(ref g) = self.geo {
            if !g.country.is_empty() || !g.city.is_empty() {
                src_ep.insert(
                    "location".into(),
                    serde_json::json!({ "country": g.country, "city": g.city }),
                );
            }
            if g.asn.is_some() || !g.org.is_empty() {
                src_ep.insert(
                    "autonomous_system".into(),
                    serde_json::json!({ "number": g.asn.unwrap_or(0), "name": g.org }),
                );
            }
        }

        let reason_codes: BTreeSet<&str> = self.reasons.iter().map(|r| r.code.as_ref()).collect();
        let reason_codes_csv = reason_codes.into_iter().collect::<Vec<_>>().join(",");
        let coraza_rules_csv = self
            .coraza_rules
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(",");

        let ts_ms = (self.event_ts * 1000.0) as i64;
        let uid = if !self.request_id.is_empty() {
            self.request_id.clone()
        } else {
            format!("{}:{ts_ms}", self.entity_key)
        };

        let finding = OcsfFinding {
            level: log_level,
            msg,
            trace_id: if is_valid_trace_id(&self.trace_id) {
                Some(self.trace_id.as_str())
            } else {
                None
            },
            class_uid: 2004,
            class_name: "Detection Finding",
            category_uid: 2,
            category_name: "Findings",
            activity_id: 1,
            type_uid: 200401,
            time: ts_ms,
            severity_id: sev_id,
            severity: sev_name,
            action_id: act_id,
            action: self.tier.as_str(),
            metadata: serde_json::json!({
                "version": "1.3.0",
                "product": {
                    "name": "mtawaf",
                    "vendor_name": "mtawaf",
                    "version": MTAWAF_VERSION
                }
            }),
            finding_info: serde_json::json!({
                "uid": uid,
                "title": format!("mtawaf {} on {}{}", self.intended_tier.as_str(), self.host, self.route_template),
                "analytic": {
                    "name": "mtawaf",
                    "type": "Hybrid WAF & UEBA Engine"
                }
            }),
            actor: serde_json::json!({
                "user": {
                    "uid": self.actor_id.as_deref().unwrap_or(&self.entity_key)
                }
            }),
            src_endpoint: Value::Object(src_ep),
            http_request: serde_json::json!({
                "http_method": self.method,
                "url": {
                    "path": redacted_path,
                    "query_string": redacted_query
                }
            }),
            resources: serde_json::json!([
                {
                    "uid": format!("{}{}", self.host, self.route_template),
                    "type": "http_route"
                }
            ]),
            evidences: self.reasons.iter().map(Reason::to_json_value).collect(),
            unmapped: serde_json::json!({
                "request_id": self.request_id,
                "explain": self.explain.to_json_map(),
                "risk_score": round_n(self.risk_score, 4),
                "shadow_mode": self.shadow_mode,
                "latency_ms": round_n(self.latency_ms, 3),
                "intended_tier": self.intended_tier.as_str(),
                "host": self.host,
                "route": self.route_template,
                "url": full_url,
                "method": self.method,
                "client_kind": self.client_kind.as_str(),
                "is_vpn_or_dc": self.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc),
                "reason_codes": reason_codes_csv,
                "top_reason": top_reason.map(|r| r.code.as_ref()).unwrap_or(""),
                "top_detail": top_reason.map(|r| truncate_chars(&r.detail, 360)).unwrap_or(""),
                "matched_sample": matched_sample,
                "coraza_rules": coraza_rules_csv,
                "coraza_data": safe_log_snippet(&self.coraza_matched_data, 200),
                "user_agent": truncate_chars(&self.user_agent, 120)
            }),
        };
        serde_json::to_string(&finding).unwrap_or_else(|_| "{}".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocsf_level_is_first_key_and_matches_otel_regex() {
        let dec = Decision {
            tier: DecisionTier::Allow,
            intended_tier: DecisionTier::Alert,
            risk_score: 0.55,
            crs_score: 0.0,
            burst_score: 0.0,
            ueba_score: 0.0,
            payload_score: 0.55,
            entity_key: "client:1.2.3.4:noja4".into(),
            host: "app.example.org".into(),
            route_template: "/search".into(),
            reasons: vec![Reason::new(
                "payload_ml",
                "PAYLOAD_EXPLOIT_ML",
                0.55,
                "flagged query",
                "1 UNION SELECT",
                Map::new(),
            )],
            shadow_mode: true,
            latency_ms: 0.05,
            event_ts: 1700000000.5,
            client_ip: "1.2.3.4".into(),
            actor_id: None,
            request_id: "req-1".into(),
            protocol_score: 0.0,
            geo: Some(GeoInfo {
                country: "US".into(),
                city: "Austin".into(),
                lat: Some(30.27),
                lon: Some(-97.74),
                asn: Some(64500),
                org: "ExampleISP".into(),
                is_vpn_or_dc: false,
            }),
            method: "GET".into(),
            user_agent: "Mozilla/5.0".into(),
            client_kind: ClientKind::Other,
            capability_score: 0.0,
            active_defense_score: 0.0,
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            raw_path: "/search".into(),
            raw_query: "q=1".into(),
            coraza_rules: vec![942100],
            coraza_matched_data: "1 UNION SELECT".into(),
            explain: DecisionExplain::default(),
        };
        let s = dec.to_ocsf_json();
        assert!(s.starts_with(r#"{"level":"warn","msg":"[shadow:alert]"#), "got: {s}");
        assert!(s.contains(r#""trace_id":"0123456789abcdef0123456789abcdef""#));
    }

    #[test]
    fn client_kind_serde_and_reason_cow_static() {
        assert_eq!(serde_json::to_string(&ClientKind::Internal).unwrap(), r#""internal""#);
        let ck: ClientKind = serde_json::from_str(r#""REGULAR""#).unwrap();
        assert_eq!(ck, ClientKind::Regular);
        assert!(ck.is_trusted());
        assert!(!ClientKind::Other.is_trusted());
        let r = Reason::new("protocol", "STATIC_PROBE_BLOCK", 0.9, "d", "", Map::new());
        assert!(matches!(r.engine, Cow::Borrowed("protocol")));
        assert!(matches!(r.code, Cow::Borrowed("STATIC_PROBE_BLOCK")));
    }
}
