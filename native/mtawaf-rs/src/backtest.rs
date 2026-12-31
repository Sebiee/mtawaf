//! Reusable Historical Backtest Engine, Stratified Benign Ring Buffer & Policy Dry-Run.
//! Matches `src/mtawaf/backtest.py`.

use crate::normalizer::normalize_route;
use crate::policy::{apply_exceptions, combine_decision, parse_yaml_section, reason_capability_key, CapabilityMode, PolicyConfig};
use crate::schema::{ClientKind, DecisionTier, Reason, RequestEvent};
use indexmap::IndexMap;
use ipnet::IpNet;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

pub fn extract_path_prefix(path: &str) -> String {
    let p = path
        .split_once('?')
        .map(|(a, _)| a)
        .unwrap_or(path)
        .split_once(';')
        .map(|(a, _)| a)
        .unwrap_or(path)
        .trim();
    if p.is_empty() || p == "/" {
        return "/".to_string();
    }
    let clean = p.trim_start_matches('/');
    match clean.split('/').find(|s| !s.is_empty()) {
        Some(seg) => format!("/{}", seg.to_ascii_lowercase()),
        None => "/".to_string(),
    }
}

pub fn ip_prefix_token(ip: &str) -> String {
    let s = ip.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Ok(addr) = s.parse::<IpAddr>() {
        return match addr {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            IpAddr::V6(v6) => {
                let net: IpNet = format!("{v6}/48").parse().unwrap_or_else(|_| IpNet::from(IpAddr::V6(v6)));
                net.trunc().to_string()
            }
        };
    }
    String::new()
}

pub fn ua_family_token(user_agent: &str) -> String {
    let ua = user_agent.trim();
    if ua.is_empty() {
        return String::new();
    }
    let h1 = ua.split_once(' ').map(|(a, _)| a).unwrap_or(ua);
    let h2 = h1.split_once('(').map(|(a, _)| a).unwrap_or(h1).trim().to_ascii_lowercase();
    let head: String = h2.chars().take(32).collect();
    let digest = hex::encode(Sha256::digest(ua.to_ascii_lowercase().as_bytes()));
    format!("{head}:{}", &digest[..8])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSummary {
    pub ts: f64,
    pub host: String,
    pub method: String,
    pub route_template: String,
    pub path_prefix: String,
    pub tls_ja4: String,
    pub asn: Option<u32>,
    pub country: String,
    pub is_vpn_or_dc: bool,
    pub ua_family: String,
    pub client_kind: ClientKind,
    pub status: i32,
    #[serde(default)]
    pub header_names: Vec<String>,
    #[serde(default)]
    pub ip_prefix: String,
    #[serde(default = "default_true")]
    pub is_benign: bool,
}

#[inline]
fn default_true() -> bool {
    true
}

impl TrafficSummary {
    pub fn from_event(event: &RequestEvent, is_benign: bool) -> Self {
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let mut hdrs: Vec<String> = event
            .headers
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        hdrs.sort();
        hdrs.dedup();
        Self {
            ts: event.ts,
            host: event.host.to_ascii_lowercase(),
            method: event.method.to_ascii_uppercase(),
            route_template: route,
            path_prefix: extract_path_prefix(&event.path),
            tls_ja4: event.tls_ja4.clone(),
            asn: event.geo.as_ref().and_then(|g| g.asn),
            country: event
                .geo
                .as_ref()
                .map(|g| g.country.to_ascii_uppercase())
                .unwrap_or_default(),
            is_vpn_or_dc: event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc),
            ua_family: ua_family_token(&event.user_agent),
            client_kind: event.client_kind,
            status: event.status,
            header_names: hdrs,
            ip_prefix: ip_prefix_token(&event.client_ip),
            is_benign,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficPredicate {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub tls_ja4: Option<String>,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub is_vpn_or_dc: Option<bool>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub route_template: Option<String>,
    #[serde(default)]
    pub ua_family: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub ip_prefix: Option<String>,
    #[serde(default = "default_true")]
    pub exclude_internal: bool,
}

impl TrafficPredicate {
    pub fn new() -> Self {
        Self {
            exclude_internal: true,
            ..Default::default()
        }
    }

    pub fn matches_summary(&self, rec: &TrafficSummary) -> bool {
        if self.exclude_internal && rec.client_kind == ClientKind::Internal {
            return false;
        }
        if let Some(ref h) = self.host {
            if rec.host != h.to_ascii_lowercase() {
                return false;
            }
        }
        if let Some(ref j) = self.tls_ja4 {
            if &rec.tls_ja4 != j {
                return false;
            }
        }
        if let Some(a) = self.asn {
            if rec.asn != Some(a) {
                return false;
            }
        }
        if let Some(ref cc) = self.country {
            if rec.country != cc.to_ascii_uppercase() {
                return false;
            }
        }
        if let Some(dc) = self.is_vpn_or_dc {
            if rec.is_vpn_or_dc != dc {
                return false;
            }
        }
        if let Some(ref m) = self.method {
            if rec.method != m.to_ascii_uppercase() {
                return false;
            }
        }
        if let Some(ref pfx) = self.path_prefix {
            let pl = pfx.to_ascii_lowercase();
            if rec.path_prefix != pl && !rec.route_template.to_ascii_lowercase().starts_with(&pl) {
                return false;
            }
        }
        if let Some(ref rt) = self.route_template {
            if &rec.route_template != rt {
                return false;
            }
        }
        if let Some(ref ua) = self.ua_family {
            if &rec.ua_family != ua {
                return false;
            }
        }
        if let Some(ref hn) = self.header_name {
            let hl = hn.to_ascii_lowercase();
            if !rec.header_names.iter().any(|x| x == &hl) {
                return false;
            }
        }
        if let Some(ref ip_p) = self.ip_prefix {
            if &rec.ip_prefix != ip_p {
                return false;
            }
        }
        true
    }

    pub fn matches_event(&self, event: &RequestEvent) -> bool {
        if self.exclude_internal && event.client_kind == ClientKind::Internal {
            return false;
        }
        if let Some(ref h) = self.host {
            if event.host.to_ascii_lowercase() != h.to_ascii_lowercase() {
                return false;
            }
        }
        if let Some(ref j) = self.tls_ja4 {
            if &event.tls_ja4 != j {
                return false;
            }
        }
        if let Some(a) = self.asn {
            if event.geo.as_ref().and_then(|g| g.asn) != Some(a) {
                return false;
            }
        }
        if let Some(ref cc) = self.country {
            if event.geo.as_ref().map(|g| g.country.to_ascii_uppercase()) != Some(cc.to_ascii_uppercase()) {
                return false;
            }
        }
        if let Some(dc) = self.is_vpn_or_dc {
            if event.geo.as_ref().map_or(true, |g| g.is_vpn_or_dc != dc) {
                return false;
            }
        }
        if let Some(ref m) = self.method {
            if event.method.to_ascii_uppercase() != m.to_ascii_uppercase() {
                return false;
            }
        }
        if let Some(ref pfx) = self.path_prefix {
            let pl = pfx.to_ascii_lowercase();
            let ev_p = extract_path_prefix(&event.path);
            if ev_p != pl && !event.path.to_ascii_lowercase().starts_with(&pl) {
                return false;
            }
        }
        if let Some(ref rt) = self.route_template {
            let ev_rt = if !event.route_template.is_empty() {
                event.route_template.clone()
            } else {
                normalize_route(&event.path).0
            };
            if &ev_rt != rt {
                return false;
            }
        }
        if let Some(ref ua) = self.ua_family {
            if &ua_family_token(&event.user_agent) != ua {
                return false;
            }
        }
        if let Some(ref hn) = self.header_name {
            if !event.has_header_ci(hn) {
                return false;
            }
        }
        if let Some(ref ip_p) = self.ip_prefix {
            if &ip_prefix_token(&event.client_ip) != ip_p {
                return false;
            }
        }
        true
    }

    #[inline]
    pub fn has_attacker_anchor(&self) -> bool {
        self.tls_ja4.is_some()
            || self.asn.is_some()
            || self.country.is_some()
            || self.is_vpn_or_dc.is_some()
            || self.ua_family.is_some()
            || self.header_name.is_some()
            || self.ip_prefix.is_some()
    }

    pub fn targets_public_get_entrypoint(&self) -> bool {
        if self.header_name.is_some() {
            return false;
        }
        if let Some(ref m) = self.method {
            if !m.eq_ignore_ascii_case("GET") && !m.eq_ignore_ascii_case("HEAD") {
                return false;
            }
        }
        if self.route_template.is_none() && self.path_prefix.as_deref() == Some("/") {
            return true;
        }
        if let Some(ref rt) = self.route_template {
            let rl = rt.to_ascii_lowercase();
            if matches!(
                rl.as_str(),
                "/" | "/index.html" | "/index.htm" | "/favicon" | "/favicon.ico" | "/robots.txt" | "/sitemap.xml"
            ) {
                return true;
            }
            if (rl.starts_with("/docs/") || rl.starts_with("/doc/") || rl.starts_with("/manual/"))
                && (rl.ends_with(".html")
                    || rl.ends_with(".htm")
                    || rl.ends_with(".md")
                    || rl.ends_with(".pdf")
                    || rl.ends_with(".txt"))
            {
                return true;
            }
        }
        false
    }

    pub fn key(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref v) = self.host {
            parts.push(format!("host={}", v.to_ascii_lowercase()));
        }
        if let Some(ref v) = self.tls_ja4 {
            parts.push(format!("ja4={v}"));
        }
        if let Some(v) = self.asn {
            parts.push(format!("asn={v}"));
        }
        if let Some(ref v) = self.country {
            parts.push(format!("cc={}", v.to_ascii_uppercase()));
        }
        if let Some(v) = self.is_vpn_or_dc {
            parts.push(format!("dc={}", u8::from(v)));
        }
        if let Some(ref v) = self.method {
            parts.push(format!("m={}", v.to_ascii_uppercase()));
        }
        if let Some(ref v) = self.path_prefix {
            parts.push(format!("pfx={}", v.to_ascii_lowercase()));
        }
        if let Some(ref v) = self.route_template {
            parts.push(format!("rt={v}"));
        }
        if let Some(ref v) = self.ua_family {
            parts.push(format!("ua={v}"));
        }
        if let Some(ref v) = self.header_name {
            parts.push(format!("hdr={}", v.to_ascii_lowercase()));
        }
        if let Some(ref v) = self.ip_prefix {
            parts.push(format!("ippfx={v}"));
        }
        if !self.exclude_internal {
            parts.push("inc_int=1".to_string());
        }
        if parts.is_empty() {
            "*".to_string()
        } else {
            parts.join("|")
        }
    }

    pub fn narrowed_variants(&self, r: &TrafficSummary) -> Vec<TrafficPredicate> {
        let ja4 = if r.tls_ja4.is_empty() { None } else { Some(r.tls_ja4.clone()) };
        let asn = r.asn;
        let ua = if r.ua_family.is_empty() { None } else { Some(r.ua_family.clone()) };
        let pfx = if r.path_prefix.is_empty() || r.path_prefix == "/" {
            None
        } else {
            Some(r.path_prefix.clone())
        };
        let method = if r.method.is_empty() { None } else { Some(r.method.clone()) };
        let route = if r.route_template.is_empty() { None } else { Some(r.route_template.clone()) };

        let mut cands = Vec::new();
        let mut push_if_new = |seen: &mut HashSet<String>, cand: TrafficPredicate| {
            if cand.targets_public_get_entrypoint() {
                return;
            }
            let ck = cand.key();
            if seen.insert(ck) {
                cands.push(cand);
            }
        };
        let mut seen = HashSet::new();
        seen.insert(self.key());

        if ja4.is_some() && self.tls_ja4.is_none() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); push_if_new(&mut seen, c);
        }
        if asn.is_some() && self.asn.is_none() {
            let mut c = self.clone(); c.asn = asn; push_if_new(&mut seen, c);
        }
        if ua.is_some() && self.ua_family.is_none() {
            let mut c = self.clone(); c.ua_family = ua.clone(); push_if_new(&mut seen, c);
        }
        if pfx.is_some() && self.path_prefix.is_none() {
            let mut c = self.clone(); c.path_prefix = pfx.clone(); push_if_new(&mut seen, c);
        }
        if method.is_some() && self.method.is_none() {
            let mut c = self.clone(); c.method = method.clone(); push_if_new(&mut seen, c);
        }
        if ja4.is_some() && asn.is_some() && self.tls_ja4.is_none() && self.asn.is_none() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); c.asn = asn; push_if_new(&mut seen, c);
        }
        if ja4.is_some() && ua.is_some() && self.tls_ja4.is_none() && self.ua_family.is_none() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); c.ua_family = ua.clone(); push_if_new(&mut seen, c);
        }
        if ja4.is_some() && pfx.is_some() && self.tls_ja4.is_none() && self.path_prefix.is_none() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); c.path_prefix = pfx.clone(); push_if_new(&mut seen, c);
        }
        if asn.is_some() && pfx.is_some() && self.asn.is_none() && self.path_prefix.is_none() {
            let mut c = self.clone(); c.asn = asn; c.path_prefix = pfx.clone(); push_if_new(&mut seen, c);
        }
        if ua.is_some() && pfx.is_some() && self.ua_family.is_none() && self.path_prefix.is_none() {
            let mut c = self.clone(); c.ua_family = ua.clone(); c.path_prefix = pfx.clone(); push_if_new(&mut seen, c);
        }
        if pfx.is_some() && method.is_some() && self.path_prefix.is_none() && self.method.is_none() {
            let mut c = self.clone(); c.path_prefix = pfx.clone(); c.method = method.clone(); push_if_new(&mut seen, c);
        }
        if ja4.is_some() && pfx.is_some() && method.is_some() && self.tls_ja4.is_none() && self.path_prefix.is_none() && self.method.is_none() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); c.path_prefix = pfx.clone(); c.method = method.clone(); push_if_new(&mut seen, c);
        }
        if route.is_some() && self.route_template.is_none() {
            let mut c = self.clone(); c.route_template = route.clone(); push_if_new(&mut seen, c);
        }
        if ja4.is_some() && route.is_some() && self.tls_ja4.is_none() && self.route_template.is_none() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); c.route_template = route.clone(); push_if_new(&mut seen, c);
        }
        if asn.is_some() && route.is_some() && self.asn.is_none() && self.route_template.is_none() {
            let mut c = self.clone(); c.asn = asn; c.route_template = route.clone(); push_if_new(&mut seen, c);
        }
        if ua.is_some() && route.is_some() && self.ua_family.is_none() && self.route_template.is_none() {
            let mut c = self.clone(); c.ua_family = ua.clone(); c.route_template = route.clone(); push_if_new(&mut seen, c);
        }
        if route.is_some() && method.is_some() && self.route_template.is_none() && self.method.is_none() {
            let mut c = self.clone(); c.route_template = route.clone(); c.method = method.clone(); push_if_new(&mut seen, c);
        }
        if ja4.is_some() && asn.is_some() && route.is_some() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); c.asn = asn; c.route_template = route.clone(); push_if_new(&mut seen, c);
        }
        if ja4.is_some() && ua.is_some() && route.is_some() {
            let mut c = self.clone(); c.tls_ja4 = ja4.clone(); c.ua_family = ua.clone(); c.route_template = route.clone(); push_if_new(&mut seen, c);
        }
        if ja4.is_some() && asn.is_some() && pfx.is_some() && method.is_some() {
            let mut c = self.clone(); c.tls_ja4 = ja4; c.asn = asn; c.path_prefix = pfx; c.method = method; push_if_new(&mut seen, c);
        }
        cands
    }

    pub fn to_json_map(&self) -> Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        }
    }
}

struct HostRing {
    regular: VecDeque<TrafficSummary>,
    other: VecDeque<TrafficSummary>,
}

pub struct BacktestRingBuffer {
    max_regular: usize,
    max_other: usize,
    max_hosts: usize,
    hosts: Mutex<IndexMap<String, HostRing>>,
}

impl BacktestRingBuffer {
    pub fn new(max_regular: usize, max_other: usize, max_hosts: usize) -> Self {
        Self {
            max_regular: max_regular.max(16),
            max_other: max_other.max(16),
            max_hosts: max_hosts.max(8),
            hosts: Mutex::new(IndexMap::new()),
        }
    }

    pub fn record(&self, summary: TrafficSummary) {
        let h = summary.host.to_ascii_lowercase();
        let mut guard = self.hosts.lock();
        if let Some(idx) = guard.get_index_of(&h) {
            let last = guard.len() - 1;
            guard.move_index(idx, last);
        } else {
            if guard.len() >= self.max_hosts {
                guard.shift_remove_index(0);
            }
            guard.insert(
                h.clone(),
                HostRing {
                    regular: VecDeque::with_capacity(self.max_regular.min(64)),
                    other: VecDeque::with_capacity(self.max_other.min(64)),
                },
            );
        }
        let slot = guard.get_mut(&h).unwrap();
        let q = if summary.client_kind.is_trusted() {
            &mut slot.regular
        } else {
            &mut slot.other
        };
        let cap = if summary.client_kind.is_trusted() {
            self.max_regular
        } else {
            self.max_other
        };
        if q.len() >= cap {
            q.pop_front();
        }
        q.push_back(summary);
    }

    pub fn snapshot_host(&self, host: &str) -> Vec<TrafficSummary> {
        let guard = self.hosts.lock();
        let Some(slot) = guard.get(&host.to_ascii_lowercase()) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(slot.regular.len() + slot.other.len());
        out.extend(slot.regular.iter().cloned());
        out.extend(slot.other.iter().cloned());
        out
    }

    pub fn host_count(&self, host: &str) -> usize {
        self.hosts
            .lock()
            .get(&host.to_ascii_lowercase())
            .map_or(0, |s| s.regular.len() + s.other.len())
    }

    pub fn snapshot_json(&self, max_per_host: usize) -> Value {
        let half = (max_per_host / 2).max(8);
        let guard = self.hosts.lock();
        let mut out = Map::new();
        for (h, slot) in guard.iter() {
            let reg: Vec<Value> = slot
                .regular
                .iter()
                .rev()
                .take(half)
                .rev()
                .filter_map(|s| serde_json::to_value(s).ok())
                .collect();
            let oth: Vec<Value> = slot
                .other
                .iter()
                .rev()
                .take(half)
                .rev()
                .filter_map(|s| serde_json::to_value(s).ok())
                .collect();
            out.insert(h.clone(), serde_json::json!({ "regular": reg, "other": oth }));
        }
        Value::Object(out)
    }

    pub fn load_snapshot_json(&self, data: &Value) -> usize {
        let Some(obj) = data.as_object() else {
            return 0;
        };
        let mut loaded = 0usize;
        for buckets in obj.values() {
            for bname in &["regular", "other"] {
                if let Some(arr) = buckets.get(*bname).and_then(|v| v.as_array()) {
                    for raw in arr {
                        if let Ok(sum) = serde_json::from_value::<TrafficSummary>(raw.clone()) {
                            self.record(sum);
                            loaded += 1;
                        }
                    }
                }
            }
        }
        loaded
    }
}

#[derive(Debug, Clone)]
pub struct BacktestReport {
    pub predicate: TrafficPredicate,
    pub total_benign_checked: usize,
    pub benign_matches: usize,
    pub regular_internal_matches: usize,
    pub other_benign_matches: usize,
    pub attack_matches: usize,
    pub total_attacks_checked: usize,
    pub benign_fpr: f64,
    pub recommended_action: String,
    pub narrowed: bool,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct DecisionSnapshot {
    pub ts: f64,
    pub host: String,
    pub method: String,
    pub path: String,
    pub route_template: String,
    pub client_ip: String,
    pub client_kind: ClientKind,
    pub actor_id: Option<String>,
    pub prev_route: String,
    pub burst_score: f64,
    pub ueba_score: f64,
    pub payload_score: f64,
    pub protocol_score: f64,
    pub soft_protocol_score: f64,
    pub capability_score: f64,
    pub active_defense_score: f64,
    pub soft_active_defense_score: f64,
    pub cohort_score: f64,
    pub soft_cohort_score: f64,
    pub waf_body_score: f64,
    pub reasons: Vec<(Cow<'static, str>, Cow<'static, str>, f64)>,
    pub is_benign: bool,
    pub enforced_tier: DecisionTier,
    pub intended_tier: DecisionTier,
}

impl DecisionSnapshot {
    fn to_event(&self) -> RequestEvent {
        RequestEvent {
            ts: self.ts,
            client_ip: self.client_ip.clone(),
            client_kind: self.client_kind,
            actor_id: self.actor_id.clone(),
            host: self.host.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            route_template: self.route_template.clone(),
            ..Default::default()
        }
    }

    fn to_reasons(&self) -> Vec<Reason> {
        self.reasons
            .iter()
            .map(|(eng, code, sc)| Reason::new(eng.clone(), code.clone(), *sc, "", "", Map::new()))
            .collect()
    }
}

pub struct DecisionHistoryBuffer {
    maxlen: usize,
    buf: Mutex<VecDeque<DecisionSnapshot>>,
}

impl DecisionHistoryBuffer {
    pub fn new(maxlen: usize) -> Self {
        let cap = maxlen.max(16);
        Self {
            maxlen: cap,
            buf: Mutex::new(VecDeque::with_capacity(cap.min(256))),
        }
    }

    pub fn record(&self, snap: DecisionSnapshot) {
        let mut g = self.buf.lock();
        if g.len() >= self.maxlen {
            g.pop_front();
        }
        g.push_back(snap);
    }

    pub fn snapshot(&self) -> Vec<DecisionSnapshot> {
        self.buf.lock().iter().cloned().collect()
    }
}

#[derive(Debug, Clone)]
pub struct PolicyDryRunReport {
    pub total_checked: usize,
    pub benign_checked: usize,
    pub benign_escalations: usize,
    pub benign_relaxations: usize,
    pub attack_relaxations: usize,
    pub attack_escalations: usize,
    pub tier_transitions: BTreeMap<String, usize>,
}

fn eval_snap(cfg: &PolicyConfig, snap: &DecisionSnapshot, ev: &RequestEvent) -> DecisionTier {
    let eff = cfg.effective_for(ev);
    let mut rs = snap.to_reasons();
    if !eff.capabilities.is_empty() {
        rs.retain(|r| eff.capability_mode(reason_capability_key(r)) != CapabilityMode::Off);
    }
    let (mut enf, intended, risk) = combine_decision(
        &eff,
        ev,
        snap.burst_score,
        snap.ueba_score,
        snap.payload_score,
        &rs,
        snap.protocol_score,
        snap.soft_protocol_score,
        snap.capability_score,
        snap.active_defense_score,
        snap.soft_active_defense_score,
        snap.cohort_score,
        snap.soft_cohort_score,
        snap.waf_body_score,
        None,
    );
    if !eff.exceptions.is_empty() && intended != DecisionTier::Allow {
        let res = apply_exceptions(
            &eff,
            ev,
            &snap.prev_route,
            snap.burst_score,
            snap.ueba_score,
            snap.payload_score,
            rs,
            enf,
            intended,
            risk,
            snap.protocol_score,
            snap.soft_protocol_score,
            snap.capability_score,
            snap.active_defense_score,
            snap.soft_active_defense_score,
            snap.cohort_score,
            snap.soft_cohort_score,
            snap.waf_body_score,
            None,
        );
        enf = res.0;
        let _ = res.1;
    }
    enf
}

pub fn dry_run_policy_change(
    old_cfg: &PolicyConfig,
    new_cfg: &PolicyConfig,
    snapshots: &[DecisionSnapshot],
) -> PolicyDryRunReport {
    let mut rep = PolicyDryRunReport {
        total_checked: 0,
        benign_checked: 0,
        benign_escalations: 0,
        benign_relaxations: 0,
        attack_relaxations: 0,
        attack_escalations: 0,
        tier_transitions: BTreeMap::new(),
    };
    for snap in snapshots {
        rep.total_checked += 1;
        let ev = snap.to_event();
        let old_enf = eval_snap(old_cfg, snap, &ev);
        let new_enf = eval_snap(new_cfg, snap, &ev);
        if snap.is_benign {
            rep.benign_checked += 1;
        }
        if old_enf != new_enf {
            let key = format!("{}->{}", old_enf.as_str(), new_enf.as_str());
            *rep.tier_transitions.entry(key).or_insert(0) += 1;
            if snap.is_benign {
                if new_enf > old_enf && new_enf >= DecisionTier::StepUp {
                    rep.benign_escalations += 1;
                } else if new_enf < old_enf {
                    rep.benign_relaxations += 1;
                }
            } else if new_enf < old_enf {
                rep.attack_relaxations += 1;
            } else if new_enf > old_enf {
                rep.attack_escalations += 1;
            }
        }
    }
    rep
}

pub struct HistoricalBacktestGate {
    pub enabled: bool,
    pub min_history_for_block: usize,
    pub max_step_up_fpr: f64,
    pub buffer: BacktestRingBuffer,
    pub decision_history: DecisionHistoryBuffer,
    pub evals_total: AtomicU64,
    pub narrowed_total: AtomicU64,
    pub rejected_total: AtomicU64,
    pub approved_block_total: AtomicU64,
    pub approved_step_up_total: AtomicU64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct BacktestConfigSerde {
    enabled: bool,
    min_history_for_block: usize,
    max_step_up_fpr: f64,
    max_regular_per_host: usize,
    max_other_per_host: usize,
    max_hosts: usize,
    max_decision_history: usize,
}

impl Default for BacktestConfigSerde {
    fn default() -> Self {
        Self {
            enabled: true,
            min_history_for_block: 30,
            max_step_up_fpr: 0.005,
            max_regular_per_host: 1024,
            max_other_per_host: 1024,
            max_hosts: 512,
            max_decision_history: 4096,
        }
    }
}

impl HistoricalBacktestGate {
    fn from_typed(c: BacktestConfigSerde) -> Self {
        Self {
            enabled: c.enabled,
            min_history_for_block: c.min_history_for_block,
            max_step_up_fpr: c.max_step_up_fpr,
            buffer: BacktestRingBuffer::new(c.max_regular_per_host, c.max_other_per_host, c.max_hosts),
            decision_history: DecisionHistoryBuffer::new(c.max_decision_history),
            evals_total: AtomicU64::new(0),
            narrowed_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
            approved_block_total: AtomicU64::new(0),
            approved_step_up_total: AtomicU64::new(0),
        }
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        Self::from_typed(parse_yaml_section(val))
    }

    pub fn from_json(cfg: &Map<String, Value>) -> Self {
        let c: BacktestConfigSerde = serde_json::from_value(Value::Object(cfg.clone())).unwrap_or_default();
        Self::from_typed(c)
    }

    pub fn reconfigure(&self, _cfg: &Map<String, Value>) {}
    pub fn reconfigure_yaml(&self, _val: Option<&serde_yaml::Value>) {}

    pub fn record_benign(&self, event: &RequestEvent) {
        if self.enabled {
            self.buffer.record(TrafficSummary::from_event(event, true));
        }
    }

    fn score_predicate(
        &self,
        predicate: &TrafficPredicate,
        samples: &[TrafficSummary],
        desired_action: &str,
        narrowed: bool,
    ) -> BacktestReport {
        let mut total_ben = 0usize;
        let mut ben_match = 0usize;
        let mut reg_match = 0usize;
        let mut oth_match = 0usize;
        let mut total_atk = 0usize;
        let mut atk_match = 0usize;

        for rec in samples {
            let hit = predicate.matches_summary(rec);
            if rec.is_benign {
                total_ben += 1;
                if hit {
                    ben_match += 1;
                    if rec.client_kind.is_trusted() {
                        reg_match += 1;
                    } else {
                        oth_match += 1;
                    }
                }
            } else {
                total_atk += 1;
                if hit {
                    atk_match += 1;
                }
            }
        }
        let fpr = if total_ben > 0 {
            ben_match as f64 / total_ben as f64
        } else {
            0.0
        };
        let (action, reason) = if reg_match > 0 {
            ("reject", format!("matched {reg_match} regular/internal benign requests"))
        } else if ben_match == 0 {
            if total_ben < self.min_history_for_block && desired_action == "block" {
                (
                    "step_up",
                    format!("0/{total_ben} benign matches; capped at step_up (<{} history)", self.min_history_for_block),
                )
            } else {
                let act = if matches!(desired_action, "block" | "step_up") {
                    desired_action
                } else {
                    "alert_only"
                };
                (
                    act,
                    format!(
                        "0/{total_ben} benign matches{}",
                        if narrowed { " (auto-narrowed)" } else { "" }
                    ),
                )
            }
        } else if fpr <= self.max_step_up_fpr {
            (
                "step_up",
                format!("{oth_match}/{total_ben} other benign matches (FPR={fpr:.4} <= {})", self.max_step_up_fpr),
            )
        } else {
            (
                "alert_only",
                format!("{oth_match}/{total_ben} other benign matches (FPR={fpr:.4} > {})", self.max_step_up_fpr),
            )
        };
        BacktestReport {
            predicate: predicate.clone(),
            total_benign_checked: total_ben,
            benign_matches: ben_match,
            regular_internal_matches: reg_match,
            other_benign_matches: oth_match,
            attack_matches: atk_match,
            total_attacks_checked: total_atk,
            benign_fpr: fpr,
            recommended_action: action.to_string(),
            narrowed,
            reason,
        }
    }

    pub fn evaluate(&self, predicate: &TrafficPredicate, desired_action: &str) -> BacktestReport {
        self.evals_total.fetch_add(1, Ordering::Relaxed);
        let h = predicate.host.as_deref().unwrap_or("");
        let data = self.buffer.snapshot_host(h);
        self.score_predicate(predicate, &data, desired_action, false)
    }

    pub fn gate_mitigation(
        &self,
        candidate: &TrafficPredicate,
        ref_summary: &TrafficSummary,
        desired_action: &str,
    ) -> BacktestReport {
        self.evals_total.fetch_add(1, Ordering::Relaxed);
        let host = candidate.host.as_deref().unwrap_or(&ref_summary.host);
        let samples = self.buffer.snapshot_host(host);
        let mut best = self.score_predicate(candidate, &samples, desired_action, false);

        if !candidate.has_attacker_anchor() {
            let mut found = false;
            for variant in candidate.narrowed_variants(ref_summary) {
                if !variant.has_attacker_anchor() || variant.targets_public_get_entrypoint() {
                    continue;
                }
                let rep = self.score_predicate(&variant, &samples, desired_action, true);
                if rep.benign_matches == 0 && matches!(rep.recommended_action.as_str(), "block" | "step_up") {
                    best = rep;
                    self.narrowed_total.fetch_add(1, Ordering::Relaxed);
                    found = true;
                    break;
                }
            }
            if !found {
                best.recommended_action = "alert_only".to_string();
                best.reason = "unanchored route/path cohort capped at alert_only".to_string();
            }
        } else if best.benign_matches > 0 || best.predicate.targets_public_get_entrypoint() {
            let mut found_safe = false;
            for variant in candidate.narrowed_variants(ref_summary) {
                if !variant.has_attacker_anchor() || variant.targets_public_get_entrypoint() {
                    continue;
                }
                let rep = self.score_predicate(&variant, &samples, desired_action, true);
                if rep.benign_matches == 0 {
                    best = rep;
                    self.narrowed_total.fetch_add(1, Ordering::Relaxed);
                    found_safe = true;
                    break;
                }
            }
            if !found_safe && best.predicate.targets_public_get_entrypoint() {
                best.recommended_action = "alert_only".to_string();
                best.reason = "public landing/doc GET entrypoint protected from auto-mitigation".to_string();
            }
        }

        match best.recommended_action.as_str() {
            "block" => {
                self.approved_block_total.fetch_add(1, Ordering::Relaxed);
            }
            "step_up" => {
                self.approved_step_up_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        best
    }
}
