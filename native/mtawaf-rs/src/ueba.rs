use crate::geo::haversine_km;
use crate::normalizer::{is_static_asset, normalize_route};
use crate::onnx::OrtSession;
use crate::schema::{round_n, Reason, RequestEvent};
use crate::sqlite::{DbOp, StateDb};
use ahash::{AHashMap, AHashSet, RandomState};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::ffi::CStr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, LazyLock};

const NUM_ACTOR_SHARDS: usize = 64;
const MAX_HOST_MODELS: usize = 2048;
const SEQ_LEN: usize = 16;
const DEFAULT_SEQ_FEAT_DIM: usize = 14;
static RECON_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|/)(?:admin|actuator|debug|internal|swagger|openapi|api-docs|graphql|graphiql|console|server-status|server-info|phpinfo|metrics|config|backup|dump|export|\.well-known/(?:security|openid)|v1/admin|manage)(?:/|$|\.)")
        .unwrap()
});
static SESSION_LIFECYCLE_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|/)(?:timeout|logout|signout|logged[-_]?out|session[-_]?expired)(?:/|$|\.)")
        .unwrap()
});
static PASSIVE_DOC_DOWNLOAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|odt|ods|odp|epub|rtf|mp4|webm|mp3|wav|avi|mov|msi|dmg|pkg|deb|rpm|apk|ipa)$")
        .unwrap()
});
static BULK_DUMP_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|/)(?:export|dump|backup|admin|users/all|database|db)(?:/|$|-|_|\.)")
        .unwrap()
});

#[inline]
fn is_passive_document_download(method: &str, path: &str, route_low: &str) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let clean_p = path
        .split_once('?')
        .map(|(a, _)| a)
        .unwrap_or(path)
        .split_once(';')
        .map(|(a, _)| a)
        .unwrap_or(path);
    if !PASSIVE_DOC_DOWNLOAD_RE.is_match(clean_p) {
        return false;
    }
    !BULK_DUMP_PATH_RE.is_match(route_low)
}

#[inline]
fn shard_idx(key: &str) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = ahash::AHasher::default();
    key.hash(&mut h);
    (h.finish() as usize) & (NUM_ACTOR_SHARDS - 1)
}

#[derive(Clone, Debug, Default)]
pub struct ActorProfile {
    pub entity_key: String,
    pub event_count: u64,
    pub last_ts: f64,
    /// In-memory-only timestamp updated on any touch (including two-phase ext-proc
    /// evaluations and responses) so idle actors can be evicted without altering
    /// `last_ts` impossible-travel semantics.
    pub last_seen_ts: f64,
    pub last_ip: String,
    pub last_country: String,
    pub last_lat: Option<f64>,
    pub last_lon: Option<f64>,
    pub last_asn: Option<i64>,
    pub last_ja4: String,
    pub last_route: String,
    pub seen_countries: AHashSet<String>,
    pub seen_asns: AHashSet<i64>,
    pub seen_ja4s: AHashSet<String>,
    pub route_counts: AHashMap<String, u64>,
    pub transitions: AHashMap<String, AHashMap<String, u64>>,
    pub bytes_n: u64,
    pub bytes_log_mean: f64,
    pub bytes_log_m2: f64,
    pub bytes_max: u64,
    pub session_events: VecDeque<(f64, String, String, i32, f64, usize, usize, bool, bool)>,
}

impl ActorProfile {
    pub fn new(entity_key: String) -> Self {
        Self {
            entity_key,
            session_events: VecDeque::new(),
            ..Self::default()
        }
    }

    pub fn to_json_string(&self) -> String {
        let mut seen_c: Vec<&str> = self.seen_countries.iter().map(|s| s.as_str()).collect();
        seen_c.sort_unstable();
        let mut seen_a: Vec<i64> = self.seen_asns.iter().copied().collect();
        seen_a.sort_unstable();
        let mut seen_j: Vec<&str> = self.seen_ja4s.iter().map(|s| s.as_str()).collect();
        seen_j.sort_unstable();

        let mut rc = Map::with_capacity(self.route_counts.len());
        for (k, v) in &self.route_counts {
            rc.insert(k.clone(), Value::from(*v));
        }
        let mut tr = Map::with_capacity(self.transitions.len());
        for (k, row) in &self.transitions {
            let mut rmap = Map::with_capacity(row.len());
            for (rk, rv) in row {
                rmap.insert(rk.clone(), Value::from(*rv));
            }
            tr.insert(k.clone(), Value::Object(rmap));
        }

        let mut obj = Map::with_capacity(18);
        obj.insert("event_count".into(), Value::from(self.event_count));
        obj.insert("last_ts".into(), Value::from(self.last_ts));
        obj.insert("last_ip".into(), Value::from(self.last_ip.clone()));
        obj.insert("last_country".into(), Value::from(self.last_country.clone()));
        obj.insert("last_lat".into(), self.last_lat.map_or(Value::Null, Value::from));
        obj.insert("last_lon".into(), self.last_lon.map_or(Value::Null, Value::from));
        obj.insert("last_asn".into(), self.last_asn.map_or(Value::Null, Value::from));
        obj.insert("last_ja4".into(), Value::from(self.last_ja4.clone()));
        obj.insert("last_route".into(), Value::from(self.last_route.clone()));
        obj.insert("seen_countries".into(), Value::from(seen_c));
        obj.insert("seen_asns".into(), Value::from(seen_a));
        obj.insert("seen_ja4s".into(), Value::from(seen_j));
        obj.insert("route_counts".into(), Value::Object(rc));
        obj.insert("transitions".into(), Value::Object(tr));
        obj.insert("bytes_n".into(), Value::from(self.bytes_n));
        obj.insert("bytes_log_mean".into(), Value::from(self.bytes_log_mean));
        obj.insert("bytes_log_m2".into(), Value::from(self.bytes_log_m2));
        obj.insert("bytes_max".into(), Value::from(self.bytes_max));
        serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| "{}".into())
    }

    pub fn from_json_str(entity_key: String, s: &str) -> Self {
        let Ok(Value::Object(d)) = serde_json::from_str::<Value>(s) else {
            return Self::new(entity_key);
        };
        let mut p = Self::new(entity_key);
        p.event_count = d.get("event_count").and_then(Value::as_u64).unwrap_or(0);
        p.last_ts = d.get("last_ts").and_then(Value::as_f64).unwrap_or(0.0);
        p.last_ip = d.get("last_ip").and_then(Value::as_str).unwrap_or("").to_string();
        p.last_country = d.get("last_country").and_then(Value::as_str).unwrap_or("").to_string();
        p.last_lat = d.get("last_lat").and_then(Value::as_f64);
        p.last_lon = d.get("last_lon").and_then(Value::as_f64);
        p.last_asn = d.get("last_asn").and_then(Value::as_i64);
        p.last_ja4 = d.get("last_ja4").and_then(Value::as_str).unwrap_or("").to_string();
        p.last_route = d.get("last_route").and_then(Value::as_str).unwrap_or("").to_string();
        if let Some(arr) = d.get("seen_countries").and_then(Value::as_array) {
            for v in arr {
                if let Some(st) = v.as_str() {
                    p.seen_countries.insert(st.to_string());
                }
            }
        }
        if let Some(arr) = d.get("seen_asns").and_then(Value::as_array) {
            for v in arr {
                if let Some(n) = v.as_i64() {
                    p.seen_asns.insert(n);
                }
            }
        }
        if let Some(arr) = d.get("seen_ja4s").and_then(Value::as_array) {
            for v in arr {
                if let Some(st) = v.as_str() {
                    p.seen_ja4s.insert(st.to_string());
                }
            }
        }
        if let Some(m) = d.get("route_counts").and_then(Value::as_object) {
            for (k, v) in m {
                p.route_counts.insert(k.clone(), v.as_u64().unwrap_or(0));
            }
        }
        if let Some(m) = d.get("transitions").and_then(Value::as_object) {
            for (k, row_v) in m {
                if let Some(rm) = row_v.as_object() {
                    let mut row = AHashMap::with_capacity(rm.len());
                    for (rk, rv) in rm {
                        row.insert(rk.clone(), rv.as_u64().unwrap_or(0));
                    }
                    p.transitions.insert(k.clone(), row);
                }
            }
        }
        p.bytes_n = d.get("bytes_n").and_then(Value::as_u64).unwrap_or(0);
        p.bytes_log_mean = d.get("bytes_log_mean").and_then(Value::as_f64).unwrap_or(0.0);
        p.bytes_log_m2 = d.get("bytes_log_m2").and_then(Value::as_f64).unwrap_or(0.0);
        p.bytes_max = d.get("bytes_max").and_then(Value::as_u64).unwrap_or(0);
        p
    }
}

#[derive(Clone, Debug, Default)]
pub struct HostModel {
    pub n_events: u64,
    pub dc_events: u64,
    pub method_route_counts: AHashMap<(String, String), u64>,
    pub asn_counts: AHashMap<i64, u64>,
    pub country_counts: AHashMap<String, u64>,
    pub route_bytes_n: AHashMap<String, u64>,
    pub route_bytes_max: AHashMap<String, u64>,
    pub header_counts: AHashMap<String, u64>,
    pub header_max_len: AHashMap<String, usize>,
    pub route_content_types: AHashMap<String, AHashSet<String>>,
    pub route_encodings: AHashMap<String, AHashSet<String>>,
    pub route_write_counts: AHashMap<String, u64>,
    pub n_5xx: u64,
    pub n_total_responses: u64,
    pub first_ts: f64,
    pub last_ts: f64,
    pub seen_clients: AHashSet<String>,
}

impl HostModel {
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        method: &str,
        route: &str,
        asn: Option<i64>,
        country: &str,
        is_dc: bool,
        bytes_sent: u64,
        client_key: &str,
        ts: f64,
    ) {
        self.n_events += 1;
        if is_dc {
            self.dc_events += 1;
        }
        if ts > 0.0 {
            if self.first_ts == 0.0 || ts < self.first_ts {
                self.first_ts = ts;
            }
            if ts > self.last_ts {
                self.last_ts = ts;
            }
        }
        if !client_key.is_empty() && (self.seen_clients.contains(client_key) || self.seen_clients.len() < 64) {
            self.seen_clients.insert(client_key.to_string());
        }
        let mr_key = (method.to_string(), route.to_string());
        if let Some(c) = self.method_route_counts.get_mut(&mr_key) {
            *c += 1;
        } else if self.method_route_counts.len() < 4096 {
            self.method_route_counts.insert(mr_key, 1);
        }
        if let Some(a) = asn {
            if let Some(c) = self.asn_counts.get_mut(&a) {
                *c += 1;
            } else if self.asn_counts.len() < 4096 {
                self.asn_counts.insert(a, 1);
            }
        }
        if !country.is_empty() {
            if let Some(c) = self.country_counts.get_mut(country) {
                *c += 1;
            } else if self.country_counts.len() < 256 {
                self.country_counts.insert(country.to_string(), 1);
            }
        }
        if bytes_sent > 0 {
            if let Some(n) = self.route_bytes_n.get_mut(route) {
                *n += 1;
                let max_e = self.route_bytes_max.entry(route.to_string()).or_insert(0);
                if bytes_sent > *max_e {
                    *max_e = bytes_sent;
                }
            } else if self.route_bytes_n.len() < 4096 {
                self.route_bytes_n.insert(route.to_string(), 1);
                let max_e = self.route_bytes_max.entry(route.to_string()).or_insert(0);
                if bytes_sent > *max_e {
                    *max_e = bytes_sent;
                }
            }
        }
    }

    #[inline]
    pub fn observe_status(&mut self, status: i32) {
        self.n_total_responses += 1;
        if (500..600).contains(&status) {
            self.n_5xx += 1;
        }
    }

    #[inline]
    pub fn baseline_5xx_rate(&self) -> f64 {
        if self.n_total_responses < 50 {
            0.0
        } else {
            self.n_5xx as f64 / self.n_total_responses as f64
        }
    }

    pub fn observe_envelope(&mut self, method: &str, route: &str, headers: &[(String, String)], _body_len: usize) {
        if headers.is_empty() {
            return;
        }
        let is_write = matches!(method, "POST" | "PUT" | "PATCH");
        if is_write {
            if let Some(c) = self.route_write_counts.get_mut(route) {
                *c += 1;
            } else if self.route_write_counts.len() < 2048 {
                self.route_write_counts.insert(route.to_string(), 1);
            }
        }
        let mut saw_encoding = false;
        for (hk, hv) in headers {
            let hkl = hk.to_ascii_lowercase();
            let can_track = self.header_counts.contains_key(&hkl) || self.header_counts.len() < 256;
            if can_track {
                *self.header_counts.entry(hkl.clone()).or_insert(0) += 1;
                let max_e = self.header_max_len.entry(hkl.clone()).or_insert(0);
                if hv.len() > *max_e {
                    *max_e = hv.len();
                }
            }
            if hkl == "content-type" && is_write {
                let media = hv.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                if !media.is_empty() {
                    if let Some(s) = self.route_content_types.get_mut(route) {
                        if s.len() < 8 {
                            s.insert(media);
                        }
                    } else if self.route_content_types.len() < 2048 {
                        let mut s = AHashSet::new();
                        s.insert(media);
                        self.route_content_types.insert(route.to_string(), s);
                    }
                }
            } else if hkl == "content-encoding" {
                saw_encoding = true;
                let enc_raw = hv.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
                let enc = if enc_raw.is_empty() { "identity".to_string() } else { enc_raw };
                if let Some(s) = self.route_encodings.get_mut(route) {
                    if s.len() < 8 {
                        s.insert(enc);
                    }
                } else if self.route_encodings.len() < 2048 {
                    let mut s = AHashSet::new();
                    s.insert(enc);
                    self.route_encodings.insert(route.to_string(), s);
                }
            }
        }
        if !saw_encoding {
            if let Some(s) = self.route_encodings.get_mut(route) {
                if s.len() < 8 {
                    s.insert("identity".to_string());
                }
            } else if self.route_encodings.len() < 2048 {
                let mut s = AHashSet::new();
                s.insert("identity".to_string());
                self.route_encodings.insert(route.to_string(), s);
            }
        }
    }

    #[inline]
    pub fn is_normal_route_size(&self, route: &str, bytes_sent: u64) -> bool {
        if self.route_bytes_n.get(route).copied().unwrap_or(0) < 3 {
            return false;
        }
        let max_b = self.route_bytes_max.get(route).copied().unwrap_or(0);
        (bytes_sent as f64) <= (max_b as f64) * 2.0
    }

    #[inline]
    pub fn method_route_count(&self, method: &str, route: &str) -> u64 {
        self.method_route_counts
            .iter()
            .find_map(|((m, r), v)| if m == method && r == route { Some(*v) } else { None })
            .unwrap_or(0)
    }

    #[inline]
    pub fn is_established_route(&self, method: &str, route: &str) -> bool {
        self.method_route_count(method, route) >= 10
    }

    #[inline]
    pub fn route_surprisal(&self, method: &str, route: &str) -> f64 {
        let c = self
            .method_route_counts
            .iter()
            .find_map(|((m, r), v)| if m == method && r == route { Some(*v) } else { None })
            .unwrap_or(0);
        let v = self.method_route_counts.len().max(8) as f64;
        let p = (c as f64 + 0.5) / (self.n_events as f64 + 0.5 * (v + 1.0));
        -p.max(1e-9).log2()
    }

    #[inline]
    pub fn is_warm(&self, min_events: u64, min_clients: usize, min_span_sec: f64) -> bool {
        if self.n_events < min_events {
            return false;
        }
        if !self.seen_clients.is_empty() || self.first_ts > 0.0 {
            let has_clients = min_clients <= 1 || self.seen_clients.len() >= min_clients;
            let has_span = min_span_sec > 0.0 && self.first_ts > 0.0 && (self.last_ts - self.first_ts) >= min_span_sec;
            return has_clients || has_span;
        }
        true
    }

    pub fn is_rare_origin(&self, _asn: Option<i64>, country: &str, is_dc: bool) -> (bool, String) {
        if self.n_events < 200 {
            return (false, String::new());
        }
        if is_dc && (self.dc_events as f64 / self.n_events as f64) < 0.05 {
            return (true, format!("datacenter ASN ({}/{} baseline)", self.dc_events, self.n_events));
        }
        if !country.is_empty() {
            let c_cty = self.country_counts.get(country).copied().unwrap_or(0) as f64;
            let p_cty = (c_cty + 0.5) / (self.n_events as f64 + 0.5 * (self.country_counts.len().max(4) as f64 + 1.0));
            if -p_cty.max(1e-9).log2() >= 8.0 {
                return (true, format!("rare country {country}"));
            }
        }
        (false, String::new())
    }

    pub fn to_json_string(&self) -> String {
        let mut mrc = Map::with_capacity(self.method_route_counts.len());
        for ((m, r), c) in &self.method_route_counts {
            mrc.insert(format!("{m}||{r}"), Value::from(*c));
        }
        let mut asnc = Map::with_capacity(self.asn_counts.len());
        for (a, c) in &self.asn_counts {
            asnc.insert(a.to_string(), Value::from(*c));
        }
        let mut ctyc = Map::with_capacity(self.country_counts.len());
        for (k, v) in &self.country_counts {
            ctyc.insert(k.clone(), Value::from(*v));
        }
        let mut rbn = Map::with_capacity(self.route_bytes_n.len());
        for (k, v) in &self.route_bytes_n {
            rbn.insert(k.clone(), Value::from(*v));
        }
        let mut rbm = Map::with_capacity(self.route_bytes_max.len());
        for (k, v) in &self.route_bytes_max {
            rbm.insert(k.clone(), Value::from(*v));
        }
        let mut hc = Map::with_capacity(self.header_counts.len());
        for (k, v) in &self.header_counts {
            hc.insert(k.clone(), Value::from(*v));
        }
        let mut hm = Map::with_capacity(self.header_max_len.len());
        for (k, v) in &self.header_max_len {
            hm.insert(k.clone(), Value::from(*v as u64));
        }
        let mut rct = Map::with_capacity(self.route_content_types.len());
        for (k, set) in &self.route_content_types {
            let mut v: Vec<&str> = set.iter().map(|s| s.as_str()).collect();
            v.sort_unstable();
            rct.insert(k.clone(), Value::from(v));
        }
        let mut re = Map::with_capacity(self.route_encodings.len());
        for (k, set) in &self.route_encodings {
            let mut v: Vec<&str> = set.iter().map(|s| s.as_str()).collect();
            v.sort_unstable();
            re.insert(k.clone(), Value::from(v));
        }
        let mut rwc = Map::with_capacity(self.route_write_counts.len());
        for (k, v) in &self.route_write_counts {
            rwc.insert(k.clone(), Value::from(*v));
        }
        let mut sc: Vec<&str> = self.seen_clients.iter().map(|s| s.as_str()).collect();
        sc.sort_unstable();

        let mut obj = Map::with_capacity(17);
        obj.insert("n_events".into(), Value::from(self.n_events));
        obj.insert("dc_events".into(), Value::from(self.dc_events));
        obj.insert("method_route_counts".into(), Value::Object(mrc));
        obj.insert("asn_counts".into(), Value::Object(asnc));
        obj.insert("country_counts".into(), Value::Object(ctyc));
        obj.insert("route_bytes_n".into(), Value::Object(rbn));
        obj.insert("route_bytes_max".into(), Value::Object(rbm));
        obj.insert("header_counts".into(), Value::Object(hc));
        obj.insert("header_max_len".into(), Value::Object(hm));
        obj.insert("route_content_types".into(), Value::Object(rct));
        obj.insert("route_encodings".into(), Value::Object(re));
        obj.insert("route_write_counts".into(), Value::Object(rwc));
        obj.insert("n_5xx".into(), Value::from(self.n_5xx));
        obj.insert("n_total_responses".into(), Value::from(self.n_total_responses));
        obj.insert("first_ts".into(), Value::from(self.first_ts));
        obj.insert("last_ts".into(), Value::from(self.last_ts));
        obj.insert("seen_clients".into(), Value::from(sc));
        serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| "{}".into())
    }

    pub fn from_json_str(s: &str) -> Option<Self> {
        let Value::Object(d) = serde_json::from_str::<Value>(s).ok()? else {
            return None;
        };
        let mut hm = Self::default();
        hm.n_events = d.get("n_events").and_then(Value::as_u64).unwrap_or(0);
        hm.dc_events = d.get("dc_events").and_then(Value::as_u64).unwrap_or(0);
        if let Some(m) = d.get("method_route_counts").and_then(Value::as_object) {
            for (k, v) in m {
                if let Some((method, route)) = k.split_once("||") {
                    hm.method_route_counts
                        .insert((method.to_string(), route.to_string()), v.as_u64().unwrap_or(0));
                }
            }
        }
        if let Some(m) = d.get("asn_counts").and_then(Value::as_object) {
            for (k, v) in m {
                if let Ok(a) = k.parse::<i64>() {
                    hm.asn_counts.insert(a, v.as_u64().unwrap_or(0));
                }
            }
        }
        if let Some(m) = d.get("country_counts").and_then(Value::as_object) {
            for (k, v) in m {
                hm.country_counts.insert(k.clone(), v.as_u64().unwrap_or(0));
            }
        }
        if let Some(m) = d.get("route_bytes_n").and_then(Value::as_object) {
            for (k, v) in m {
                hm.route_bytes_n.insert(k.clone(), v.as_u64().unwrap_or(0));
            }
        }
        if let Some(m) = d.get("route_bytes_max").and_then(Value::as_object) {
            for (k, v) in m {
                hm.route_bytes_max.insert(k.clone(), v.as_u64().unwrap_or(0));
            }
        }
        if let Some(m) = d.get("header_counts").and_then(Value::as_object) {
            for (k, v) in m {
                hm.header_counts.insert(k.clone(), v.as_u64().unwrap_or(0));
            }
        }
        if let Some(m) = d.get("header_max_len").and_then(Value::as_object) {
            for (k, v) in m {
                hm.header_max_len.insert(k.clone(), v.as_u64().unwrap_or(0) as usize);
            }
        }
        if let Some(m) = d.get("route_content_types").and_then(Value::as_object) {
            for (k, v) in m {
                if let Some(arr) = v.as_array() {
                    let s: AHashSet<String> = arr.iter().filter_map(Value::as_str).map(String::from).collect();
                    hm.route_content_types.insert(k.clone(), s);
                }
            }
        }
        if let Some(m) = d.get("route_encodings").and_then(Value::as_object) {
            for (k, v) in m {
                if let Some(arr) = v.as_array() {
                    let s: AHashSet<String> = arr.iter().filter_map(Value::as_str).map(String::from).collect();
                    hm.route_encodings.insert(k.clone(), s);
                }
            }
        }
        if let Some(m) = d.get("route_write_counts").and_then(Value::as_object) {
            for (k, v) in m {
                hm.route_write_counts.insert(k.clone(), v.as_u64().unwrap_or(0));
            }
        }
        hm.n_5xx = d.get("n_5xx").and_then(Value::as_u64).unwrap_or(0);
        hm.n_total_responses = d.get("n_total_responses").and_then(Value::as_u64).unwrap_or(0);
        hm.first_ts = d.get("first_ts").and_then(Value::as_f64).unwrap_or(0.0);
        hm.last_ts = d.get("last_ts").and_then(Value::as_f64).unwrap_or(0.0);
        if let Some(arr) = d.get("seen_clients").and_then(Value::as_array) {
            for v in arr {
                if let Some(st) = v.as_str() {
                    hm.seen_clients.insert(st.to_string());
                }
            }
        }
        Some(hm)
    }
}

pub struct UebaStore {
    pub db: Arc<StateDb>,
    actors: Vec<Mutex<LruCache<String, ActorProfile, RandomState>>>,
    dirty_actors: Vec<Mutex<AHashSet<String>>>,
    host_models: RwLock<AHashMap<String, Arc<RwLock<HostModel>>>>,
    dirty_hosts: Mutex<AHashSet<String>>,
    global_trans: RwLock<AHashMap<String, AHashMap<String, AHashMap<String, u64>>>>,
    dirty_trans: Mutex<AHashSet<(String, String, String)>>,
    pending_writes: std::sync::atomic::AtomicUsize,
    flush_every: usize,
}

impl UebaStore {
    pub fn open(db: Arc<StateDb>, max_cached_actors: usize, flush_every: usize) -> Self {
        let cap_total = max_cached_actors.max(128);
        let per_shard = NonZeroUsize::new((cap_total / NUM_ACTOR_SHARDS).max(8)).unwrap();
        let mut actors = Vec::with_capacity(NUM_ACTOR_SHARDS);
        let mut dirty_actors = Vec::with_capacity(NUM_ACTOR_SHARDS);
        for _ in 0..NUM_ACTOR_SHARDS {
            actors.push(Mutex::new(LruCache::with_hasher(per_shard, RandomState::new())));
            dirty_actors.push(Mutex::new(AHashSet::new()));
        }

        let mut host_models: AHashMap<String, Arc<RwLock<HostModel>>> = AHashMap::new();
        let mut global_trans: AHashMap<String, AHashMap<String, AHashMap<String, u64>>> = AHashMap::new();

        if !db.is_memory() {
            for (h, payload) in db.load_all_host_models() {
                if let Some(hm) = HostModel::from_json_str(&payload) {
                    host_models.insert(h.to_ascii_lowercase(), Arc::new(RwLock::new(hm)));
                }
            }
            for (h, prev, curr, cnt) in db.load_all_global_transitions() {
                let hl = h.to_ascii_lowercase();
                global_trans
                    .entry(hl)
                    .or_default()
                    .entry(prev)
                    .or_default()
                    .insert(curr, cnt.max(0) as u64);
            }
        }

        Self {
            db,
            actors,
            dirty_actors,
            host_models: RwLock::new(host_models),
            dirty_hosts: Mutex::new(AHashSet::new()),
            global_trans: RwLock::new(global_trans),
            dirty_trans: Mutex::new(AHashSet::new()),
            pending_writes: std::sync::atomic::AtomicUsize::new(0),
            flush_every: flush_every.max(1),
        }
    }

    #[inline]
    pub fn is_memory(&self) -> bool {
        self.db.is_memory()
    }

    pub fn get_host_model(&self, host: &str) -> Arc<RwLock<HostModel>> {
        let h = host.to_ascii_lowercase();
        {
            let r = self.host_models.read();
            if let Some(hm) = r.get(&h) {
                return Arc::clone(hm);
            }
        }
        let mut w = self.host_models.write();
        if let Some(hm) = w.get(&h) {
            return Arc::clone(hm);
        }
        if w.len() >= MAX_HOST_MODELS {
            if let Some(k) = w.keys().next().cloned() {
                w.remove(&k);
            }
        }
        let hm = Arc::new(RwLock::new(HostModel::default()));
        w.insert(h, Arc::clone(&hm));
        hm
    }

    #[inline]
    pub fn mark_host_dirty(&self, host: &str) {
        if !self.is_memory() && !host.is_empty() {
            self.dirty_hosts.lock().insert(host.to_ascii_lowercase());
        }
    }

    pub fn get_actor_cached_last_route(&self, entity_key: &str) -> String {
        let si = shard_idx(entity_key);
        let sh = self.actors[si].lock();
        sh.peek(entity_key).map(|p| p.last_route.clone()).unwrap_or_default()
    }

    pub fn with_actor_read<F, R>(&self, entity_key: &str, f: F) -> R
    where
        F: FnOnce(&ActorProfile) -> R,
    {
        let si = shard_idx(entity_key);
        {
            let mut sh = self.actors[si].lock();
            if let Some(prof) = sh.get(entity_key) {
                return f(prof);
            }
        }
        let prof = if !self.is_memory() {
            self.db
                .get_actor(entity_key)
                .map(|s| ActorProfile::from_json_str(entity_key.to_string(), &s))
                .unwrap_or_else(|| ActorProfile::new(entity_key.to_string()))
        } else {
            ActorProfile::new(entity_key.to_string())
        };
        let res = f(&prof);
        let mut sh = self.actors[si].lock();
        if let Some((ev_k, ev_p)) = sh.push(entity_key.to_string(), prof) {
            if !self.is_memory() && self.dirty_actors[si].lock().remove(&ev_k) {
                self.db.enqueue(DbOp::Actor {
                    key: ev_k,
                    payload: ev_p.to_json_string(),
                });
            }
        }
        res
    }

    pub fn with_actor_mut<F, R>(&self, entity_key: &str, mark_dirty: bool, f: F) -> R
    where
        F: FnOnce(&mut ActorProfile) -> R,
    {
        let si = shard_idx(entity_key);
        let mut loaded = None;
        {
            let mut sh = self.actors[si].lock();
            if let Some(prof) = sh.get_mut(entity_key) {
                let res = f(prof);
                if mark_dirty && !self.is_memory() {
                    drop(sh);
                    self.dirty_actors[si].lock().insert(entity_key.to_string());
                    self.maybe_flush();
                }
                return res;
            }
        }
        if !self.is_memory() {
            loaded = self
                .db
                .get_actor(entity_key)
                .map(|s| ActorProfile::from_json_str(entity_key.to_string(), &s));
        }
        let was_loaded = loaded.is_some();
        let mut prof = loaded.unwrap_or_else(|| ActorProfile::new(entity_key.to_string()));
        let res = f(&mut prof);
        let has_state = mark_dirty
            || was_loaded
            || prof.event_count > 0
            || prof.bytes_n > 0
            || !prof.session_events.is_empty();
        if has_state {
            let mut sh = self.actors[si].lock();
            if let Some((ev_k, ev_p)) = sh.push(entity_key.to_string(), prof) {
                if !self.is_memory() && self.dirty_actors[si].lock().remove(&ev_k) {
                    self.db.enqueue(DbOp::Actor {
                        key: ev_k,
                        payload: ev_p.to_json_string(),
                    });
                }
            }
        }
        if mark_dirty && !self.is_memory() {
            self.dirty_actors[si].lock().insert(entity_key.to_string());
            self.maybe_flush();
        }
        res
    }

    #[inline]
    fn maybe_flush(&self) {
        let n = self.pending_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if n >= self.flush_every {
            self.pending_writes.store(0, std::sync::atomic::Ordering::Relaxed);
            self.enqueue_dirty();
        }
    }

    pub fn enqueue_dirty(&self) {
        if self.is_memory() {
            return;
        }
        for si in 0..NUM_ACTOR_SHARDS {
            let keys: Vec<String> = self.dirty_actors[si].lock().drain().collect();
            if keys.is_empty() {
                continue;
            }
            let sh = self.actors[si].lock();
            for k in keys {
                if let Some(p) = sh.peek(&k) {
                    self.db.enqueue(DbOp::Actor {
                        key: k,
                        payload: p.to_json_string(),
                    });
                }
            }
        }
        let hkeys: Vec<String> = self.dirty_hosts.lock().drain().collect();
        if !hkeys.is_empty() {
            let hmap = self.host_models.read();
            for h in hkeys {
                if let Some(hm_arc) = hmap.get(&h) {
                    let payload = hm_arc.read().to_json_string();
                    self.db.enqueue(DbOp::Host { host: h, payload });
                }
            }
        }
        let tkeys: Vec<(String, String, String)> = self.dirty_trans.lock().drain().collect();
        if !tkeys.is_empty() {
            let gt = self.global_trans.read();
            for (h, prev, curr) in tkeys {
                if let Some(cnt) = gt.get(&h).and_then(|m| m.get(&prev)).and_then(|r| r.get(&curr)) {
                    self.db.enqueue(DbOp::Transition {
                        host: h,
                        prev,
                        curr,
                        cnt: *cnt as i64,
                    });
                }
            }
        }
    }

    pub fn flush(&self) {
        if self.is_memory() {
            return;
        }
        self.enqueue_dirty();
        self.db.flush();
    }

    pub fn checkpoint_wal(&self) {
        if self.is_memory() {
            return;
        }
        self.enqueue_dirty();
        self.db.checkpoint_wal();
    }

    pub fn global_transition_prob(&self, host: &str, prev_route: &str, curr_route: &str) -> f64 {
        let gt = self.global_trans.read();
        let h = host.to_ascii_lowercase();
        let Some(row) = gt.get(&h).and_then(|m| m.get(prev_route)) else {
            return 0.05;
        };
        let tot: u64 = row.values().sum();
        if tot == 0 {
            return 0.05;
        }
        let cnt = row.get(curr_route).copied().unwrap_or(0) as f64;
        (cnt + 0.5) / (tot as f64 + 0.5 * row.len().max(4) as f64)
    }

    pub fn record_global_transition(&self, host: &str, prev_route: &str, curr_route: &str) {
        let h = host.to_ascii_lowercase();
        let mut updated = false;
        {
            let mut gt = self.global_trans.write();
            if !gt.contains_key(&h) && gt.len() >= MAX_HOST_MODELS {
                return;
            }
            let hmap = gt.entry(h.clone()).or_default();
            if let Some(row) = hmap.get_mut(prev_route) {
                if let Some(c) = row.get_mut(curr_route) {
                    *c += 1;
                    updated = true;
                } else if row.len() < 64 {
                    row.insert(curr_route.to_string(), 1);
                    updated = true;
                }
            } else if hmap.len() < 512 {
                let mut row = AHashMap::new();
                row.insert(curr_route.to_string(), 1);
                hmap.insert(prev_route.to_string(), row);
                updated = true;
            }
        }
        if updated && !self.is_memory() {
            self.dirty_trans
                .lock()
                .insert((h, prev_route.to_string(), curr_route.to_string()));
        }
    }

    pub fn sweep_expired(&self, now_ts: f64, session_window_sec: f64, idle_ttl_sec: f64) -> usize {
        let ses_cutoff = now_ts - session_window_sec;
        let is_mem = self.is_memory();
        let mut evicted = 0usize;
        for si in 0..NUM_ACTOR_SHARDS {
            let mut to_evict = Vec::new();
            {
                let mut sh = self.actors[si].lock();
                for (k, prof) in sh.iter_mut() {
                    while prof.session_events.front().map_or(false, |e| e.0 < ses_cutoff) {
                        prof.session_events.pop_front();
                    }
                    if prof.session_events.is_empty() && prof.session_events.capacity() > 0 {
                        prof.session_events.shrink_to_fit();
                    }
                    let last = prof.last_seen_ts.max(prof.last_ts);
                    let is_idle = (last > 0.0 && (now_ts - last) > idle_ttl_sec)
                        || (last == 0.0
                            && prof.event_count == 0
                            && prof.bytes_n == 0
                            && prof.session_events.is_empty());
                    if is_idle && (!is_mem || (prof.event_count <= 2 && prof.bytes_n <= 2)) {
                        to_evict.push(k.clone());
                    }
                }
                for k in to_evict {
                    if let Some(ev_p) = sh.pop(&k) {
                        if !is_mem && self.dirty_actors[si].lock().remove(&k) {
                            self.db.enqueue(DbOp::Actor {
                                key: k,
                                payload: ev_p.to_json_string(),
                            });
                        }
                        evicted += 1;
                    }
                }
            }
        }
        evicted
    }

    pub fn cached_actors_count(&self) -> usize {
        self.actors.iter().map(|s| s.lock().len()).sum()
    }
}

pub struct UebaEngine {
    pub store: Arc<UebaStore>,
    pub max_kmh: f64,
    pub min_km: f64,
    pub max_dt_sec: f64,
    pub min_actor_events: u64,
    pub surprisal_thr: f64,
    pub exfil_min_bytes: u64,
    pub exfil_ratio_thr: f64,
    pub exfil_z_thr: f64,
    pub min_host_events_for_novelty: u64,
    pub min_host_clients_for_novelty: usize,
    pub min_host_span_sec_for_novelty: f64,
    pub novel_session_window_sec: f64,
    pub novel_route_surprisal_bits: f64,
    pub novel_session_min_routes: usize,
    pub novel_session_mean_surprisal_bits: f64,
    pub sensitive_patterns: Vec<String>,
    pub seq_sess: Option<OrtSession>,
    pub seq_feat_dim: usize,
    pub seq_alert_thr: f64,
    pub seq_block_thr: f64,
}

const DEFAULT_SENSITIVE: &[&str] = &[
    "/export",
    "/dump",
    "/backup",
    "/admin",
    "/api-keys",
    "/tokens",
    "/users/all",
    "/billing",
    "/audit",
    "/download",
];

impl UebaEngine {
    pub fn new(store: Arc<UebaStore>, cfg: Option<&serde_yaml::Value>) -> Self {
        let map = cfg.and_then(|v| v.as_mapping());
        let f64_opt = |k: &str, d: f64| -> f64 {
            map.and_then(|m| m.get(serde_yaml::Value::String(k.into())))
                .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|n| n as f64)))
                .unwrap_or(d)
        };
        let u64_opt = |k: &str, d: u64| -> u64 {
            map.and_then(|m| m.get(serde_yaml::Value::String(k.into())))
                .and_then(|v| v.as_u64().or_else(|| v.as_i64().map(|n| n.max(0) as u64)))
                .unwrap_or(d)
        };
        let sens = map
            .and_then(|m| m.get(serde_yaml::Value::String("sensitive_route_patterns".into())))
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.to_ascii_lowercase())
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_SENSITIVE.iter().map(|s| s.to_string()).collect());

        let mut seq_sess: Option<OrtSession> = None;
        let mut seq_feat_dim = DEFAULT_SEQ_FEAT_DIM;
        let mut seq_alert_thr = 0.85_f64;
        let mut seq_block_thr = 0.96_f64;
        if let Some(seq_path) = map
            .and_then(|m| m.get(serde_yaml::Value::String("sequence_model_path".into())))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let p = Path::new(seq_path);
            let onnx_p = if p.is_dir() {
                let man_p = p.join("manifest.json");
                let mut model_name = "behavior_seq.onnx".to_string();
                if let Ok(raw) = std::fs::read_to_string(&man_p) {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                        if let Some(fd) = v.get("feat_dim").and_then(Value::as_u64) {
                            seq_feat_dim = (fd as usize).max(14);
                        }
                        let raw_alert = v.get("alert_threshold").and_then(Value::as_f64).unwrap_or(0.85);
                        let raw_block = v.get("block_threshold").and_then(Value::as_f64).unwrap_or(0.96);
                        seq_alert_thr = raw_alert.clamp(0.55, 0.999);
                        seq_block_thr = raw_block.max(0.85).max(seq_alert_thr + 0.10).min(0.9995);
                        if let Some(dm) = v.get("default_model").and_then(Value::as_str) {
                            model_name = dm.to_string();
                        }
                    }
                }
                p.join(model_name)
            } else {
                p.to_path_buf()
            };
            if onnx_p.is_file() {
                if let Ok(s) = OrtSession::load(&onnx_p, 1, None) {
                    seq_sess = Some(s);
                }
            }
        }

        Self {
            store,
            max_kmh: f64_opt("impossible_travel_kmh", 900.0),
            min_km: f64_opt("impossible_travel_min_km", 650.0),
            max_dt_sec: f64_opt("impossible_travel_max_dt_sec", 43200.0),
            min_actor_events: u64_opt("min_actor_events_for_workflow", 25),
            surprisal_thr: f64_opt("workflow_surprisal_threshold", 5.0),
            exfil_min_bytes: u64_opt("exfil_min_bytes", 1_048_576),
            exfil_ratio_thr: f64_opt("exfil_ratio_threshold", 10.0),
            exfil_z_thr: f64_opt("exfil_zscore_threshold", 4.5),
            min_host_events_for_novelty: u64_opt("min_host_events_for_novelty", 200),
            min_host_clients_for_novelty: u64_opt("min_host_clients_for_novelty", 5) as usize,
            min_host_span_sec_for_novelty: f64_opt("min_host_span_sec_for_novelty", 900.0),
            novel_session_window_sec: f64_opt("novel_session_window_sec", 600.0),
            novel_route_surprisal_bits: f64_opt("novel_route_surprisal_bits", 8.5),
            novel_session_min_routes: u64_opt("novel_session_min_routes", 4) as usize,
            novel_session_mean_surprisal_bits: f64_opt("novel_session_mean_surprisal_bits", 8.0),
            sensitive_patterns: sens,
            seq_sess,
            seq_feat_dim,
            seq_alert_thr,
            seq_block_thr,
        }
    }

    pub fn record_blocked_probe(&self, event: &RequestEvent, status: i32) {
        if is_static_asset(&event.method, &event.path, &event.query)
            || event.client_kind != crate::schema::ClientKind::Other
        {
            return;
        }
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let ek = event.entity_key();
        let hm_arc = self.store.get_host_model(&event.host);
        let r_surp = {
            let hm = hm_arc.read();
            if hm.is_warm(
                self.min_host_events_for_novelty,
                self.min_host_clients_for_novelty,
                self.min_host_span_sec_for_novelty,
            ) {
                hm.route_surprisal(&event.method, &route)
            } else {
                7.0
            }
        };
        let cutoff_ses = event.ts - self.novel_session_window_sec;
        let p_depth = event.path.split('/').filter(|s| !s.is_empty()).count();
        let q_arity = if event.query.is_empty() {
            0
        } else {
            event.query.split('&').filter(|s| !s.is_empty()).count()
        };
        self.store.with_actor_mut(&ek, true, |prof| {
            if event.ts > prof.last_seen_ts {
                prof.last_seen_ts = event.ts;
            }
            while prof.session_events.front().map_or(false, |e| e.0 < cutoff_ses) {
                prof.session_events.pop_front();
            }
            if prof.session_events.len() >= 16 {
                prof.session_events.pop_front();
            }
            prof.session_events.push_back((
                event.ts,
                event.method.clone(),
                route,
                status,
                r_surp,
                p_depth,
                q_arity,
                true,
                true,
            ));
        });
    }

    fn score_session_sequence(
        &self,
        win_events: &[(f64, String, String, i32, f64, usize, usize, bool, bool)],
        n_distinct: usize,
        n_errors: usize,
        n_rare_routes: usize,
        is_dc: bool,
        host_warm: bool,
    ) -> Option<(f64, bool)> {
        let sess = self.seq_sess.as_ref()?;
        let is_v2 = self.seq_feat_dim >= 16;
        let min_len = if is_v2 { 4 } else { 5 };
        let min_dist = if is_v2 { 3 } else { 4 };
        if win_events.len() < min_len || n_distinct < min_dist {
            return None;
        }
        let n_recon_hints = win_events.iter().filter(|e| e.7).count();
        let n_blocked = win_events.iter().filter(|e| e.8).count();
        let n_2xx = win_events.iter().filter(|e| (200..300).contains(&e.3)).count();
        if win_events.len() >= 8
            && (n_2xx as f64 / win_events.len() as f64) > 0.80
            && n_blocked == 0
            && n_recon_hints == 0
        {
            return None;
        }
        if is_v2 {
            if host_warm {
                if !(n_errors + n_blocked >= 1 || n_recon_hints >= 2 || (n_rare_routes >= 3 && is_dc)) {
                    return None;
                }
            } else if !(n_blocked >= 1 || (n_errors >= 2 && n_recon_hints >= 1) || n_errors >= 3) {
                return None;
            }
        } else if !(n_errors >= 1 || n_recon_hints >= 2 || (n_rare_routes >= 3 && is_dc)) {
            return None;
        }
        let tail = if win_events.len() > SEQ_LEN {
            &win_events[win_events.len() - SEQ_LEN..]
        } else {
            win_events
        };
        let feat_dim = self.seq_feat_dim;
        let mut arr = vec![0.0_f32; SEQ_LEN * feat_dim];
        let log_dt_denom = 601.0_f64.ln();
        let start = SEQ_LEN - tail.len();
        let mut seen: AHashSet<(&str, &str)> = AHashSet::new();
        let mut prev_ts = 0.0_f64;
        let mut prev_pfx = "";
        for (i, (t_ev, m_ev, rt_ev, st_ev, sp_ev, depth_ev, q_arity_ev, hint_ev, blk_ev)) in tail.iter().enumerate() {
            let pos = (start + i) * feat_dim;
            let dt = if i == 0 { 0.0 } else { (*t_ev - prev_ts).max(0.0) };
            prev_ts = *t_ev;
            let is_w = matches!(m_ev.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let novel = seen.insert((m_ev.as_str(), rt_ev.as_str()));
            let trimmed = rt_ev.trim_matches('/');
            let pfx = if trimmed.is_empty() { "" } else { trimmed.split('/').next().unwrap_or("") };
            let pfx_sw = i > 0 && pfx != prev_pfx;
            prev_pfx = pfx;
            arr[pos] = 1.0;
            arr[pos + 1] = ((1.0 + dt.min(600.0)).ln() / log_dt_denom) as f32;
            arr[pos + 2] = if is_w { 0.0 } else { 1.0 };
            arr[pos + 3] = if is_w { 1.0 } else { 0.0 };
            arr[pos + 4] = if (200..300).contains(st_ev) { 1.0 } else { 0.0 };
            arr[pos + 5] = if (300..400).contains(st_ev) { 1.0 } else { 0.0 };
            arr[pos + 6] = if matches!(*st_ev, 401 | 403) { 1.0 } else { 0.0 };
            arr[pos + 7] = if matches!(*st_ev, 404 | 405) { 1.0 } else { 0.0 };
            arr[pos + 8] = if (500..600).contains(st_ev) { 1.0 } else { 0.0 };
            arr[pos + 9] = (sp_ev.clamp(0.0, 14.0) / 14.0) as f32;
            arr[pos + 10] = if novel { 1.0 } else { 0.0 };
            arr[pos + 11] = if pfx_sw { 1.0 } else { 0.0 };
            arr[pos + 12] = ((*depth_ev).min(8) as f32) / 8.0;
            arr[pos + 13] = ((if *hint_ev { 0.65_f32 } else { 0.0 }) + ((*q_arity_ev).min(8) as f32) * 0.05).min(1.0);
            if feat_dim >= 16 {
                arr[pos + 14] = if *blk_ev { 1.0 } else { 0.0 };
                arr[pos + 15] = if host_warm { 1.0 } else { 0.0 };
            }
        }
        let in_name = CStr::from_bytes_with_nul(b"seq_features\0").unwrap();
        let out_name = CStr::from_bytes_with_nul(b"logit\0").unwrap();
        let logits = sess.run_f32_3d(in_name, out_name, &mut arr, 1, SEQ_LEN, feat_dim).ok()?;
        let logit = logits.first().copied()? as f64;
        let prob = 1.0 / (1.0 + (-(logit.clamp(-25.0, 25.0))).exp());
        let corroborated = prob >= self.seq_block_thr
            && ((n_blocked >= 1 && (n_errors + n_blocked >= 2 || n_recon_hints >= 2))
                || (n_errors >= 2 && n_recon_hints >= 1)
                || n_errors >= 3);
        Some((prob, corroborated))
    }

    pub fn score_and_update(&self, event: &RequestEvent, persist: bool, is_baseline: bool) -> (f64, Vec<Reason>) {
        self.score_and_update_with_block(event, persist, is_baseline, false)
    }

    pub fn score_and_update_with_block(
        &self,
        event: &RequestEvent,
        persist: bool,
        is_baseline: bool,
        was_blocked_hint: bool,
    ) -> (f64, Vec<Reason>) {
        if is_static_asset(&event.method, &event.path, &event.query) {
            return (0.0, Vec::new());
        }
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let route_low = route.to_ascii_lowercase();
        let is_sensitive = self.sensitive_patterns.iter().any(|p| route_low.contains(p.as_str()));
        let ek = event.entity_key();
        let hm_arc = self.store.get_host_model(&event.host);

        let mut reasons = Vec::new();
        let mut travel_score = 0.0_f64;
        let mut workflow_score = 0.0_f64;
        let mut exfil_score = 0.0_f64;
        let mut novelty_score = 0.0_f64;

        let ueba_score = self.store.with_actor_mut(&ek, false, |prof| {
            if event.ts > prof.last_seen_ts {
                prof.last_seen_ts = event.ts;
            }
            let hm_read = hm_arc.read();
            let new_ja4 = !event.tls_ja4.is_empty() && !prof.seen_ja4s.is_empty() && !prof.seen_ja4s.contains(&event.tls_ja4);
            let has_identity = event.actor_id.as_deref().map_or(false, |s| !s.is_empty())
                || event.session_id.as_deref().map_or(false, |s| !s.is_empty());
            let is_lifecycle_route = SESSION_LIFECYCLE_ROUTE_RE.is_match(&route_low);

            // 1. Impossible Travel + JA4/ASN fusion
            if has_identity && !is_lifecycle_route {
                if let (Some(geo), Some(plat), Some(plon)) = (event.geo.as_ref(), prof.last_lat, prof.last_lon) {
                    if let (Some(glat), Some(glon)) = (geo.lat, geo.lon) {
                        if prof.last_ts > 0.0 {
                            let dt_sec = (event.ts - prof.last_ts).max(1.0);
                            if dt_sec <= self.max_dt_sec && (glat != plat || glon != plon) {
                                let dist_km = haversine_km(plat, plon, glat, glon);
                                let speed_kmh = dist_km / (dt_sec / 3600.0);
                                if dist_km >= self.min_km && speed_kmh >= self.max_kmh {
                                    let kind_lbl = if event.actor_id.as_deref().map_or(false, |s| !s.is_empty()) {
                                        "Account"
                                    } else {
                                        "Session hijack"
                                    };
                                    let mut ev = Map::new();
                                    ev.insert("from_country".into(), Value::from(prof.last_country.clone()));
                                    ev.insert("to_country".into(), Value::from(geo.country.clone()));
                                    ev.insert("from".into(), serde_json::json!([round_n(plat, 2), round_n(plon, 2)]));
                                    ev.insert("to".into(), serde_json::json!([round_n(glat, 2), round_n(glon, 2)]));
                                    ev.insert("km".into(), Value::from(dist_km.round_ties_even() as i64));
                                    ev.insert("minutes".into(), Value::from(round_n(dt_sec / 60.0, 1)));
                                    ev.insert("kmh".into(), Value::from(speed_kmh.round_ties_even() as i64));
                                    ev.insert("threshold_kmh".into(), Value::from(self.max_kmh));
                                    ev.insert("new_ja4".into(), Value::from(new_ja4));
                                    ev.insert("ja4".into(), Value::from(event.tls_ja4.clone()));
                                    ev.insert("known_ja4s".into(), Value::from(prof.seen_ja4s.len() as u64));
                                    ev.insert("vpn_or_dc".into(), Value::from(geo.is_vpn_or_dc));
                                    ev.insert("entity".into(), Value::from(ek.clone()));

                                    let same_country = !prof.last_country.is_empty()
                                        && !geo.country.is_empty()
                                        && prof.last_country.eq_ignore_ascii_case(&geo.country);
                                    if new_ja4 {
                                        travel_score = if same_country && dist_km < 1500.0 && !is_sensitive {
                                            0.42
                                        } else {
                                            (0.72_f64
                                                + if is_sensitive { 0.08 } else { 0.0 }
                                                + if geo.is_vpn_or_dc { 0.05 } else { 0.0 })
                                                .min(0.84)
                                        };
                                        reasons.push(Reason::with_evidence(
                                            "ueba",
                                            "IMPOSSIBLE_TRAVEL_NEW_DEVICE",
                                            travel_score,
                                            format!(
                                                "{kind_lbl} impossible travel {}->{} ({:.0} km in {:.1}m, {:.0} km/h) + new JA4/device",
                                                prof.last_country, geo.country, dist_km, dt_sec / 60.0, speed_kmh
                                            ),
                                            ev,
                                        ));
                                    } else if !prof.seen_ja4s.is_empty() {
                                        travel_score = 0.36;
                                        reasons.push(Reason::with_evidence(
                                            "ueba",
                                            "IMPOSSIBLE_TRAVEL_SAME_JA4",
                                            travel_score,
                                            format!(
                                                "{kind_lbl} geo jump {}->{} ({:.0} km in {:.1}m, {:.0} km/h) with known JA4 (likely VPN)",
                                                prof.last_country, geo.country, dist_km, dt_sec / 60.0, speed_kmh
                                            ),
                                            ev,
                                        ));
                                    } else {
                                        travel_score = 0.36;
                                        reasons.push(Reason::with_evidence(
                                            "ueba",
                                            "IMPOSSIBLE_TRAVEL_UNCORROBORATED",
                                            travel_score,
                                            format!(
                                                "{kind_lbl} geo jump {}->{} ({:.0} km in {:.1}m, {:.0} km/h) (JA4 unavailable; likely VPN/Private Relay)",
                                                prof.last_country, geo.country, dist_km, dt_sec / 60.0, speed_kmh
                                            ),
                                            ev,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2. Markov Workflow Anomaly
            let dt_since_last = if prof.last_ts > 0.0 { event.ts - prof.last_ts } else { 1.0 };
            if prof.event_count >= self.min_actor_events
                && !prof.last_route.is_empty()
                && event.status < 500
                && dt_since_last >= 0.5
            {
                let (tot, cnt_to) = if let Some(row) = prof.transitions.get(&prof.last_route) {
                    (row.values().sum::<u64>(), row.get(&route).copied().unwrap_or(0))
                } else {
                    (0, 0)
                };
                let prior_p = self.store.global_transition_prob(&event.host, &prof.last_route, &route);
                let alpha = 2.0;
                let p_trans = (cnt_to as f64 + alpha * prior_p) / (tot as f64 + alpha);
                let surprisal = -p_trans.max(1e-6).log2();
                let never_visited = prof.route_counts.get(&route).copied().unwrap_or(0) == 0;

                if is_sensitive && (never_visited || surprisal >= self.surprisal_thr) {
                    let has_act = event.actor_id.as_deref().map_or(false, |s| !s.is_empty());
                    let has_ses = event.session_id.as_deref().map_or(false, |s| !s.is_empty());
                    let base_sc = 0.56 + 0.04 * (surprisal - 3.0).max(0.0) + if never_visited { 0.08 } else { 0.0 };
                    workflow_score = if has_act {
                        base_sc.min(0.82)
                    } else if has_ses {
                        base_sc.min(0.65)
                    } else {
                        base_sc.min(0.45)
                    };
                    let mut ev = Map::new();
                    ev.insert("from_route".into(), Value::from(prof.last_route.clone()));
                    ev.insert("to_route".into(), Value::from(route.clone()));
                    ev.insert("p".into(), Value::from(round_n(p_trans, 6)));
                    ev.insert("actor_transitions_from".into(), Value::from(tot));
                    ev.insert("actor_count_to".into(), Value::from(cnt_to));
                    ev.insert("global_prior".into(), Value::from(round_n(prior_p, 6)));
                    ev.insert("surprisal_bits".into(), Value::from(round_n(surprisal, 2)));
                    ev.insert("threshold_bits".into(), Value::from(self.surprisal_thr));
                    ev.insert("first_visit".into(), Value::from(never_visited));
                    ev.insert(
                        "identity".into(),
                        Value::from(if has_act {
                            "actor"
                        } else if has_ses {
                            "session"
                        } else {
                            "ip"
                        }),
                    );
                    ev.insert("entity".into(), Value::from(ek.clone()));
                    reasons.push(Reason::with_evidence(
                        "ueba",
                        "WORKFLOW_SENSITIVE_JUMP",
                        workflow_score,
                        format!(
                            "Unusual transition {} -> {route} (p={p_trans:.4}, surprisal={surprisal:.2} bits, first_visit={never_visited})",
                            prof.last_route
                        ),
                        ev,
                    ));
                } else if event.actor_id.as_deref().map_or(false, |s| !s.is_empty()) && surprisal >= self.surprisal_thr + 2.0 && never_visited {
                    workflow_score = 0.24;
                    let mut ev = Map::new();
                    ev.insert("from_route".into(), Value::from(prof.last_route.clone()));
                    ev.insert("to_route".into(), Value::from(route.clone()));
                    ev.insert("p".into(), Value::from(round_n(p_trans, 6)));
                    ev.insert("surprisal_bits".into(), Value::from(round_n(surprisal, 2)));
                    ev.insert("threshold_bits".into(), Value::from(self.surprisal_thr + 2.0));
                    ev.insert("entity".into(), Value::from(ek.clone()));
                    reasons.push(Reason::with_evidence(
                        "ueba",
                        "RARE_WORKFLOW_TRANSITION",
                        workflow_score,
                        format!("Rare transition {} -> {route} (surprisal={surprisal:.2} bits)", prof.last_route),
                        ev,
                    ));
                }
            }

            // 3. Response-volume / Bulk Data Exfiltration anomaly
            if prof.bytes_n >= self.min_actor_events
                && event.bytes_sent >= self.exfil_min_bytes as i64
                && event.status < 400
                && event.status != 101
                && !is_passive_document_download(&event.method, &event.path, &route_low)
                && !hm_read.is_normal_route_size(&route, event.bytes_sent.max(0) as u64)
            {
                let log_b = (event.bytes_sent as f64 + 1.0).log2();
                let var = prof.bytes_log_m2 / (prof.bytes_n.saturating_sub(1).max(1) as f64);
                let std = var.max(0.25).sqrt();
                let z = (log_b - prof.bytes_log_mean) / std;
                let median_est = (2.0_f64.powf(prof.bytes_log_mean) - 1.0).max(1.0);
                let ratio = event.bytes_sent as f64 / median_est;
                if ratio >= self.exfil_ratio_thr && z >= self.exfil_z_thr {
                    exfil_score = (0.64 + 0.04 * (z - self.exfil_z_thr).min(5.0)).min(0.84);
                    let geo_tag = event
                        .geo
                        .as_ref()
                        .filter(|g| !g.country.is_empty())
                        .map(|g| format!(" [{}]", g.country))
                        .unwrap_or_default();
                    let mut ev = Map::new();
                    ev.insert("bytes_sent".into(), Value::from(event.bytes_sent));
                    ev.insert("route".into(), Value::from(route.clone()));
                    ev.insert("actor_median_bytes".into(), Value::from(median_est.round_ties_even() as i64));
                    ev.insert("ratio".into(), Value::from(round_n(ratio, 1)));
                    ev.insert("ratio_threshold".into(), Value::from(self.exfil_ratio_thr));
                    ev.insert("z".into(), Value::from(round_n(z, 2)));
                    ev.insert("z_threshold".into(), Value::from(self.exfil_z_thr));
                    ev.insert("actor_samples".into(), Value::from(prof.bytes_n));
                    ev.insert("entity".into(), Value::from(ek.clone()));
                    reasons.push(Reason::with_evidence(
                        "ueba",
                        "BULK_DATA_EXFIL",
                        exfil_score,
                        format!(
                            "Response size {:.1} MiB is {ratio:.0}x actor baseline (z={z:.1}) on {route} (ip={}{geo_tag})",
                            event.bytes_sent as f64 / (1024.0 * 1024.0),
                            event.client_ip
                        ),
                        ev,
                    ));
                }
            }

            // 3b. Learned Host-Rarity / Cold-Start Session Surprisal
            let host_warm = hm_read.is_warm(
                self.min_host_events_for_novelty,
                self.min_host_clients_for_novelty,
                self.min_host_span_sec_for_novelty,
            );
            if !is_baseline
                && event.client_kind == crate::schema::ClientKind::Other
                && (host_warm || (self.seq_sess.is_some() && self.seq_feat_dim >= 16))
            {
                let r_surp = if host_warm {
                    hm_read.route_surprisal(&event.method, &route)
                } else {
                    7.0
                };
                let cutoff_ses = event.ts - self.novel_session_window_sec;
                while prof.session_events.front().map_or(false, |e| e.0 < cutoff_ses) {
                    prof.session_events.pop_front();
                }
                let cur_entry = (
                    event.ts,
                    event.method.clone(),
                    route.clone(),
                    event.status,
                    r_surp,
                    event.path.split('/').filter(|s| !s.is_empty()).count(),
                    if event.query.is_empty() {
                        0
                    } else {
                        event.query.split('&').filter(|s| !s.is_empty()).count()
                    },
                    is_sensitive || was_blocked_hint || RECON_HINT_RE.is_match(&event.path),
                    was_blocked_hint,
                );
                let mut temp_win: Vec<(f64, String, String, i32, f64, usize, usize, bool, bool)>;
                let win_slice: &[(f64, String, String, i32, f64, usize, usize, bool, bool)] = if persist {
                    if prof.session_events.len() >= 16 {
                        prof.session_events.pop_front();
                    }
                    prof.session_events.push_back(cur_entry);
                    temp_win = prof.session_events.iter().cloned().collect();
                    &temp_win
                } else {
                    temp_win = prof.session_events.iter().cloned().collect();
                    temp_win.push(cur_entry);
                    &temp_win
                };

                let mut distinct_endpoints: AHashMap<(&str, &str), f64> = AHashMap::new();
                let mut n_errors = 0usize;
                let mut n_blocked = 0usize;
                let mut n_2xx = 0usize;
                for (_, m_ev, rt_ev, st_ev, sp_ev, _, _, _, blk_ev) in win_slice {
                    let entry = distinct_endpoints.entry((m_ev.as_str(), rt_ev.as_str())).or_insert(*sp_ev);
                    if *sp_ev > *entry {
                        *entry = *sp_ev;
                    }
                    if (200..300).contains(st_ev) {
                        n_2xx += 1;
                    } else if matches!(*st_ev, 401 | 403 | 404 | 422) {
                        n_errors += 1;
                    }
                    if *blk_ev {
                        n_blocked += 1;
                    }
                }
                let n_distinct = distinct_endpoints.len();
                let n_rare_routes = distinct_endpoints
                    .iter()
                    .filter(|&(&(m_ev, rt_ev), &sp)| {
                        sp >= self.novel_route_surprisal_bits
                            && !(host_warm && hm_read.is_established_route(m_ev, rt_ev))
                    })
                    .count();
                let is_dc = event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc);
                if let Some((seq_prob, corroborated)) =
                    self.score_session_sequence(win_slice, n_distinct, n_errors, n_rare_routes, is_dc, host_warm)
                {
                    if seq_prob >= self.seq_alert_thr {
                        let seq_sc = if seq_prob >= self.seq_block_thr {
                            let denom = (1.0 - self.seq_block_thr).max(1e-6);
                            0.72 + 0.16 * ((seq_prob - self.seq_block_thr) / denom).min(1.0)
                        } else {
                            let denom = (self.seq_block_thr - self.seq_alert_thr).max(1e-6);
                            0.42 + 0.24 * ((seq_prob - self.seq_alert_thr) / denom).min(1.0)
                        };
                        novelty_score = novelty_score.max(seq_sc);
                        let mut ev = Map::new();
                        ev.insert("seq_prob".into(), Value::from(round_n(seq_prob, 5)));
                        ev.insert("alert_threshold".into(), Value::from(self.seq_alert_thr));
                        ev.insert("block_threshold".into(), Value::from(self.seq_block_thr));
                        ev.insert("window_len".into(), Value::from(win_slice.len() as u64));
                        ev.insert("distinct_endpoints".into(), Value::from(n_distinct as u64));
                        ev.insert("rare_routes".into(), Value::from(n_rare_routes as u64));
                        ev.insert("errors".into(), Value::from(n_errors as u64));
                        ev.insert("blocked_steps".into(), Value::from(n_blocked as u64));
                        ev.insert("corroborated_recon".into(), Value::from(corroborated));
                        ev.insert("host_warm".into(), Value::from(host_warm));
                        ev.insert("is_dc".into(), Value::from(is_dc));
                        ev.insert("entity".into(), Value::from(ek.clone()));
                        reasons.push(Reason::with_evidence(
                            "ueba",
                            "AGENTIC_RECON_SEQUENCE_ML",
                            seq_sc,
                            format!(
                                "Session sequence model flagged agentic recon trajectory (p={seq_prob:.4}, len={}, distinct={n_distinct}, errors={n_errors}, blocked={n_blocked})",
                                win_slice.len()
                            ),
                            ev,
                        ));
                    }
                }
                if host_warm && prof.event_count < self.min_actor_events && n_distinct >= self.novel_session_min_routes {
                    let mut surps: Vec<f64> = distinct_endpoints.values().copied().collect();
                    surps.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
                    let k = self.novel_session_min_routes.min(surps.len());
                    let top_k_mean_surp = surps[..k].iter().sum::<f64>() / k as f64;
                    let write_routes: Vec<&str> = distinct_endpoints
                        .iter()
                        .filter(|&(&(m_ev, rt_ev), &sp)| {
                            matches!(m_ev, "POST" | "PUT" | "PATCH" | "DELETE")
                                && sp >= self.novel_route_surprisal_bits
                                && !hm_read.is_established_route(m_ev, rt_ev)
                        })
                        .map(|(&(_, rt_ev), _)| rt_ev)
                        .collect();
                    let n_rare_writes = write_routes.len();
                    let has_sensitive_write = write_routes.iter().any(|rt_ev| {
                        let rl = rt_ev.to_ascii_lowercase();
                        self.sensitive_patterns.iter().any(|p| rl.contains(p.as_str()))
                    });
                    let write_prefixes: AHashSet<&str> = write_routes
                        .iter()
                        .map(|rt_ev| {
                            let trimmed = rt_ev.trim_matches('/');
                            if trimmed.is_empty() {
                                "/"
                            } else {
                                trimmed.split('/').next().unwrap_or("")
                            }
                        })
                        .collect();
                    let distinct_write_prefixes = write_prefixes.len();
                    let asn = event.geo.as_ref().and_then(|g| g.asn.map(|a| a as i64));
                    let country = event.geo.as_ref().map_or("", |g| g.country.as_str());
                    let (rare_origin, origin_lbl) = hm_read.is_rare_origin(asn, country, is_dc);
                    let high_2xx_clean = win_slice.len() >= 6
                        && (n_2xx as f64 / win_slice.len() as f64) > 0.80
                        && n_blocked == 0
                        && !has_sensitive_write;

                    if !high_2xx_clean
                        && top_k_mean_surp >= self.novel_session_mean_surprisal_bits
                        && n_rare_routes >= 3
                        && ((n_rare_writes >= 1
                            && (n_errors >= 2 || (n_errors >= 1 && (is_dc || n_blocked >= 1 || has_sensitive_write))))
                            || (n_rare_writes >= 2
                                && rare_origin
                                && (n_errors >= 1 || has_sensitive_write || (distinct_write_prefixes >= 2 && is_dc)))
                            || (n_errors >= 3 && rare_origin))
                    {
                        novelty_score = novelty_score.max(
                            (0.48
                                + 0.05 * (n_rare_writes.min(4) as f64)
                                + 0.04 * (n_errors.min(3) as f64)
                                + if rare_origin { 0.08 } else { 0.0 })
                                .min(0.78),
                        );
                        let origin_note = if rare_origin {
                            format!(", {origin_lbl}")
                        } else {
                            String::new()
                        };
                        let start = win_slice.len().saturating_sub(16);
                        let ses_json: Vec<Value> = win_slice[start..]
                            .iter()
                            .map(|(t_ev, m_ev, rt_ev, st_ev, sp_ev, _, _, _, _)| {
                                serde_json::json!([
                                    round_n(event.ts - t_ev, 1),
                                    m_ev,
                                    rt_ev,
                                    st_ev,
                                    round_n(*sp_ev, 2)
                                ])
                            })
                            .collect();
                        let mut ev = Map::new();
                        ev.insert("session".into(), Value::Array(ses_json));
                        ev.insert("distinct_endpoints".into(), Value::from(n_distinct as u64));
                        ev.insert("rare_routes".into(), Value::from(n_rare_routes as u64));
                        ev.insert("rare_writes".into(), Value::from(n_rare_writes as u64));
                        ev.insert("errors".into(), Value::from(n_errors as u64));
                        ev.insert("top_k_mean_surprisal_bits".into(), Value::from(round_n(top_k_mean_surp, 2)));
                        ev.insert(
                            "thresholds".into(),
                            serde_json::json!({
                                "min_routes": self.novel_session_min_routes,
                                "mean_surprisal_bits": self.novel_session_mean_surprisal_bits,
                                "rare_route_bits": self.novel_route_surprisal_bits,
                            }),
                        );
                        ev.insert("rare_origin".into(), Value::from(rare_origin));
                        ev.insert("origin".into(), Value::from(origin_lbl));
                        ev.insert("window_s".into(), Value::from(self.novel_session_window_sec));
                        ev.insert("entity".into(), Value::from(ek.clone()));

                        reasons.push(Reason::with_evidence(
                            "ueba",
                            "HOST_NOVEL_SESSION_ANOMALY",
                            novelty_score,
                            format!(
                                "Cold-start session chained {n_distinct} endpoints (top_k_surprisal={top_k_mean_surp:.2} bits, rare_writes={n_rare_writes}, errors={n_errors}{origin_note})"
                            ),
                            ev,
                        ));
                    }
                }
            }
            drop(hm_read);

            // 4. Compounded Account Takeover
            let mut ueba_score = travel_score.max(workflow_score).max(exfil_score).max(novelty_score);
            if travel_score >= 0.65 && (workflow_score >= 0.55 || exfil_score >= 0.60) {
                let parts: Vec<&str> = reasons.iter().map(|r| r.code.as_ref()).collect();
                ueba_score = (0.88 + 0.05 * ((workflow_score > 0.0) as u8 + (exfil_score > 0.0) as u8) as f64).min(0.98);
                let mut ev = Map::new();
                ev.insert("travel_score".into(), Value::from(round_n(travel_score, 4)));
                ev.insert("workflow_score".into(), Value::from(round_n(workflow_score, 4)));
                ev.insert("exfil_score".into(), Value::from(round_n(exfil_score, 4)));
                ev.insert("parts".into(), Value::from(parts));
                reasons.push(Reason::with_evidence(
                    "ueba",
                    "ACCOUNT_TAKEOVER_COMPOUND",
                    ueba_score,
                    "Compounded anomaly: impossible travel + new JA4 + sensitive workflow/exfil",
                    ev,
                ));
            } else if workflow_score >= 0.55 && exfil_score >= 0.60 {
                let parts: Vec<&str> = reasons.iter().map(|r| r.code.as_ref()).collect();
                ueba_score = (0.86 + 0.05_f64).min(0.95);
                let mut ev = Map::new();
                ev.insert("workflow_score".into(), Value::from(round_n(workflow_score, 4)));
                ev.insert("exfil_score".into(), Value::from(round_n(exfil_score, 4)));
                ev.insert("parts".into(), Value::from(parts));
                reasons.push(Reason::with_evidence(
                    "ueba",
                    "WORKFLOW_EXFIL_COMPOUND",
                    ueba_score,
                    "Compounded anomaly: unusual sensitive route jump + bulk data download",
                    ev,
                ));
            }

            // Anti-poisoning update guard
            if persist && ueba_score < 0.80 {
                prof.event_count += 1;
                if event.ts > prof.last_ts {
                    prof.last_ts = event.ts;
                }
                prof.last_ip.clone_from(&event.client_ip);
                if let Some(geo) = event.geo.as_ref() {
                    if !geo.country.is_empty() {
                        prof.last_country.clone_from(&geo.country);
                        if prof.seen_countries.len() < 64 {
                            prof.seen_countries.insert(geo.country.clone());
                        }
                    }
                    if let (Some(lat), Some(lon)) = (geo.lat, geo.lon) {
                        prof.last_lat = Some(lat);
                        prof.last_lon = Some(lon);
                    }
                    if let Some(asn) = geo.asn {
                        prof.last_asn = Some(asn as i64);
                        if prof.seen_asns.len() < 64 {
                            prof.seen_asns.insert(asn as i64);
                        }
                    }
                }
                if !event.tls_ja4.is_empty() {
                    prof.last_ja4.clone_from(&event.tls_ja4);
                    if prof.seen_ja4s.len() < 64 {
                        prof.seen_ja4s.insert(event.tls_ja4.clone());
                    }
                }
                if !prof.last_route.is_empty() && event.status < 500 && dt_since_last >= 0.5 {
                    let prev_r = prof.last_route.clone();
                    let can_insert_row = prof.transitions.contains_key(&prev_r) || prof.transitions.len() < 128;
                    if can_insert_row {
                        let row = prof.transitions.entry(prev_r.clone()).or_default();
                        if let Some(c) = row.get_mut(&route) {
                            *c += 1;
                        } else if row.len() < 32 {
                            row.insert(route.clone(), 1);
                        }
                    }
                    self.store.record_global_transition(&event.host, &prev_r, &route);
                }
                if event.status < 500 {
                    prof.last_route.clone_from(&route);
                    if let Some(c) = prof.route_counts.get_mut(&route) {
                        *c += 1;
                    } else if prof.route_counts.len() < 256 {
                        prof.route_counts.insert(route.clone(), 1);
                    }
                }
                if event.status < 400 && event.status != 101 && event.bytes_sent >= 0 {
                    let bs = event.bytes_sent as u64;
                    let lb = (bs as f64 + 1.0).log2();
                    prof.bytes_n += 1;
                    let delta = lb - prof.bytes_log_mean;
                    prof.bytes_log_mean += delta / prof.bytes_n as f64;
                    prof.bytes_log_m2 += delta * (lb - prof.bytes_log_mean);
                    if bs > prof.bytes_max {
                        prof.bytes_max = bs;
                    }
                }
                let is_dc_ev = event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc);
                let no_ses_errors = !prof.session_events.iter().any(|e| matches!(e.3, 401 | 403 | 404 | 422));
                if is_baseline || event.client_kind.is_trusted() {
                    hm_arc.write().observe_status(event.status);
                    self.store.mark_host_dirty(&event.host);
                }
                if event.status < 400
                    && event.status != 101
                    && (is_baseline
                        || (event.client_kind.is_trusted() && ueba_score < 0.35)
                        || (!is_dc_ev && ueba_score < 0.35 && no_ses_errors))
                {
                    let mut hm_w = hm_arc.write();
                    hm_w.observe(
                        &event.method,
                        &route,
                        event.geo.as_ref().and_then(|g| g.asn.map(|a| a as i64)),
                        event.geo.as_ref().map_or("", |g| g.country.as_str()),
                        is_dc_ev,
                        event.bytes_sent.max(0) as u64,
                        &ek,
                        event.ts,
                    );
                    if !event.headers.is_empty() {
                        hm_w.observe_envelope(&event.method, &route, &event.headers, event.body.len());
                    }
                    self.store.mark_host_dirty(&event.host);
                }
            }

            ueba_score
        });

        if persist && ueba_score < 0.80 && !self.store.is_memory() {
            let si = shard_idx(&ek);
            self.store.dirty_actors[si].lock().insert(ek);
            self.store.maybe_flush();
        }
        (ueba_score, reasons)
    }

    pub fn score_response_exfil(&self, event: &RequestEvent, persist: bool) -> (f64, Vec<Reason>) {
        if is_static_asset(&event.method, &event.path, &event.query) {
            return (0.0, Vec::new());
        }
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let route_low_ex = route.to_ascii_lowercase();
        let ek = event.entity_key();
        let hm_arc = self.store.get_host_model(&event.host);
        let mut reasons = Vec::new();
        let exfil_score = self.store.with_actor_mut(&ek, false, |prof| {
            if event.ts > prof.last_seen_ts {
                prof.last_seen_ts = event.ts;
            }
            let mut exfil = 0.0_f64;
            if prof.bytes_n >= self.min_actor_events
                && event.bytes_sent >= self.exfil_min_bytes as i64
                && event.status < 400
                && event.status != 101
                && !is_passive_document_download(&event.method, &event.path, &route_low_ex)
                && !hm_arc.read().is_normal_route_size(&route, event.bytes_sent.max(0) as u64)
            {
                let log_b = (event.bytes_sent as f64 + 1.0).log2();
                let var = prof.bytes_log_m2 / (prof.bytes_n.saturating_sub(1).max(1) as f64);
                let std = var.max(0.25).sqrt();
                let z = (log_b - prof.bytes_log_mean) / std;
                let median_est = (2.0_f64.powf(prof.bytes_log_mean) - 1.0).max(1.0);
                let ratio = event.bytes_sent as f64 / median_est;
                if ratio >= self.exfil_ratio_thr && z >= self.exfil_z_thr {
                    exfil = (0.64 + 0.04 * (z - self.exfil_z_thr).min(5.0)).min(0.84);
                    let geo_tag = event
                        .geo
                        .as_ref()
                        .filter(|g| !g.country.is_empty())
                        .map(|g| format!(" [{}]", g.country))
                        .unwrap_or_default();
                    let mut ev = Map::new();
                    ev.insert("bytes_sent".into(), Value::from(event.bytes_sent));
                    ev.insert("route".into(), Value::from(route.clone()));
                    ev.insert("actor_median_bytes".into(), Value::from(median_est.round_ties_even() as i64));
                    ev.insert("ratio".into(), Value::from(round_n(ratio, 1)));
                    ev.insert("ratio_threshold".into(), Value::from(self.exfil_ratio_thr));
                    ev.insert("z".into(), Value::from(round_n(z, 2)));
                    ev.insert("z_threshold".into(), Value::from(self.exfil_z_thr));
                    ev.insert("actor_samples".into(), Value::from(prof.bytes_n));
                    ev.insert("entity".into(), Value::from(ek.clone()));
                    reasons.push(Reason::with_evidence(
                        "ueba",
                        "BULK_DATA_EXFIL",
                        exfil,
                        format!(
                            "Response size {:.1} MiB is {ratio:.0}x actor baseline (z={z:.1}) on {route} (ip={}{geo_tag})",
                            event.bytes_sent as f64 / (1024.0 * 1024.0),
                            event.client_ip
                        ),
                        ev,
                    ));
                }
            }
            if persist && exfil < 0.80 && event.status < 400 && event.status != 101 && event.bytes_sent >= 0 {
                let bs = event.bytes_sent as u64;
                let lb = (bs as f64 + 1.0).log2();
                prof.bytes_n += 1;
                let delta = lb - prof.bytes_log_mean;
                prof.bytes_log_mean += delta / prof.bytes_n as f64;
                prof.bytes_log_m2 += delta * (lb - prof.bytes_log_mean);
                if bs > prof.bytes_max {
                    prof.bytes_max = bs;
                }
                let is_dc_ev = event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc);
                if event.client_kind.is_trusted() || !is_dc_ev {
                    hm_arc.write().observe(
                        &event.method,
                        &route,
                        event.geo.as_ref().and_then(|g| g.asn.map(|a| a as i64)),
                        event.geo.as_ref().map_or("", |g| g.country.as_str()),
                        is_dc_ev,
                        bs,
                        &ek,
                        event.ts,
                    );
                    self.store.mark_host_dirty(&event.host);
                }
            }
            if persist && event.client_kind == crate::schema::ClientKind::Other {
                let hm_read = hm_arc.read();
                let host_warm = hm_read.is_warm(
                    self.min_host_events_for_novelty,
                    self.min_host_clients_for_novelty,
                    self.min_host_span_sec_for_novelty,
                );
                if host_warm || (self.seq_sess.is_some() && self.seq_feat_dim >= 16) {
                    let r_surp = if host_warm {
                        hm_read.route_surprisal(&event.method, &route)
                    } else {
                        7.0
                    };
                    drop(hm_read);
                    let cutoff_ses = event.ts - self.novel_session_window_sec;
                    while prof.session_events.front().map_or(false, |e| e.0 < cutoff_ses) {
                        prof.session_events.pop_front();
                    }
                    let route_low = route.to_ascii_lowercase();
                    let is_recon_hint = self.sensitive_patterns.iter().any(|p| route_low.contains(p.as_str()))
                        || RECON_HINT_RE.is_match(&event.path);
                    let p_depth = event.path.split('/').filter(|s| !s.is_empty()).count();
                    let q_arity = if event.query.is_empty() {
                        0
                    } else {
                        event.query.split('&').filter(|s| !s.is_empty()).count()
                    };
                    if prof.session_events.len() >= 16 {
                        prof.session_events.pop_front();
                    }
                    prof.session_events.push_back((
                        event.ts,
                        event.method.clone(),
                        route.clone(),
                        event.status,
                        r_surp,
                        p_depth,
                        q_arity,
                        is_recon_hint,
                        false,
                    ));
                    let min_len = if self.seq_feat_dim >= 16 { 4 } else { 5 };
                    if self.seq_sess.is_some() && prof.session_events.len() >= min_len {
                        let win_slice: Vec<(f64, String, String, i32, f64, usize, usize, bool, bool)> =
                            prof.session_events.iter().cloned().collect();
                        let mut distinct_endpoints: AHashMap<(&str, &str), f64> = AHashMap::new();
                        let mut n_errors = 0usize;
                        let mut n_blocked = 0usize;
                        for (_, m_ev, rt_ev, st_ev, sp_ev, _, _, _, blk_ev) in &win_slice {
                            let entry = distinct_endpoints
                                .entry((m_ev.as_str(), rt_ev.as_str()))
                                .or_insert(*sp_ev);
                            if *sp_ev > *entry {
                                *entry = *sp_ev;
                            }
                            if matches!(*st_ev, 401 | 403 | 404 | 422) {
                                n_errors += 1;
                            }
                            if *blk_ev {
                                n_blocked += 1;
                            }
                        }
                        let n_distinct = distinct_endpoints.len();
                        let hm_r2 = hm_arc.read();
                        let n_rare_routes = distinct_endpoints
                            .iter()
                            .filter(|&(&(m_ev, rt_ev), &sp)| {
                                sp >= self.novel_route_surprisal_bits
                                    && !(host_warm && hm_r2.is_established_route(m_ev, rt_ev))
                            })
                            .count();
                        drop(hm_r2);
                        let is_dc = event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc);
                        if let Some((seq_prob, corroborated)) = self
                            .score_session_sequence(&win_slice, n_distinct, n_errors, n_rare_routes, is_dc, host_warm)
                        {
                            if seq_prob >= self.seq_alert_thr {
                                let seq_sc = if seq_prob >= self.seq_block_thr {
                                    let denom = (1.0 - self.seq_block_thr).max(1e-6);
                                    0.72 + 0.16 * ((seq_prob - self.seq_block_thr) / denom).min(1.0)
                                } else {
                                    let denom = (self.seq_block_thr - self.seq_alert_thr).max(1e-6);
                                    0.42 + 0.24 * ((seq_prob - self.seq_alert_thr) / denom).min(1.0)
                                };
                                exfil = exfil.max(seq_sc);
                                let mut ev = Map::new();
                                ev.insert("seq_prob".into(), Value::from(round_n(seq_prob, 5)));
                                ev.insert("alert_threshold".into(), Value::from(self.seq_alert_thr));
                                ev.insert("block_threshold".into(), Value::from(self.seq_block_thr));
                                ev.insert("window_len".into(), Value::from(win_slice.len() as u64));
                                ev.insert("distinct_endpoints".into(), Value::from(n_distinct as u64));
                                ev.insert("rare_routes".into(), Value::from(n_rare_routes as u64));
                                ev.insert("errors".into(), Value::from(n_errors as u64));
                                ev.insert("blocked_steps".into(), Value::from(n_blocked as u64));
                                ev.insert("corroborated_recon".into(), Value::from(corroborated));
                                ev.insert("host_warm".into(), Value::from(host_warm));
                                ev.insert("is_dc".into(), Value::from(is_dc));
                                ev.insert("entity".into(), Value::from(ek.clone()));
                                reasons.push(Reason::with_evidence(
                                    "ueba",
                                    "AGENTIC_RECON_SEQUENCE_ML",
                                    seq_sc,
                                    format!(
                                        "Session sequence model flagged agentic recon trajectory (p={seq_prob:.4}, len={}, distinct={n_distinct}, errors={n_errors}, blocked={n_blocked})",
                                        win_slice.len()
                                    ),
                                    ev,
                                ));
                            }
                        }
                    }
                }
            }
            exfil
        });
        if persist && exfil_score < 0.80 && event.status < 400 && event.status != 101 && !self.store.is_memory() {
            let si = shard_idx(&ek);
            self.store.dirty_actors[si].lock().insert(ek);
            self.store.maybe_flush();
        }
        (exfil_score, reasons)
    }
}
