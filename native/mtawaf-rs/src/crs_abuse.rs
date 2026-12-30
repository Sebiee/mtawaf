use crate::backtest::{HistoricalBacktestGate, TrafficPredicate};
use crate::normalizer::{
    extract_payload_leaves, id_entropy_bits, is_static_asset, normalize_route, safe_log_snippet,
    shannon_entropy,
};
use crate::schema::{round_n, ClientKind, CorazaSignal, Reason, RequestEvent};
use crate::sqlite::{DbOp, StateDb};
use crate::verifiers::{verify_graphql_safety, verify_leaf, verify_markup_safety, verify_ssrf_target, VerifierAction};
use ahash::{AHashMap, AHashSet, RandomState};
use lru::LruCache;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use url::Url;

pub const CORAZA_HIT_SCORE: i32 = 5;
const NUM_ROUTE_SHARDS: usize = 32;
const NUM_ACTOR_SHARDS: usize = 64;

const ATTACK_CATEGORIES: &[(&str, &[&str])] = &[
    ("sqli", &["attack-sqli", "942"]),
    ("xss", &["attack-xss", "941"]),
    ("rce", &["attack-rce", "932", "933"]),
    ("lfi", &["attack-lfi", "attack-rfi", "930", "931"]),
    ("ssti", &["attack-injection-php", "java", "944", "934"]),
    ("protocol", &["attack-protocol", "920", "921"]),
    ("scanner", &["automation", "913", "custom-block", "blocklist", "scanner"]),
];

const JSON_AST_LFI_TOKENS: &[&str] = &[
    "..", "/etc/", "/proc/", "/.env", "/.git", "/.svn", "/.aws", ".htaccess", ".htpasswd", "\\etc\\", "cmd.exe",
    "win.ini",
];

const MULTI_PART_TLDS: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz",
];

#[inline]
fn hash_shard(s: &str, mask: usize) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = ahash::AHasher::default();
    s.hash(&mut h);
    (h.finish() as usize) & mask
}

#[inline]
fn special_char_ratio(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let total = text.chars().count();
    let specials = text
        .chars()
        .filter(|c| !c.is_alphanumeric() && !matches!(c, ' ' | '.' | '_' | '/' | '-'))
        .count();
    specials as f64 / total as f64
}

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap()
    })
}

fn is_opaque_high_entropy_id(res_id: &str) -> bool {
    if res_id.is_empty() {
        return false;
    }
    if uuid_re().is_match(res_id) {
        return true;
    }
    if res_id.bytes().all(|b| b.is_ascii_digit()) || res_id.len() < 16 {
        return false;
    }
    let has_digit = res_id.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = res_id.bytes().any(|b| b.is_ascii_alphabetic());
    has_digit && has_alpha && shannon_entropy(res_id) >= 3.0
}

#[inline]
fn is_noisy_args_name_rce(r: i32) -> bool {
    matches!(r, 932235 | 932236 | 932237 | 932239)
}

#[inline]
fn is_noisy_pl2_syntax(r: i32) -> bool {
    matches!(r, 942120 | 942430 | 942440 | 942450 | 942380 | 942200 | 942260 | 932236 | 932260)
}

#[inline]
fn is_protocol_violation_pl2(r: i32) -> bool {
    matches!(r, 920271 | 920272 | 921110 | 921120 | 921130 | 921140 | 921150 | 921151 | 921160)
}

#[inline]
fn is_pl1_prose_collision(r: i32) -> bool {
    matches!(r, 942190 | 942100 | 932125 | 932105 | 941160)
}

#[inline]
fn is_pl1_hard_exploit(r: i32) -> bool {
    matches!(r, 932160 | 932170 | 932171 | 933210 | 941360)
}

fn safe_arg_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.\[\]-]{1,32}$").unwrap())
}

fn synthetic_json_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^json(?:\.[A-Za-z0-9_-]{1,64}|\.\d+)+$").unwrap())
}

fn http_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)https?://[^\s<>"'&]+"#).unwrap())
}

fn active_rfi_ext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\.(?:svg|xml|php[34578]?|phtml|jsp[ax]?|asp[x]?|sh|py|pl|jar|war|txt)(?:$|[?#])").unwrap()
    })
}

#[derive(Clone, Debug, Default)]
pub struct RouteStats {
    pub n_events: u64,
    pub len_mean: f64,
    pub len_m2: f64,
    pub ent_mean: f64,
    pub crs_hits: u64,
    pub max_distinct_ids_per_actor: usize,
    pub rule_counts: AHashMap<i32, u64>,
}

impl RouteStats {
    pub fn update(&mut self, max_leaf_len: f64, max_ent: f64, had_crs: bool, rule_ids: &[i32]) {
        self.n_events += 1;
        let delta = max_leaf_len - self.len_mean;
        self.len_mean += delta / self.n_events as f64;
        self.len_m2 += delta * (max_leaf_len - self.len_mean);
        self.ent_mean += (max_ent - self.ent_mean) / self.n_events as f64;
        if had_crs {
            self.crs_hits += 1;
        }
        for &rid in rule_ids {
            *self.rule_counts.entry(rid).or_insert(0) += 1;
        }
    }

    #[inline]
    pub fn len_zscore(&self, val: f64) -> f64 {
        if self.n_events < 5 {
            return 0.0;
        }
        let var = self.len_m2 / self.n_events.saturating_sub(1).max(1) as f64;
        let std = var.max(1.0).sqrt();
        ((val - self.len_mean) / std).max(0.0)
    }

    #[inline]
    pub fn known_fp_ratio(&self, rule_ids: &[i32]) -> f64 {
        if self.n_events < 5 || rule_ids.is_empty() {
            return 0.0;
        }
        let mut best = 0.0_f64;
        for rid in rule_ids {
            let c = self.rule_counts.get(rid).copied().unwrap_or(0) as f64;
            best = best.max(c / self.n_events as f64);
        }
        best.min(1.0)
    }

    #[inline]
    pub fn max_rule_baseline_hits(&self, rule_ids: &[i32]) -> u64 {
        rule_ids
            .iter()
            .map(|rid| self.rule_counts.get(rid).copied().unwrap_or(0))
            .max()
            .unwrap_or(0)
    }

    pub fn to_json_string(&self) -> String {
        let mut rc = Map::with_capacity(self.rule_counts.len());
        for (k, v) in &self.rule_counts {
            rc.insert(k.to_string(), Value::from(*v));
        }
        let mut obj = Map::with_capacity(7);
        obj.insert("n".into(), Value::from(self.n_events));
        obj.insert("len_mean".into(), Value::from(self.len_mean));
        obj.insert("len_m2".into(), Value::from(self.len_m2));
        obj.insert("ent_mean".into(), Value::from(self.ent_mean));
        obj.insert("crs_hits".into(), Value::from(self.crs_hits));
        obj.insert(
            "max_distinct_ids_per_actor".into(),
            Value::from(self.max_distinct_ids_per_actor as u64),
        );
        obj.insert("rule_counts".into(), Value::Object(rc));
        serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| "{}".into())
    }

    pub fn from_json_str(s: &str) -> Option<Self> {
        let Value::Object(d) = serde_json::from_str::<Value>(s).ok()? else {
            return None;
        };
        let mut rule_counts = AHashMap::new();
        if let Some(m) = d.get("rule_counts").and_then(Value::as_object) {
            for (k, v) in m {
                if let Ok(rid) = k.parse::<i32>() {
                    rule_counts.insert(rid, v.as_u64().unwrap_or(0));
                }
            }
        }
        Some(Self {
            n_events: d.get("n").and_then(Value::as_u64).unwrap_or(0),
            len_mean: d.get("len_mean").and_then(Value::as_f64).unwrap_or(0.0),
            len_m2: d.get("len_m2").and_then(Value::as_f64).unwrap_or(0.0),
            ent_mean: d.get("ent_mean").and_then(Value::as_f64).unwrap_or(0.0),
            crs_hits: d.get("crs_hits").and_then(Value::as_u64).unwrap_or(0),
            max_distinct_ids_per_actor: d
                .get("max_distinct_ids_per_actor")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            rule_counts,
        })
    }
}

pub struct RouteBaselineStore {
    shards: Vec<Mutex<LruCache<(String, String), RouteStats, RandomState>>>,
    dirty: Vec<Mutex<AHashSet<(String, String)>>>,
}

impl RouteBaselineStore {
    pub fn new(max_routes: usize) -> Self {
        let per = NonZeroUsize::new((max_routes.max(64) / NUM_ROUTE_SHARDS).max(8)).unwrap();
        let mut shards = Vec::with_capacity(NUM_ROUTE_SHARDS);
        let mut dirty = Vec::with_capacity(NUM_ROUTE_SHARDS);
        for _ in 0..NUM_ROUTE_SHARDS {
            shards.push(Mutex::new(LruCache::with_hasher(per, RandomState::new())));
            dirty.push(Mutex::new(AHashSet::new()));
        }
        Self { shards, dirty }
    }

    pub fn get_cloned(&self, host: &str, route: &str) -> Option<RouteStats> {
        let hl = host.to_ascii_lowercase();
        let si = hash_shard(&hl, NUM_ROUTE_SHARDS - 1);
        let key = (hl, route.to_string());
        self.shards[si].lock().get(&key).cloned()
    }

    pub fn known_fp_ratio(&self, host: &str, route: &str, rule_ids: &[i32]) -> f64 {
        let hl = host.to_ascii_lowercase();
        let si = hash_shard(&hl, NUM_ROUTE_SHARDS - 1);
        let key = (hl, route.to_string());
        self.shards[si]
            .lock()
            .get(&key)
            .map_or(0.0, |st| st.known_fp_ratio(rule_ids))
    }

    pub fn max_expected_ids(&self, host: &str, route: &str) -> usize {
        let hl = host.to_ascii_lowercase();
        let si = hash_shard(&hl, NUM_ROUTE_SHARDS - 1);
        let key = (hl, route.to_string());
        self.shards[si]
            .lock()
            .get(&key)
            .map_or(0, |st| st.max_distinct_ids_per_actor)
    }

    pub fn observe_benign(&self, event: &RequestEvent) {
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let hl = event.host.to_ascii_lowercase();
        let si = hash_shard(&hl, NUM_ROUTE_SHARDS - 1);
        let key = (hl, route);
        let rids: Vec<i32> = event.coraza.matched_rules.iter().map(|(r, _)| *r as i32).collect();

        {
            let mut sh = self.shards[si].lock();
            if let Some(st) = sh.get_mut(&key) {
                if st.n_events >= 100 && rids.is_empty() {
                    st.n_events += 1;
                    return;
                }
            }
        }
        let leaves = extract_payload_leaves(event, 12, None);
        let max_len = leaves.iter().map(|(_, v)| v.len()).max().unwrap_or(0) as f64;
        let max_ent = leaves
            .iter()
            .map(|(_, v)| shannon_entropy(v))
            .fold(0.0_f64, f64::max);

        {
            let mut sh = self.shards[si].lock();
            if let Some(st) = sh.get_mut(&key) {
                st.update(max_len, max_ent, !rids.is_empty(), &rids);
            } else {
                let mut st = RouteStats::default();
                st.update(max_len, max_ent, !rids.is_empty(), &rids);
                sh.put(key.clone(), st);
            }
        }
        self.dirty[si].lock().insert(key);
    }

    pub fn observe_actor_route_ids(&self, host: &str, route: &str, n_ids: usize) {
        let hl = host.to_ascii_lowercase();
        let si = hash_shard(&hl, NUM_ROUTE_SHARDS - 1);
        let key = (hl, route.to_string());
        let mut changed = false;
        {
            let mut sh = self.shards[si].lock();
            if let Some(st) = sh.get_mut(&key) {
                if n_ids > st.max_distinct_ids_per_actor {
                    st.max_distinct_ids_per_actor = n_ids;
                    changed = true;
                }
            } else {
                let st = RouteStats {
                    max_distinct_ids_per_actor: n_ids,
                    ..RouteStats::default()
                };
                sh.put(key.clone(), st);
                changed = true;
            }
        }
        if changed {
            self.dirty[si].lock().insert(key);
        }
    }

    pub fn load_rows(&self, rows: Vec<(String, String, String)>, merge: bool) -> usize {
        let mut loaded = 0usize;
        for (host, route, payload) in rows {
            let Some(incoming) = RouteStats::from_json_str(&payload) else {
                continue;
            };
            let hl = host.to_ascii_lowercase();
            let si = hash_shard(&hl, NUM_ROUTE_SHARDS - 1);
            let key = (hl, route);
            let mut sh = self.shards[si].lock();
            if merge {
                if let Some(ex) = sh.get_mut(&key) {
                    if incoming.max_distinct_ids_per_actor > ex.max_distinct_ids_per_actor {
                        ex.max_distinct_ids_per_actor = incoming.max_distinct_ids_per_actor;
                    }
                    for (rid, cnt) in incoming.rule_counts {
                        let e = ex.rule_counts.entry(rid).or_insert(0);
                        if cnt > *e {
                            *e = cnt;
                        }
                    }
                    if incoming.n_events > ex.n_events {
                        ex.n_events = incoming.n_events;
                    }
                    loaded += 1;
                    continue;
                }
            }
            sh.put(key, incoming);
            loaded += 1;
        }
        loaded
    }

    pub fn load_from_json_dict(&self, s: &str) {
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(s) else {
            return;
        };
        let mut rows = Vec::with_capacity(map.len());
        for (k, v) in map {
            if let Some((h, r)) = k.split_once("||") {
                if let Ok(p) = serde_json::to_string(&v) {
                    rows.push((h.to_string(), r.to_string(), p));
                }
            }
        }
        self.load_rows(rows, true);
    }

    pub fn enqueue_dirty_to(&self, db: &StateDb) {
        if db.is_memory() {
            return;
        }
        for si in 0..NUM_ROUTE_SHARDS {
            let keys: Vec<(String, String)> = self.dirty[si].lock().drain().collect();
            if keys.is_empty() {
                continue;
            }
            let sh = self.shards[si].lock();
            for (h, r) in keys {
                if let Some(st) = sh.peek(&(h.clone(), r.clone())) {
                    db.enqueue(DbOp::RouteBaseline {
                        host: h,
                        route: r,
                        payload: st.to_json_string(),
                    });
                }
            }
        }
    }
}

/// Fast pure-Rust GBDT booster (supports both flat decision trees and stumps).
#[derive(Clone, Debug)]
pub struct GbdtBooster {
    pub learning_rate: f64,
    pub base_logit: f64,
    pub stumps: Vec<(usize, f64, f64, f64)>,
    pub trees: Vec<Vec<(i32, f64, i32, i32)>>,
}

impl GbdtBooster {
    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(s).map_err(|e| format!("invalid GBDT JSON: {e}"))?;
        let obj = v.as_object().ok_or("GBDT JSON must be an object")?;
        let learning_rate = obj.get("learning_rate").and_then(Value::as_f64).unwrap_or(0.15);
        let base_logit = obj.get("base_logit").and_then(Value::as_f64).unwrap_or(0.0);
        let mut stumps = Vec::new();
        if let Some(arr) = obj.get("stumps").and_then(Value::as_array) {
            for item in arr {
                if let Some(row) = item.as_array() {
                    if row.len() >= 4 {
                        stumps.push((
                            row[0].as_u64().unwrap_or(0) as usize,
                            row[1].as_f64().unwrap_or(0.0),
                            row[2].as_f64().unwrap_or(0.0),
                            row[3].as_f64().unwrap_or(0.0),
                        ));
                    }
                }
            }
        }
        let mut trees = Vec::new();
        if let Some(arr) = obj.get("trees").and_then(Value::as_array) {
            for t in arr {
                if let Some(nodes) = t.as_array() {
                    let mut parsed_nodes = Vec::with_capacity(nodes.len());
                    for n in nodes {
                        if let Some(nr) = n.as_array() {
                            if nr.len() >= 4 {
                                parsed_nodes.push((
                                    nr[0].as_i64().unwrap_or(-1) as i32,
                                    nr[1].as_f64().unwrap_or(0.0),
                                    nr[2].as_i64().unwrap_or(-1) as i32,
                                    nr[3].as_i64().unwrap_or(-1) as i32,
                                ));
                            }
                        }
                    }
                    trees.push(parsed_nodes);
                }
            }
        }
        Ok(Self {
            learning_rate,
            base_logit,
            stumps,
            trees,
        })
    }

    pub fn load_file(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path).map_err(|e| format!("failed reading {:?}: {e}", path))?;
        Self::from_json_str(&content)
    }

    #[inline]
    pub fn predict_one(&self, feats: &[f64]) -> f64 {
        let mut f = self.base_logit;
        let lr = self.learning_rate;
        if !self.trees.is_empty() {
            for tree in &self.trees {
                let mut nid = 0usize;
                loop {
                    let &(j, thr, l_id, r_id) = match tree.get(nid) {
                        Some(n) => n,
                        None => break,
                    };
                    if j < 0 {
                        f += lr * thr;
                        break;
                    }
                    let fv = feats.get(j as usize).copied().unwrap_or(0.0);
                    nid = if fv <= thr { l_id as usize } else { r_id as usize };
                }
            }
        } else {
            for &(j, thr, lv, rv) in &self.stumps {
                let fv = feats.get(j).copied().unwrap_or(0.0);
                f += lr * if fv <= thr { lv } else { rv };
            }
        }
        let f_clamped = f.clamp(-20.0, 20.0);
        1.0 / (1.0 + (-f_clamped).exp())
    }
}

fn percent_unquote(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn registrable_domain(host: &str) -> String {
    let mut h = host.trim().to_ascii_lowercase();
    while h.ends_with('.') {
        h.pop();
    }
    if h.starts_with('[') {
        return String::new();
    }
    if let Some((hp, _)) = h.split_once(':') {
        h = hp.to_string();
    }
    if h.is_empty() || !h.contains('.') {
        return h;
    }
    if h.parse::<IpAddr>().is_ok() {
        return String::new();
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() >= 3 {
        let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if MULTI_PART_TLDS.contains(&last2.as_str()) {
            return format!("{}.{last2}", parts[parts.len() - 3]);
        }
    }
    format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
}

fn extract_candidate_urls(event: &RequestEvent) -> Vec<String> {
    let mut sources: Vec<String> = Vec::new();
    for md in &event.coraza.matched_data {
        sources.push(md.clone());
    }
    if !event.query.is_empty() {
        sources.push(percent_unquote(&event.query));
    }
    if !event.body.is_empty() && event.body.len() <= 8192 {
        sources.push(percent_unquote(&event.body));
    }
    let mut urls = Vec::new();
    for src in sources {
        let dec = if src.contains('%') { percent_unquote(&src) } else { src };
        for m in http_url_re().find_iter(&dec) {
            urls.push(m.as_str().to_string());
        }
    }
    urls
}

fn is_synthetic_coraza_key_artifact(event: &RequestEvent) -> bool {
    let c = &event.coraza;
    if c.matched_vars.is_empty() || c.matched_rules.is_empty() {
        return false;
    }
    for mv in &c.matched_vars {
        if !mv.to_ascii_uppercase().starts_with("ARGS_NAMES:") {
            return false;
        }
        let key_part = mv.split_once(':').map_or("", |(_, r)| r);
        if !synthetic_json_key_re().is_match(key_part) {
            return false;
        }
        for seg in key_part.split('.') {
            let sl = seg.to_ascii_lowercase();
            if matches!(
                sl.as_str(),
                "__proto__" | "constructor" | "prototype" | "$where" | "$function" | "$accumulator"
            ) {
                return false;
            }
        }
    }
    if !event.body.is_empty() && serde_json::from_str::<Value>(&event.body).is_err() {
        return false;
    }
    for &(r, _) in &c.matched_rules {
        let r = r as i32;
        if r < 900000 || (911000..932000).contains(&r) || (944000..945000).contains(&r) || is_pl1_hard_exploit(r) {
            return false;
        }
    }
    true
}

fn is_noisy_pl2_punct_only(rids: &[i32]) -> bool {
    !rids.is_empty()
        && rids.iter().all(|&r| {
            (942120..=942520).contains(&r)
                || matches!(r, 941320 | 932235 | 932236 | 932237 | 932239 | 932240 | 932260)
        })
}

fn is_syntax_only_crs(rids: &[i32]) -> bool {
    !rids.is_empty() && rids.iter().all(|&r| (932000..949000).contains(&r))
}

fn is_coraza_json_dotkey_lfi_mirage(event: &RequestEvent) -> bool {
    let c = &event.coraza;
    if !c.matched_rules.iter().any(|&(r, _)| matches!(r, 930120 | 930130)) {
        return false;
    }
    let mvars_up: Vec<String> = c.matched_vars.iter().map(|s| s.to_ascii_uppercase()).collect();
    if !mvars_up.iter().any(|mv| mv.starts_with("ARGS_NAMES:JSON.")) {
        return false;
    }
    if mvars_up
        .iter()
        .any(|mv| mv.starts_with("REQUEST_URI") || mv.starts_with("REQUEST_FILENAME") || mv.starts_with("FILES"))
    {
        return false;
    }
    if event.body.is_empty() {
        return false;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(&event.body) else {
        return false;
    };
    if !matches!(parsed, Value::Object(_) | Value::Array(_)) {
        return false;
    }
    let mut stack: Vec<(&Value, usize)> = vec![(&parsed, 0)];
    let mut seen_nodes = 0usize;
    while let Some((node, depth)) = stack.pop() {
        seen_nodes += 1;
        if seen_nodes > 512 || depth > 16 {
            return false;
        }
        match node {
            Value::Object(map) => {
                for (k, v) in map {
                    let kl = k.to_ascii_lowercase();
                    if kl.starts_with('.') || JSON_AST_LFI_TOKENS.iter().any(|t| kl.contains(t)) {
                        return false;
                    }
                    stack.push((v, depth + 1));
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    stack.push((item, depth + 1));
                }
            }
            Value::String(s) => {
                let vl = s.to_ascii_lowercase();
                if vl.starts_with('.') || JSON_AST_LFI_TOKENS.iter().any(|t| vl.contains(t)) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn is_empty_body_920180_fp(event: &RequestEvent, recent_crs_hits: usize) -> bool {
    let c = &event.coraza;
    if c.matched_rules.is_empty() || c.listed_block || !c.body_errors.is_empty() || recent_crs_hits >= 3 {
        return false;
    }
    if !c.matched_rules.iter().all(|&(r, _)| r == 920180) {
        return false;
    }
    if !event.body.is_empty() || !event.raw_body.is_empty() || event.bytes_received > 0 {
        return false;
    }
    if event.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding")) {
        return false;
    }
    c.matched_data.iter().all(|d| matches!(d.trim(), "" | "0"))
}

fn is_notorious_pl2_fp(
    event: &RequestEvent,
    payload_ml_score: f64,
    payload_ml_inspected: bool,
    recent_crs_hits: usize,
) -> bool {
    let c = &event.coraza;
    if c.blocked || c.listed_block || payload_ml_score >= 0.18 || recent_crs_hits >= 3 {
        return false;
    }
    let rids: Vec<i32> = c.matched_rules.iter().map(|&(r, _)| r as i32).collect();
    if rids.is_empty() {
        return false;
    }
    // (0) Synthetic Coraza JSON key flattening artifact
    if is_synthetic_coraza_key_artifact(event) && payload_ml_score < 0.08 {
        return true;
    }
    // (d) Multi-rule PL2 punctuation/short-word collision cleared by Engine 3
    if c.max_paranoia() >= 2
        && c.paranoia_levels.iter().all(|&pl| pl >= 2)
        && is_noisy_pl2_punct_only(&rids)
        && payload_ml_inspected
        && payload_ml_score < 0.04
        && c.body_errors.is_empty()
    {
        let leaves = extract_payload_leaves(event, 16, None);
        let non_hdr: Vec<_> = leaves
            .iter()
            .filter(|(z, _)| !z.starts_with("REQUEST_HEADERS:") && !z.starts_with("COOKIES:"))
            .collect();
        if !non_hdr.iter().any(|(z, v)| verify_leaf(z, v).action == VerifierAction::ConfirmAttack) {
            return true;
        }
    }
    // (e) PL2-only hits cleared decisively by Engine 3 / verifiers / fenced Markdown
    if c.max_paranoia() >= 2
        && c.paranoia_levels.iter().all(|&pl| pl >= 2)
        && payload_ml_inspected
        && payload_ml_score < 0.04
        && c.body_errors.is_empty()
        && rids.iter().all(|&r| (932000..949000).contains(&r) || matches!(r, 931130 | 920230))
    {
        let leaves = extract_payload_leaves(event, 16, None);
        let non_hdr: Vec<_> = leaves
            .iter()
            .filter(|(z, _)| !z.starts_with("REQUEST_HEADERS:") && !z.starts_with("COOKIES:"))
            .collect();
        let content_leaves: Vec<_> = if !non_hdr.is_empty() {
            non_hdr
        } else {
            leaves.iter().filter(|(z, _)| z.starts_with("COOKIES:")).collect()
        };
        if !content_leaves.is_empty() {
            let verdicts: Vec<VerifierAction> = content_leaves.iter().map(|(z, v)| verify_leaf(z, v).action).collect();
            if !verdicts.contains(&VerifierAction::ConfirmAttack)
                && (payload_ml_score < 0.01
                    || verdicts
                        .iter()
                        .all(|va| matches!(va, VerifierAction::SuppressBenign | VerifierAction::SoftenMarkup))
                    || content_leaves.iter().any(|(_, v)| v.contains("```")))
            {
                return true;
            }
        }
    }
    if c.total_score > 10 {
        return false;
    }
    // (a) Unix short-word collisions strictly on ARGS_NAMES
    if rids.iter().all(|&r| is_noisy_args_name_rce(r))
        && !c.matched_vars.is_empty()
        && c.matched_vars.iter().all(|mv| {
            mv.to_ascii_uppercase().starts_with("ARGS_NAMES:")
                && safe_arg_name_re().is_match(mv.split_once(':').map_or("", |(_, r)| r))
        })
    {
        return true;
    }
    // (b) Same-site OAuth/logout redirect URLs matched solely by 931130
    if rids.iter().all(|&r| r == 931130) {
        let ev_reg = registrable_domain(&event.host);
        let urls = extract_candidate_urls(event);
        if !ev_reg.is_empty() && !urls.is_empty() {
            let all_same = urls.iter().all(|u| {
                let Ok(pu) = Url::parse(u) else { return false };
                if !pu.username().is_empty() || pu.password().is_some() {
                    return false;
                }
                let Some(host) = pu.host_str() else { return false };
                let u_reg = registrable_domain(host);
                !u_reg.is_empty() && u_reg == ev_reg
            });
            if all_same {
                return true;
            }
        }
    }
    // (c) Single-rule PL2 syntax/prose noise cleared by Engine 3
    if c.max_paranoia() >= 2
        && c.total_score <= 5
        && rids.len() == 1
        && is_noisy_pl2_syntax(rids[0])
        && payload_ml_inspected
        && payload_ml_score < 0.08
    {
        return true;
    }
    false
}

fn is_high_signal_pl2_tp(
    event: &RequestEvent,
    fp_prior: f64,
    payload_ml_score: f64,
    payload_ml_inspected: bool,
) -> f64 {
    if event.client_kind != ClientKind::Other || fp_prior >= 0.20 || is_static_asset(&event.method, &event.path, &event.query) {
        return 0.0;
    }
    let rids: Vec<i32> = event.coraza.matched_rules.iter().map(|&(r, _)| r as i32).collect();
    if rids.is_empty() {
        return 0.0;
    }
    if rids.iter().any(|&r| is_protocol_violation_pl2(r)) {
        return 0.64;
    }
    if rids.contains(&931130) || rids.contains(&931131) {
        let ev_reg = registrable_domain(&event.host);
        let ml_cleared = payload_ml_inspected && payload_ml_score < 0.02;
        for u in extract_candidate_urls(event) {
            let Ok(pu) = Url::parse(&u) else {
                // Malformed authority/port (e.g. UTF-7 port bypass http://evil.test:1337+ACI/x)
                if let Some(after_scheme) = u.split_once("://").map(|(_, rest)| rest) {
                    let auth_end = after_scheme
                        .find(|c| matches!(c, '/' | '?' | '#'))
                        .unwrap_or(after_scheme.len());
                    let auth = &after_scheme[..auth_end];
                    let host_port = auth.rsplit_once('@').map(|(_, h)| h).unwrap_or(auth);
                    let (host_part, port_part) = if let Some(rest) = host_port.strip_prefix('[') {
                        if let Some((h, p)) = rest.split_once(']') {
                            (h, p.strip_prefix(':'))
                        } else {
                            (rest, None)
                        }
                    } else if let Some((h, p)) = host_port.rsplit_once(':') {
                        (h, Some(p))
                    } else {
                        (host_port, None)
                    };
                    let u_reg = registrable_domain(host_part);
                    let is_ip = host_part.parse::<IpAddr>().is_ok();
                    let is_foreign = is_ip || (!u_reg.is_empty() && !ev_reg.is_empty() && u_reg != ev_reg);
                    if is_foreign && port_part.map_or(false, |p| p.parse::<u16>().is_err()) {
                        return 0.72;
                    }
                }
                continue;
            };
            let host = pu.host_str().unwrap_or("");
            let u_reg = registrable_domain(host);
            let is_ip = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_ok();
            let is_foreign = is_ip || (!u_reg.is_empty() && !ev_reg.is_empty() && u_reg != ev_reg);
            if !is_foreign {
                continue;
            }
            let has_nonstd_port = pu.port().map_or(false, |p| p != 80 && p != 443);
            let pl = pu.path().to_ascii_lowercase();
            let ql = pu.query().unwrap_or("").to_ascii_lowercase();
            let has_nested_url = pl.contains("http://")
                || pl.contains("https://")
                || ql.contains("http://")
                || ql.contains("https://");
            let has_at = u.split("://").nth(1).and_then(|rest| rest.split('/').next()).map_or(false, |auth| auth.contains('@'));
            if has_at
                || is_ip
                || u.contains("..")
                || active_rfi_ext_re().is_match(&u)
                || verify_ssrf_target("ARGS_GET:url", &u).action == VerifierAction::ConfirmAttack
            {
                return 0.72;
            }
            if (has_nonstd_port || has_nested_url) && !ml_cleared {
                return 0.72;
            }
        }
    }
    0.0
}

fn can_arbitrate_pl1_syntax_fp(
    event: &RequestEvent,
    payload_ml_score: f64,
    payload_ml_inspected: bool,
    recent_crs_hits: usize,
) -> bool {
    let c = &event.coraza;
    if c.listed_block
        || !c.body_errors.is_empty()
        || recent_crs_hits >= 3
        || payload_ml_score >= 0.08
        || c.matched_rules.is_empty()
    {
        return false;
    }
    let mut rids: Vec<i32> = c.matched_rules.iter().map(|&(r, _)| r as i32).collect();
    let mut pl1_rids: Vec<i32> = if c.paranoia_levels.len() == c.matched_rules.len() && !c.paranoia_levels.is_empty() {
        c.matched_rules
            .iter()
            .zip(c.paranoia_levels.iter())
            .filter(|&(_, &pl)| pl <= 1)
            .map(|(&(r, _), _)| r as i32)
            .collect()
    } else if c.blocked || c.pl1_score > 0 {
        rids.clone()
    } else {
        Vec::new()
    };
    if pl1_rids.is_empty() {
        return false;
    }
    let mut eff_pl1_score = if c.pl1_score > 0 {
        c.pl1_score
    } else {
        5 * pl1_rids.len() as i32
    };

    if is_coraza_json_dotkey_lfi_mirage(event) {
        let n_stripped = pl1_rids.iter().filter(|&&r| matches!(r, 930120 | 930130)).count() as i32;
        rids.retain(|&r| !matches!(r, 930120 | 930130));
        pl1_rids.retain(|&r| !matches!(r, 930120 | 930130));
        eff_pl1_score = (eff_pl1_score - 5 * n_stripped).max(0);
        if pl1_rids.is_empty() {
            if !(payload_ml_inspected && payload_ml_score < 0.04) {
                return false;
            }
            let leaves_chk = extract_payload_leaves(event, 16, None);
            return !leaves_chk
                .iter()
                .filter(|(z, _)| !z.starts_with("REQUEST_HEADERS:") && !z.starts_with("COOKIES:"))
                .any(|(z, v)| verify_leaf(z, v).action == VerifierAction::ConfirmAttack);
        }
    }

    if rids.contains(&932130)
        && !(pl1_rids.len() == 1 && eff_pl1_score <= 5 && payload_ml_inspected && payload_ml_score < 0.004)
    {
        return false;
    }

    let ct_low = event
        .header_ci("content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mut pl_by_rid: AHashMap<i32, i32> = AHashMap::new();
    if c.paranoia_levels.len() == c.matched_rules.len() {
        for (&(r, _), &pl) in c.matched_rules.iter().zip(c.paranoia_levels.iter()) {
            pl_by_rid.insert(r as i32, pl);
        }
    }

    let leaves = extract_payload_leaves(event, 16, None);
    let non_hdr_leaves: Vec<&(String, String)> = leaves
        .iter()
        .filter(|(z, _)| !z.starts_with("REQUEST_HEADERS:") && !z.starts_with("COOKIES:"))
        .collect();
    let content_leaves: Vec<&(String, String)> = if !non_hdr_leaves.is_empty() {
        non_hdr_leaves.clone()
    } else {
        leaves.iter().filter(|(z, _)| z.starts_with("COOKIES:")).collect()
    };
    let cookie_only_crs = !c.matched_vars.is_empty()
        && c.matched_vars.iter().all(|mv| {
            let up = mv.to_ascii_uppercase();
            up.starts_with("REQUEST_COOKIES:") || up.starts_with("REQUEST_COOKIES_NAMES:")
        });

    for &r in &rids {
        if r < 900000
            || ((930000..932000).contains(&r) && !(r == 931130 && pl_by_rid.get(&r).copied().unwrap_or(1) >= 2))
            || (944000..945000).contains(&r)
            || is_pl1_hard_exploit(r)
        {
            return false;
        }
        if (911000..930000).contains(&r) {
            if r == 920420 {
                if !matches!(ct_low.as_str(), "image/svg+xml" | "text/plain") {
                    return false;
                }
            } else if r == 920230 && pl_by_rid.get(&r).copied().unwrap_or(1) >= 2 {
                continue;
            } else if r == 921150
                && !non_hdr_leaves.is_empty()
                && non_hdr_leaves
                    .iter()
                    .all(|(_, v)| verify_graphql_safety(v).action == VerifierAction::SuppressBenign)
            {
                continue;
            } else {
                return false;
            }
        }
    }

    if content_leaves
        .iter()
        .any(|(z, v)| verify_leaf(z, v).action == VerifierAction::ConfirmAttack)
    {
        return false;
    }

    // (0) Synthetic Coraza JSON key flattening artifact
    if is_synthetic_coraza_key_artifact(event) && payload_ml_score < 0.08 {
        return true;
    }

    // (a) Verified clean markup / benign leaf verifiers
    let body_trimmed = event.body.trim_start_matches(|ch: char| matches!(ch, '\u{feff}' | ' ' | '\t' | '\r' | '\n'));
    if !event.body.is_empty()
        && body_trimmed.starts_with('<')
        && verify_markup_safety(&event.body).action == VerifierAction::SoftenMarkup
        && payload_ml_score < 0.08
    {
        return true;
    }
    if !non_hdr_leaves.is_empty()
        && non_hdr_leaves
            .iter()
            .all(|(z, v)| verify_leaf(z, v).action == VerifierAction::SuppressBenign)
        && payload_ml_score < 0.08
    {
        return true;
    }
    let markup_leaves: Vec<_> = non_hdr_leaves
        .iter()
        .filter(|(_, v)| {
            v.trim_start_matches(|ch: char| matches!(ch, '\u{feff}' | ' ' | '\t' | '\r' | '\n'))
                .starts_with('<')
        })
        .collect();
    if !markup_leaves.is_empty()
        && markup_leaves
            .iter()
            .all(|(_, v)| verify_markup_safety(v).action == VerifierAction::SoftenMarkup)
        && payload_ml_score < 0.08
    {
        return true;
    }

    if rids.contains(&920420) || rids.iter().any(|&r| r == 931130 && pl_by_rid.get(&r).copied().unwrap_or(1) <= 1) {
        return false;
    }

    // (b) Fenced Markdown code documentation
    if eff_pl1_score <= 15
        && payload_ml_inspected
        && payload_ml_score < 0.04
        && non_hdr_leaves.iter().any(|(_, v)| v.contains("```"))
    {
        return true;
    }
    // (c0) Multi-rule syntax-only PL1 hits decisively cleared by Engine 3
    let c0_cap = if cookie_only_crs { 30 } else { 15 };
    if eff_pl1_score <= c0_cap && payload_ml_inspected && payload_ml_score < 0.004 {
        return true;
    }
    // (c) Uncorroborated lone PL1 rule cleared decisively by Engine 3
    if pl1_rids.len() == 1 && eff_pl1_score <= 5 && payload_ml_inspected && payload_ml_score < 0.015 {
        return true;
    }
    // (c2) Single-rule PL1 prose keyword collision cleared by Engine 3
    if pl1_rids.len() == 1
        && eff_pl1_score <= 5
        && is_pl1_prose_collision(pl1_rids[0])
        && payload_ml_inspected
        && payload_ml_score < 0.03
    {
        return true;
    }
    false
}

pub fn coraza_evidence(c: &CorazaSignal) -> Map<String, Value> {
    let mut ev = Map::with_capacity(8);
    ev.insert("crs_score".into(), Value::from(c.total_score));
    ev.insert("blocked".into(), Value::from(c.blocked));
    ev.insert("listed_block".into(), Value::from(c.listed_block));
    let rules: Vec<Value> = c
        .matched_rules
        .iter()
        .take(12)
        .map(|(rid, msg)| serde_json::json!([*rid, safe_log_snippet(msg, 120)]))
        .collect();
    ev.insert("rules".into(), Value::Array(rules));
    let mvars: Vec<String> = c.matched_vars.iter().take(8).map(|v| safe_log_snippet(v, 80)).collect();
    ev.insert("matched_vars".into(), Value::from(mvars));
    let mdata: Vec<String> = c.matched_data.iter().take(6).map(|v| safe_log_snippet(v, 240)).collect();
    ev.insert("matched_data".into(), Value::from(mdata));
    let mut pls: Vec<i32> = c.paranoia_levels.clone();
    pls.sort_unstable();
    pls.dedup();
    ev.insert("paranoia_levels".into(), Value::from(pls));
    let berrs: Vec<String> = c.body_errors.iter().take(4).map(|v| safe_log_snippet(v, 160)).collect();
    ev.insert("body_errors".into(), Value::from(berrs));
    ev
}

pub struct CrsDisambiguator {
    pub route_baselines: Arc<RouteBaselineStore>,
    pub booster: Option<GbdtBooster>,
    pub model_dir: String,
}

impl CrsDisambiguator {
    pub const FEATURE_DIM: usize = 26;

    pub fn new(route_baselines: Arc<RouteBaselineStore>, booster: Option<GbdtBooster>, model_dir: String) -> Self {
        Self {
            route_baselines,
            booster,
            model_dir,
        }
    }

    pub fn load_bundle(dir_or_file: &str, live_baselines: Arc<RouteBaselineStore>) -> Result<Self, String> {
        let p = Path::new(dir_or_file);
        if !p.exists() {
            return Err(format!("crs_abuse model_dir does not exist: {dir_or_file}"));
        }
        if p.is_file() {
            let booster = GbdtBooster::load_file(p)?;
            return Ok(Self::new(live_baselines, Some(booster), dir_or_file.to_string()));
        }
        let rb_path = p.join("route_baselines.json");
        if rb_path.exists() {
            if let Ok(s) = std::fs::read_to_string(&rb_path) {
                live_baselines.load_from_json_dict(&s);
            }
        }
        let booster_path = p.join("crs_booster.json");
        let booster = if booster_path.exists() {
            Some(GbdtBooster::load_file(&booster_path)?)
        } else {
            None
        };
        Ok(Self::new(live_baselines, booster, dir_or_file.to_string()))
    }

    pub fn extract_features(
        &self,
        event: &RequestEvent,
        recent_4xx_rate: f64,
        recent_crs_hits: usize,
        payload_ml_score: f64,
    ) -> [f64; Self::FEATURE_DIM] {
        let c = &event.coraza;
        let mut feats = [0.0_f64; Self::FEATURE_DIM];
        let rids: Vec<i32> = c.matched_rules.iter().map(|&(r, _)| r as i32).collect();
        let (mut p1, mut p2, mut p34) = (0usize, 0usize, 0usize);
        for &pl in &c.paranoia_levels {
            match pl {
                1 => p1 += 1,
                2 => p2 += 1,
                3 | 4 => p34 += 1,
                _ => {}
            }
        }
        feats[0] = (c.total_score as f64).min(50.0) / 10.0;
        feats[1] = rids.len() as f64;
        feats[2] = p1 as f64;
        feats[3] = p2 as f64;
        feats[4] = p34 as f64;
        feats[5] = if c.blocked { 1.0 } else { 0.0 };
        feats[6] = if c.listed_block { 1.0 } else { 0.0 };
        feats[7] = c.body_errors.len() as f64;

        let tags_str = c.tags.join(" ").to_ascii_lowercase();
        let rids_str = rids.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(" ");
        let cat_hits = ATTACK_CATEGORIES
            .iter()
            .filter(|(_, markers)| markers.iter().any(|m| tags_str.contains(m) || rids_str.contains(m)))
            .count();
        feats[8] = cat_hits as f64;

        let leaves = extract_payload_leaves(event, 12, None);
        let non_ua: Vec<&str> = leaves
            .iter()
            .filter(|(z, _)| !z.contains("User-Agent"))
            .map(|(_, v)| v.as_str())
            .collect();
        let inspect_vals: Vec<&str> = if !non_ua.is_empty() {
            non_ua
        } else {
            leaves.iter().map(|(_, v)| v.as_str()).collect()
        };
        let max_len = inspect_vals.iter().map(|v| v.len()).max().unwrap_or(0) as f64;
        let max_ent = inspect_vals.iter().map(|v| shannon_entropy(v)).fold(0.0_f64, f64::max);
        let max_spec = inspect_vals.iter().map(|v| special_char_ratio(v)).fold(0.0_f64, f64::max);

        feats[9] = max_len.min(2048.0) / 256.0;
        feats[10] = max_ent / 8.0;
        feats[11] = max_spec;
        feats[12] = if !event.query.is_empty() || !event.body.is_empty() { 1.0 } else { 0.0 };

        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let rb = self.route_baselines.get_cloned(&event.host, &route);
        feats[13] = rb.as_ref().map_or(0.0, |st| st.len_zscore(max_len));
        feats[14] = rb.as_ref().map_or(0.0, |st| st.known_fp_ratio(&rids));
        feats[15] = if event.client_kind == ClientKind::Regular { 1.0 } else { 0.0 };
        feats[16] = if event.client_kind == ClientKind::Internal { 1.0 } else { 0.0 };
        feats[17] = recent_4xx_rate;
        feats[18] = (recent_crs_hits.min(20) as f64) / 5.0;
        feats[19] = if is_static_asset(&event.method, &event.path, &event.query) { 1.0 } else { 0.0 };
        feats[20] = payload_ml_score;
        feats[21] = if !rids.is_empty() && rids.iter().all(|&r| (920000..930000).contains(&r)) {
            1.0
        } else {
            0.0
        };
        feats[22] = if (200..300).contains(&event.status) { 1.0 } else { 0.0 };
        feats[23] = if event.status >= 400 { 1.0 } else { 0.0 };
        feats[24] = if event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc) { 1.0 } else { 0.0 };
        feats[25] = ((rb.as_ref().map_or(0, |st| st.max_rule_baseline_hits(&rids)) as f64).ln_1p()) / 5.0;
        feats
    }

    pub fn score(
        &self,
        event: &RequestEvent,
        recent_4xx_rate: f64,
        recent_crs_hits: usize,
        payload_ml_score: f64,
        payload_ml_inspected: bool,
    ) -> (f64, Vec<Reason>) {
        let c = &event.coraza;
        if c.matched_rules.is_empty() && c.total_score == 0 && !c.blocked && !c.listed_block && c.body_errors.is_empty() {
            return (0.0, Vec::new());
        }
        if c.listed_block {
            let sample = c.matched_data.first().map(|s| safe_log_snippet(s, 180)).unwrap_or_default();
            let suffix = if !sample.is_empty() {
                format!(", matched={sample:?}")
            } else {
                String::new()
            };
            let rules_head: Vec<i64> = c.matched_rules.iter().take(4).map(|&(r, _)| r).collect();
            return (
                0.98,
                vec![Reason::with_sample(
                    "crs_disambiguator",
                    "CORAZA_INLINE_BLOCK",
                    0.98,
                    format!("Coraza blocked request (score={}, rules={rules_head:?}{suffix})", c.total_score),
                    sample,
                    coraza_evidence(c),
                )],
            );
        }
        if c.blocked {
            if is_empty_body_920180_fp(event, recent_crs_hits) {
                return (0.15, Vec::new());
            }
            if can_arbitrate_pl1_syntax_fp(event, payload_ml_score, payload_ml_inspected, recent_crs_hits) {
                return (0.20, Vec::new());
            }
            let eff_pl1_score = if c.pl1_score > 0 { c.pl1_score } else { c.total_score.max(5) };
            let sample = c.matched_data.first().map(|s| safe_log_snippet(s, 180)).unwrap_or_default();
            let suffix = if !sample.is_empty() {
                format!(", matched={sample:?}")
            } else {
                String::new()
            };
            let rules_head: Vec<i64> = c.matched_rules.iter().take(4).map(|&(r, _)| r).collect();
            let mut ev = coraza_evidence(c);
            ev.insert("pl1_score".into(), Value::from(eff_pl1_score));
            ev.insert("payload_ml_score".into(), Value::from(round_n(payload_ml_score, 4)));
            return (
                0.98,
                vec![Reason::with_sample(
                    "crs_disambiguator",
                    "CORAZA_INLINE_BLOCK",
                    0.98,
                    format!("Coraza blocked request (score={}, rules={rules_head:?}{suffix})", c.total_score),
                    sample,
                    ev,
                )],
            );
        }

        let feats = self.extract_features(event, recent_4xx_rate, recent_crs_hits, payload_ml_score);
        let mut prob = if let Some(ref booster) = self.booster {
            let mut p = booster.predict_one(&feats);
            if event.client_kind.is_trusted()
                && c.total_score < 5
                && payload_ml_score < 0.25
            {
                p = p.min(0.35);
            }
            p
        } else {
            let fp_prior = feats[14];
            let regular_bonus = if event.client_kind.is_trusted() {
                0.18
            } else {
                0.0
            };
            let proto_2xx_adj = if feats[21] > 0.5 && feats[22] > 0.5 && feats[24] < 0.5 {
                0.12
            } else {
                0.0
            };
            let dc_adj = if feats[24] > 0.5 { 0.10 } else { 0.0 };
            let raw = 0.28 * (c.total_score.min(15) as f64) / 10.0
                + 0.22 * (c.matched_rules.len().min(4) as f64) / 2.0
                + 0.15 * feats[8] / 2.0
                + 0.20 * feats[11]
                + 0.25 * payload_ml_score
                + dc_adj
                - 0.45 * fp_prior
                - regular_bonus
                - proto_2xx_adj;
            raw.clamp(0.0, 0.99)
        };

        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let rids: Vec<i32> = c.matched_rules.iter().map(|&(r, _)| r as i32).collect();
        let baseline_rule_hits = self
            .route_baselines
            .get_cloned(&event.host, &route)
            .map_or(0, |st| st.max_rule_baseline_hits(&rids));

        if payload_ml_score >= 0.75 {
            prob = prob.max(0.78 + 0.20 * (payload_ml_score - 0.75) / 0.25);
        } else if ((payload_ml_score < 0.25 && c.total_score < 10)
            || (payload_ml_inspected && is_syntax_only_crs(&rids) && payload_ml_score < 0.15 && c.total_score <= 15))
            && (feats[14] >= 0.35
                || (event.client_kind.is_trusted() && baseline_rule_hits >= 3)
                || (event.client_kind.is_trusted() && feats[19] >= 0.5))
        {
            prob = prob.min(0.20);
        } else if payload_ml_inspected
            && payload_ml_score < 0.12
            && c.max_paranoia() >= 2
            && is_syntax_only_crs(&rids)
            && c.total_score <= 10
            && recent_4xx_rate < 0.25
            && recent_crs_hits < 3
            && event.client_kind.is_trusted()
        {
            prob = prob.min(0.25);
        }

        if is_notorious_pl2_fp(event, payload_ml_score, payload_ml_inspected, recent_crs_hits) {
            prob = prob.min(0.22);
        } else {
            prob = prob.max(is_high_signal_pl2_tp(
                event,
                feats[14],
                payload_ml_score,
                payload_ml_inspected,
            ));
        }

        prob = prob.clamp(0.0, 1.0);
        let mut reasons = Vec::new();
        if prob >= 0.40 {
            let rules_head: Vec<i32> = rids.iter().copied().take(5).collect();
            let sample = c.matched_data.first().map(|s| safe_log_snippet(s, 180)).unwrap_or_default();
            let suffix = if !sample.is_empty() {
                format!(", matched={sample:?}")
            } else {
                String::new()
            };
            let code = if c.max_paranoia() >= 2 {
                "CRS_PL2_EXPLOIT_CONFIRMED"
            } else {
                "CRS_ANOMALY_SCORED"
            };
            let mut ev = coraza_evidence(c);
            ev.insert("probability".into(), Value::from(round_n(prob, 4)));
            ev.insert("fp_prior".into(), Value::from(round_n(feats[14], 4)));
            ev.insert("payload_ml_score".into(), Value::from(round_n(payload_ml_score, 4)));
            ev.insert("recent_4xx_rate".into(), Value::from(round_n(recent_4xx_rate, 3)));
            ev.insert("recent_crs_hits".into(), Value::from(recent_crs_hits as u64));
            reasons.push(Reason::with_sample(
                "crs_disambiguator",
                code,
                prob,
                format!(
                    "CRS score={}, max_PL={}, rules={rules_head:?}, fp_prior={:.2}{suffix}",
                    c.total_score, c.max_paranoia(), feats[14]
                ),
                sample,
                ev,
            ));
        }
        (prob, reasons)
    }
}

#[derive(Clone, Debug)]
struct WinEvent {
    ts: f64,
    status: i32,
    route: String,
    res_id: String,
    crs_score: i32,
    is_login: bool,
    method: String,
    host: String,
}

#[derive(Default)]
struct ActorWindow {
    events: VecDeque<WinEvent>,
    n_4xx: usize,
    n_5xx: usize,
    n_crs: usize,
    sum_crs: i32,
    n_login_fail: usize,
}

impl ActorWindow {
    fn dec(&mut self, e: &WinEvent) {
        if (400..500).contains(&e.status) {
            self.n_4xx = self.n_4xx.saturating_sub(1);
        } else if (500..600).contains(&e.status) {
            self.n_5xx = self.n_5xx.saturating_sub(1);
        }
        if e.crs_score > 0 {
            self.n_crs = self.n_crs.saturating_sub(1);
            self.sum_crs -= e.crs_score;
        }
        if e.is_login && matches!(e.status, 401 | 403) {
            self.n_login_fail = self.n_login_fail.saturating_sub(1);
        }
    }

    fn evict_before(&mut self, cutoff: f64) {
        while self.events.front().map_or(false, |e| e.ts < cutoff) {
            if let Some(ev) = self.events.pop_front() {
                self.dec(&ev);
            }
        }
    }

    fn append_event(&mut self, ev: WinEvent) {
        if self.events.len() >= 256 {
            if let Some(old) = self.events.pop_front() {
                self.dec(&old);
            }
        }
        if (400..500).contains(&ev.status) {
            self.n_4xx += 1;
        } else if (500..600).contains(&ev.status) {
            self.n_5xx += 1;
        }
        if ev.crs_score > 0 {
            self.n_crs += 1;
            self.sum_crs += ev.crs_score;
        }
        if ev.is_login && matches!(ev.status, 401 | 403) {
            self.n_login_fail += 1;
        }
        self.events.push_back(ev);
    }

    fn window_events_json<F>(&self, now: f64, since: f64, limit: usize, mut pred: F) -> Vec<Value>
    where
        F: FnMut(&WinEvent) -> bool,
    {
        let mut out = Vec::new();
        for e in self.events.iter().rev() {
            if e.ts < since {
                break;
            }
            if !pred(e) {
                continue;
            }
            let mut m = Map::new();
            m.insert("age_s".into(), Value::from(round_n(now - e.ts, 1)));
            m.insert("method".into(), Value::from(e.method.clone()));
            m.insert("status".into(), Value::from(e.status));
            m.insert("route".into(), Value::from(e.route.clone()));
            if !e.res_id.is_empty() {
                m.insert("id".into(), Value::from(e.res_id.clone()));
            }
            if e.crs_score > 0 {
                m.insert("crs".into(), Value::from(e.crs_score));
            }
            if !e.host.is_empty() {
                m.insert("host".into(), Value::from(e.host.clone()));
            }
            out.push(Value::Object(m));
            if out.len() >= limit {
                break;
            }
        }
        out
    }
}

pub struct BurstAbuseTracker {
    pub route_baselines: Arc<RouteBaselineStore>,
    pub short_win: f64,
    pub long_win: f64,
    pub fuzz_404_thr: usize,
    pub fuzz_404_ratio: f64,
    pub idor_ids_thr: usize,
    pub stuffing_401_thr: usize,
    pub stuffing_dist_actors: usize,
    pub low_crs_cnt: usize,
    pub low_crs_sum: i32,
    pub crash_5xx_thr: usize,
    pub crash_5xx_ratio: f64,
    login_route_re: Option<Regex>,
    by_ip: Vec<Mutex<LruCache<String, ActorWindow, RandomState>>>,
    login_by_ja4: Vec<Mutex<LruCache<String, VecDeque<(f64, String, i32)>, RandomState>>>,
    login_cache: Mutex<AHashMap<String, bool>>,
    pub backtest_gate: Mutex<Option<Arc<HistoricalBacktestGate>>>,
}

impl BurstAbuseTracker {
    pub fn new(
        cfg: Option<&serde_yaml::Value>,
        route_baselines: Arc<RouteBaselineStore>,
        max_actors: usize,
        max_ja4: usize,
    ) -> Self {
        let map = cfg.and_then(|v| v.as_mapping());
        let f64_opt = |k: &str, d: f64| -> f64 {
            map.and_then(|m| m.get(serde_yaml::Value::String(k.into())))
                .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|n| n as f64)))
                .unwrap_or(d)
        };
        let u_opt = |k: &str, d: usize| -> usize {
            map.and_then(|m| m.get(serde_yaml::Value::String(k.into())))
                .and_then(|v| v.as_u64().or_else(|| v.as_i64().map(|n| n.max(0) as u64)))
                .map(|n| n as usize)
                .unwrap_or(d)
        };
        let patterns: Vec<String> = map
            .and_then(|m| m.get(serde_yaml::Value::String("login_route_patterns".into())))
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| {
                ["/login", "/wp-login", "/signin", "/auth", "/oauth", "/token", "/session"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            });
        let alts: Vec<String> = patterns
            .iter()
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
            .map(regex::escape)
            .collect();
        let login_route_re = if !alts.is_empty() {
            Regex::new(&format!(r"(?:^|/)(?:{})(?:/|$|\.)", alts.join("|"))).ok()
        } else {
            None
        };

        let per_ip = NonZeroUsize::new((max_actors.max(256) / NUM_ACTOR_SHARDS).max(8)).unwrap();
        let per_ja4 = NonZeroUsize::new((max_ja4.max(128) / NUM_ACTOR_SHARDS).max(4)).unwrap();
        let mut by_ip = Vec::with_capacity(NUM_ACTOR_SHARDS);
        let mut login_by_ja4 = Vec::with_capacity(NUM_ACTOR_SHARDS);
        for _ in 0..NUM_ACTOR_SHARDS {
            by_ip.push(Mutex::new(LruCache::with_hasher(per_ip, RandomState::new())));
            login_by_ja4.push(Mutex::new(LruCache::with_hasher(per_ja4, RandomState::new())));
        }

        Self {
            route_baselines,
            short_win: f64_opt("burst_window_short_sec", 60.0),
            long_win: f64_opt("burst_window_long_sec", 600.0),
            fuzz_404_thr: u_opt("fuzz_404_threshold", 18),
            fuzz_404_ratio: f64_opt("fuzz_404_ratio", 0.75),
            idor_ids_thr: u_opt("idor_distinct_ids_threshold", 15),
            stuffing_401_thr: u_opt("stuffing_401_threshold", 10),
            stuffing_dist_actors: u_opt("stuffing_distributed_actors", 5),
            low_crs_cnt: u_opt("low_crs_accum_count", 4),
            low_crs_sum: u_opt("low_crs_accum_sum", 8) as i32,
            crash_5xx_thr: u_opt("crash_5xx_threshold", 5),
            crash_5xx_ratio: f64_opt("crash_5xx_ratio", 0.50),
            login_route_re,
            by_ip,
            login_by_ja4,
            login_cache: Mutex::new(AHashMap::new()),
            backtest_gate: Mutex::new(None),
        }
    }

    pub fn set_backtest_gate(&self, gate: Arc<HistoricalBacktestGate>) {
        *self.backtest_gate.lock() = Some(gate);
    }

    fn is_login_route(&self, route: &str) -> bool {
        {
            let c = self.login_cache.lock();
            if let Some(&res) = c.get(route) {
                return res;
            }
        }
        let res = self
            .login_route_re
            .as_ref()
            .map_or(false, |re| re.is_match(&route.to_ascii_lowercase()));
        let mut c = self.login_cache.lock();
        if c.len() >= 16_384 {
            c.clear();
        }
        c.insert(route.to_string(), res);
        res
    }

    pub fn peek_stats(&self, ip: &str, now_ts: f64) -> (f64, usize) {
        let si = hash_shard(ip, NUM_ACTOR_SHARDS - 1);
        let mut sh = self.by_ip[si].lock();
        let Some(w) = sh.get_mut(ip) else {
            return (0.0, 0);
        };
        w.evict_before(now_ts - self.long_win);
        let n = w.events.len();
        if n == 0 {
            return (0.0, 0);
        }
        (w.n_4xx as f64 / n as f64, w.n_crs)
    }

    pub fn distinct_route_ids(&self, ip: &str, route: &str, now_ts: f64) -> usize {
        let si = hash_shard(ip, NUM_ACTOR_SHARDS - 1);
        let mut sh = self.by_ip[si].lock();
        let Some(w) = sh.get_mut(ip) else {
            return 0;
        };
        w.evict_before(now_ts - self.long_win);
        let set: AHashSet<&str> = w
            .events
            .iter()
            .filter(|e| e.route == route && !e.res_id.is_empty())
            .map(|e| e.res_id.as_str())
            .collect();
        set.len()
    }

    pub fn has_route_creation(&self, ip: &str, route: &str, now_ts: f64) -> bool {
        let si = hash_shard(ip, NUM_ACTOR_SHARDS - 1);
        let mut sh = self.by_ip[si].lock();
        let Some(w) = sh.get_mut(ip) else {
            return false;
        };
        w.evict_before(now_ts - self.long_win);
        let parent = route.strip_suffix("/{id}").unwrap_or("");
        w.events
            .iter()
            .any(|e| e.status == 201 && (e.route == route || (!parent.is_empty() && e.route.trim_end_matches('/') == parent)))
    }

    fn ja4_stuffing_check(&self, ja4: &str, host: &str, route: &str, now_ts: f64) -> Option<(f64, Reason)> {
        if ja4.is_empty() {
            return None;
        }
        let cutoff = now_ts - self.long_win;
        let ji = hash_shard(ja4, NUM_ACTOR_SHARDS - 1);
        let fail_ips: Vec<String> = {
            let mut jsh = self.login_by_ja4[ji].lock();
            let jq = jsh.get_mut(ja4)?;
            while jq.front().map_or(false, |e| e.0 < cutoff) {
                jq.pop_front();
            }
            let mut s: Vec<String> = jq
                .iter()
                .filter(|e| matches!(e.2, 401 | 403))
                .map(|e| e.1.clone())
                .collect();
            s.sort_unstable();
            s.dedup();
            s
        };
        if fail_ips.len() < self.stuffing_dist_actors {
            return None;
        }
        if let Some(gate) = self.backtest_gate.lock().clone() {
            let pred = TrafficPredicate {
                host: Some(host.to_ascii_lowercase()),
                tls_ja4: Some(ja4.to_string()),
                route_template: Some(route.to_string()),
                ..TrafficPredicate::default()
            };
            let bt = gate.evaluate(&pred, "block");
            if bt.benign_matches > 0 {
                return None;
            }
        }
        let sc = (0.72 + 0.03 * (fail_ips.len() - self.stuffing_dist_actors) as f64).min(0.92);
        let mut ev = Map::new();
        ev.insert("ja4".into(), Value::from(ja4.to_string()));
        ev.insert("ips".into(), Value::from(fail_ips.iter().take(20).cloned().collect::<Vec<_>>()));
        ev.insert("n_ips".into(), Value::from(fail_ips.len() as u64));
        ev.insert("threshold".into(), Value::from(self.stuffing_dist_actors as u64));
        ev.insert("window_s".into(), Value::from(self.long_win));
        Some((
            sc,
            Reason::with_evidence(
                "burst_abuse",
                "CREDENTIAL_STUFFING_JA4",
                sc,
                format!("Distributed auth failures across {} IPs sharing JA4 {ja4}", fail_ips.len()),
                ev,
            ),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_window<FG, FF>(
        &self,
        event: &RequestEvent,
        w: &ActorWindow,
        route: &str,
        res_id: &str,
        is_login: bool,
        host_5xx_rate: f64,
        is_granted_id: &FG,
        has_family_cap: &FF,
    ) -> (f64, Vec<Reason>)
    where
        FG: Fn(&RequestEvent, &str) -> bool,
        FF: Fn(&RequestEvent) -> bool,
    {
        let ts = event.ts;
        let mut max_score = 0.0_f64;
        let mut reasons = Vec::new();

        // 1. Path fuzzing / 404 flood
        if w.n_4xx >= self.fuzz_404_thr {
            let cutoff_short = ts - self.short_win;
            let mut n_short = 0usize;
            let mut n_404 = 0usize;
            for e in w.events.iter().rev() {
                if e.ts < cutoff_short {
                    break;
                }
                n_short += 1;
                if e.status == 404 {
                    n_404 += 1;
                }
            }
            if n_404 >= self.fuzz_404_thr && (n_404 as f64 / n_short.max(1) as f64) >= self.fuzz_404_ratio {
                let uniq_404_routes: AHashSet<&str> = w
                    .events
                    .iter()
                    .filter(|e| e.ts >= cutoff_short && e.status == 404)
                    .map(|e| e.route.as_str())
                    .collect();
                if uniq_404_routes.len() >= 8 {
                    let sc = (0.72 + 0.02 * (n_404 - self.fuzz_404_thr) as f64).min(0.95);
                    max_score = max_score.max(sc);
                    let mut ev = Map::new();
                    ev.insert("n_404".into(), Value::from(n_404 as u64));
                    ev.insert("n_requests".into(), Value::from(n_short as u64));
                    ev.insert("distinct_routes".into(), Value::from(uniq_404_routes.len() as u64));
                    ev.insert("window_s".into(), Value::from(self.short_win));
                    ev.insert("threshold".into(), Value::from(self.fuzz_404_thr as u64));
                    ev.insert("ratio_threshold".into(), Value::from(self.fuzz_404_ratio));
                    ev.insert(
                        "events".into(),
                        Value::Array(w.window_events_json(ts, cutoff_short, 12, |e| e.status == 404)),
                    );
                    reasons.push(Reason::with_evidence(
                        "burst_abuse",
                        "PATH_FUZZING_404_FLOOD",
                        sc,
                        format!(
                            "{n_404} 404s ({} distinct paths) in {}s",
                            uniq_404_routes.len(),
                            self.short_win as i64
                        ),
                        ev,
                    ));
                }
            }
        }

        // 2. IDOR / BOLA enumeration on parameterized routes
        if !res_id.is_empty() {
            let created_ids: AHashSet<&str> = w
                .events
                .iter()
                .filter(|e| e.route == route && !e.res_id.is_empty() && e.status == 201)
                .map(|e| e.res_id.as_str())
                .collect();
            let route_evs: Vec<&WinEvent> = w
                .events
                .iter()
                .filter(|e| {
                    e.route == route
                        && !e.res_id.is_empty()
                        && e.status != 201
                        && !created_ids.contains(e.res_id.as_str())
                        && !is_granted_id(event, &e.res_id)
                })
                .collect();
            let mut ids_on_route: Vec<String> = route_evs.iter().map(|e| e.res_id.clone()).collect();
            ids_on_route.sort_unstable();
            ids_on_route.dedup();
            if !ids_on_route.is_empty() {
                let expected_ids = self.route_baselines.max_expected_ids(&event.host, route);
                let eff_thr = self.idor_ids_thr.max(((expected_ids as f64) * 2.5) as usize);
                let err_40x = route_evs
                    .iter()
                    .filter(|e| matches!(e.status, 401 | 403 | 404))
                    .count() as f64
                    / route_evs.len().max(1) as f64;
                let opaque_ratio = ids_on_route
                    .iter()
                    .filter(|oid| is_opaque_high_entropy_id(oid))
                    .count() as f64
                    / ids_on_route.len() as f64;
                let write_ratio = route_evs
                    .iter()
                    .filter(|e| matches!(e.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"))
                    .count() as f64
                    / route_evs.len().max(1) as f64;

                let make_idor_ev = |kind: &str, thr: usize| -> Map<String, Value> {
                    let mut ev = Map::new();
                    ev.insert("kind".into(), Value::from(kind));
                    ev.insert("route".into(), Value::from(route.to_string()));
                    ev.insert("distinct_ids".into(), Value::from(ids_on_route.len() as u64));
                    ev.insert("threshold".into(), Value::from(thr as u64));
                    ev.insert("baseline_expected_ids".into(), Value::from(expected_ids as u64));
                    ev.insert("err_40x".into(), Value::from(round_n(err_40x, 3)));
                    ev.insert("opaque_ratio".into(), Value::from(round_n(opaque_ratio, 3)));
                    ev.insert("write_ratio".into(), Value::from(round_n(write_ratio, 3)));
                    ev.insert("window_s".into(), Value::from(self.long_win));
                    ev.insert("ids".into(), Value::from(ids_on_route.iter().take(20).cloned().collect::<Vec<_>>()));
                    ev.insert(
                        "events".into(),
                        Value::Array(w.window_events_json(ts, 0.0, 12, |e| e.route == route && !e.res_id.is_empty())),
                    );
                    ev
                };

                if event.client_kind == ClientKind::Regular {
                    let reg_thr = (eff_thr * 2).max(40);
                    if ids_on_route.len() >= reg_thr && err_40x >= 0.25 {
                        let sc = (0.70 + 0.01 * (ids_on_route.len().saturating_sub(eff_thr)) as f64).min(0.82);
                        max_score = max_score.max(sc);
                        reasons.push(Reason::with_evidence(
                            "burst_abuse",
                            "IDOR_ENUMERATION",
                            sc,
                            format!(
                                "Enumerated {} distinct IDs on {route} within {}s (thr={eff_thr})",
                                ids_on_route.len(),
                                self.long_win as i64
                            ),
                            make_idor_ev("regular", reg_thr),
                        ));
                    }
                } else if opaque_ratio >= 0.75 {
                    let err_authz = route_evs.iter().filter(|e| matches!(e.status, 401 | 403)).count();
                    let all_crypto = ids_on_route.iter().all(|oid| id_entropy_bits(oid) >= 96.0);
                    let parent = route.strip_suffix("/{id}").unwrap_or("");
                    let has_creation = !created_ids.is_empty()
                        || w.events.iter().any(|e| {
                            e.status == 201
                                && (e.route == route || (!parent.is_empty() && e.route.trim_end_matches('/') == parent))
                        });
                    let proven_creator = has_creation || has_family_cap(event);
                    if ids_on_route.len() >= eff_thr
                        && err_40x >= 0.15
                        && !(all_crypto && err_authz == 0 && proven_creator)
                    {
                        let sc = (0.70 + 0.01 * (ids_on_route.len().saturating_sub(eff_thr)) as f64).min(0.82);
                        max_score = max_score.max(sc);
                        reasons.push(Reason::with_evidence(
                            "burst_abuse",
                            "IDOR_ENUMERATION",
                            sc,
                            format!(
                                "Enumerated {} distinct opaque IDs on {route} within {}s (err_40x={:.0}%, thr={eff_thr})",
                                ids_on_route.len(),
                                self.long_win as i64,
                                err_40x * 100.0
                            ),
                            make_idor_ev("opaque_ids", eff_thr),
                        ));
                    }
                } else if ids_on_route.len() >= eff_thr {
                    if err_40x >= 0.15 || write_ratio < 0.50 || ids_on_route.len() >= (eff_thr * 3).max(45) {
                        let sc = (0.70 + 0.01 * (ids_on_route.len().saturating_sub(eff_thr)) as f64).min(0.82);
                        max_score = max_score.max(sc);
                        reasons.push(Reason::with_evidence(
                            "burst_abuse",
                            "IDOR_ENUMERATION",
                            sc,
                            format!(
                                "Enumerated {} distinct IDs on {route} within {}s (thr={eff_thr})",
                                ids_on_route.len(),
                                self.long_win as i64
                            ),
                            make_idor_ev("ids", eff_thr),
                        ));
                    } else {
                        let sc = 0.56;
                        max_score = max_score.max(sc);
                        reasons.push(Reason::with_evidence(
                            "burst_abuse",
                            "IDOR_SEQUENTIAL_WRITE_BURST",
                            sc,
                            format!(
                                "Cold-start client wrote {} sequential/low-entropy IDs on {route} within {}s with low error rate ({:.0}%, thr={eff_thr})",
                                ids_on_route.len(),
                                self.long_win as i64,
                                err_40x * 100.0
                            ),
                            make_idor_ev("sequential_writes", eff_thr),
                        ));
                    }
                }
            }
        }

        // 3. Credential stuffing
        if is_login {
            let fails_ip = w.n_login_fail;
            if fails_ip >= self.stuffing_401_thr {
                let sc = (0.74 + 0.02 * (fails_ip - self.stuffing_401_thr) as f64).min(0.94);
                max_score = max_score.max(sc);
                let mut ev = Map::new();
                ev.insert("failures".into(), Value::from(fails_ip as u64));
                ev.insert("threshold".into(), Value::from(self.stuffing_401_thr as u64));
                ev.insert("window_s".into(), Value::from(self.long_win));
                ev.insert(
                    "events".into(),
                    Value::Array(w.window_events_json(ts, 0.0, 12, |e| e.is_login && matches!(e.status, 401 | 403))),
                );
                reasons.push(Reason::with_evidence(
                    "burst_abuse",
                    "CREDENTIAL_STUFFING_IP",
                    sc,
                    format!("{fails_ip} failed auth attempts from {} on {route}", event.client_ip),
                    ev,
                ));
            }
            if let Some((sc, r)) = self.ja4_stuffing_check(&event.tls_ja4, &event.host, route, ts) {
                max_score = max_score.max(sc);
                reasons.push(r);
            }
        }

        // 4. Repeated low-score CRS probing (cross-host scoping)
        if w.n_crs >= self.low_crs_cnt && w.sum_crs >= self.low_crs_sum && event.client_kind != ClientKind::Regular {
            let ev_host = event.host.to_ascii_lowercase();
            let mut crs_hosts: Vec<String> = w
                .events
                .iter()
                .filter(|e| e.crs_score > 0 && !e.host.is_empty())
                .map(|e| e.host.clone())
                .collect();
            crs_hosts.sort_unstable();
            crs_hosts.dedup();
            let same_or_multi_host = crs_hosts.is_empty()
                || crs_hosts.len() >= 2
                || crs_hosts.iter().any(|h| h == &ev_host)
                || event.coraza.total_score > 0
                || event.coraza.blocked
                || event.coraza.listed_block;
            if same_or_multi_host {
                let sc = (0.58 + 0.03 * w.n_crs as f64).min(0.85);
                max_score = max_score.max(sc);
                let mut ev = Map::new();
                ev.insert("n_crs".into(), Value::from(w.n_crs as u64));
                ev.insert("sum_crs".into(), Value::from(w.sum_crs));
                ev.insert("count_threshold".into(), Value::from(self.low_crs_cnt as u64));
                ev.insert("sum_threshold".into(), Value::from(self.low_crs_sum));
                ev.insert("window_s".into(), Value::from(self.long_win));
                ev.insert("this_request_crs".into(), Value::from(event.coraza.total_score));
                ev.insert("crs_hosts".into(), Value::from(crs_hosts.into_iter().take(10).collect::<Vec<_>>()));
                ev.insert(
                    "events".into(),
                    Value::Array(w.window_events_json(ts, 0.0, 12, |e| e.crs_score > 0)),
                );
                reasons.push(Reason::with_evidence(
                    "burst_abuse",
                    "REPEATED_CRS_PROBING",
                    sc,
                    format!(
                        "{} CRS-flagged requests (total score={}) from {}",
                        w.n_crs, w.sum_crs, event.client_ip
                    ),
                    ev,
                ));
            }
        }

        // 5. Upstream 5xx crash burst (only when host itself is not in a global 5xx outage)
        if host_5xx_rate < 0.10 && event.client_kind != ClientKind::Regular && w.n_5xx >= self.crash_5xx_thr {
            let cutoff_short = ts - self.short_win;
            let mut n_short = 0usize;
            let mut n_5xx_short = 0usize;
            for e in w.events.iter().rev() {
                if e.ts < cutoff_short {
                    break;
                }
                n_short += 1;
                if (500..600).contains(&e.status) {
                    n_5xx_short += 1;
                }
            }
            if n_5xx_short >= self.crash_5xx_thr && (n_5xx_short as f64 / n_short.max(1) as f64) >= self.crash_5xx_ratio {
                let sc = (0.72 + 0.03 * (n_5xx_short - self.crash_5xx_thr) as f64).min(0.84);
                max_score = max_score.max(sc);
                let mut ev = Map::new();
                ev.insert("n_5xx".into(), Value::from(n_5xx_short as u64));
                ev.insert("n_requests".into(), Value::from(n_short as u64));
                ev.insert("threshold".into(), Value::from(self.crash_5xx_thr as u64));
                ev.insert("ratio_threshold".into(), Value::from(self.crash_5xx_ratio));
                ev.insert("window_s".into(), Value::from(self.short_win));
                ev.insert("host_5xx_rate".into(), Value::from(round_n(host_5xx_rate, 3)));
                ev.insert(
                    "events".into(),
                    Value::Array(w.window_events_json(ts, cutoff_short, 12, |e| (500..600).contains(&e.status))),
                );
                reasons.push(Reason::with_evidence(
                    "burst_abuse",
                    "UPSTREAM_CRASH_5XX_BURST",
                    sc,
                    format!(
                        "{n_5xx_short} upstream 5xx responses in {}s from {}",
                        self.short_win as i64, event.client_ip
                    ),
                    ev,
                ));
            }
        }

        (max_score.min(0.84), reasons)
    }

    pub fn peek_burst_score<FG, FF>(
        &self,
        event: &RequestEvent,
        host_5xx_rate: f64,
        is_granted_id: FG,
        has_family_cap: FF,
    ) -> (f64, Vec<Reason>)
    where
        FG: Fn(&RequestEvent, &str) -> bool,
        FF: Fn(&RequestEvent) -> bool,
    {
        if event.client_kind == ClientKind::Internal || is_static_asset(&event.method, &event.path, &event.query) {
            return (0.0, Vec::new());
        }
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let is_login = self.is_login_route(&route);
        let si = hash_shard(&event.client_ip, NUM_ACTOR_SHARDS - 1);
        let has_win = {
            let mut sh = self.by_ip[si].lock();
            if let Some(w) = sh.get_mut(&event.client_ip) {
                w.evict_before(event.ts - self.long_win);
                true
            } else {
                false
            }
        };
        if !has_win {
            if is_login {
                if let Some((sc, r)) = self.ja4_stuffing_check(&event.tls_ja4, &event.host, &route, event.ts) {
                    return (sc.min(0.84), vec![r]);
                }
            }
            return (0.0, Vec::new());
        }
        // Snapshot the window briefly so we never hold shard lock across capability tracker calls
        let snap_win = {
            let sh = self.by_ip[si].lock();
            sh.peek(&event.client_ip).map(|w| ActorWindow {
                events: w.events.clone(),
                n_4xx: w.n_4xx,
                n_5xx: w.n_5xx,
                n_crs: w.n_crs,
                sum_crs: w.sum_crs,
                n_login_fail: w.n_login_fail,
            })
        };
        match snap_win {
            Some(w) => self.evaluate_window(
                event,
                &w,
                &route,
                &event.extracted_resource_id,
                is_login,
                host_5xx_rate,
                &is_granted_id,
                &has_family_cap,
            ),
            None => (0.0, Vec::new()),
        }
    }

    pub fn score_and_update<FG, FF>(
        &self,
        event: &RequestEvent,
        effective_crs_score: Option<i32>,
        host_5xx_rate: f64,
        is_granted_id: FG,
        has_family_cap: FF,
    ) -> (f64, Vec<Reason>)
    where
        FG: Fn(&RequestEvent, &str) -> bool,
        FF: Fn(&RequestEvent) -> bool,
    {
        if event.client_kind == ClientKind::Internal || is_static_asset(&event.method, &event.path, &event.query) {
            return (0.0, Vec::new());
        }
        let ts = event.ts;
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let is_login = self.is_login_route(&route);
        let crs_val = effective_crs_score.unwrap_or(event.coraza.total_score);
        let cutoff = ts - self.long_win;

        let si = hash_shard(&event.client_ip, NUM_ACTOR_SHARDS - 1);
        let snap_win = {
            let mut sh = self.by_ip[si].lock();
            if !sh.contains(&event.client_ip) {
                sh.put(event.client_ip.clone(), ActorWindow::default());
            }
            let w = sh.get_mut(&event.client_ip).unwrap();
            w.evict_before(cutoff);
            w.append_event(WinEvent {
                ts,
                status: event.status,
                route: route.clone(),
                res_id: event.extracted_resource_id.clone(),
                crs_score: crs_val,
                is_login,
                method: event.method.to_ascii_uppercase(),
                host: event.host.to_ascii_lowercase(),
            });
            ActorWindow {
                events: w.events.clone(),
                n_4xx: w.n_4xx,
                n_5xx: w.n_5xx,
                n_crs: w.n_crs,
                sum_crs: w.sum_crs,
                n_login_fail: w.n_login_fail,
            }
        };

        if is_login && !event.tls_ja4.is_empty() {
            let ji = hash_shard(&event.tls_ja4, NUM_ACTOR_SHARDS - 1);
            let mut jsh = self.login_by_ja4[ji].lock();
            if !jsh.contains(&event.tls_ja4) {
                jsh.put(event.tls_ja4.clone(), VecDeque::with_capacity(64));
            }
            let jq = jsh.get_mut(&event.tls_ja4).unwrap();
            while jq.front().map_or(false, |e| e.0 < cutoff) {
                jq.pop_front();
            }
            if jq.len() >= 256 {
                jq.pop_front();
            }
            jq.push_back((ts, event.client_ip.clone(), event.status));
        }

        self.evaluate_window(
            event,
            &snap_win,
            &route,
            &event.extracted_resource_id,
            is_login,
            host_5xx_rate,
            &is_granted_id,
            &has_family_cap,
        )
    }

    pub fn record_coraza_signal(&self, client_ip: &str, ts: f64, route: &str, coraza_score: i32, host: &str) {
        if client_ip.is_empty() || coraza_score <= 0 {
            return;
        }
        let si = hash_shard(client_ip, NUM_ACTOR_SHARDS - 1);
        let mut sh = self.by_ip[si].lock();
        if !sh.contains(client_ip) {
            sh.put(client_ip.to_string(), ActorWindow::default());
        }
        let w = sh.get_mut(client_ip).unwrap();
        w.evict_before(ts - self.long_win);
        w.append_event(WinEvent {
            ts,
            status: 200,
            route: route.to_string(),
            res_id: String::new(),
            crs_score: coraza_score,
            is_login: false,
            method: "GET".into(),
            host: host.to_ascii_lowercase(),
        });
    }
}
