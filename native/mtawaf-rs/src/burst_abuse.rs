use crate::backtest::{HistoricalBacktestGate, TrafficPredicate};
use crate::normalizer::{
    extract_payload_leaves, id_entropy_bits, is_static_asset, normalize_route, shannon_entropy,
};
use crate::schema::{round_n, ClientKind, Reason, RequestEvent};
use crate::sqlite::{DbOp, StateDb};
use ahash::{AHashMap, AHashSet, RandomState};
use lru::LruCache;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// Attack weight recorded for a request that mtawaf or the upstream already blocked.
pub const ATTACK_HIT_SCORE: i32 = 5;
const NUM_ROUTE_SHARDS: usize = 32;
const NUM_ACTOR_SHARDS: usize = 64;

#[inline]
fn hash_shard(s: &str, mask: usize) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = ahash::AHasher::default();
    s.hash(&mut h);
    (h.finish() as usize) & mask
}

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap()
    })
}

fn idor_ordinal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([A-Za-z0-9]{1,12}[-_])?(\d{1,16})$").unwrap())
}

fn idor_seq_density(ids: &[String], max_step: u64) -> f64 {
    if ids.len() <= 1 {
        return 0.0;
    }
    let mut by_pfx: AHashMap<String, Vec<u64>> = AHashMap::new();
    for oid in ids {
        if let Some(caps) = idor_ordinal_re().captures(oid) {
            if let Some(num) = caps.get(2).and_then(|m| m.as_str().parse::<u64>().ok()) {
                let pfx = caps.get(1).map_or(String::new(), |m| m.as_str().to_ascii_uppercase());
                by_pfx.entry(pfx).or_default().push(num);
            }
        }
    }
    let mut seq_steps = 0usize;
    for vals in by_pfx.values_mut() {
        vals.sort_unstable();
        for pair in vals.windows(2) {
            let d = pair[1].saturating_sub(pair[0]);
            if d > 0 && d <= max_step {
                seq_steps += 1;
            }
        }
    }
    seq_steps as f64 / (ids.len() - 1) as f64
}

#[inline]
fn is_crash_5xx(status: i32, attack_score: i32) -> bool {
    status == 500 || (status == 502 && attack_score > 0)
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

#[derive(Clone, Debug, Default)]
pub struct RouteStats {
    pub n_events: u64,
    pub len_mean: f64,
    pub len_m2: f64,
    pub ent_mean: f64,
    pub max_distinct_ids_per_actor: usize,
}

impl RouteStats {
    pub fn update(&mut self, max_leaf_len: f64, max_ent: f64) {
        self.n_events += 1;
        let delta = max_leaf_len - self.len_mean;
        self.len_mean += delta / self.n_events as f64;
        self.len_m2 += delta * (max_leaf_len - self.len_mean);
        self.ent_mean += (max_ent - self.ent_mean) / self.n_events as f64;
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

    pub fn to_json_string(&self) -> String {
        let mut obj = Map::with_capacity(5);
        obj.insert("n".into(), Value::from(self.n_events));
        obj.insert("len_mean".into(), Value::from(self.len_mean));
        obj.insert("len_m2".into(), Value::from(self.len_m2));
        obj.insert("ent_mean".into(), Value::from(self.ent_mean));
        obj.insert(
            "max_distinct_ids_per_actor".into(),
            Value::from(self.max_distinct_ids_per_actor as u64),
        );
        serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| "{}".into())
    }

    pub fn from_json_str(s: &str) -> Option<Self> {
        let Value::Object(d) = serde_json::from_str::<Value>(s).ok()? else {
            return None;
        };
        Some(Self {
            n_events: d.get("n").and_then(Value::as_u64).unwrap_or(0),
            len_mean: d.get("len_mean").and_then(Value::as_f64).unwrap_or(0.0),
            len_m2: d.get("len_m2").and_then(Value::as_f64).unwrap_or(0.0),
            ent_mean: d.get("ent_mean").and_then(Value::as_f64).unwrap_or(0.0),
            max_distinct_ids_per_actor: d
                .get("max_distinct_ids_per_actor")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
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

        {
            let mut sh = self.shards[si].lock();
            if let Some(st) = sh.get_mut(&key) {
                if st.n_events >= 100 {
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
                st.update(max_len, max_ent);
            } else {
                let mut st = RouteStats::default();
                st.update(max_len, max_ent);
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

#[derive(Clone, Debug)]
struct WinEvent {
    ts: f64,
    status: i32,
    route: String,
    res_id: String,
    attack_score: i32,
    is_login: bool,
    method: String,
    host: String,
}

#[derive(Default)]
struct ActorWindow {
    events: VecDeque<WinEvent>,
    n_4xx: usize,
    n_5xx: usize,
    n_attack: usize,
    sum_attack: i32,
    n_login_fail: usize,
}

impl ActorWindow {
    fn dec(&mut self, e: &WinEvent) {
        if (400..500).contains(&e.status) {
            self.n_4xx = self.n_4xx.saturating_sub(1);
        } else if is_crash_5xx(e.status, e.attack_score) {
            self.n_5xx = self.n_5xx.saturating_sub(1);
        }
        if e.attack_score > 0 {
            self.n_attack = self.n_attack.saturating_sub(1);
            self.sum_attack -= e.attack_score;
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
        if self.events.is_empty() && self.events.capacity() > 16 {
            self.events.shrink_to_fit();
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
        } else if is_crash_5xx(ev.status, ev.attack_score) {
            self.n_5xx += 1;
        }
        if ev.attack_score > 0 {
            self.n_attack += 1;
            self.sum_attack += ev.attack_score;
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
            if e.attack_score > 0 {
                m.insert("attack_score".into(), Value::from(e.attack_score));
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
    pub low_attack_cnt: usize,
    pub low_attack_sum: i32,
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
            low_attack_cnt: u_opt("low_attack_accum_count", 4),
            low_attack_sum: u_opt("low_attack_accum_sum", 8) as i32,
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
        if c.len() >= 4_096 {
            c.clear();
            c.shrink_to_fit();
        }
        c.insert(route.to_string(), res);
        res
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

    /// Requests with attack evidence (payload model, hard protocol, recon probe paths) from
    /// this client within the long window.
    pub fn recent_attack_count(&self, ip: &str, now_ts: f64) -> usize {
        let si = hash_shard(ip, NUM_ACTOR_SHARDS - 1);
        let mut sh = self.by_ip[si].lock();
        let Some(w) = sh.get_mut(ip) else {
            return 0;
        };
        w.evict_before(now_ts - self.long_win);
        w.n_attack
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
                    let err_authz = route_evs.iter().filter(|e| matches!(e.status, 401 | 403)).count();
                    let seq_density = idor_seq_density(&ids_on_route, 5);
                    let sparse_clean_partner =
                        err_40x < 0.10 && err_authz == 0 && w.n_attack == 0 && seq_density < 0.40;
                    if !sparse_clean_partner {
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

        // 4. Repeated low-score attack probing (cross-host scoping)
        if w.n_attack >= self.low_attack_cnt && w.sum_attack >= self.low_attack_sum && event.client_kind != ClientKind::Regular {
            let ev_host = event.host.to_ascii_lowercase();
            let mut attack_hosts: Vec<String> = w
                .events
                .iter()
                .filter(|e| e.attack_score > 0 && !e.host.is_empty())
                .map(|e| e.host.clone())
                .collect();
            attack_hosts.sort_unstable();
            attack_hosts.dedup();
            let same_or_multi_host = attack_hosts.is_empty()
                || attack_hosts.len() >= 2
                || attack_hosts.iter().any(|h| h == &ev_host);
            if same_or_multi_host {
                let sc = (0.58 + 0.03 * w.n_attack as f64).min(0.85);
                max_score = max_score.max(sc);
                let mut ev = Map::new();
                ev.insert("n_attack".into(), Value::from(w.n_attack as u64));
                ev.insert("sum_attack".into(), Value::from(w.sum_attack));
                ev.insert("count_threshold".into(), Value::from(self.low_attack_cnt as u64));
                ev.insert("sum_threshold".into(), Value::from(self.low_attack_sum));
                ev.insert("window_s".into(), Value::from(self.long_win));
                ev.insert("attack_hosts".into(), Value::from(attack_hosts.into_iter().take(10).collect::<Vec<_>>()));
                ev.insert(
                    "events".into(),
                    Value::Array(w.window_events_json(ts, 0.0, 12, |e| e.attack_score > 0)),
                );
                reasons.push(Reason::with_evidence(
                    "burst_abuse",
                    "REPEATED_PROBING",
                    sc,
                    format!(
                        "{} attack-flagged requests (total score={}) from {}",
                        w.n_attack, w.sum_attack, event.client_ip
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
                if is_crash_5xx(e.status, e.attack_score) {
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
                    Value::Array(w.window_events_json(ts, cutoff_short, 12, |e| is_crash_5xx(e.status, e.attack_score))),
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
                n_attack: w.n_attack,
                sum_attack: w.sum_attack,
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
        attack_signal: Option<i32>,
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
        let attack_val = attack_signal.unwrap_or(0);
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
                attack_score: attack_val,
                is_login,
                method: event.method.to_ascii_uppercase(),
                host: event.host.to_ascii_lowercase(),
            });
            ActorWindow {
                events: w.events.clone(),
                n_4xx: w.n_4xx,
                n_5xx: w.n_5xx,
                n_attack: w.n_attack,
                sum_attack: w.sum_attack,
                n_login_fail: w.n_login_fail,
            }
        };

        if is_login && !event.tls_ja4.is_empty() {
            let ji = hash_shard(&event.tls_ja4, NUM_ACTOR_SHARDS - 1);
            let mut jsh = self.login_by_ja4[ji].lock();
            if !jsh.contains(&event.tls_ja4) {
                jsh.put(event.tls_ja4.clone(), VecDeque::new());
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

    pub fn sweep_expired(&self, now_ts: f64) -> usize {
        let cutoff = now_ts - self.long_win;
        let mut evicted = 0usize;
        for shard in &self.by_ip {
            let mut sh = shard.lock();
            let mut empty_keys = Vec::new();
            for (k, w) in sh.iter_mut() {
                w.evict_before(cutoff);
                if w.events.is_empty() {
                    empty_keys.push(k.clone());
                }
            }
            for k in empty_keys {
                sh.pop(&k);
                evicted += 1;
            }
        }
        for shard in &self.login_by_ja4 {
            let mut sh = shard.lock();
            let mut empty_keys = Vec::new();
            for (k, jq) in sh.iter_mut() {
                while jq.front().map_or(false, |e| e.0 < cutoff) {
                    jq.pop_front();
                }
                if jq.is_empty() {
                    empty_keys.push(k.clone());
                }
            }
            for k in empty_keys {
                sh.pop(&k);
                evicted += 1;
            }
        }
        {
            let mut c = self.login_cache.lock();
            c.clear();
            c.shrink_to_fit();
        }
        evicted
    }

    pub fn tracked_ips_count(&self) -> usize {
        self.by_ip.iter().map(|s| s.lock().len()).sum()
    }
}
