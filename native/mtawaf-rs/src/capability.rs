use crate::burst_abuse::GbdtBooster;
use crate::normalizer::{
    extract_response_tokens, has_static_asset_extension, id_entropy_bits, is_api_token_query_key,
    is_static_asset, normalize_route, resource_family, sha256_hex_prefix,
};
use crate::schema::{round_n, Reason, RequestEvent};
use ahash::{AHashMap, AHashSet, RandomState};
use lru::LruCache;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value};
use smallvec::SmallVec;
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use url::Url;

const NUM_HOST_SHARDS: usize = 32;
const EMBEDDED_BOLA_GBDT: &str = include_str!("../../../src/mtawaf/engines/capability_gbdt_v2.json");
const MAX_OPAQUE_INDEX_ENTRIES: usize = 512;
const MAX_OPAQUE_CAPS_INDEX_ENTRIES: usize = 128;
const MAX_CROSS_OWNER_VICTIMS: usize = 64;
const MAX_FLOW_EDGE_TARGETS: usize = 64;
const MAX_TOKEN_PRODUCERS: usize = 16;

type SmallOwners = SmallVec<[String; 1]>;

#[inline]
fn owners_insert(v: &mut SmallOwners, s: String, cap: usize) -> bool {
    if v.len() >= cap || v.iter().any(|x| x == &s) {
        return false;
    }
    v.push(s);
    true
}

#[inline]
fn owners_remove(v: &mut SmallOwners, s: &str) -> bool {
    if let Some(pos) = v.iter().position(|x| x == s) {
        v.swap_remove(pos);
        true
    } else {
        false
    }
}

#[inline]
fn host_shard(host: &str) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = ahash::AHasher::default();
    host.hash(&mut h);
    (h.finish() as usize) & (NUM_HOST_SHARDS - 1)
}

fn safe_obj_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").unwrap())
}

fn prefixed_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z]{1,8}[-_]\d{2,16}$").unwrap())
}

fn prefixed_ordinal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([A-Za-z]{1,10}[-_])(\d{2,16})$").unwrap())
}

fn seg_uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap()
    })
}

fn seg_hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{16,}$").unwrap())
}

fn seg_composite_num_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{1,12}(?:-\d{2,16})+$").unwrap())
}

fn seg_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{24,}$").unwrap())
}

fn api_version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^v\d{1,2}(?:\.\d+)*$").unwrap())
}

fn is_trivial_word(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "true" | "false" | "null" | "none" | "all" | "new" | "edit" | "list" | "index" | "me" | "self"
    )
}

#[inline]
fn is_dynamic_segment(seg: &str) -> bool {
    seg_uuid_re().is_match(seg)
        || seg_hex_re().is_match(seg)
        || seg_composite_num_re().is_match(seg)
        || (!seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
        || seg_token_re().is_match(seg)
        || prefixed_id_re().is_match(seg)
}

fn clean_obj_id(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || is_trivial_word(s) || api_version_re().is_match(s) {
        return None;
    }
    if s.len() < 20
        && s.bytes().all(|b| b.is_ascii_alphabetic())
        && (s.bytes().all(|b| b.is_ascii_lowercase()) || s.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return None;
    }
    if safe_obj_id_re().is_match(s)
        && (s.bytes().any(|b| b.is_ascii_digit()) || s.contains('-') || s.len() >= 8)
    {
        Some(s.to_string())
    } else {
        None
    }
}

fn extract_id_ordinal(oid: &str) -> Option<(String, u64)> {
    if !oid.is_empty() && oid.bytes().all(|b| b.is_ascii_digit()) {
        return oid.parse::<u64>().ok().map(|n| (String::new(), n));
    }
    let caps = prefixed_ordinal_re().captures(oid)?;
    let pfx = caps.get(1)?.as_str().to_ascii_uppercase();
    let num = caps.get(2)?.as_str().parse::<u64>().ok()?;
    Some((pfx, num))
}

#[inline]
fn is_opaque_subject(subject: &str) -> bool {
    subject.starts_with("bearer:opq:")
        || (subject.starts_with("bearer:")
            && !subject.starts_with("bearer:jwt:")
            && !subject.starts_with("bearer:eph:"))
}

#[inline]
fn ephemeral_subject(host: &str, tclient: &str) -> String {
    format!("bearer:eph:{}", sha256_hex_prefix(&format!("{host}|{tclient}"), 16))
}

fn token_info_bits(val: &str, freq: u64) -> f64 {
    if val.is_empty() {
        return 0.0;
    }
    let base_bits = if val.bytes().all(|b| b.is_ascii_digit()) {
        match val.parse::<u128>() {
            Ok(n) => (n.max(2) as f64).log2(),
            Err(_) => val.len() as f64 * 3.32,
        }
    } else {
        let ent = id_entropy_bits(val);
        ent.max((val.len() as f64 * 2.8).min(128.0))
    };
    let penalty = 2.0 * (1.0 + freq.saturating_sub(1) as f64).log2();
    (base_bits - penalty).max(0.0)
}

fn extract_slot_pairs_from_url(url_val: &str, fallback_family: &str) -> Vec<(String, String)> {
    let s = url_val.trim();
    if s.is_empty() {
        return Vec::new();
    }
    let (path, query) = if let Ok(pu) = Url::parse(s) {
        (pu.path().to_string(), pu.query().unwrap_or("").to_string())
    } else if let Ok(pu) = Url::parse(&format!("http://local.invalid{}", if s.starts_with('/') { s } else { "" })) {
        if s.starts_with('/') {
            (pu.path().to_string(), pu.query().unwrap_or("").to_string())
        } else {
            (s.split('?').next().unwrap_or(s).to_string(), String::new())
        }
    } else {
        let (p, q) = s.split_once('?').unwrap_or((s, ""));
        (p.to_string(), q.to_string())
    };
    let mut out = Vec::new();
    let mut seen = AHashSet::new();
    let segs: Vec<&str> = path.split('/').filter(|x| !x.is_empty()).collect();
    let dyn_flags: Vec<bool> = segs.iter().map(|seg| is_dynamic_segment(seg)).collect();
    for (idx, seg) in segs.iter().enumerate() {
        if !dyn_flags[idx] {
            continue;
        }
        let Some(cleaned) = clean_obj_id(seg) else { continue };
        let prefix: Vec<&str> = segs[..idx]
            .iter()
            .enumerate()
            .filter(|(i, _)| !dyn_flags[*i])
            .map(|(_, s)| *s)
            .collect();
        let fam = if !prefix.is_empty() {
            format!("/{}", prefix.join("/"))
        } else if !fallback_family.is_empty() {
            fallback_family.to_string()
        } else {
            "/".to_string()
        };
        let pair = (fam, cleaned);
        if seen.insert(pair.clone()) {
            out.push(pair);
        }
    }
    if !query.is_empty() {
        let (rt, _) = normalize_route(&path);
        let qfam_base = if !rt.is_empty() && rt != "/" {
            resource_family(&rt)
        } else {
            fallback_family.to_string()
        };
        for (k, v) in form_urlencoded::parse(query.as_bytes()) {
            if is_api_token_query_key(&k) {
                continue;
            }
            let Some(c) = clean_obj_id(&v) else { continue };
            let fam = if !qfam_base.is_empty() {
                format!("{qfam_base}?{}", k.to_ascii_lowercase())
            } else {
                fallback_family.to_string()
            };
            let pair = (fam, c);
            if seen.insert(pair.clone()) {
                out.push(pair);
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
struct SlotExtraction {
    family: String,
    obj_id: String,
    is_leaf: bool,
    is_query: bool,
    is_terminal: bool,
}

struct SlotStats {
    total_reqs: u64,
    auth_reqs: u64,
    cache_public: u64,
    cache_private: u64,
    vary_auth: u64,
    leaf_obs: u64,
    non_leaf_obs: u64,
    resp_2xx: u64,
    resp_404: u64,
    resp_403: u64,
    n_ids: usize,
    n_single: usize,
    n_multi: usize,
    id_owners_2xx: LruCache<String, SmallOwners, RandomState>,
    raw_2xx_principals: LruCache<String, SmallOwners, RandomState>,
}

impl SlotStats {
    fn new(max_ids: usize) -> Self {
        let cap = NonZeroUsize::new(max_ids.max(16)).unwrap();
        Self {
            total_reqs: 0,
            auth_reqs: 0,
            cache_public: 0,
            cache_private: 0,
            vary_auth: 0,
            leaf_obs: 0,
            non_leaf_obs: 0,
            resp_2xx: 0,
            resp_404: 0,
            resp_403: 0,
            n_ids: 0,
            n_single: 0,
            n_multi: 0,
            id_owners_2xx: LruCache::with_hasher(cap, RandomState::new()),
            raw_2xx_principals: LruCache::with_hasher(cap, RandomState::new()),
        }
    }
}

struct HostCapShard {
    stats: LruCache<String, SlotStats, RandomState>,
    session_caps: LruCache<(String, String), LruCache<String, (), RandomState>, RandomState>,
    id_owners: LruCache<(String, String), SmallOwners, RandomState>,
    recent_response_tokens: LruCache<String, LruCache<String, (String, String, f64), RandomState>, RandomState>,
    token_issuers: LruCache<String, AHashMap<(String, String), SmallOwners>, RandomState>,
    host_token_freq: LruCache<String, u64, RandomState>,
    flow_edges: LruCache<(String, String), AHashSet<String>, RandomState>,
    edge_confirmations: LruCache<(String, String, String), u64, RandomState>,
    families_with_flows: LruCache<String, (), RandomState>,
    unseen_window: LruCache<(String, String), VecDeque<(f64, String)>, RandomState>,
    error_window: LruCache<(String, String), VecDeque<(f64, String, i32)>, RandomState>,
    success_window: LruCache<(String, String), VecDeque<(f64, String)>, RandomState>,
    host_success_window: LruCache<String, VecDeque<f64>, RandomState>,
    cross_owner_victims: LruCache<String, AHashSet<(String, String)>, RandomState>,
    tclient_opaques: LruCache<String, LruCache<String, (), RandomState>, RandomState>,
    opaque_to_tclient: LruCache<String, String, RandomState>,
    ephemeral_clients: AHashSet<String>,
    opaque_caps_idx: LruCache<String, AHashSet<String>, RandomState>,
    opaque_owners_idx: LruCache<String, AHashSet<(String, String)>, RandomState>,
    opaque_issuers_idx: LruCache<String, AHashSet<(String, String, String)>, RandomState>,
}

impl HostCapShard {
    fn new(max_sessions: usize, max_routes: usize) -> Self {
        let s_cap = NonZeroUsize::new((max_sessions / NUM_HOST_SHARDS).max(64)).unwrap();
        let s4_cap = NonZeroUsize::new((max_sessions * 4 / NUM_HOST_SHARDS).max(128)).unwrap();
        let s6_cap = NonZeroUsize::new((max_sessions * 6 / NUM_HOST_SHARDS).max(128)).unwrap();
        let r_cap = NonZeroUsize::new((max_routes * 2 / NUM_HOST_SHARDS).max(64)).unwrap();
        let r4_cap = NonZeroUsize::new((max_routes * 4 / NUM_HOST_SHARDS).max(64)).unwrap();
        let r8_cap = NonZeroUsize::new((max_routes * 8 / NUM_HOST_SHARDS).max(64)).unwrap();
        Self {
            stats: LruCache::with_hasher(r_cap, RandomState::new()),
            session_caps: LruCache::with_hasher(s_cap, RandomState::new()),
            id_owners: LruCache::with_hasher(s4_cap, RandomState::new()),
            recent_response_tokens: LruCache::with_hasher(s_cap, RandomState::new()),
            token_issuers: LruCache::with_hasher(s4_cap, RandomState::new()),
            host_token_freq: LruCache::with_hasher(s6_cap, RandomState::new()),
            flow_edges: LruCache::with_hasher(r4_cap, RandomState::new()),
            edge_confirmations: LruCache::with_hasher(r8_cap, RandomState::new()),
            families_with_flows: LruCache::with_hasher(r_cap, RandomState::new()),
            unseen_window: LruCache::with_hasher(s_cap, RandomState::new()),
            error_window: LruCache::with_hasher(s_cap, RandomState::new()),
            success_window: LruCache::with_hasher(s_cap, RandomState::new()),
            host_success_window: LruCache::with_hasher(s_cap, RandomState::new()),
            cross_owner_victims: LruCache::with_hasher(s_cap, RandomState::new()),
            tclient_opaques: LruCache::with_hasher(s_cap, RandomState::new()),
            opaque_to_tclient: LruCache::with_hasher(s4_cap, RandomState::new()),
            ephemeral_clients: AHashSet::new(),
            opaque_caps_idx: LruCache::with_hasher(s_cap, RandomState::new()),
            opaque_owners_idx: LruCache::with_hasher(s_cap, RandomState::new()),
            opaque_issuers_idx: LruCache::with_hasher(s_cap, RandomState::new()),
        }
    }

    fn get_or_create_stat(&mut self, family: &str, max_ids: usize) -> &mut SlotStats {
        if !self.stats.contains(family) {
            self.stats.put(family.to_string(), SlotStats::new(max_ids));
        }
        self.stats.get_mut(family).unwrap()
    }

    fn is_same_principal(&self, subject: &str, other: &str, tclient: &str, host: &str) -> bool {
        if subject == other {
            return true;
        }
        if tclient.is_empty() {
            return false;
        }
        if is_opaque_subject(subject) || subject.starts_with("bearer:eph:") {
            if is_opaque_subject(other) {
                return self.opaque_to_tclient.peek(other).map_or(false, |tc| tc == tclient);
            }
            if other.starts_with("bearer:eph:") {
                return other == ephemeral_subject(host, tclient);
            }
        }
        false
    }

    fn slot_404_prior_exact(&self, family: &str) -> f64 {
        let Some(st) = self.stats.peek(family) else {
            return 0.10;
        };
        (st.resp_404 as f64 + 0.5) / ((st.resp_2xx + st.resp_404 + st.resp_403) as f64 + 5.0)
    }

    fn privacy_posterior(
        &self,
        family: &str,
        excl_post: f64,
        is_static_ext: bool,
        has_confirmed_flow: bool,
        min_samples: usize,
        min_excl: f64,
    ) -> f64 {
        let Some(st) = self.stats.peek(family) else {
            if is_static_ext {
                return 0.02;
            }
            return if has_confirmed_flow { 0.50 } else { 0.35 };
        };
        let resp_signals = st.cache_public + st.cache_private + st.vary_auth;
        if st.cache_public > 0
            && st.cache_public >= st.cache_private
            && (st.cache_public as f64 / resp_signals.max(1) as f64) >= 0.4
        {
            return 0.0;
        }
        if is_static_ext && st.cache_private == 0 {
            return 0.02;
        }
        let (a_auth, b_auth) = if has_confirmed_flow { (1.5, 0.5) } else { (0.8, 1.2) };
        let auth_rate = (st.auth_reqs as f64 + a_auth) / (st.total_reqs as f64 + a_auth + b_auth);
        if st.total_reqs >= 5
            && (st.auth_reqs as f64 / st.total_reqs.max(1) as f64) < 0.35
            && st.cache_private == 0
            && st.vary_auth == 0
        {
            return (auth_rate * 0.5).min(0.25);
        }
        if st.n_ids >= min_samples && excl_post < min_excl * 0.72 && st.cache_private == 0 && st.vary_auth == 0 {
            return (excl_post * 0.65).max(0.0);
        }
        let mut privacy = 0.50 * auth_rate + 0.50 * excl_post;
        if st.cache_private > 0 || st.vary_auth > 0 {
            privacy = privacy.max(0.88);
        }
        privacy.clamp(0.0, 1.0)
    }

    fn slot_stats_features(&self, family: &str, is_leaf: bool) -> (f64, f64, f64, f64) {
        let has_flow = self.families_with_flows.contains(family);
        let (a0, b0) = if has_flow { (1.6, 0.4) } else { (0.7, 1.3) };
        let Some(st) = self.stats.peek(family) else {
            let excl = a0 / (a0 + b0);
            let leaf_r = (1.0 / 1.3) * if is_leaf { 1.0 } else { 0.5 };
            return (excl, 0.0, if has_flow { 0.5 } else { 0.0 }, leaf_r);
        };
        let n_ids = st.n_ids as f64;
        let excl = (st.n_single as f64 + a0) / (n_ids + a0 + b0);
        let shared_rate = st.n_multi as f64 / n_ids.max(1.0);
        let denom = st.total_reqs.min(32).max(1) as f64;
        let diversity = (n_ids / denom).min(1.0);
        let leaf_base = (st.leaf_obs as f64 + 1.0) / ((st.leaf_obs + st.non_leaf_obs) as f64 + 1.3);
        let leaf_r = if is_leaf { leaf_base } else { 0.5 * leaf_base };
        (excl, shared_rate, diversity, leaf_r)
    }

    fn record_slot_owner_2xx(
        &mut self,
        family: &str,
        obj_id: &str,
        subject: &str,
        mut verified_ok: bool,
        tclient: &str,
        host: &str,
        max_ids: usize,
        shared_thr: usize,
    ) {
        if subject.is_empty() {
            return;
        }
        let mut promote_raw: Option<Vec<String>> = None;
        let mut idx_opaque = false;
        {
            // Check raw_2xx_principals
            let st_exists = self.stats.contains(family);
            if !st_exists {
                self.stats.put(family.to_string(), SlotStats::new(max_ids));
            }
            let st = self.stats.get_mut(family).unwrap();
            if !st.raw_2xx_principals.contains(obj_id) {
                st.raw_2xx_principals.put(obj_id.to_string(), SmallOwners::new());
            }
            let raw_snapshot: Vec<String> = st
                .raw_2xx_principals
                .peek(obj_id)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let same = raw_snapshot.iter().any(|other| {
                subject == other
                    || (!tclient.is_empty()
                        && (is_opaque_subject(subject) || subject.starts_with("bearer:eph:"))
                        && ((is_opaque_subject(other)
                            && self.opaque_to_tclient.peek(other.as_str()).map_or(false, |tc| tc == tclient))
                            || (other.starts_with("bearer:eph:") && other.as_str() == ephemeral_subject(host, tclient))))
            });
            let st = self.stats.get_mut(family).unwrap();
            let raw_subs = st.raw_2xx_principals.get_mut(obj_id).unwrap();
            if !same && owners_insert(raw_subs, subject.to_string(), 4) && is_opaque_subject(subject) {
                idx_opaque = true;
            }
            if raw_subs.len() >= shared_thr {
                promote_raw = Some(raw_subs.iter().cloned().collect());
                verified_ok = true;
            }
        }
        if idx_opaque {
            if !self.opaque_owners_idx.contains(subject) {
                self.opaque_owners_idx.put(subject.to_string(), AHashSet::new());
            }
            let oset = self.opaque_owners_idx.get_mut(subject).unwrap();
            if oset.len() < MAX_OPAQUE_INDEX_ENTRIES {
                oset.insert((family.to_string(), obj_id.to_string()));
            }
        }
        if let Some(raw_all) = promote_raw {
            let ok = (family.to_string(), obj_id.to_string());
            if !self.id_owners.contains(&ok) {
                self.id_owners.put(ok.clone(), SmallOwners::new());
            }
            let owners = self.id_owners.get_mut(&ok).unwrap();
            for s in raw_all {
                owners_insert(owners, s, 4);
            }
        }
        if !verified_ok {
            return;
        }
        // Check id_owners_2xx
        let existing_2xx: Vec<String> = self
            .stats
            .peek(family)
            .and_then(|st| st.id_owners_2xx.peek(obj_id))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let same_2xx = existing_2xx.iter().any(|other| self.is_same_principal(subject, other, tclient, host));
        let st = self.stats.get_mut(family).unwrap();
        let mut added_opaque = false;
        if !st.id_owners_2xx.contains(obj_id) {
            if let Some((_, evicted)) = st.id_owners_2xx.push(obj_id.to_string(), SmallOwners::new()) {
                st.n_ids = st.n_ids.saturating_sub(1);
                if evicted.len() == 1 {
                    st.n_single = st.n_single.saturating_sub(1);
                } else if evicted.len() >= 2 {
                    st.n_multi = st.n_multi.saturating_sub(1);
                }
            }
            st.n_ids += 1;
        }
        let subs = st.id_owners_2xx.get_mut(obj_id).unwrap();
        let old_n = subs.len();
        if !same_2xx && owners_insert(subs, subject.to_string(), 4) && is_opaque_subject(subject) {
            added_opaque = true;
        }
        let new_n = subs.len();
        if old_n == 0 && new_n == 1 {
            st.n_single += 1;
        } else if old_n == 1 && new_n >= 2 {
            st.n_single = st.n_single.saturating_sub(1);
            st.n_multi += 1;
        }
        if added_opaque {
            if !self.opaque_owners_idx.contains(subject) {
                self.opaque_owners_idx.put(subject.to_string(), AHashSet::new());
            }
            let oset = self.opaque_owners_idx.get_mut(subject).unwrap();
            if oset.len() < MAX_OPAQUE_INDEX_ENTRIES {
                oset.insert((family.to_string(), obj_id.to_string()));
            }
        }
    }

    fn grant_capability(
        &mut self,
        subject: &str,
        family: &str,
        obj_id: &str,
        tclient: &str,
        host: &str,
        max_ids_per_session: usize,
        max_ids_per_route: usize,
        shared_thr: usize,
    ) -> bool {
        if subject.is_empty() || obj_id.is_empty() {
            return false;
        }
        let sk = (subject.to_string(), family.to_string());
        if !self.session_caps.contains(&sk) {
            let cap = NonZeroUsize::new(max_ids_per_session.max(16)).unwrap();
            self.session_caps
                .put(sk.clone(), LruCache::with_hasher(cap, RandomState::new()));
        }
        let caps = self.session_caps.get_mut(&sk).unwrap();
        let is_new = !caps.contains(obj_id);
        caps.put(obj_id.to_string(), ());

        let ok = (family.to_string(), obj_id.to_string());
        if !self.id_owners.contains(&ok) {
            self.id_owners.put(ok.clone(), SmallOwners::new());
        }
        let owners = self.id_owners.get_mut(&ok).unwrap();
        owners_insert(owners, subject.to_string(), 4);

        if is_opaque_subject(subject) {
            if !self.opaque_caps_idx.contains(subject) {
                self.opaque_caps_idx.put(subject.to_string(), AHashSet::new());
            }
            let cset = self.opaque_caps_idx.get_mut(subject).unwrap();
            if cset.len() < MAX_OPAQUE_CAPS_INDEX_ENTRIES {
                cset.insert(family.to_string());
            }
            if !self.opaque_owners_idx.contains(subject) {
                self.opaque_owners_idx.put(subject.to_string(), AHashSet::new());
            }
            let oset = self.opaque_owners_idx.get_mut(subject).unwrap();
            if oset.len() < MAX_OPAQUE_INDEX_ENTRIES {
                oset.insert((family.to_string(), obj_id.to_string()));
            }
        }

        self.record_slot_owner_2xx(
            family,
            obj_id,
            subject,
            true,
            tclient,
            host,
            max_ids_per_route,
            shared_thr,
        );
        self.families_with_flows.put(family.to_string(), ());
        is_new
    }

    fn record_recent_token(
        &mut self,
        subject: &str,
        producer_route: &str,
        struct_path: &str,
        token_val: &str,
        ts: f64,
        max_ids_per_session: usize,
    ) {
        let freq = self.host_token_freq.get(token_val).copied().unwrap_or(0) + 1;
        self.host_token_freq.put(token_val.to_string(), freq);

        if !self.recent_response_tokens.contains(subject) {
            let cap = NonZeroUsize::new(max_ids_per_session.max(16)).unwrap();
            self.recent_response_tokens
                .put(subject.to_string(), LruCache::with_hasher(cap, RandomState::new()));
        }
        self.recent_response_tokens.get_mut(subject).unwrap().put(
            token_val.to_string(),
            (producer_route.to_string(), struct_path.to_string(), ts),
        );

        if !self.token_issuers.contains(token_val) {
            self.token_issuers.put(token_val.to_string(), AHashMap::new());
        }
        let pmap = self.token_issuers.get_mut(token_val).unwrap();
        let pk = (producer_route.to_string(), struct_path.to_string());
        if pmap.contains_key(&pk) || pmap.len() < MAX_TOKEN_PRODUCERS {
            let subs = pmap.entry(pk).or_default();
            owners_insert(subs, subject.to_string(), 4);
        }

        if is_opaque_subject(subject) {
            if !self.opaque_issuers_idx.contains(subject) {
                self.opaque_issuers_idx.put(subject.to_string(), AHashSet::new());
            }
            let iset = self.opaque_issuers_idx.get_mut(subject).unwrap();
            if iset.len() < MAX_OPAQUE_INDEX_ENTRIES {
                iset.insert((
                    token_val.to_string(),
                    producer_route.to_string(),
                    struct_path.to_string(),
                ));
            }
        }
    }

    fn has_same_principal_cap(&mut self, subject: &str, family: &str, obj_id: &str, tclient: &str) -> bool {
        let sk = (subject.to_string(), family.to_string());
        if self.session_caps.peek(&sk).map_or(false, |c| c.contains(obj_id)) {
            return true;
        }
        if !tclient.is_empty() && is_opaque_subject(subject) {
            let opqs: Vec<String> = self
                .tclient_opaques
                .peek(tclient)
                .map(|m| m.iter().map(|(k, _)| k.clone()).collect())
                .unwrap_or_default();
            for opq in opqs {
                if opq != subject {
                    if self
                        .session_caps
                        .peek(&(opq, family.to_string()))
                        .map_or(false, |c| c.contains(obj_id))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn discover_value_flow(
        &mut self,
        subject: &str,
        family: &str,
        obj_id: &str,
        now: f64,
        tclient: &str,
        host: &str,
        flow_ttl: f64,
        max_ids_per_session: usize,
        max_ids_per_route: usize,
        shared_thr: usize,
    ) -> (bool, usize) {
        let ok = (family.to_string(), obj_id.to_string());
        if let Some(owners) = self.id_owners.peek(&ok) {
            if !owners.is_empty()
                && !owners.iter().any(|o| self.is_same_principal(subject, o, tclient, host))
            {
                return (false, 0);
            }
        }
        let mut cands = vec![subject.to_string()];
        if !tclient.is_empty() && is_opaque_subject(subject) {
            if let Some(ops) = self.tclient_opaques.peek(tclient) {
                for (opq, _) in ops.iter() {
                    if opq != subject {
                        cands.push(opq.clone());
                    }
                }
            }
        }
        for cand in cands {
            let hit = self
                .recent_response_tokens
                .peek(&cand)
                .and_then(|rmap| rmap.peek(obj_id).cloned());
            let Some((producer_route, struct_path, issued_ts)) = hit else {
                continue;
            };
            if (now - issued_ts) > flow_ttl {
                continue;
            }
            let fk = (producer_route.clone(), struct_path.clone());
            if !self.flow_edges.contains(&fk) {
                self.flow_edges.put(fk.clone(), AHashSet::new());
            }
            let fset = self.flow_edges.get_mut(&fk).unwrap();
            if fset.len() < MAX_FLOW_EDGE_TARGETS {
                fset.insert(family.to_string());
            }

            let ec_key = (producer_route.clone(), struct_path.clone(), family.to_string());
            let cnt = self.edge_confirmations.get(&ec_key).copied().unwrap_or(0) + 1;
            self.edge_confirmations.put(ec_key, cnt);

            let mut granted = 0usize;
            if self.grant_capability(
                subject,
                family,
                obj_id,
                tclient,
                host,
                max_ids_per_session,
                max_ids_per_route,
                shared_thr,
            ) {
                granted += 1;
            }
            let sibling_toks: Vec<String> = self
                .recent_response_tokens
                .peek(&cand)
                .map(|rmap| {
                    rmap.iter()
                        .filter(|(tok, (p_rt, s_path, tok_ts))| {
                            tok.as_str() != obj_id
                                && p_rt == &producer_route
                                && s_path == &struct_path
                                && (now - *tok_ts) <= flow_ttl
                        })
                        .map(|(tok, _)| tok.clone())
                        .collect()
                })
                .unwrap_or_default();
            for tok in sibling_toks {
                if self.grant_capability(
                    subject,
                    family,
                    &tok,
                    tclient,
                    host,
                    max_ids_per_session,
                    max_ids_per_route,
                    shared_thr,
                ) {
                    granted += 1;
                }
            }
            return (true, granted);
        }
        (false, 0)
    }

    fn issuer_signals(
        &self,
        family: &str,
        obj_id: &str,
        subject: &str,
        tclient: &str,
        host: &str,
        eff_bits: f64,
    ) -> (f64, f64) {
        let Some(pmap) = self.token_issuers.peek(obj_id) else {
            return (0.0, 0.0);
        };
        let mut all_subs: AHashSet<&str> = AHashSet::new();
        let mut confirmed_affinity = 0.0_f64;
        for ((p_rt, s_path), subs) in pmap {
            for s in subs {
                all_subs.insert(s.as_str());
                if all_subs.len() > 1 {
                    return (0.0, 0.0);
                }
            }
            let cnt = self
                .edge_confirmations
                .peek(&(p_rt.clone(), s_path.clone(), family.to_string()))
                .copied()
                .unwrap_or(0);
            if cnt > 0 {
                let aff = (cnt as f64 + 1.0) / (cnt as f64 + 2.0);
                if aff > confirmed_affinity {
                    confirmed_affinity = aff;
                }
            } else if s_path.starts_with("header.") {
                confirmed_affinity = confirmed_affinity.max(0.67);
            }
        }
        if all_subs.len() != 1 {
            return (0.0, 0.0);
        }
        let only = *all_subs.iter().next().unwrap();
        if self.is_same_principal(subject, only, tclient, host) {
            return (0.0, 0.0);
        }
        if confirmed_affinity > 0.0 {
            return (confirmed_affinity, 0.0);
        }
        let z = ((eff_bits - 32.0) / 6.0).clamp(-20.0, 20.0);
        (0.0, 1.0 / (1.0 + (-z).exp()))
    }

    fn migrate_opaque_to_ephemeral(&mut self, old_opq: &str, eph_subj: &str, max_ids_per_session: usize) {
        if old_opq == eph_subj {
            return;
        }
        if let Some(fams) = self.opaque_caps_idx.pop(old_opq) {
            for fam in fams {
                let Some(old_caps) = self.session_caps.pop(&(old_opq.to_string(), fam.clone())) else {
                    continue;
                };
                let ek = (eph_subj.to_string(), fam);
                if !self.session_caps.contains(&ek) {
                    let cap = NonZeroUsize::new(max_ids_per_session.max(16)).unwrap();
                    self.session_caps
                        .put(ek.clone(), LruCache::with_hasher(cap, RandomState::new()));
                }
                let ecaps = self.session_caps.get_mut(&ek).unwrap();
                for (oid, _) in old_caps.iter() {
                    ecaps.put(oid.clone(), ());
                }
            }
        }
        if let Some(okeys) = self.opaque_owners_idx.pop(old_opq) {
            for (fam, oid) in okeys {
                if let Some(owners) = self.id_owners.get_mut(&(fam.clone(), oid.clone())) {
                    if owners_remove(owners, old_opq) {
                        owners_insert(owners, eph_subj.to_string(), 4);
                    }
                }
                if let Some(st) = self.stats.get_mut(&fam) {
                    if let Some(subs) = st.id_owners_2xx.get_mut(&oid) {
                        let old_n = subs.len();
                        if owners_remove(subs, old_opq) {
                            owners_insert(subs, eph_subj.to_string(), 4);
                        }
                        if old_n >= 2 && subs.len() == 1 {
                            st.n_multi = st.n_multi.saturating_sub(1);
                            st.n_single += 1;
                        }
                    }
                    if let Some(rsubs) = st.raw_2xx_principals.get_mut(&oid) {
                        if owners_remove(rsubs, old_opq) {
                            owners_insert(rsubs, eph_subj.to_string(), 4);
                        }
                    }
                }
            }
        }
        if let Some(old_rmap) = self.recent_response_tokens.pop(old_opq) {
            if !self.recent_response_tokens.contains(eph_subj) {
                let cap = NonZeroUsize::new(max_ids_per_session.max(16)).unwrap();
                self.recent_response_tokens
                    .put(eph_subj.to_string(), LruCache::with_hasher(cap, RandomState::new()));
            }
            let ermap = self.recent_response_tokens.get_mut(eph_subj).unwrap();
            for (tok, meta) in old_rmap.iter() {
                ermap.put(tok.clone(), meta.clone());
            }
        }
        if let Some(ikeys) = self.opaque_issuers_idx.pop(old_opq) {
            for (tok, p_rt, spath) in ikeys {
                if let Some(pmap) = self.token_issuers.get_mut(&tok) {
                    if let Some(subs) = pmap.get_mut(&(p_rt, spath)) {
                        if owners_remove(subs, old_opq) {
                            owners_insert(subs, eph_subj.to_string(), 4);
                        }
                    }
                }
            }
        }
    }

    fn record_accepted_opaque(
        &mut self,
        host: &str,
        tclient: &str,
        raw_bp: &str,
        max_ids_per_session: usize,
    ) -> String {
        self.opaque_to_tclient.put(raw_bp.to_string(), tclient.to_string());
        if !self.tclient_opaques.contains(tclient) {
            self.tclient_opaques.put(
                tclient.to_string(),
                LruCache::with_hasher(NonZeroUsize::new(64).unwrap(), RandomState::new()),
            );
        }
        let ops = self.tclient_opaques.get_mut(tclient).unwrap();
        ops.put(raw_bp.to_string(), ());
        if ops.len() >= 2 {
            let opq_list: Vec<String> = ops.iter().map(|(k, _)| k.clone()).collect();
            if self.ephemeral_clients.len() < 512 {
                self.ephemeral_clients.insert(tclient.to_string());
            }
            let eph_subj = ephemeral_subject(host, tclient);
            for opq in opq_list {
                self.migrate_opaque_to_ephemeral(&opq, &eph_subj, max_ids_per_session);
            }
            return eph_subj;
        }
        raw_bp.to_string()
    }

    fn prune_resolved_id(&mut self, wk: &str, family: &str, obj_id: &str) {
        let mut fams = vec![family.to_string()];
        let mut cur = family;
        while let Some((p, _)) = cur.rsplit_once('/') {
            if p.is_empty() {
                break;
            }
            fams.push(p.to_string());
            cur = p;
        }
        for fam in fams {
            let key = (wk.to_string(), fam);
            if let Some(udq) = self.unseen_window.get_mut(&key) {
                udq.retain(|item| item.1 != obj_id);
            }
            if let Some(edq) = self.error_window.get_mut(&key) {
                edq.retain(|item| item.1 != obj_id);
            }
        }
    }

    fn resolve_subject(&self, event: &RequestEvent, tclient: &str) -> (String, f64) {
        if let Some(ref a) = event.actor_id {
            if !a.is_empty() {
                return (format!("actor:{a}"), 1.0);
            }
        }
        if let Some(ref s) = event.session_id {
            if !s.is_empty() {
                return (format!("session:{s}"), 0.95);
            }
        }
        let bp = event.bearer_principal.as_deref().unwrap_or("");
        if bp.is_empty() {
            return (String::new(), 0.0);
        }
        if bp.starts_with("bearer:jwt:") {
            return (bp.to_string(), 0.95);
        }
        if bp.starts_with("bearer:eph:") {
            return (bp.to_string(), 0.82);
        }
        if is_opaque_subject(bp) {
            let seen_ops = self.tclient_opaques.peek(tclient).map_or(0, |m| m.len());
            if seen_ops >= 2 || self.ephemeral_clients.len() >= 2 {
                return (ephemeral_subject(&event.host.to_ascii_lowercase(), tclient), 0.82);
            }
            return (bp.to_string(), 0.85);
        }
        (bp.to_string(), 0.85)
    }

    fn extract_slots(&self, event: &RequestEvent, subject: &str) -> Vec<SlotExtraction> {
        if is_static_asset(&event.method, &event.path, &event.query) {
            return Vec::new();
        }
        let rt = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let route_fam = resource_family(&rt);
        let recent = if !subject.is_empty() {
            self.recent_response_tokens.peek(subject)
        } else {
            None
        };
        let mut out = Vec::new();
        let mut seen_pairs = AHashSet::new();
        let mut seen_ids = AHashSet::new();

        let raw_path = event.path.split('?').next().unwrap_or(&event.path);
        if !raw_path.is_empty() && raw_path != "/" {
            let path_segs: Vec<&str> = raw_path.split('/').filter(|s| !s.is_empty()).collect();
            let dyn_flags: Vec<bool> = path_segs
                .iter()
                .map(|seg| {
                    let is_issued = recent.map_or(false, |r| r.contains(*seg)) || self.token_issuers.contains(*seg);
                    is_dynamic_segment(seg) || is_issued
                })
                .collect();
            let last_dyn_idx = dyn_flags.iter().rposition(|&f| f);
            for (idx, seg) in path_segs.iter().enumerate() {
                if !dyn_flags[idx] {
                    continue;
                }
                let is_issued = recent.map_or(false, |r| r.contains(*seg)) || self.token_issuers.contains(*seg);
                let cleaned = if is_issued {
                    Some((*seg).to_string())
                } else {
                    clean_obj_id(seg)
                };
                let Some(cleaned) = cleaned else { continue };
                if seen_ids.contains(&cleaned) {
                    continue;
                }
                let prefix_static: Vec<&str> = path_segs[..idx]
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !dyn_flags[*i])
                    .map(|(_, s)| *s)
                    .collect();
                let slot_fam = if !prefix_static.is_empty() {
                    format!("/{}", prefix_static.join("/"))
                } else {
                    "/".to_string()
                };
                let pair = (slot_fam.clone(), cleaned.clone());
                if seen_pairs.insert(pair) {
                    seen_ids.insert(cleaned.clone());
                    out.push(SlotExtraction {
                        family: slot_fam,
                        obj_id: cleaned,
                        is_leaf: Some(idx) == last_dyn_idx,
                        is_query: false,
                        is_terminal: idx + 1 == path_segs.len(),
                    });
                }
            }
        }
        if !event.query.is_empty() {
            for (k, v) in form_urlencoded::parse(event.query.as_bytes()) {
                if is_api_token_query_key(&k) {
                    continue;
                }
                let Some(c) = clean_obj_id(&v) else { continue };
                if seen_ids.contains(&c) {
                    continue;
                }
                let slot_fam = format!("{route_fam}?{}", k.to_ascii_lowercase());
                let is_known = recent.map_or(false, |r| r.contains(c.as_str()))
                    || self.token_issuers.contains(c.as_str())
                    || self.id_owners.contains(&(slot_fam.clone(), c.clone()));
                let is_strong_shape = c.contains('-')
                    || c.len() >= 8
                    || (c.bytes().all(|b| b.is_ascii_digit()) && c.parse::<u64>().unwrap_or(0) >= 100);
                if is_known || is_strong_shape {
                    let pair = (slot_fam.clone(), c.clone());
                    seen_ids.insert(c.clone());
                    seen_pairs.insert(pair);
                    out.push(SlotExtraction {
                        family: slot_fam,
                        obj_id: c,
                        is_leaf: true,
                        is_query: true,
                        is_terminal: true,
                    });
                }
            }
        }
        out
    }
}

pub struct CapabilityTracker {
    pub enabled: AtomicBool,
    pub max_ids_per_session: usize,
    pub max_ids_per_route: usize,
    pub min_route_exclusivity: f64,
    pub min_route_samples: usize,
    pub unseen_enum_window_sec: f64,
    pub unseen_enum_threshold: usize,
    pub enum_posterior_threshold: f64,
    pub sequential_step_max: u64,
    pub flow_token_ttl_sec: f64,
    pub shared_owner_threshold: usize,
    pub scorer: String,
    pub bola_posterior_threshold: f64,
    pub gbdt_threshold: f64,
    gbdt_booster: Option<GbdtBooster>,
    shards: Vec<Mutex<HostCapShard>>,
    pub capabilities_granted_total: AtomicU64,
    pub bola_detections_total: AtomicU64,
    pub enum_detections_total: AtomicU64,
}

impl CapabilityTracker {
    pub fn new(cfg: Option<&serde_yaml::Value>) -> Self {
        let map = cfg.and_then(|v| v.as_mapping());
        let b_opt = |k: &str, d: bool| -> bool {
            map.and_then(|m| m.get(serde_yaml::Value::String(k.into())))
                .and_then(serde_yaml::Value::as_bool)
                .unwrap_or(d)
        };
        let f_opt = |k: &str, d: f64| -> f64 {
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
        let s_opt = |k: &str, d: &str| -> String {
            map.and_then(|m| m.get(serde_yaml::Value::String(k.into())))
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or(d)
                .to_string()
        };

        let max_sessions = u_opt("max_sessions", 8_192);
        let max_routes = u_opt("max_routes", 1_024);
        let scorer = s_opt("scorer", "bayesian").to_ascii_lowercase();
        let gbdt_path = map
            .and_then(|m| m.get(serde_yaml::Value::String("gbdt_model_path".into())))
            .and_then(serde_yaml::Value::as_str)
            .map(String::from);
        let gbdt_booster = if scorer == "gbdt" || scorer == "hybrid" {
            if let Some(ref p) = gbdt_path {
                GbdtBooster::load_file(Path::new(p)).ok()
            } else {
                GbdtBooster::from_json_str(EMBEDDED_BOLA_GBDT).ok()
            }
        } else {
            None
        };

        let mut shards = Vec::with_capacity(NUM_HOST_SHARDS);
        for _ in 0..NUM_HOST_SHARDS {
            shards.push(Mutex::new(HostCapShard::new(max_sessions, max_routes)));
        }

        Self {
            enabled: AtomicBool::new(b_opt("enabled", true)),
            max_ids_per_session: u_opt("max_ids_per_session", 256),
            max_ids_per_route: u_opt("max_ids_per_route", 512),
            min_route_exclusivity: f_opt("min_route_exclusivity", 0.72),
            min_route_samples: u_opt("min_route_samples", 3),
            unseen_enum_window_sec: f_opt("unseen_enum_window_sec", 300.0),
            unseen_enum_threshold: u_opt("unseen_enum_threshold", 4),
            enum_posterior_threshold: f_opt("enum_posterior_threshold", 0.55),
            sequential_step_max: u_opt("sequential_step_max", 5) as u64,
            flow_token_ttl_sec: f_opt("flow_token_ttl_sec", 3600.0),
            shared_owner_threshold: u_opt("shared_owner_threshold", 3),
            scorer,
            bola_posterior_threshold: f_opt("bola_posterior_threshold", 0.48),
            gbdt_threshold: f_opt("gbdt_threshold", 0.50),
            gbdt_booster,
            shards,
            capabilities_granted_total: AtomicU64::new(0),
            bola_detections_total: AtomicU64::new(0),
            enum_detections_total: AtomicU64::new(0),
        }
    }

    #[inline]
    fn transport_client(event: &RequestEvent) -> String {
        format!(
            "{}|{}",
            event.client_ip,
            if !event.tls_ja4.is_empty() {
                event.tls_ja4.as_str()
            } else {
                "noja4"
            }
        )
    }

    #[inline]
    fn window_key(event: &RequestEvent, subject: &str) -> String {
        if subject.is_empty() || subject.starts_with("bearer:") {
            format!("ip:{}", event.client_ip)
        } else {
            subject.to_string()
        }
    }

    #[inline]
    fn has_auth_signal(event: &RequestEvent) -> bool {
        if event.actor_id.as_deref().map_or(false, |s| !s.is_empty())
            || event.session_id.as_deref().map_or(false, |s| !s.is_empty())
            || event.bearer_principal.as_deref().map_or(false, |s| !s.is_empty())
        {
            return true;
        }
        event.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
    }

    #[inline]
    fn compute_bola_score(&self, feats: &[f64; 12]) -> (f64, f64) {
        if self.scorer == "gbdt" {
            if let Some(ref b) = self.gbdt_booster {
                return (b.predict_one(feats), self.gbdt_threshold);
            }
        }
        let (f0, f1, f2, f3, f4, f5, f6, f7, f8) =
            (feats[0], feats[1], feats[2], feats[3], feats[4], feats[5], feats[6], feats[7], feats[8]);
        let p_owner = f1.max(0.96 * f2).max(0.90 * f3 * (1.0 - 0.85 * f5));
        let slot_prior = if f1 >= 1.0 {
            f4.max(0.65 * f8 * (1.0 - 0.35 * f5))
        } else {
            f4 * (1.0 - 0.65 * f5)
        };
        let p_private_slot = f8 * slot_prior * (0.50 + 0.50 * f6.max(f2).max(f1).max(f7));
        let p_bayes = f0 * p_owner * p_private_slot;
        if self.scorer == "hybrid" {
            if let Some(ref b) = self.gbdt_booster {
                let p_gbdt = b.predict_one(feats);
                let r_b = (p_bayes / self.bola_posterior_threshold.max(1e-6)).max(0.0);
                let r_g = (p_gbdt / self.gbdt_threshold.max(1e-6)).max(0.0);
                return ((0.50 * (r_b * r_g).sqrt()).min(1.0), 0.50);
            }
        }
        (p_bayes, self.bola_posterior_threshold)
    }

    pub fn has_any_family_capability(&self, event: &RequestEvent) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        let host = event.host.to_ascii_lowercase();
        let si = host_shard(&host);
        let tclient = Self::transport_client(event);
        let sh = self.shards[si].lock();
        let (subject, _) = sh.resolve_subject(event, &tclient);
        if subject.is_empty() {
            return false;
        }
        let mut check_fams = vec![resource_family(if !event.route_template.is_empty() {
            &event.route_template
        } else {
            &event.path
        })];
        for s in sh.extract_slots(event, &subject) {
            if !check_fams.contains(&s.family) {
                check_fams.push(s.family);
            }
        }
        for fam in check_fams {
            if sh
                .session_caps
                .peek(&(subject.clone(), fam.clone()))
                .map_or(false, |c| !c.is_empty())
            {
                return true;
            }
            let prefix = format!("{fam}/");
            if sh.session_caps.iter().any(|((s, f), caps)| {
                s == &subject && f.starts_with(&prefix) && !caps.is_empty()
            }) {
                return true;
            }
        }
        false
    }

    pub fn has_granted_capability(&self, event: &RequestEvent, obj_id: &str) -> bool {
        if !self.enabled.load(Ordering::Relaxed) || obj_id.is_empty() {
            return false;
        }
        let host = event.host.to_ascii_lowercase();
        let si = host_shard(&host);
        let tclient = Self::transport_client(event);
        let mut sh = self.shards[si].lock();
        let (subject, _) = sh.resolve_subject(event, &tclient);
        if subject.is_empty() {
            return false;
        }
        let mut fams = vec![resource_family(if !event.route_template.is_empty() {
            &event.route_template
        } else {
            &event.path
        })];
        for s in sh.extract_slots(event, &subject) {
            if s.obj_id == obj_id && !fams.contains(&s.family) {
                fams.insert(0, s.family);
            }
        }
        for fam in fams {
            if sh.has_same_principal_cap(&subject, &fam, obj_id, &tclient) {
                return true;
            }
            let (ok, granted) = sh.discover_value_flow(
                &subject,
                &fam,
                obj_id,
                event.ts,
                &tclient,
                &host,
                self.flow_token_ttl_sec,
                self.max_ids_per_session,
                self.max_ids_per_route,
                self.shared_owner_threshold,
            );
            if granted > 0 {
                self.capabilities_granted_total.fetch_add(granted as u64, Ordering::Relaxed);
            }
            if ok {
                return true;
            }
        }
        false
    }

    pub fn score_request(&self, event: &RequestEvent) -> (f64, Vec<Reason>) {
        if !self.enabled.load(Ordering::Relaxed) {
            return (0.0, Vec::new());
        }
        let host = event.host.to_ascii_lowercase();
        let si = host_shard(&host);
        let tclient = Self::transport_client(event);
        let is_write = matches!(event.method.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        let now = event.ts;
        let has_auth = Self::has_auth_signal(event);
        let is_static_ext = has_static_asset_extension(&event.path);
        let mut max_score = 0.0_f64;
        let mut reasons = Vec::new();
        let mut granted_delta = 0u64;

        let mut sh = self.shards[si].lock();
        let (subject, principal_stability) = sh.resolve_subject(event, &tclient);
        let slots = sh.extract_slots(event, &subject);
        if slots.is_empty() {
            return (0.0, Vec::new());
        }
        let wk = Self::window_key(event, &subject);
        let has_leaf_or_query = slots.iter().any(|s| s.is_leaf || s.is_query);

        let meth_up = event.method.to_ascii_uppercase();
        for (slot_idx, slot) in slots.iter().enumerate() {
            let family = &slot.family;
            let obj_id = &slot.obj_id;
            {
                let st = sh.get_or_create_stat(family, self.max_ids_per_route);
                st.total_reqs += 1;
                if has_auth {
                    st.auth_reqs += 1;
                }
                if slot.is_leaf {
                    st.leaf_obs += 1;
                } else {
                    st.non_leaf_obs += 1;
                }
            }

            let mut has_cap = false;
            if !subject.is_empty() {
                has_cap = sh.has_same_principal_cap(&subject, family, obj_id, &tclient);
                if !has_cap {
                    let (ok, g) = sh.discover_value_flow(
                        &subject,
                        family,
                        obj_id,
                        now,
                        &tclient,
                        &host,
                        self.flow_token_ttl_sec,
                        self.max_ids_per_session,
                        self.max_ids_per_route,
                        self.shared_owner_threshold,
                    );
                    has_cap = ok;
                    granted_delta += g as u64;
                }
            }

            let mut has_parent_scope = false;
            if !subject.is_empty() && slot_idx > 0 {
                for pslot in &slots[..slot_idx] {
                    let p_pfx = format!("{}/", pslot.family.trim_end_matches('/'));
                    if pslot.family != *family && family.starts_with(&p_pfx) {
                        if sh.has_same_principal_cap(&subject, &pslot.family, &pslot.obj_id, &tclient) {
                            has_parent_scope = true;
                            break;
                        }
                        let raw_match = sh
                            .stats
                            .peek(&pslot.family)
                            .and_then(|pst| pst.raw_2xx_principals.peek(&pslot.obj_id))
                            .map_or(false, |praw| {
                                praw.iter().any(|s| sh.is_same_principal(&subject, s, &tclient, &host))
                            });
                        if raw_match {
                            has_parent_scope = true;
                            break;
                        }
                    }
                }
            }

            let is_subcollection_post = meth_up == "POST" && !slot.is_terminal && !slot.is_query;

            let (excl_post, shared_rate, diversity, leaf_ratio) = sh.slot_stats_features(family, slot.is_leaf);
            let has_flow = sh.families_with_flows.contains(family);
            let privacy_post = sh.privacy_posterior(
                family,
                excl_post,
                is_static_ext,
                has_flow,
                self.min_route_samples,
                self.min_route_exclusivity,
            );

            let eff_shared_thr = if is_subcollection_post && has_parent_scope {
                self.shared_owner_threshold.saturating_sub(1).max(2)
            } else {
                self.shared_owner_threshold
            };
            let obj_shared = sh
                .stats
                .peek(family)
                .and_then(|st| st.raw_2xx_principals.peek(obj_id))
                .map_or(false, |s| s.len() >= eff_shared_thr);

            let (owners_len, other_owners_len) = if let Some(owners) = sh.id_owners.peek(&(family.clone(), obj_id.clone())) {
                let others = owners
                    .iter()
                    .filter(|o| !sh.is_same_principal(&subject, o, &tclient, &host))
                    .count();
                (owners.len(), others)
            } else {
                (0, 0)
            };
            let direct_excl = if !subject.is_empty()
                && !has_cap
                && !obj_shared
                && owners_len == 1
                && other_owners_len == 1
            {
                1.0
            } else {
                0.0
            };

            let freq = sh.host_token_freq.peek(obj_id).copied().unwrap_or(1);
            let eff_bits = token_info_bits(obj_id, freq);

            let (confirmed_issuer, unconfirmed_uniq) =
                if !subject.is_empty() && !has_cap && !obj_shared && direct_excl == 0.0 {
                    sh.issuer_signals(family, obj_id, &subject, &tclient, &host, eff_bits)
                } else {
                    (0.0, 0.0)
                };

            let has_owner_candidate = principal_stability > 0.0
                && !has_cap
                && !obj_shared
                && (direct_excl > 0.0 || confirmed_issuer > 0.0 || unconfirmed_uniq >= 0.05);

            let mut p_bola = 0.0;
            let mut thr = if self.scorer == "gbdt" {
                self.gbdt_threshold
            } else {
                self.bola_posterior_threshold
            };
            let mut prior_err_pre = 0usize;
            if has_owner_candidate {
                let existing_victims = sh.cross_owner_victims.peek(&wk).map_or(0, |s| s.len());
                let cutoff_pre = now - self.unseen_enum_window_sec;
                prior_err_pre = sh
                    .error_window
                    .peek(&(wk.clone(), family.clone()))
                    .map_or(0, |dq| dq.iter().filter(|e| e.0 >= cutoff_pre).count());
                let target_write = if !is_write {
                    0.0
                } else if is_subcollection_post {
                    if has_parent_scope {
                        0.15
                    } else if slot.is_leaf {
                        0.55
                    } else {
                        0.25
                    }
                } else if slot.is_leaf {
                    1.0
                } else {
                    0.25
                };
                let feats = [
                    principal_stability,
                    direct_excl,
                    confirmed_issuer,
                    unconfirmed_uniq,
                    excl_post,
                    shared_rate,
                    diversity,
                    leaf_ratio,
                    privacy_post,
                    (eff_bits / 64.0).min(1.0),
                    target_write,
                    (0.55 * existing_victims as f64 + 0.20 * prior_err_pre as f64).min(1.0),
                ];
                let (p, t) = self.compute_bola_score(&feats);
                p_bola = p;
                thr = t;
            }

            if has_owner_candidate && p_bola >= thr {
                let collab_subpost = is_subcollection_post && has_parent_scope && prior_err_pre == 0;
                let existing_v = sh.cross_owner_victims.peek(&wk).map_or(0, |s| s.len());
                if collab_subpost && existing_v == 0 {
                    sh.record_slot_owner_2xx(
                        family,
                        obj_id,
                        &subject,
                        false,
                        &tclient,
                        &host,
                        self.max_ids_per_route,
                        self.shared_owner_threshold,
                    );
                    continue;
                }
                if !sh.cross_owner_victims.contains(&wk) {
                    sh.cross_owner_victims.put(wk.clone(), AHashSet::new());
                }
                let victims = sh.cross_owner_victims.get_mut(&wk).unwrap();
                if victims.len() < MAX_CROSS_OWNER_VICTIMS {
                    victims.insert((family.clone(), obj_id.clone()));
                }
                let v_len = victims.len();
                let v_disp = v_len.max(1);

                self.bola_detections_total.fetch_add(1, Ordering::Relaxed);
                let direct_write_block = is_write
                    && !(is_subcollection_post && prior_err_pre == 0)
                    && ((slot.is_leaf && slot.is_terminal)
                        || matches!(meth_up.as_str(), "PUT" | "PATCH" | "DELETE")
                        || p_bola >= 0.72);
                let (sc, code) = if direct_write_block || v_len >= 2 {
                    (if is_write { 0.90 } else { 0.88 }, "CAPABILITY_CROSS_OWNER_BOLA")
                } else {
                    (0.42, "CAPABILITY_CROSS_OWNER_BOLA_SINGLE")
                };
                max_score = max_score.max(sc);
                let samples = sh.stats.peek(family).map_or(0, |st| st.n_ids);
                let route_lbl = if !event.route_template.is_empty() {
                    event.route_template.as_str()
                } else {
                    &event.path[..event.path.floor_char_boundary(200)]
                };
                let mut ev = Map::new();
                ev.insert("family".into(), Value::from(family.clone()));
                ev.insert("object_id".into(), Value::from(obj_id.clone()));
                ev.insert("write".into(), Value::from(is_write));
                ev.insert("is_leaf".into(), Value::from(slot.is_leaf));
                ev.insert("is_terminal".into(), Value::from(slot.is_terminal));
                ev.insert("route".into(), Value::from(route_lbl));
                ev.insert("other_owners".into(), Value::from(other_owners_len as u64));
                ev.insert("victims".into(), Value::from(v_disp as u64));
                ev.insert("privacy".into(), Value::from(round_n(privacy_post, 3)));
                ev.insert("exclusivity".into(), Value::from(round_n(excl_post, 3)));
                ev.insert("shared_rate".into(), Value::from(round_n(shared_rate, 3)));
                ev.insert("surprisal_bits".into(), Value::from(round_n(eff_bits, 2)));
                ev.insert("p_bola".into(), Value::from(round_n(p_bola, 4)));
                ev.insert("scorer".into(), Value::from(self.scorer.clone()));
                ev.insert("samples".into(), Value::from(samples as u64));
                ev.insert("subject".into(), Value::from(subject.clone()));

                reasons.push(Reason::with_evidence(
                    "capability",
                    code,
                    sc,
                    format!(
                        "Unauthorized {} to object {obj_id} on {route_lbl} (p_bola={p_bola:.2}, scorer={}, victims={v_disp}, privacy={privacy_post:.2}, excl={excl_post:.2})",
                        if is_write { "write" } else { "access" },
                        self.scorer
                    ),
                    ev,
                ));
                continue;
            }

            if !subject.is_empty() && !is_static_ext && (has_cap || owners_len == 0 || other_owners_len == 0) {
                sh.record_slot_owner_2xx(
                    family,
                    obj_id,
                    &subject,
                    true,
                    &tclient,
                    &host,
                    self.max_ids_per_route,
                    self.shared_owner_threshold,
                );
            }

            let is_private_enum = privacy_post >= 0.50 && !is_static_ext;
            let in_enum_target = !has_leaf_or_query || slot.is_leaf || slot.is_query;
            if !has_cap && is_private_enum && in_enum_target {
                let ek = (wk.clone(), family.clone());
                let cutoff = now - self.unseen_enum_window_sec;
                let distinct_ids: Vec<String> = {
                    if !sh.unseen_window.contains(&ek) {
                        sh.unseen_window.put(ek.clone(), VecDeque::new());
                    }
                    let dq = sh.unseen_window.get_mut(&ek).unwrap();
                    while dq.front().map_or(false, |e| e.0 < cutoff) {
                        dq.pop_front();
                    }
                    if dq.len() >= 64 {
                        dq.pop_front();
                    }
                    dq.push_back((now, obj_id.clone()));
                    let mut seen_id = AHashSet::new();
                    let mut d = Vec::new();
                    for (_, oid) in dq.iter() {
                        if seen_id.insert(oid.as_str()) {
                            d.push(oid.clone());
                        }
                    }
                    d
                };

                let thresh = if !subject.is_empty() {
                    self.unseen_enum_threshold
                } else {
                    self.unseen_enum_threshold + 2
                };
                if distinct_ids.len() >= thresh {
                    let mut by_pfx: AHashMap<String, Vec<u64>> = AHashMap::new();
                    for x in &distinct_ids {
                        if let Some((pfx, num)) = extract_id_ordinal(x) {
                            by_pfx.entry(pfx).or_default().push(num);
                        }
                    }
                    let mut seq_steps = 0usize;
                    for vals in by_pfx.values_mut() {
                        vals.sort_unstable();
                        for w in vals.windows(2) {
                            let d = w[1].saturating_sub(w[0]);
                            if d > 0 && d <= self.sequential_step_max {
                                seq_steps += 1;
                            }
                        }
                    }
                    let (prior_errs, n_403) = if let Some(edq) = sh.error_window.get_mut(&ek) {
                        while edq.front().map_or(false, |e| e.0 < cutoff) {
                            edq.pop_front();
                        }
                        let errs = edq.len();
                        let c403 = edq.iter().filter(|e| e.2 == 403).count();
                        (errs, c403)
                    } else {
                        (0, 0)
                    };
                    let n_2xx_fam = if let Some(sdq) = sh.success_window.get_mut(&ek) {
                        while sdq.front().map_or(false, |e| e.0 < cutoff) {
                            sdq.pop_front();
                        }
                        sdq.len()
                    } else {
                        0
                    };
                    let n_2xx_host = if let Some(hdq) = sh.host_success_window.get_mut(&wk) {
                        while hdq.front().map_or(false, |&t| t < cutoff) {
                            hdq.pop_front();
                        }
                        hdq.len()
                    } else {
                        0
                    };
                    let victim_count = if !subject.is_empty() {
                        sh.cross_owner_victims.peek(&wk).map_or(0, |s| s.len())
                    } else {
                        0
                    };
                    let has_fam_cap = !subject.is_empty()
                        && sh
                            .session_caps
                            .peek(&(subject.clone(), family.clone()))
                            .map_or(false, |c| !c.is_empty());
                    let skip_crypto_probe = n_403 == 0
                        && victim_count == 0
                        && seq_steps == 0
                        && has_fam_cap
                        && distinct_ids.iter().all(|x| id_entropy_bits(x) >= 96.0);

                    let p_404_slot = sh.slot_404_prior_exact(family);
                    let n_404 = prior_errs.saturating_sub(n_403);
                    let host_prior_2xx = if n_403 == 0 && seq_steps == 0 && victim_count == 0 {
                        0.35 * (n_2xx_host.min(12) as f64)
                    } else {
                        0.0
                    };
                    let n_trials_eff = (n_2xx_fam + prior_errs) as f64 + host_prior_2xx;
                    let p_miss_client = (prior_errs as f64 + 0.25) / (n_trials_eff + 1.25);
                    let p_base = if prior_errs > 0 {
                        p_404_slot * (n_404 as f64 / prior_errs.max(1) as f64)
                    } else {
                        p_404_slot
                    };
                    let delta_err = ((p_miss_client - p_base) / (1.0 - p_base + 1e-6)).max(0.0);
                    let conf_n = 1.0 - (-(prior_errs as f64) / 2.5).exp();
                    let seq_density = seq_steps as f64 / (distinct_ids.len().saturating_sub(1).max(1) as f64);
                    let has_flow_slot = sh.families_with_flows.contains(family);
                    let e_seq = if seq_steps >= 2 && (has_flow_slot || prior_errs >= 2) {
                        seq_density
                    } else {
                        0.25 * seq_density
                    };
                    let e_authz = (0.45 * n_403 as f64 + 0.65 * victim_count as f64).min(1.0);
                    let priv_eff = (0.35 + 0.65 * privacy_post).min(1.0);
                    let raw_ev = (0.62 * (delta_err * conf_n)
                        + 0.48 * e_seq
                        + 0.52 * e_authz
                        + 0.18 * ((prior_errs.saturating_sub(3) as f64) / 6.0).min(1.0) * delta_err)
                        .min(1.0);
                    let p_enum = priv_eff * raw_ev;

                    if !skip_crypto_probe && p_enum >= self.enum_posterior_threshold {
                        let sc = (0.74 + 0.45 * (p_enum - self.enum_posterior_threshold)).min(0.92);
                        max_score = max_score.max(sc);
                        self.enum_detections_total.fetch_add(1, Ordering::Relaxed);
                        let mut sorted_ids = distinct_ids.clone();
                        sorted_ids.sort_unstable();
                        let route_lbl = if !event.route_template.is_empty() {
                            event.route_template.as_str()
                        } else {
                            &event.path[..event.path.floor_char_boundary(200)]
                        };
                        let mut ev = Map::new();
                        ev.insert("family".into(), Value::from(family.clone()));
                        ev.insert("route".into(), Value::from(route_lbl));
                        ev.insert("distinct_ids".into(), Value::from(distinct_ids.len() as u64));
                        ev.insert("ids".into(), Value::from(sorted_ids.into_iter().take(20).collect::<Vec<_>>()));
                        ev.insert("threshold".into(), Value::from(thresh as u64));
                        ev.insert("seq_steps".into(), Value::from(seq_steps as u64));
                        ev.insert("prior_errors".into(), Value::from(prior_errs as u64));
                        ev.insert("n_403".into(), Value::from(n_403 as u64));
                        ev.insert("client_2xx".into(), Value::from(n_2xx_fam as u64));
                        ev.insert("host_2xx".into(), Value::from(n_2xx_host as u64));
                        ev.insert("route_404_prior".into(), Value::from(round_n(p_404_slot, 4)));
                        ev.insert("p_enum".into(), Value::from(round_n(p_enum, 4)));
                        ev.insert("victims".into(), Value::from(victim_count as u64));
                        ev.insert("privacy".into(), Value::from(round_n(privacy_post, 3)));
                        ev.insert("subject".into(), Value::from(subject.clone()));

                        reasons.push(Reason::with_evidence(
                            "capability",
                            "CAPABILITY_UNSEEN_ID_ENUM",
                            sc,
                            format!(
                                "Enumerated {} unseen object IDs on {route_lbl} (p_enum={p_enum:.2}, seq_steps={seq_steps}, errors={prior_errs}, 2xx={n_2xx_fam}, privacy={privacy_post:.2})",
                                distinct_ids.len()
                            ),
                            ev,
                        ));
                    }
                }
            }
        }
        drop(sh);
        if granted_delta > 0 {
            self.capabilities_granted_total.fetch_add(granted_delta, Ordering::Relaxed);
        }
        (max_score, reasons)
    }

    pub fn observe_response(
        &self,
        event: &RequestEvent,
        response_headers: Option<&[(String, String)]>,
        response_body: &str,
        content_type: &str,
        content_encoding: &str,
    ) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let host = event.host.to_ascii_lowercase();
        let status = event.status;
        let rt = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let route_fam = resource_family(&rt);
        let tclient = Self::transport_client(event);
        let is_static_ext = has_static_asset_extension(&event.path);
        let mut granted_delta = 0u64;

        let mut sh = self.shards[host_shard(&host)].lock();
        let (mut subject, _) = sh.resolve_subject(event, &tclient);
        let slots = sh.extract_slots(event, &subject);

        if let Some(hdrs) = response_headers {
            let mut fams = vec![route_fam.clone()];
            for s in &slots {
                if !fams.contains(&s.family) {
                    fams.push(s.family.clone());
                }
            }
            let (mut cc, mut vary) = (String::new(), String::new());
            for (k, v) in hdrs {
                if k.eq_ignore_ascii_case("cache-control") {
                    cc = v.to_ascii_lowercase();
                } else if k.eq_ignore_ascii_case("vary") {
                    vary = v.to_ascii_lowercase();
                }
            }
            for tf in fams {
                let st = sh.get_or_create_stat(&tf, self.max_ids_per_route);
                if cc.contains("public") {
                    st.cache_public += 1;
                }
                if cc.contains("private") || cc.contains("no-store") {
                    st.cache_private += 1;
                }
                if vary.contains("authorization") || vary.contains("cookie") {
                    st.vary_auth += 1;
                }
            }
        }

        let has_leaf_or_query = slots.iter().any(|s| s.is_leaf || s.is_query);
        let target_slots: Vec<&SlotExtraction> = if has_leaf_or_query {
            slots.iter().filter(|s| s.is_leaf || s.is_query).collect()
        } else {
            slots.iter().collect()
        };

        if matches!(status, 403 | 404) {
            if !target_slots.is_empty() {
                let wk = Self::window_key(event, &subject);
                let now = event.ts;
                let cutoff = now - self.unseen_enum_window_sec;
                let host_2xx = if let Some(hdq) = sh.host_success_window.get_mut(&wk) {
                    while hdq.front().map_or(false, |&t| t < cutoff) {
                        hdq.pop_front();
                    }
                    hdq.len()
                } else {
                    0
                };
                for slot in target_slots {
                    let has_cap = !subject.is_empty()
                        && sh.has_same_principal_cap(&subject, &slot.family, &slot.obj_id, &tclient);
                    if !has_cap {
                        let ek = (wk.clone(), slot.family.clone());
                        if !sh.error_window.contains(&ek) {
                            sh.error_window.put(ek.clone(), VecDeque::new());
                        }
                        let edq = sh.error_window.get_mut(&ek).unwrap();
                        if edq.len() >= 32 {
                            edq.pop_front();
                        }
                        edq.push_back((now, slot.obj_id.clone(), status));
                        if host_2xx >= 2 {
                            let st = sh.get_or_create_stat(&slot.family, self.max_ids_per_route);
                            if status == 403 {
                                st.resp_403 += 1;
                            } else {
                                st.resp_404 += 1;
                            }
                        }
                    }
                }
            }
            return;
        }

        if !(200..309).contains(&status) {
            return;
        }

        let now = event.ts;
        if (200..300).contains(&status) && !is_static_ext {
            let wk_s = Self::window_key(event, &subject);
            let cutoff_s = now - self.unseen_enum_window_sec;
            if !sh.host_success_window.contains(&wk_s) {
                sh.host_success_window.put(wk_s.clone(), VecDeque::new());
            }
            let hdq = sh.host_success_window.get_mut(&wk_s).unwrap();
            while hdq.front().map_or(false, |&t| t < cutoff_s) {
                hdq.pop_front();
            }
            if hdq.len() >= 64 {
                hdq.pop_front();
            }
            hdq.push_back(now);
            for slot in &target_slots {
                let sk = (wk_s.clone(), slot.family.clone());
                if !sh.success_window.contains(&sk) {
                    sh.success_window.put(sk.clone(), VecDeque::new());
                }
                let sdq = sh.success_window.get_mut(&sk).unwrap();
                while sdq.front().map_or(false, |e| e.0 < cutoff_s) {
                    sdq.pop_front();
                }
                if sdq.len() >= 64 {
                    sdq.pop_front();
                }
                sdq.push_back((now, slot.obj_id.clone()));
                sh.get_or_create_stat(&slot.family, self.max_ids_per_route).resp_2xx += 1;
            }
        }

        let bp_raw = event.bearer_principal.as_deref().unwrap_or("");
        if event.actor_id.as_deref().map_or(true, |s| s.is_empty())
            && event.session_id.as_deref().map_or(true, |s| s.is_empty())
            && is_opaque_subject(bp_raw)
        {
            subject = sh.record_accepted_opaque(&host, &tclient, bp_raw, self.max_ids_per_session);
        }
        if subject.is_empty() {
            return;
        }
        let wk = Self::window_key(event, &subject);

        if !is_static_ext {
            let is_post = event.method.eq_ignore_ascii_case("POST");
            for (slot_idx, slot) in slots.iter().enumerate() {
                sh.record_slot_owner_2xx(
                    &slot.family,
                    &slot.obj_id,
                    &subject,
                    false,
                    &tclient,
                    &host,
                    self.max_ids_per_route,
                    self.shared_owner_threshold,
                );
                if (200..300).contains(&status)
                    && is_post
                    && !slot.is_terminal
                    && !slot.is_query
                    && slot_idx > 0
                {
                    let stable_cur: Vec<String> = sh
                        .stats
                        .peek(&slot.family)
                        .and_then(|st| st.raw_2xx_principals.peek(&slot.obj_id))
                        .map(|s| {
                            s.iter()
                                .filter(|sub| !is_opaque_subject(sub))
                                .cloned()
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    if stable_cur.len() >= 2 {
                        let mut has_par = false;
                        for pslot in &slots[..slot_idx] {
                            let p_pfx = format!("{}/", pslot.family.trim_end_matches('/'));
                            if pslot.family != slot.family && slot.family.starts_with(&p_pfx) {
                                let par_ok = sh
                                    .stats
                                    .peek(&pslot.family)
                                    .and_then(|pst| pst.raw_2xx_principals.peek(&pslot.obj_id))
                                    .map_or(false, |praw| {
                                        let stable_par_cnt =
                                            praw.iter().filter(|sub| !is_opaque_subject(sub)).count();
                                        stable_par_cnt >= 2
                                            && praw.iter().any(|s| {
                                                !is_opaque_subject(s)
                                                    && sh.is_same_principal(&subject, s, &tclient, &host)
                                            })
                                    });
                                if par_ok {
                                    has_par = true;
                                    break;
                                }
                            }
                        }
                        if has_par {
                            let ok = (slot.family.clone(), slot.obj_id.clone());
                            if !sh.id_owners.contains(&ok) {
                                sh.id_owners.put(ok.clone(), SmallOwners::new());
                            }
                            let owners = sh.id_owners.get_mut(&ok).unwrap();
                            for s in stable_cur {
                                owners_insert(owners, s, 4);
                            }
                            if let Some(vset) = sh.cross_owner_victims.get_mut(&wk) {
                                vset.remove(&(slot.family.clone(), slot.obj_id.clone()));
                            }
                        }
                    }
                }
            }
            for slot in &target_slots {
                let same_or_none = sh
                    .id_owners
                    .peek(&(slot.family.clone(), slot.obj_id.clone()))
                    .map_or(true, |owners| {
                        owners.is_empty()
                            || owners.iter().any(|o| sh.is_same_principal(&subject, o, &tclient, &host))
                    });
                if same_or_none {
                    if let Some(edq) = sh.error_window.get_mut(&(wk.clone(), slot.family.clone())) {
                        edq.retain(|item| item.1 != slot.obj_id);
                    }
                }
            }
        }

        if !is_static_ext
            && (status == 201
                || (matches!(event.method.to_ascii_uppercase().as_str(), "POST" | "PUT") && matches!(status, 200 | 204)))
        {
            for slot in &slots {
                if !slot.is_leaf {
                    continue;
                }
                if status == 201 || id_entropy_bits(&slot.obj_id) >= 96.0 {
                    let allow_grant = sh
                        .id_owners
                        .peek(&(slot.family.clone(), slot.obj_id.clone()))
                        .map_or(true, |owners| {
                            owners.is_empty()
                                || (slot.is_terminal
                                    && owners.iter().any(|o| sh.is_same_principal(&subject, o, &tclient, &host)))
                        });
                    if allow_grant {
                        if sh.grant_capability(
                            &subject,
                            &slot.family,
                            &slot.obj_id,
                            &tclient,
                            &host,
                            self.max_ids_per_session,
                            self.max_ids_per_route,
                            self.shared_owner_threshold,
                        ) {
                            granted_delta += 1;
                        }
                        sh.prune_resolved_id(&wk, &slot.family, &slot.obj_id);
                    }
                }
            }
        }

        let mut tokens: Vec<(String, String, Option<String>)> = Vec::new();
        let mut eff_ct = content_type.to_string();
        let mut eff_ce = content_encoding.to_string();
        if let Some(hdrs) = response_headers {
            for (k, v) in hdrs {
                if k.eq_ignore_ascii_case("location") {
                    for (lfam, cid) in extract_slot_pairs_from_url(v, &route_fam) {
                        tokens.push(("header.location".into(), cid, Some(lfam)));
                    }
                } else if k.eq_ignore_ascii_case("content-location") {
                    for (lfam, cid) in extract_slot_pairs_from_url(v, &route_fam) {
                        tokens.push(("header.content-location".into(), cid, Some(lfam)));
                    }
                } else if eff_ct.is_empty() && k.eq_ignore_ascii_case("content-type") {
                    eff_ct = v.clone();
                } else if eff_ce.is_empty() && k.eq_ignore_ascii_case("content-encoding") {
                    eff_ce = v.clone();
                }
            }
        }

        let body = if !response_body.is_empty() {
            response_body
        } else {
            &event.response_body
        };
        if !body.is_empty() && !is_static_ext {
            for (spath, tok) in extract_response_tokens(body, &eff_ct, 65_536, 128) {
                tokens.push((spath, tok, None));
            }
        }

        for (spath, tok, explicit_fam) in tokens {
            let Some(cleaned) = clean_obj_id(&tok) else { continue };
            sh.record_recent_token(&subject, &rt, &spath, &cleaned, now, self.max_ids_per_session);
            let target_fams: Option<Vec<String>> = sh
                .flow_edges
                .peek(&(rt.clone(), spath.clone()))
                .map(|s| s.iter().cloned().collect());
            if let Some(tfams) = target_fams {
                for tfam in tfams {
                    if sh.grant_capability(
                        &subject,
                        &tfam,
                        &cleaned,
                        &tclient,
                        &host,
                        self.max_ids_per_session,
                        self.max_ids_per_route,
                        self.shared_owner_threshold,
                    ) {
                        granted_delta += 1;
                    }
                    sh.prune_resolved_id(&wk, &tfam, &cleaned);
                }
            } else if spath.starts_with("header.") {
                let tfam = explicit_fam.unwrap_or_else(|| route_fam.clone());
                if sh.grant_capability(
                    &subject,
                    &tfam,
                    &cleaned,
                    &tclient,
                    &host,
                    self.max_ids_per_session,
                    self.max_ids_per_route,
                    self.shared_owner_threshold,
                ) {
                    granted_delta += 1;
                }
                sh.prune_resolved_id(&wk, &tfam, &cleaned);
            }
        }
        drop(sh);
        if granted_delta > 0 {
            self.capabilities_granted_total.fetch_add(granted_delta, Ordering::Relaxed);
        }
    }

    pub fn sweep_expired(&self, now_ts: f64) -> usize {
        let win_cutoff = now_ts - self.unseen_enum_window_sec;
        let flow_cutoff = now_ts - self.flow_token_ttl_sec;
        let mut evicted = 0usize;

        for shard in &self.shards {
            let mut sh = shard.lock();

            let mut empty_unseen = Vec::new();
            for (k, dq) in sh.unseen_window.iter_mut() {
                while dq.front().map_or(false, |e| e.0 < win_cutoff) {
                    dq.pop_front();
                }
                if dq.is_empty() {
                    empty_unseen.push(k.clone());
                }
            }
            for k in empty_unseen {
                sh.unseen_window.pop(&k);
                evicted += 1;
            }

            let mut empty_err = Vec::new();
            for (k, dq) in sh.error_window.iter_mut() {
                while dq.front().map_or(false, |e| e.0 < win_cutoff) {
                    dq.pop_front();
                }
                if dq.is_empty() {
                    empty_err.push(k.clone());
                }
            }
            for k in empty_err {
                sh.error_window.pop(&k);
                evicted += 1;
            }

            let mut empty_ok = Vec::new();
            for (k, dq) in sh.success_window.iter_mut() {
                while dq.front().map_or(false, |e| e.0 < win_cutoff) {
                    dq.pop_front();
                }
                if dq.is_empty() {
                    empty_ok.push(k.clone());
                }
            }
            for k in empty_ok {
                sh.success_window.pop(&k);
                evicted += 1;
            }

            let mut empty_hok = Vec::new();
            for (k, dq) in sh.host_success_window.iter_mut() {
                while dq.front().map_or(false, |&t| t < win_cutoff) {
                    dq.pop_front();
                }
                if dq.is_empty() {
                    empty_hok.push(k.clone());
                }
            }
            for k in empty_hok {
                sh.host_success_window.pop(&k);
                evicted += 1;
            }

            let mut empty_tok_subs = Vec::new();
            for (sub, rmap) in sh.recent_response_tokens.iter_mut() {
                let expired_toks: Vec<String> = rmap
                    .iter()
                    .filter(|(_, (_, _, ts))| *ts < flow_cutoff)
                    .map(|(tok, _)| tok.clone())
                    .collect();
                for tok in expired_toks {
                    rmap.pop(&tok);
                    evicted += 1;
                }
                if rmap.is_empty() {
                    empty_tok_subs.push(sub.clone());
                }
            }
            for sub in empty_tok_subs {
                sh.recent_response_tokens.pop(&sub);
                evicted += 1;
            }
        }
        evicted
    }

    pub fn entry_count(&self) -> usize {
        let mut total = 0usize;
        for shard in &self.shards {
            let sh = shard.lock();
            total += sh.stats.len() + sh.session_caps.len() + sh.id_owners.len() + sh.opaque_owners_idx.len();
        }
        total
    }

    #[cfg(test)]
    pub(crate) fn max_opaque_index_sizes(&self) -> (usize, usize) {
        let mut max_owners = 0usize;
        let mut max_issuers = 0usize;
        for shard in &self.shards {
            let sh = shard.lock();
            for (_, s) in sh.opaque_owners_idx.iter() {
                max_owners = max_owners.max(s.len());
            }
            for (_, s) in sh.opaque_issuers_idx.iter() {
                max_issuers = max_issuers.max(s.len());
            }
        }
        (max_owners, max_issuers)
    }
}
