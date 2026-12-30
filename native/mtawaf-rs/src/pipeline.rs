use crate::active_defense::ActiveDefenseEngine;
use crate::backtest::{DecisionSnapshot, HistoricalBacktestGate};
use crate::capability::CapabilityTracker;
use crate::cohort::CohortCampaignEngine;
use crate::coraza::{EmbeddedCorazaConfig, EmbeddedCorazaEngine};
use crate::crs_abuse::{BurstAbuseTracker, CrsDisambiguator, RouteBaselineStore, CORAZA_HIT_SCORE};
use crate::geo::{MaxMindGeoResolver, StaticGeoResolver, DEFAULT_VPN_DC_ASNS};
use crate::normalizer::{
    decompress_bounded, extract_bearer_principal, extract_hashed_session_id, is_static_asset, normalize_route,
};
use crate::payload_ml::{PayloadMlConfig, PayloadMlEngine};
use crate::policy::{apply_exceptions, combine_decision, parse_yaml_section, reason_capability_key, PolicyConfig};
use crate::protocol::ProtocolEnvelopeEngine;
use crate::schema::{ClientKind, CorazaSignal, Decision, DecisionExplain, DecisionTier, GeoInfo, Reason, RequestEvent};
use crate::sqlite::{DbOp, StateDb};
use crate::summarizer::{AsyncCampaignSummarizer, CampaignBrief};
use crate::ueba::{HostModel, UebaEngine, UebaStore};
use ahash::{AHashMap, RandomState};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

static RECON_PROBE_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|/)(?:admin|actuator|debug|internal|swagger|openapi|api-docs|graphql|graphiql|console|server-status|server-info|phpinfo|metrics|config|backup|dump|export|\.well-known/(?:security|openid)|v1/admin|manage)(?:/|$|\.)")
        .unwrap()
});

const LATENCY_RING_SIZE: usize = 2048;
const EARNED_REGULAR_SHARDS: usize = 64;
const EARNED_REGULAR_PER_SHARD: usize = 782; // ~50,048 total
const REQ_CORR_SHARDS: usize = 16;
const REQ_CORR_PER_SHARD: usize = 256; // 4,096 total

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct GeoSectionConfig {
    city_mmdb: Option<String>,
    asn_mmdb: Option<String>,
    vpn_datacenter_asns: Option<Vec<u32>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct CrsSectionConfig {
    model_dir: Option<String>,
    gbdt_model_path: Option<String>,
}

impl CrsSectionConfig {
    fn resolved_model_dir(&self) -> String {
        self.model_dir
            .as_deref()
            .or(self.gbdt_model_path.as_deref())
            .unwrap_or("")
            .trim()
            .to_string()
    }
}

#[inline]
fn earned_shard(ip: &str, host: &str) -> usize {
    let mut h = ahash::AHasher::default();
    ip.hash(&mut h);
    for b in host.bytes() {
        b.to_ascii_lowercase().hash(&mut h);
    }
    (h.finish() as usize) & (EARNED_REGULAR_SHARDS - 1)
}

#[inline]
fn req_corr_shard(req_id: &str) -> usize {
    let mut h = ahash::AHasher::default();
    req_id.hash(&mut h);
    (h.finish() as usize) & (REQ_CORR_SHARDS - 1)
}

pub enum GeoBackend {
    Static(StaticGeoResolver),
    MaxMind(MaxMindGeoResolver),
}

impl GeoBackend {
    pub fn resolve(&self, ip: &str) -> Option<GeoInfo> {
        match self {
            GeoBackend::Static(s) => s.resolve(ip),
            GeoBackend::MaxMind(m) => m.resolve(ip),
        }
    }
}

struct LatencyRing {
    slots: Box<[AtomicU64]>,
    cursor: AtomicUsize,
}

impl LatencyRing {
    fn new() -> Self {
        let slots: Vec<AtomicU64> = (0..LATENCY_RING_SIZE).map(|_| AtomicU64::new(0)).collect();
        Self {
            slots: slots.into_boxed_slice(),
            cursor: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn record_ms(&self, ms: f64) {
        let bits = ms.to_bits();
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) & (LATENCY_RING_SIZE - 1);
        self.slots[idx].store(bits, Ordering::Relaxed);
    }

    fn percentiles_ms(&self) -> (f64, f64) {
        let count = self.cursor.load(Ordering::Relaxed).min(LATENCY_RING_SIZE);
        if count == 0 {
            return (0.0, 0.0);
        }
        let mut vals = Vec::with_capacity(count);
        for i in 0..count {
            vals.push(f64::from_bits(self.slots[i].load(Ordering::Relaxed)));
        }
        vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let p50 = vals[vals.len() / 2];
        let p99 = vals[(vals.len() - 1).min((vals.len() as f64 * 0.99) as usize)];
        (p50, p99)
    }
}

pub struct PrecomputedSignals {
    pub decompressed_body: Option<String>,
    pub decompressed_ok: bool,
    pub payload_score: f64,
    pub payload_reasons: Vec<Reason>,
    pub payload_inspected: bool,
    pub embedded_status: Option<i32>,
    pub embedded_reasons: Vec<Reason>,
}

#[derive(Default)]
struct MetricsCounters {
    reason_counts: AHashMap<Cow<'static, str>, u64>,
    suppressed_by_exception: AHashMap<String, u64>,
    profile_decisions: AHashMap<(String, String), u64>,
}

#[inline]
fn tier_idx(t: DecisionTier) -> usize {
    match t {
        DecisionTier::Allow => 0,
        DecisionTier::Watch => 1,
        DecisionTier::Alert => 2,
        DecisionTier::StepUp => 3,
        DecisionTier::Throttle => 4,
        DecisionTier::Block => 5,
    }
}

const TIER_NAMES: [&str; 6] = ["allow", "watch", "alert", "step_up", "throttle", "block"];

pub struct MtawafPipeline {
    pub cfg: ArcSwap<PolicyConfig>,
    internal_nets: ArcSwap<Vec<IpNet>>,
    internal_ip_cache: Mutex<AHashMap<String, bool>>,
    pub geo: Arc<GeoBackend>,
    pub db: Arc<StateDb>,
    pub route_baselines: Arc<RouteBaselineStore>,
    pub crs_disambiguator: ArcSwap<CrsDisambiguator>,
    pub crs_model_dir: Mutex<String>,
    pub capability_tracker: Arc<CapabilityTracker>,
    pub burst_tracker: Arc<BurstAbuseTracker>,
    pub payload_engine: ArcSwap<PayloadMlEngine>,
    pub ueba_store: Arc<UebaStore>,
    pub ueba_engine: Arc<UebaEngine>,
    pub protocol_engine: Arc<ProtocolEnvelopeEngine>,
    pub embedded_coraza: ArcSwap<Option<Arc<EmbeddedCorazaEngine>>>,
    pub active_defense: Arc<ActiveDefenseEngine>,
    pub backtest_gate: Arc<HistoricalBacktestGate>,
    pub cohort_engine: Arc<CohortCampaignEngine>,
    pub summarizer: Arc<AsyncCampaignSummarizer>,
    earned_regular: Box<[Mutex<LruCache<(String, String), [u64; 3], RandomState>>]>,
    req_corr: Box<[Mutex<LruCache<String, (bool, i32), RandomState>>]>,
    pub total_events: AtomicU64,
    pub upstream_blocked_total: AtomicU64,
    tier_counts: [AtomicU64; 6],
    intended_counts: [AtomicU64; 6],
    metrics: Mutex<MetricsCounters>,
    latency_ring: LatencyRing,
}

impl MtawafPipeline {
    pub fn new(cfg: PolicyConfig) -> Result<Self, String> {
        let internal_nets: Vec<IpNet> = cfg
            .internal_cidrs
            .iter()
            .filter_map(|c| c.parse::<IpNet>().ok().or_else(|| c.parse::<IpAddr>().ok().map(IpNet::from)))
            .collect();

        let geo_cfg: GeoSectionConfig = parse_yaml_section(cfg.geo.as_ref());
        let city_mmdb = geo_cfg.city_mmdb.as_deref().filter(|s| !s.is_empty());
        let asn_mmdb = geo_cfg.asn_mmdb.as_deref().filter(|s| !s.is_empty());
        let vpn_asns: Vec<u32> = geo_cfg
            .vpn_datacenter_asns
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_VPN_DC_ASNS.to_vec());
        let geo = if city_mmdb.is_some() || asn_mmdb.is_some() {
            Arc::new(GeoBackend::MaxMind(MaxMindGeoResolver::open(
                city_mmdb,
                asn_mmdb,
                &vpn_asns,
                16_384,
                None,
            )))
        } else {
            Arc::new(GeoBackend::Static(StaticGeoResolver::new(&vpn_asns)))
        };

        let db = Arc::new(StateDb::open(&cfg.state_db_path)?);
        let route_baselines = Arc::new(RouteBaselineStore::new(20_000));
        if !db.is_memory() {
            let rows = db.load_all_route_baselines();
            if !rows.is_empty() {
                route_baselines.load_rows(rows, true);
            }
        }

        let crs_cfg: CrsSectionConfig = parse_yaml_section(cfg.crs_abuse.as_ref());
        let crs_model_dir = crs_cfg.resolved_model_dir();
        let crs_dis = if !crs_model_dir.is_empty() && Path::new(&crs_model_dir).exists() {
            CrsDisambiguator::load_bundle(&crs_model_dir, Arc::clone(&route_baselines))?
        } else {
            CrsDisambiguator::new(Arc::clone(&route_baselines), None, String::new())
        };

        let capability_tracker = Arc::new(CapabilityTracker::new(cfg.capability.as_ref()));
        let burst_tracker = Arc::new(BurstAbuseTracker::new(
            cfg.crs_abuse.as_ref(),
            Arc::clone(&route_baselines),
            100_000,
            10_000,
        ));

        let payload_cfg = PayloadMlConfig::from_yaml(cfg.payload_ml.as_ref());
        let payload_engine = Arc::new(PayloadMlEngine::from_config(&payload_cfg, None)?);

        let ueba_store = Arc::new(UebaStore::open(Arc::clone(&db), 50_000, 256));
        let ueba_engine = Arc::new(UebaEngine::new(Arc::clone(&ueba_store), cfg.ueba.as_ref()));

        let protocol_engine = Arc::new(ProtocolEnvelopeEngine::from_yaml(cfg.protocol.as_ref()));

        let emb_cfg = EmbeddedCorazaConfig::from_yaml(cfg.embedded_coraza.as_ref());
        let embedded_coraza = if emb_cfg.enabled {
            Some(Arc::new(EmbeddedCorazaEngine::from_config(&emb_cfg, None)?))
        } else {
            None
        };

        let active_defense = Arc::new(ActiveDefenseEngine::from_yaml(cfg.active_defense.as_ref(), Some(&db))?);

        let backtest_gate = Arc::new(HistoricalBacktestGate::from_yaml(cfg.backtest.as_ref()));
        burst_tracker.set_backtest_gate(Arc::clone(&backtest_gate));

        let cohort_engine = Arc::new(CohortCampaignEngine::from_yaml(cfg.cohort.as_ref()));

        let summarizer = Arc::new(AsyncCampaignSummarizer::from_yaml(cfg.summarizer.as_ref()));

        let er_cap = NonZeroUsize::new(EARNED_REGULAR_PER_SHARD).unwrap();
        let earned_regular: Box<[Mutex<LruCache<(String, String), [u64; 3], RandomState>>]> = (0..EARNED_REGULAR_SHARDS)
            .map(|_| Mutex::new(LruCache::with_hasher(er_cap, RandomState::new())))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        if !db.is_memory() {
            if let Some(raw_ring) = db.get_kv("backtest_ring_v1") {
                if let Ok(v) = serde_json::from_str::<Value>(&raw_ring) {
                    backtest_gate.buffer.load_snapshot_json(&v);
                }
            }
            if let Some(raw_cohorts) = db.get_kv("cohort_mitigations_v1") {
                if let Ok(v) = serde_json::from_str::<Value>(&raw_cohorts) {
                    active_defense.load_active_cohorts(&v, current_unix_ts());
                }
            }
            if let Some(raw_trust) = db.get_kv("earned_regular_v1") {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&raw_trust) {
                    for row in arr {
                        if let Some(r) = row.as_array() {
                            if r.len() >= 4 {
                                let ip_v = r[0].as_str().unwrap_or("").to_string();
                                let host_v = r[1].as_str().unwrap_or("").to_ascii_lowercase();
                                let c_common = r[2].as_u64().unwrap_or(0);
                                let bad_v = r[3].as_u64().unwrap_or(0);
                                let c_rare = r.get(4).and_then(Value::as_u64).unwrap_or(0);
                                if !ip_v.is_empty() && !host_v.is_empty() && bad_v == 0 && (c_common >= 10 || c_rare >= 25) {
                                    let sh = earned_shard(&ip_v, &host_v);
                                    earned_regular[sh].lock().put((ip_v, host_v), [c_common, bad_v, c_rare]);
                                }
                            }
                        }
                    }
                }
            }
        }
        let rc_cap = NonZeroUsize::new(REQ_CORR_PER_SHARD).unwrap();
        let req_corr: Box<[Mutex<LruCache<String, (bool, i32), RandomState>>]> = (0..REQ_CORR_SHARDS)
            .map(|_| Mutex::new(LruCache::with_hasher(rc_cap, RandomState::new())))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Ok(Self {
            cfg: ArcSwap::from_pointee(cfg),
            internal_nets: ArcSwap::from_pointee(internal_nets),
            internal_ip_cache: Mutex::new(AHashMap::new()),
            geo,
            db,
            route_baselines,
            crs_disambiguator: ArcSwap::from_pointee(crs_dis),
            crs_model_dir: Mutex::new(crs_model_dir),
            capability_tracker,
            burst_tracker,
            payload_engine: ArcSwap::from(payload_engine),
            ueba_store,
            ueba_engine,
            protocol_engine,
            embedded_coraza: ArcSwap::from_pointee(embedded_coraza),
            active_defense,
            backtest_gate,
            cohort_engine,
            summarizer,
            earned_regular,
            req_corr,
            total_events: AtomicU64::new(0),
            upstream_blocked_total: AtomicU64::new(0),
            tier_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            intended_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            metrics: Mutex::new(MetricsCounters::default()),
            latency_ring: LatencyRing::new(),
        })
    }

    #[inline]
    pub fn current_cfg(&self) -> Arc<PolicyConfig> {
        self.cfg.load_full()
    }

    fn is_internal_ip(&self, ip: &str) -> bool {
        {
            let c = self.internal_ip_cache.lock();
            if let Some(&res) = c.get(ip) {
                return res;
            }
        }
        let nets = self.internal_nets.load();
        let res = ip
            .parse::<IpAddr>()
            .map_or(false, |addr| nets.iter().any(|n| n.contains(&addr)));
        let mut c = self.internal_ip_cache.lock();
        if c.len() >= 32_768 {
            c.clear();
        }
        c.insert(ip.to_string(), res);
        res
    }

    pub fn enrich_event(&self, event: &mut RequestEvent) {
        if event.route_template.is_empty() {
            let (rt, rid) = normalize_route(&event.path);
            event.route_template = rt;
            if event.extracted_resource_id.is_empty() {
                event.extracted_resource_id = rid;
            }
        }
        if event.session_id.as_deref().map_or(true, |s| s.is_empty()) && !event.headers.is_empty() {
            event.session_id = extract_hashed_session_id(&event.host, &event.path, &event.headers, None);
        }
        if event.bearer_principal.as_deref().map_or(true, |s| s.is_empty())
            && (!event.headers.is_empty() || !event.query.is_empty())
        {
            event.bearer_principal = extract_bearer_principal(&event.headers, &event.query);
        }
        if event.geo.is_none() {
            event.geo = self.geo.resolve(&event.client_ip);
        }
        if event.client_kind == ClientKind::Other {
            if !self.internal_nets.load().is_empty() && self.is_internal_ip(&event.client_ip) {
                event.client_kind = ClientKind::Internal;
            } else {
                let sh = earned_shard(&event.client_ip, &event.host);
                let mut er = self.earned_regular[sh].lock();
                if let Some(&rec) = er.get(&(event.client_ip.clone(), event.host.to_ascii_lowercase())) {
                    if rec[1] == 0 && (rec[0] >= 10 || rec[2] >= 25) {
                        event.client_kind = ClientKind::Regular;
                    }
                }
            }
        }
    }

    pub fn calibrate_benign(&self, events: &mut [RequestEvent]) {
        let mut id_windows: AHashMap<(String, String, String), ahash::AHashSet<String>> = AHashMap::new();
        for ev in events.iter_mut() {
            self.enrich_event(ev);
            self.route_baselines.observe_benign(ev);
            if !ev.extracted_resource_id.is_empty() {
                let k = (
                    ev.entity_key(),
                    ev.host.to_ascii_lowercase(),
                    ev.route_template.clone(),
                );
                id_windows
                    .entry(k)
                    .or_default()
                    .insert(ev.extracted_resource_id.clone());
            }
            let _ = self.ueba_engine.score_and_update(ev, true, true);
            {
                let hm_arc = self.ueba_store.get_host_model(&ev.host);
                let mut hm = hm_arc.write();
                hm.observe_status(ev.status);
                if !ev.headers.is_empty() && ev.status < 400 {
                    hm.observe_envelope(&ev.method, &ev.route_template, &ev.headers, ev.body.len());
                }
            }
            if ev.status < 400
                && !(ev.coraza.blocked || ev.coraza.listed_block)
                && !is_static_asset(&ev.method, &ev.path, &ev.query)
            {
                self.backtest_gate.record_benign(ev);
            }
        }
        for ((_, host, route), ids) in id_windows {
            self.route_baselines.observe_actor_route_ids(&host, &route, ids.len());
        }
    }

    fn update_earned_trust(&self, event: &RequestEvent, intended: DecisionTier, eff_crs: Option<i32>) {
        if event.client_kind == ClientKind::Internal || is_static_asset(&event.method, &event.path, &event.query) {
            return;
        }
        let sh = earned_shard(&event.client_ip, &event.host);
        let key = (event.client_ip.clone(), event.host.to_ascii_lowercase());
        let crs_val = eff_crs.unwrap_or(event.coraza.total_score);
        let is_param_404 = event.status == 404
            && !event.extracted_resource_id.is_empty()
            && crs_val == 0
            && intended == DecisionTier::Allow
            && (self.burst_tracker.has_route_creation(&event.client_ip, &event.route_template, event.ts)
                || self.capability_tracker.has_any_family_capability(event));

        let is_bad = (matches!(event.status, 401 | 403 | 404 | 422) && !is_param_404)
            || crs_val > 0
            || intended != DecisionTier::Allow;

        if !is_bad && (200..300).contains(&event.status) {
            if !event.extracted_resource_id.is_empty()
                && event.status != 201
                && !self.capability_tracker.has_granted_capability(event, &event.extracted_resource_id)
                && self.burst_tracker.distinct_route_ids(&event.client_ip, &event.route_template, event.ts) >= 5
            {
                return;
            }
        }

        let is_rare = if !is_bad && (200..300).contains(&event.status) {
            let hm_arc = self.ueba_store.get_host_model(&event.host);
            let hm = hm_arc.read();
            hm.n_events >= 200 && hm.route_surprisal(&event.method, &event.route_template) >= 7.0
        } else {
            false
        };

        let mut er = self.earned_regular[sh].lock();
        if !er.contains(&key) {
            er.put(key.clone(), [0, 0, 0]);
        }
        let rec = er.get_mut(&key).unwrap();
        if is_bad {
            rec[1] += 1;
            if rec[0] < 10 && rec[1] >= 2 {
                rec[0] = 0;
                rec[2] = 0;
            }
        } else if (200..300).contains(&event.status) {
            if !is_rare {
                rec[0] += 1;
            } else if rec[1] == 0 {
                rec[2] += 1;
            }
        }
    }

    fn split_embedded_reasons(emb_rs: &[Reason]) -> (f64, f64) {
        let mut waf_body_sc = 0.0_f64;
        let mut static_sc = 0.0_f64;
        for r in emb_rs {
            if matches!(r.code.as_ref(), "PROTOCOL_BODY_LIMIT_EXCEEDED" | "PROTOCOL_MALFORMED_BODY") && r.score >= 0.90 {
                waf_body_sc = waf_body_sc.max(r.score);
            } else {
                static_sc = static_sc.max(r.score);
            }
        }
        (waf_body_sc, static_sc)
    }

    fn compute_effective_crs(
        &self,
        event: &RequestEvent,
        crs_score: f64,
        payload_score: f64,
        hard_p: f64,
        soft_p: f64,
        _had_env_dev: bool,
    ) -> i32 {
        let raw = event.coraza.total_score;
        if raw <= 0 {
            if !event.client_kind.is_trusted() {
                let cfg = self.cfg.load();
                let nat = payload_score.max(hard_p).max(soft_p);
                if nat >= cfg.alert_score_threshold {
                    return 5;
                } else if nat >= cfg.watch_score_threshold {
                    return 4;
                } else if payload_score >= 0.17 || soft_p >= cfg.watch_score_threshold {
                    return 3;
                }
            }
            return 0;
        }
        if event.coraza.blocked || event.coraza.listed_block {
            return raw;
        }
        if !(crs_score > 0.20 || payload_score >= 0.25) {
            return 0;
        }
        let rids: Vec<i32> = event.coraza.matched_rules.iter().map(|&(r, _)| r as i32).collect();
        let fp_prior = self.route_baselines.known_fp_ratio(&event.host, &event.route_template, &rids);
        let weighted = (raw as f64 * (1.0 - 0.85 * fp_prior)).round_ties_even() as i32;
        let floor = if crs_score >= self.cfg.load().alert_score_threshold { 1 } else { 0 };
        weighted.max(floor)
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_decision(
        &self,
        event: &RequestEvent,
        prev_route: &str,
        crs_score: f64,
        burst_score: f64,
        ueba_score: f64,
        payload_score: f64,
        mut reasons: Vec<Reason>,
        protocol_score: f64,
        soft_protocol_score: f64,
        capability_score: f64,
        active_defense_score: f64,
        soft_active_defense_score: f64,
        cohort_score: f64,
        soft_cohort_score: f64,
        waf_body_score: f64,
    ) -> (DecisionTier, DecisionTier, f64, Vec<Reason>, DecisionExplain, PolicyConfig) {
        let base_cfg = self.cfg.load();
        let eff_cfg = if base_cfg.profiles.is_empty() {
            (**base_cfg).clone()
        } else {
            base_cfg.effective_for(event)
        };
        if !eff_cfg.capabilities.is_empty() {
            reasons.retain(|r| {
                eff_cfg.capabilities.mode_or_enforce(reason_capability_key(r))
                    != crate::policy::CapabilityMode::Off
            });
        }
        let mut explain = DecisionExplain::default();
        let (mut enforced, mut intended, mut risk_score) = combine_decision(
            &eff_cfg,
            event,
            crs_score,
            burst_score,
            ueba_score,
            payload_score,
            &reasons,
            protocol_score,
            soft_protocol_score,
            capability_score,
            active_defense_score,
            soft_active_defense_score,
            cohort_score,
            soft_cohort_score,
            waf_body_score,
            Some(&mut explain),
        );
        let mut matched_exc = Vec::new();
        if !eff_cfg.exceptions.is_empty() && intended != DecisionTier::Allow {
            let (ne, ni, nr, nr_list, exc_names) = apply_exceptions(
                &eff_cfg,
                event,
                prev_route,
                crs_score,
                burst_score,
                ueba_score,
                payload_score,
                reasons,
                enforced,
                intended,
                risk_score,
                protocol_score,
                soft_protocol_score,
                capability_score,
                active_defense_score,
                soft_active_defense_score,
                cohort_score,
                soft_cohort_score,
                waf_body_score,
                Some(&mut explain),
            );
            enforced = ne;
            intended = ni;
            risk_score = nr;
            reasons = nr_list;
            matched_exc = exc_names;
        }
        if !matched_exc.is_empty() || !eff_cfg.active_profile_name.is_empty() {
            let mut m = self.metrics.lock();
            for name in matched_exc {
                *m.suppressed_by_exception.entry(name).or_insert(0) += 1;
            }
            if !eff_cfg.active_profile_name.is_empty() {
                *m.profile_decisions
                    .entry((eff_cfg.active_profile_name.clone(), enforced.as_str().to_string()))
                    .or_insert(0) += 1;
            }
        }
        (enforced, intended, risk_score, reasons, explain, eff_cfg)
    }

    pub fn precompute_request_signals(
        &self,
        event: &mut RequestEvent,
        total_raw_body_len: Option<usize>,
    ) -> PrecomputedSignals {
        let (decompressed_body, decompressed_ok) = self.protocol_engine.try_decompress_body(event);
        let mut embedded_status = None;
        let mut embedded_reasons = Vec::new();

        if !(event.coraza.evaluated
            || event.coraza.total_score > 0
            || !event.coraza.matched_rules.is_empty()
            || event.coraza.blocked
            || event.coraza.listed_block)
        {
            if let Some(ref emb) = *self.embedded_coraza.load().as_ref() {
                if emb.is_enabled() {
                    let (cz_sig, est, ers) = emb.evaluate(
                        event,
                        total_raw_body_len,
                        decompressed_body.as_deref(),
                    );
                    event.coraza = cz_sig;
                    embedded_status = est;
                    embedded_reasons = ers;
                }
            }
        }
        let pe = self.payload_engine.load();
        let (payload_score, payload_reasons, payload_inspected) =
            pe.score_detailed(event, decompressed_body.as_deref());
        PrecomputedSignals {
            decompressed_body,
            decompressed_ok,
            payload_score,
            payload_reasons,
            payload_inspected,
            embedded_status,
            embedded_reasons,
        }
    }

    pub fn evaluate_request(
        &self,
        event: &mut RequestEvent,
        precomputed: Option<PrecomputedSignals>,
        precompute_ms: f64,
    ) -> Decision {
        let t0 = Instant::now();
        self.enrich_event(event);
        let base_cfg = self.cfg.load();
        let prev_route = if !base_cfg.exceptions.is_empty() {
            self.ueba_store.get_actor_cached_last_route(&event.entity_key())
        } else {
            String::new()
        };

        let pre = match precomputed {
            Some(p) => p,
            None => self.precompute_request_signals(event, None),
        };
        let (recent_4xx_rate, recent_crs_hits) = self.burst_tracker.peek_stats(&event.client_ip, event.ts);
        let crs_dis = self.crs_disambiguator.load();
        let (crs_score, crs_reasons) = crs_dis.score(
            event,
            recent_4xx_rate,
            recent_crs_hits,
            pre.payload_score,
            pre.payload_inspected,
        );
        let host_5xx_rate = self.ueba_store.get_host_model(&event.host).read().baseline_5xx_rate();
        let (burst_score, burst_reasons) = self.burst_tracker.peek_burst_score(
            event,
            host_5xx_rate,
            |ev, oid| self.capability_tracker.has_granted_capability(ev, oid),
            |ev| self.capability_tracker.has_any_family_capability(ev),
        );
        let (ueba_score, ueba_reasons) = self.ueba_engine.score_and_update(event, false, false);
        let (mut hard_p, soft_p, mut proto_reasons, had_env_dev) = {
            let hm_arc = self.ueba_store.get_host_model(&event.host);
            let hm = hm_arc.read();
            self.protocol_engine
                .score_request(event, &hm, pre.payload_score, crs_score, pre.decompressed_ok)
        };
        let mut waf_body_sc = 0.0;
        if !pre.embedded_reasons.is_empty() {
            let (wb, st) = Self::split_embedded_reasons(&pre.embedded_reasons);
            waf_body_sc = wb;
            hard_p = hard_p.max(st);
            proto_reasons.extend(pre.embedded_reasons);
        }

        let eff_crs = self.compute_effective_crs(event, crs_score, pre.payload_score, hard_p, soft_p, had_env_dev);
        event.last_had_env_dev = Some(had_env_dev);
        event.last_eff_crs = Some(eff_crs);
        if !event.request_id.is_empty() {
            let sh = req_corr_shard(&event.request_id);
            self.req_corr[sh].lock().put(event.request_id.clone(), (had_env_dev, eff_crs));
        }

        let (q_score, q_reasons) = self.active_defense.check_quarantine(event);
        let (c_score, c_reasons) = self.active_defense.check_canary_request(event);
        let (cm_hard, cm_soft, cm_reasons) = self.active_defense.check_cohort_mitigation(event);
        let ad_score = q_score.max(c_score);
        let (cap_score, cap_reasons) = self.capability_tracker.score_request(event);

        let mut reasons = Vec::with_capacity(
            crs_reasons.len()
                + burst_reasons.len()
                + pre.payload_reasons.len()
                + ueba_reasons.len()
                + proto_reasons.len()
                + q_reasons.len()
                + c_reasons.len()
                + cm_reasons.len()
                + cap_reasons.len(),
        );
        reasons.extend(crs_reasons);
        reasons.extend(burst_reasons);
        reasons.extend(pre.payload_reasons);
        reasons.extend(ueba_reasons);
        reasons.extend(proto_reasons);
        reasons.extend(q_reasons);
        reasons.extend(c_reasons);
        reasons.extend(cm_reasons);
        reasons.extend(cap_reasons);

        let (mut enforced, mut intended, risk_score, reasons, mut explain, eff_cfg) = self.finalize_decision(
            event,
            &prev_route,
            crs_score,
            burst_score,
            ueba_score,
            pre.payload_score,
            reasons,
            hard_p,
            soft_p,
            cap_score,
            ad_score,
            0.0,
            cm_hard,
            cm_soft,
            waf_body_sc,
        );
        if intended == DecisionTier::StepUp
            && crs_score
                .max(pre.payload_score)
                .max(hard_p)
                .max(waf_body_sc)
                .max(cap_score)
                .max(ad_score)
                .max(cm_hard)
                < eff_cfg.alert_score_threshold
            && self.active_defense.has_valid_clearance(event)
        {
            explain.override_msg = Some(format!(
                "{} lifted to allow: valid step-up clearance",
                intended.as_str()
            ));
            intended = DecisionTier::Allow;
            enforced = DecisionTier::Allow;
        }

        let snap = DecisionSnapshot {
            ts: event.ts,
            host: event.host.to_ascii_lowercase(),
            method: event.method.to_ascii_uppercase(),
            path: event.path.clone(),
            route_template: event.route_template.clone(),
            client_ip: event.client_ip.clone(),
            client_kind: event.client_kind,
            actor_id: event.actor_id.clone(),
            prev_route,
            coraza_total_score: event.coraza.total_score,
            coraza_blocked: event.coraza.blocked,
            coraza_listed_block: event.coraza.listed_block,
            crs_score,
            burst_score,
            ueba_score,
            payload_score: pre.payload_score,
            protocol_score: hard_p,
            soft_protocol_score: soft_p,
            capability_score: cap_score,
            active_defense_score: ad_score,
            soft_active_defense_score: 0.0,
            cohort_score: cm_hard,
            soft_cohort_score: cm_soft,
            waf_body_score: waf_body_sc,
            reasons: reasons
                .iter()
                .map(|r| (r.engine.clone(), r.code.clone(), r.score))
                .collect(),
            is_benign: !(event.coraza.blocked || event.coraza.listed_block)
                && event.client_kind.is_trusted()
                && intended == DecisionTier::Allow,
            enforced_tier: enforced,
            intended_tier: intended,
        };
        self.backtest_gate.decision_history.record(snap);

        let latency_ms = precompute_ms + t0.elapsed().as_secs_f64() * 1000.0;
        self.total_events.fetch_add(1, Ordering::Relaxed);
        self.latency_ring.record_ms(latency_ms);
        self.tier_counts[tier_idx(enforced)].fetch_add(1, Ordering::Relaxed);
        self.intended_counts[tier_idx(intended)].fetch_add(1, Ordering::Relaxed);
        if intended != DecisionTier::Allow && !reasons.is_empty() {
            let mut m = self.metrics.lock();
            for r in &reasons {
                *m.reason_counts.entry(r.code.clone()).or_insert(0) += 1;
            }
        }

        Decision {
            tier: enforced,
            intended_tier: intended,
            risk_score,
            crs_score,
            burst_score,
            ueba_score,
            payload_score: pre.payload_score,
            protocol_score: hard_p.max(soft_p).max(waf_body_sc),
            capability_score: cap_score,
            active_defense_score: ad_score.max(cm_hard),
            entity_key: event.entity_key(),
            host: event.host.clone(),
            route_template: event.route_template.clone(),
            reasons,
            shadow_mode: eff_cfg.shadow_mode,
            latency_ms,
            event_ts: event.ts,
            client_ip: event.client_ip.clone(),
            actor_id: event.actor_id.clone(),
            request_id: event.request_id.clone(),
            geo: event.geo.clone(),
            method: event.method.clone(),
            user_agent: event.user_agent.clone(),
            client_kind: event.client_kind.clone(),
            trace_id: event.trace_id.clone(),
            raw_path: event.path.clone(),
            raw_query: event.query.clone(),
            coraza_rules: event.coraza.matched_rules.iter().map(|&(r, _)| r).collect(),
            coraza_matched_data: event.coraza.matched_data.first().cloned().unwrap_or_default(),
            explain,
        }
    }

    pub fn observe_response(
        &self,
        event: &mut RequestEvent,
        status: i32,
        bytes_sent: i64,
        response_headers: Option<&[(String, String)]>,
    ) -> Decision {
        let t0 = Instant::now();
        self.enrich_event(event);
        event.status = status;
        event.bytes_sent = bytes_sent;
        self.capability_tracker
            .observe_response(event, response_headers, "", "", "");

        let base_cfg = self.cfg.load();
        let prev_route = if !base_cfg.exceptions.is_empty() {
            self.ueba_store.get_actor_cached_last_route(&event.entity_key())
        } else {
            String::new()
        };

        let inline_env_dev = event.last_had_env_dev.take();
        let inline_eff_crs = event.last_eff_crs.take();
        let popped = if !event.request_id.is_empty() {
            let sh = req_corr_shard(&event.request_id);
            self.req_corr[sh].lock().pop(&event.request_id)
        } else {
            None
        };
        let had_env_dev = inline_env_dev.or_else(|| popped.map(|p| p.0)).unwrap_or(false);
        let mut eff_crs = inline_eff_crs.or_else(|| popped.map(|p| p.1));
        if eff_crs.unwrap_or(0) == 0
            && !event.client_kind.is_trusted()
            && matches!(event.status, 401 | 403 | 404)
            && RECON_PROBE_PATH_RE.is_match(&event.path)
        {
            eff_crs = Some(4);
        }

        let hm_arc = self.ueba_store.get_host_model(&event.host);
        let host_5xx_rate = {
            let mut hm = hm_arc.write();
            hm.observe_status(event.status);
            if event.status < 400 && !event.headers.is_empty() {
                hm.observe_envelope(&event.method, &event.route_template, &event.headers, event.body.len());
            }
            self.ueba_store.mark_host_dirty(&event.host);
            hm.baseline_5xx_rate()
        };

        let (burst_score, burst_reasons) = self.burst_tracker.score_and_update(
            event,
            eff_crs,
            host_5xx_rate,
            |ev, oid| self.capability_tracker.has_granted_capability(ev, oid),
            |ev| self.capability_tracker.has_any_family_capability(ev),
        );
        let (ueba_score, ueba_reasons) = self.ueba_engine.score_response_exfil(event, true);
        let (hard_p, soft_p, proto_reasons) = {
            let hm = hm_arc.read();
            self.protocol_engine.score_response(event, &hm, had_env_dev)
        };
        let had_bad = event.coraza.blocked
            || event.coraza.listed_block
            || eff_crs.unwrap_or(event.coraza.total_score) >= 4
            || burst_score >= base_cfg.alert_score_threshold
            || hard_p >= base_cfg.alert_score_threshold;
        let (coh_hard, coh_soft, coh_reasons) = self.handle_cohort_observation(event, &hm_arc, had_bad);

        let mut reasons = Vec::new();
        reasons.extend(burst_reasons);
        reasons.extend(ueba_reasons);
        reasons.extend(proto_reasons);
        reasons.extend(coh_reasons);

        let (enforced, intended, risk_score, reasons, explain, _eff_cfg) = self.finalize_decision(
            event,
            &prev_route,
            0.0,
            burst_score,
            ueba_score,
            0.0,
            reasons,
            hard_p,
            soft_p,
            0.0,
            0.0,
            0.0,
            coh_hard,
            coh_soft,
            0.0,
        );
        if intended == DecisionTier::Allow && event.status < 400 {
            self.route_baselines.observe_benign(event);
            if eff_crs.unwrap_or(0) == 0 && !is_static_asset(&event.method, &event.path, &event.query) {
                self.backtest_gate.record_benign(event);
            }
            if event.client_kind.is_trusted() && !event.extracted_resource_id.is_empty() {
                let n_ids = self
                    .burst_tracker
                    .distinct_route_ids(&event.client_ip, &event.route_template, event.ts);
                if n_ids > 0 {
                    self.route_baselines
                        .observe_actor_route_ids(&event.host, &event.route_template, n_ids);
                }
            }
        } else if intended != DecisionTier::Allow && !reasons.is_empty() {
            let mut m = self.metrics.lock();
            for r in &reasons {
                *m.reason_counts.entry(r.code.clone()).or_insert(0) += 1;
            }
        }
        self.update_earned_trust(event, intended, eff_crs);

        let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
        self.latency_ring.record_ms(latency_ms);
        Decision {
            tier: enforced,
            intended_tier: intended,
            risk_score,
            crs_score: 0.0,
            burst_score,
            ueba_score,
            payload_score: 0.0,
            protocol_score: hard_p.max(soft_p),
            capability_score: 0.0,
            active_defense_score: coh_hard,
            entity_key: event.entity_key(),
            host: event.host.clone(),
            route_template: event.route_template.clone(),
            reasons,
            shadow_mode: base_cfg.shadow_mode,
            latency_ms,
            event_ts: event.ts,
            client_ip: event.client_ip.clone(),
            actor_id: event.actor_id.clone(),
            request_id: event.request_id.clone(),
            geo: event.geo.clone(),
            method: event.method.clone(),
            user_agent: event.user_agent.clone(),
            client_kind: event.client_kind.clone(),
            trace_id: event.trace_id.clone(),
            raw_path: event.path.clone(),
            raw_query: event.query.clone(),
            coraza_rules: event.coraza.matched_rules.iter().map(|&(r, _)| r).collect(),
            coraza_matched_data: event.coraza.matched_data.first().cloned().unwrap_or_default(),
            explain,
        }
    }

    pub fn observe_upstream_block(&self, event: &mut RequestEvent, status: i32) {
        self.enrich_event(event);
        event.status = status;
        if !(event.coraza.blocked || event.coraza.listed_block) {
            event.coraza = CorazaSignal {
                blocked: true,
                ..CorazaSignal::default()
            };
        }
        let _ = self.burst_tracker.score_and_update(
            event,
            Some(CORAZA_HIT_SCORE),
            0.0,
            |ev, oid| self.capability_tracker.has_granted_capability(ev, oid),
            |ev| self.capability_tracker.has_any_family_capability(ev),
        );
        let hm_arc = self.ueba_store.get_host_model(&event.host);
        let _ = self.handle_cohort_observation(event, &hm_arc, true);
        self.update_earned_trust(event, DecisionTier::Block, Some(CORAZA_HIT_SCORE));
        self.upstream_blocked_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_response_body(
        &self,
        event: &mut RequestEvent,
        raw_body: &[u8],
        content_type: &str,
        content_encoding: &str,
    ) -> Decision {
        let t0 = Instant::now();
        self.enrich_event(event);
        let resp_str = if !content_encoding.is_empty() && !content_encoding.eq_ignore_ascii_case("identity") {
            match decompress_bounded(raw_body, content_encoding, 1_048_576) {
                (Some(dec), true) => String::from_utf8_lossy(&dec).into_owned(),
                _ => String::from_utf8_lossy(raw_body).into_owned(),
            }
        } else {
            String::from_utf8_lossy(raw_body).into_owned()
        };
        event.response_body = resp_str.clone();
        self.capability_tracker
            .observe_response(event, None, &resp_str, content_type, "");
        let (hard_p, soft_p, proto_reasons) = {
            let hm_arc = self.ueba_store.get_host_model(&event.host);
            let hm = hm_arc.read();
            self.protocol_engine.score_response(event, &hm, false)
        };
        let (enforced, intended, risk_score, reasons, explain, eff_cfg) = self.finalize_decision(
            event,
            "",
            0.0,
            0.0,
            0.0,
            0.0,
            proto_reasons,
            hard_p,
            soft_p,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
        );
        if intended != DecisionTier::Allow {
            let mut m = self.metrics.lock();
            for r in &reasons {
                *m.reason_counts.entry(r.code.clone()).or_insert(0) += 1;
            }
        }
        Decision {
            tier: enforced,
            intended_tier: intended,
            risk_score,
            crs_score: 0.0,
            burst_score: 0.0,
            ueba_score: 0.0,
            payload_score: 0.0,
            protocol_score: hard_p.max(soft_p),
            capability_score: 0.0,
            active_defense_score: 0.0,
            entity_key: event.entity_key(),
            host: event.host.clone(),
            route_template: event.route_template.clone(),
            reasons,
            shadow_mode: eff_cfg.shadow_mode,
            latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
            event_ts: event.ts,
            client_ip: event.client_ip.clone(),
            actor_id: event.actor_id.clone(),
            request_id: event.request_id.clone(),
            geo: event.geo.clone(),
            method: event.method.clone(),
            user_agent: event.user_agent.clone(),
            client_kind: event.client_kind.clone(),
            trace_id: event.trace_id.clone(),
            raw_path: event.path.clone(),
            raw_query: event.query.clone(),
            coraza_rules: event.coraza.matched_rules.iter().map(|&(r, _)| r).collect(),
            coraza_matched_data: event.coraza.matched_data.first().cloned().unwrap_or_default(),
            explain,
        }
    }

    pub fn process_event(&self, event: &mut RequestEvent) -> Decision {
        let t0 = Instant::now();
        self.enrich_event(event);
        let base_cfg = self.cfg.load();
        let prev_route = if !base_cfg.exceptions.is_empty() {
            self.ueba_store.get_actor_cached_last_route(&event.entity_key())
        } else {
            String::new()
        };

        let (recent_4xx_rate, recent_crs_hits) = self.burst_tracker.peek_stats(&event.client_ip, event.ts);
        let pre = self.precompute_request_signals(event, None);
        let crs_dis = self.crs_disambiguator.load();
        let (crs_score, crs_reasons) = crs_dis.score(
            event,
            recent_4xx_rate,
            recent_crs_hits,
            pre.payload_score,
            pre.payload_inspected,
        );
        let hm_arc = self.ueba_store.get_host_model(&event.host);
        let (mut hard_p_req, soft_p_req, mut proto_req_reasons, had_env_dev_proc) = {
            let hm = hm_arc.read();
            self.protocol_engine
                .score_request(event, &hm, pre.payload_score, crs_score, pre.decompressed_ok)
        };
        let mut waf_body_sc = 0.0;
        if !pre.embedded_reasons.is_empty() {
            let (wb, st) = Self::split_embedded_reasons(&pre.embedded_reasons);
            waf_body_sc = wb;
            hard_p_req = hard_p_req.max(st);
            proto_req_reasons.extend(pre.embedded_reasons);
        }
        let mut eff_crs = self.compute_effective_crs(event, crs_score, pre.payload_score, hard_p_req, soft_p_req, had_env_dev_proc);
        if eff_crs == 0
            && !event.client_kind.is_trusted()
            && matches!(event.status, 401 | 403 | 404)
            && RECON_PROBE_PATH_RE.is_match(&event.path)
        {
            eff_crs = 4;
        }
        let host_5xx_rate = hm_arc.read().baseline_5xx_rate();
        let (burst_score, burst_reasons) = self.burst_tracker.score_and_update(
            event,
            Some(eff_crs),
            host_5xx_rate,
            |ev, oid| self.capability_tracker.has_granted_capability(ev, oid),
            |ev| self.capability_tracker.has_any_family_capability(ev),
        );
        let (ueba_score, ueba_reasons) = self.ueba_engine.score_and_update(event, true, false);
        let (hard_p_resp, soft_p_resp, proto_resp_reasons) = {
            let hm = hm_arc.read();
            self.protocol_engine.score_response(event, &hm, false)
        };
        let hard_p = hard_p_req.max(hard_p_resp);
        let soft_p = soft_p_req.max(soft_p_resp);
        let (q_score, q_reasons) = self.active_defense.check_quarantine(event);
        let (c_score, c_reasons) = self.active_defense.check_canary_request(event);
        let (cm_hard, cm_soft, cm_reasons) = self.active_defense.check_cohort_mitigation(event);
        let had_bad = event.coraza.blocked
            || event.coraza.listed_block
            || crs_score >= base_cfg.alert_score_threshold
            || pre.payload_score >= base_cfg.alert_score_threshold
            || burst_score >= base_cfg.alert_score_threshold
            || hard_p >= base_cfg.alert_score_threshold;
        let (obs_hard, obs_soft, coh_reasons) = self.handle_cohort_observation(event, &hm_arc, had_bad);
        let coh_hard = cm_hard.max(obs_hard);
        let coh_soft = cm_soft.max(obs_soft);
        let ad_score = q_score.max(c_score);
        let (cap_score, cap_reasons) = self.capability_tracker.score_request(event);

        let mut reasons = Vec::new();
        reasons.extend(crs_reasons);
        reasons.extend(burst_reasons);
        reasons.extend(pre.payload_reasons);
        reasons.extend(ueba_reasons);
        reasons.extend(proto_req_reasons);
        reasons.extend(proto_resp_reasons);
        reasons.extend(q_reasons);
        reasons.extend(c_reasons);
        reasons.extend(cm_reasons);
        reasons.extend(coh_reasons);
        reasons.extend(cap_reasons);

        let (mut enforced, mut intended, risk_score, reasons, mut explain, eff_cfg) = self.finalize_decision(
            event,
            &prev_route,
            crs_score,
            burst_score,
            ueba_score,
            pre.payload_score,
            reasons,
            hard_p,
            soft_p,
            cap_score,
            ad_score,
            0.0,
            coh_hard,
            coh_soft,
            waf_body_sc,
        );
        if intended == DecisionTier::StepUp
            && crs_score
                .max(pre.payload_score)
                .max(hard_p)
                .max(waf_body_sc)
                .max(cap_score)
                .max(ad_score)
                .max(coh_hard)
                < eff_cfg.alert_score_threshold
            && self.active_defense.has_valid_clearance(event)
        {
            explain.override_msg = Some(format!(
                "{} lifted to allow: valid step-up clearance",
                intended.as_str()
            ));
            intended = DecisionTier::Allow;
            enforced = DecisionTier::Allow;
        }

        let snap = DecisionSnapshot {
            ts: event.ts,
            host: event.host.to_ascii_lowercase(),
            method: event.method.to_ascii_uppercase(),
            path: event.path.clone(),
            route_template: event.route_template.clone(),
            client_ip: event.client_ip.clone(),
            client_kind: event.client_kind,
            actor_id: event.actor_id.clone(),
            prev_route,
            coraza_total_score: event.coraza.total_score,
            coraza_blocked: event.coraza.blocked,
            coraza_listed_block: event.coraza.listed_block,
            crs_score,
            burst_score,
            ueba_score,
            payload_score: pre.payload_score,
            protocol_score: hard_p,
            soft_protocol_score: soft_p,
            capability_score: cap_score,
            active_defense_score: ad_score,
            soft_active_defense_score: 0.0,
            cohort_score: coh_hard,
            soft_cohort_score: coh_soft,
            waf_body_score: waf_body_sc,
            reasons: reasons
                .iter()
                .map(|r| (r.engine.clone(), r.code.clone(), r.score))
                .collect(),
            is_benign: event.status < 400
                && !(event.coraza.blocked || event.coraza.listed_block)
                && intended == DecisionTier::Allow,
            enforced_tier: enforced,
            intended_tier: intended,
        };
        self.backtest_gate.decision_history.record(snap);

        self.capability_tracker
            .observe_response(event, None, &event.response_body, "", "");

        if intended == DecisionTier::Allow && event.status < 400 {
            self.route_baselines.observe_benign(event);
            if eff_crs == 0 && !is_static_asset(&event.method, &event.path, &event.query) {
                self.backtest_gate.record_benign(event);
            }
            if event.client_kind.is_trusted() && !event.extracted_resource_id.is_empty() {
                let n_ids = self
                    .burst_tracker
                    .distinct_route_ids(&event.client_ip, &event.route_template, event.ts);
                if n_ids > 0 {
                    self.route_baselines
                        .observe_actor_route_ids(&event.host, &event.route_template, n_ids);
                }
            }
        }
        self.update_earned_trust(event, intended, Some(eff_crs));

        let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
        self.total_events.fetch_add(1, Ordering::Relaxed);
        self.latency_ring.record_ms(latency_ms);
        self.tier_counts[tier_idx(enforced)].fetch_add(1, Ordering::Relaxed);
        self.intended_counts[tier_idx(intended)].fetch_add(1, Ordering::Relaxed);
        if intended != DecisionTier::Allow && !reasons.is_empty() {
            let mut m = self.metrics.lock();
            for r in &reasons {
                *m.reason_counts.entry(r.code.clone()).or_insert(0) += 1;
            }
        }

        Decision {
            tier: enforced,
            intended_tier: intended,
            risk_score,
            crs_score,
            burst_score,
            ueba_score,
            payload_score: pre.payload_score,
            protocol_score: hard_p.max(soft_p).max(waf_body_sc),
            capability_score: cap_score,
            active_defense_score: ad_score.max(coh_hard),
            entity_key: event.entity_key(),
            host: event.host.clone(),
            route_template: event.route_template.clone(),
            reasons,
            shadow_mode: eff_cfg.shadow_mode,
            latency_ms,
            event_ts: event.ts,
            client_ip: event.client_ip.clone(),
            actor_id: event.actor_id.clone(),
            request_id: event.request_id.clone(),
            geo: event.geo.clone(),
            method: event.method.clone(),
            user_agent: event.user_agent.clone(),
            client_kind: event.client_kind.clone(),
            trace_id: event.trace_id.clone(),
            raw_path: event.path.clone(),
            raw_query: event.query.clone(),
            coraza_rules: event.coraza.matched_rules.iter().map(|&(r, _)| r).collect(),
            coraza_matched_data: event.coraza.matched_data.first().cloned().unwrap_or_default(),
            explain,
        }
    }

    fn handle_cohort_observation(
        &self,
        event: &RequestEvent,
        host_model: &Arc<RwLock<HostModel>>,
        had_bad_signal: bool,
    ) -> (f64, f64, Vec<Reason>) {
        let hm = host_model.read();
        let (coh_score, mut coh_reasons, coh_pred, coh_act, snap) =
            self.cohort_engine.observe_and_score(event, Some(&hm), had_bad_signal);
        drop(hm);
        let Some(pred) = coh_pred else {
            return (0.0, 0.0, coh_reasons);
        };
        let bt = if let Some(ref s) = snap {
            let ref_sum = s.to_ref_summary(
                &event.host,
                event.ts,
                event.geo.as_ref().map_or("", |g| g.country.as_str()),
                event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc),
            );
            self.backtest_gate.gate_mitigation(&pred, &ref_sum, &coh_act)
        } else {
            let ref_sum = crate::backtest::TrafficSummary::from_event(event, false);
            self.backtest_gate.gate_mitigation(&pred, &ref_sum, &coh_act)
        };
        if let Some(first) = coh_reasons.first_mut() {
            first.detail.push_str(&format!(
                " [backtest={}/{} benign, narrowed={}, action={}]",
                bt.benign_matches, bt.total_benign_checked, bt.narrowed, bt.recommended_action
            ));
        }
        if let Some(s) = snap {
            self.summarizer.submit(CampaignBrief {
                ts: event.ts,
                host: event.host.to_ascii_lowercase(),
                cohort_label: s.cohort_label,
                trigger_reason: s.trigger_reason,
                distinct_ips: s.distinct_ips,
                total_events: s.total_events,
                err_4xx: s.err_4xx,
                err_5xx: s.err_5xx,
                bad_signals: s.bad_signals,
                dominant_path_prefix: s.dominant_path_prefix,
                dominant_method: s.dominant_method,
                predicate: bt.predicate.to_json_map(),
                backtest_benign_matches: bt.benign_matches,
                backtest_benign_total: bt.total_benign_checked,
                backtest_narrowed: bt.narrowed,
                recommended_action: bt.recommended_action.clone(),
            });
        }
        if bt.recommended_action == "block" {
            self.active_defense
                .activate_cohort_mitigation(bt.predicate, "block", event.ts, None, &bt.reason);
            (coh_score, 0.0, coh_reasons)
        } else if bt.recommended_action == "step_up" {
            self.active_defense
                .activate_cohort_mitigation(bt.predicate, "step_up", event.ts, None, &bt.reason);
            (0.0, coh_score.min(0.64), coh_reasons)
        } else {
            (0.0, coh_score.min(0.42), coh_reasons)
        }
    }

    pub fn reload_config(&self, new_cfg: PolicyConfig) -> Result<(), String> {
        self.active_defense
            .reconfigure_yaml(new_cfg.active_defense.as_ref(), Some(&self.db))?;

        let new_payload_cfg = PayloadMlConfig::from_yaml(new_cfg.payload_ml.as_ref());
        let cur_pe = self.payload_engine.load();
        let new_pe = PayloadMlEngine::from_config(&new_payload_cfg, Some(&cur_pe))?;
        self.payload_engine.store(Arc::new(new_pe));

        let crs_cfg: CrsSectionConfig = parse_yaml_section(new_cfg.crs_abuse.as_ref());
        let new_crs_dir = crs_cfg.resolved_model_dir();
        let cur_crs_dir = self.crs_model_dir.lock().clone();
        if new_crs_dir != cur_crs_dir {
            let new_dis = if new_crs_dir.is_empty() {
                CrsDisambiguator::new(Arc::clone(&self.route_baselines), None, String::new())
            } else {
                CrsDisambiguator::load_bundle(&new_crs_dir, Arc::clone(&self.route_baselines))?
            };
            self.crs_disambiguator.store(Arc::new(new_dis));
            *self.crs_model_dir.lock() = new_crs_dir;
        }

        let emb_cfg = EmbeddedCorazaConfig::from_yaml(new_cfg.embedded_coraza.as_ref());
        let cur_emb = self.embedded_coraza.load();
        if emb_cfg.enabled {
            let reuse = cur_emb.as_ref().as_deref();
            let next_emb = EmbeddedCorazaEngine::from_config(&emb_cfg, reuse)?;
            self.embedded_coraza.store(Arc::new(Some(Arc::new(next_emb))));
        } else {
            self.embedded_coraza.store(Arc::new(None));
        }

        let nets: Vec<IpNet> = new_cfg
            .internal_cidrs
            .iter()
            .filter_map(|c| c.parse::<IpNet>().ok().or_else(|| c.parse::<IpAddr>().ok().map(IpNet::from)))
            .collect();
        self.internal_nets.store(Arc::new(nets));
        self.internal_ip_cache.lock().clear();

        self.cohort_engine.reconfigure_yaml(new_cfg.cohort.as_ref());
        self.backtest_gate.reconfigure_yaml(new_cfg.backtest.as_ref());
        self.cfg.store(Arc::new(new_cfg));
        Ok(())
    }

    pub fn checkpoint(&self, now_ts: Option<f64>) {
        if !self.db.is_memory() {
            let snap = self.backtest_gate.buffer.snapshot_json(256);
            self.db.enqueue(DbOp::Kv {
                key: "backtest_ring_v1".into(),
                value: serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into()),
            });
            let cohorts = self.active_defense.export_active_cohorts(now_ts);
            self.db.enqueue(DbOp::Kv {
                key: "cohort_mitigations_v1".into(),
                value: serde_json::to_string(&cohorts).unwrap_or_else(|_| "[]".into()),
            });
            let mut promoted: Vec<Value> = Vec::new();
            'outer: for shard in self.earned_regular.iter() {
                let er = shard.lock();
                for ((ip, h), rec) in er.iter() {
                    if rec[1] == 0 && (rec[0] >= 10 || rec[2] >= 25) {
                        promoted.push(serde_json::json!([ip, h, rec[0], rec[1], rec[2]]));
                        if promoted.len() >= 10_000 {
                            break 'outer;
                        }
                    }
                }
            }
            self.db.enqueue(DbOp::Kv {
                key: "earned_regular_v1".into(),
                value: serde_json::to_string(&promoted).unwrap_or_else(|_| "[]".into()),
            });
            self.route_baselines.enqueue_dirty_to(&self.db);
            self.ueba_store.checkpoint_wal();
        }
    }

    pub fn prometheus_metrics(&self) -> String {
        let (p50, p99) = self.latency_ring.percentiles_ms();
        let total = self.total_events.load(Ordering::Relaxed);
        let cfg = self.cfg.load();
        let pe = self.payload_engine.load();
        let mut out = format!(
            "# HELP mtawaf_events_total Total HTTP/WAF events processed\n\
# TYPE mtawaf_events_total counter\n\
mtawaf_events_total {total}\n\
# HELP mtawaf_latency_p50_ms Median processing latency in ms\n\
# TYPE mtawaf_latency_p50_ms gauge\n\
mtawaf_latency_p50_ms {p50:.3}\n\
# HELP mtawaf_latency_p99_ms p99 processing latency in ms\n\
# TYPE mtawaf_latency_p99_ms gauge\n\
mtawaf_latency_p99_ms {p99:.3}\n"
        );
        for i in 0..6 {
            out.push_str(&format!(
                "mtawaf_intended_decisions_total{{tier=\"{}\"}} {}\n",
                TIER_NAMES[i],
                self.intended_counts[i].load(Ordering::Relaxed)
            ));
        }
        {
            let m = self.metrics.lock();
            if !m.reason_counts.is_empty() {
                out.push_str("# HELP mtawaf_reason_code_total Non-allow detection reason counts\n# TYPE mtawaf_reason_code_total counter\n");
                let mut codes: Vec<(&str, u64)> = m.reason_counts.iter().map(|(k, &v)| (k.as_ref(), v)).collect();
                codes.sort_by_key(|&(k, _)| k);
                for (c, v) in codes {
                    out.push_str(&format!("mtawaf_reason_code_total{{code=\"{c}\"}} {v}\n"));
                }
            }
            if !m.suppressed_by_exception.is_empty() {
                out.push_str("# HELP mtawaf_exceptions_suppressed_total Findings suppressed or downgraded by exception rules\n# TYPE mtawaf_exceptions_suppressed_total counter\n");
                let mut keys: Vec<(&String, &u64)> = m.suppressed_by_exception.iter().collect();
                keys.sort_by_key(|&(k, _)| k);
                for (k, v) in keys {
                    out.push_str(&format!(
                        "mtawaf_exceptions_suppressed_total{{rule=\"{}\"}} {v}\n",
                        esc_prom_label(k)
                    ));
                }
            }
            if !m.profile_decisions.is_empty() {
                out.push_str("# HELP mtawaf_profile_decisions_total Decisions evaluated under a matching PolicyProfile\n# TYPE mtawaf_profile_decisions_total counter\n");
                let mut keys: Vec<(&(String, String), &u64)> = m.profile_decisions.iter().collect();
                keys.sort_by_key(|&(k, _)| k);
                for ((p, t), v) in keys {
                    out.push_str(&format!(
                        "mtawaf_profile_decisions_total{{profile=\"{}\",tier=\"{}\"}} {v}\n",
                        esc_prom_label(p),
                        esc_prom_label(t)
                    ));
                }
            }
        }
        let (onnx_infs, onnx_hits) = pe
            .model
            .as_ref()
            .map_or((0, 0), |m| (m.inferences.load(Ordering::Relaxed), m.cache_hits.load(Ordering::Relaxed)));
        out.push_str(&format!(
            "# HELP mtawaf_config_info Active configuration bundle metadata\n\
# TYPE mtawaf_config_info gauge\n\
mtawaf_config_info{{sha256=\"{}\",preset=\"{}\",overrides=\"{}\"}} 1\n\
# HELP mtawaf_payload_ml_inspected_total Events inspected by Engine 3 Payload ML\n\
# TYPE mtawaf_payload_ml_inspected_total counter\n\
mtawaf_payload_ml_inspected_total {}\n\
# HELP mtawaf_payload_ml_budget_exceeded_total Requests where Engine 3 hit per-request inference budget\n\
# TYPE mtawaf_payload_ml_budget_exceeded_total counter\n\
mtawaf_payload_ml_budget_exceeded_total {}\n\
# HELP mtawaf_payload_ml_onnx_inferences_total Raw ONNX inferences executed\n\
# TYPE mtawaf_payload_ml_onnx_inferences_total counter\n\
mtawaf_payload_ml_onnx_inferences_total {onnx_infs}\n\
# HELP mtawaf_payload_ml_cache_hits_total Payload ML LRU cache hits\n\
# TYPE mtawaf_payload_ml_cache_hits_total counter\n\
mtawaf_payload_ml_cache_hits_total {onnx_hits}\n\
mtawaf_capability_granted_total {}\n\
mtawaf_capability_bola_total {}\n\
mtawaf_active_defense_canary_hits_total {}\n\
mtawaf_active_defense_pow_issued_total {}\n\
mtawaf_active_defense_pow_passed_total {}\n\
mtawaf_cohort_campaigns_detected_total {}\n\
mtawaf_cohort_mitigations_activated_total {}\n\
mtawaf_cohort_mitigations_hits_total {}\n\
mtawaf_backtest_evals_total {}\n\
mtawaf_backtest_narrowed_total {}\n\
mtawaf_backtest_rejected_total {}\n\
mtawaf_summarizer_briefs_total {}\n",
            esc_prom_label(&cfg.config_sha256),
            esc_prom_label(cfg.preset.as_deref().unwrap_or("none")),
            cfg.overrides_count,
            pe.events_inspected.load(Ordering::Relaxed),
            pe.budget_exceeded_requests.load(Ordering::Relaxed),
            self.capability_tracker.capabilities_granted_total.load(Ordering::Relaxed),
            self.capability_tracker.bola_detections_total.load(Ordering::Relaxed),
            self.active_defense.canary_hits_total.load(Ordering::Relaxed),
            self.active_defense.pow_issued_total.load(Ordering::Relaxed),
            self.active_defense.pow_passed_total.load(Ordering::Relaxed),
            self.cohort_engine.campaigns_detected_total.load(Ordering::Relaxed),
            self.active_defense.cohort_mitigations_activated_total.load(Ordering::Relaxed),
            self.active_defense.cohort_mitigations_hits_total.load(Ordering::Relaxed),
            self.backtest_gate.evals_total.load(Ordering::Relaxed),
            self.backtest_gate.narrowed_total.load(Ordering::Relaxed),
            self.backtest_gate.rejected_total.load(Ordering::Relaxed),
            self.summarizer.briefs_total.load(Ordering::Relaxed),
        ));
        out
    }
}

#[inline]
fn esc_prom_label(val: &str) -> String {
    val.replace('\\', "\\\\").replace('\n', "\\n").replace('"', "\\\"")
}

#[inline]
pub fn current_unix_ts() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

pub fn event_from_json_value(v: &Value) -> RequestEvent {
    let mut ev = RequestEvent::default();
    let Some(obj) = v.as_object() else {
        return ev;
    };
    ev.ts = obj.get("ts").and_then(Value::as_f64).unwrap_or_else(current_unix_ts);
    let raw_ip = obj
        .get("client_ip")
        .or_else(|| obj.get("client.address"))
        .and_then(Value::as_str)
        .unwrap_or("0.0.0.0");
    let raw_ip = raw_ip.rsplit(',').next().unwrap_or(raw_ip).trim();
    ev.client_ip = if raw_ip.contains('.') {
        if let Some((h, p)) = raw_ip.rsplit_once(':') {
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                h.to_string()
            } else {
                raw_ip.to_string()
            }
        } else {
            raw_ip.to_string()
        }
    } else {
        raw_ip.to_string()
    };
    ev.method = obj
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let raw_host = obj.get("host").and_then(Value::as_str).unwrap_or("");
    ev.host = if raw_host.starts_with('[') {
        raw_host
    } else {
        raw_host.split_once(':').map(|(h, _)| h).unwrap_or(raw_host)
    }
    .to_ascii_lowercase();
    let raw_path = obj.get("path").and_then(Value::as_str).unwrap_or("/");
    let norm_path = if raw_path.starts_with("http://") || raw_path.starts_with("https://") {
        let after = raw_path.split_once("://").map(|(_, r)| r).unwrap_or("");
        match after.find('/') {
            Some(idx) => &after[idx..],
            None => "/",
        }
    } else {
        raw_path
    };
    let (p_part, q_part) = crate::normalizer::split_path_query(norm_path);
    ev.path = p_part.to_string();
    ev.query = if !q_part.is_empty() {
        obj.get("query")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| q_part.to_string())
    } else {
        obj.get("query").and_then(Value::as_str).unwrap_or("").to_string()
    };
    ev.status = obj.get("status").and_then(Value::as_i64).unwrap_or(200) as i32;
    ev.bytes_sent = obj.get("bytes_sent").and_then(Value::as_i64).unwrap_or(0);
    ev.bytes_received = obj.get("bytes_received").and_then(Value::as_i64).unwrap_or(0);
    ev.user_agent = obj.get("user_agent").and_then(Value::as_str).unwrap_or("").to_string();
    ev.tls_ja4 = obj.get("tls_ja4").and_then(Value::as_str).unwrap_or("").to_string();
    ev.actor_id = obj
        .get("actor_id")
        .or_else(|| obj.get("user_email"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    ev.session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    ev.bearer_principal = obj
        .get("bearer_principal")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    ev.client_kind = obj
        .get("client_kind")
        .and_then(Value::as_str)
        .map_or(ClientKind::Other, ClientKind::from_str_lossy);
    ev.request_id = obj.get("request_id").and_then(Value::as_str).unwrap_or("").to_string();
    ev.trace_id = obj.get("trace_id").and_then(Value::as_str).unwrap_or("").to_string();
    ev.body = obj.get("body").and_then(Value::as_str).unwrap_or("").to_string();
    ev.response_body = obj.get("response_body").and_then(Value::as_str).unwrap_or("").to_string();
    if let Some(hm) = obj.get("headers").and_then(Value::as_object) {
        for (k, hv) in hm {
            if let Some(s) = hv.as_str() {
                ev.headers.push((k.to_ascii_lowercase(), s.to_string()));
            }
        }
    }
    if let Some(cz) = obj.get("coraza").and_then(Value::as_object) {
        ev.coraza.total_score = cz.get("total_score").and_then(Value::as_i64).unwrap_or(0) as i32;
        ev.coraza.pl1_score = cz.get("pl1_score").and_then(Value::as_i64).unwrap_or(0) as i32;
        ev.coraza.blocked = cz.get("blocked").and_then(Value::as_bool).unwrap_or(false);
        ev.coraza.listed_block = cz.get("listed_block").and_then(Value::as_bool).unwrap_or(false);
        ev.coraza.evaluated = cz.get("evaluated").and_then(Value::as_bool).unwrap_or(false);
        if let Some(arr) = cz.get("matched_rules").and_then(Value::as_array) {
            for item in arr {
                if let Some(pair) = item.as_array() {
                    if pair.len() >= 2 {
                        ev.coraza.matched_rules.push((
                            pair[0].as_i64().unwrap_or(0),
                            pair[1].as_str().unwrap_or("").to_string(),
                        ));
                    }
                }
            }
        }
        if let Some(arr) = cz.get("tags").and_then(Value::as_array) {
            ev.coraza.tags = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
        if let Some(arr) = cz.get("paranoia_levels").and_then(Value::as_array) {
            ev.coraza.paranoia_levels = arr.iter().filter_map(Value::as_i64).map(|n| n as i32).collect();
        }
        if let Some(arr) = cz.get("matched_vars").and_then(Value::as_array) {
            ev.coraza.matched_vars = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
        if let Some(arr) = cz.get("matched_data").and_then(Value::as_array) {
            ev.coraza.matched_data = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
        if let Some(arr) = cz.get("body_errors").and_then(Value::as_array) {
            ev.coraza.body_errors = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
    }
    if let Some(g) = obj.get("geo").and_then(Value::as_object) {
        ev.geo = Some(GeoInfo {
            country: g.get("country").and_then(Value::as_str).unwrap_or("").to_string(),
            city: g.get("city").and_then(Value::as_str).unwrap_or("").to_string(),
            lat: g.get("lat").and_then(Value::as_f64),
            lon: g.get("lon").and_then(Value::as_f64),
            asn: g.get("asn").and_then(Value::as_u64).map(|n| n as u32),
            org: g.get("org").and_then(Value::as_str).unwrap_or("").to_string(),
            is_vpn_or_dc: g.get("is_vpn_or_dc").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    ev
}
