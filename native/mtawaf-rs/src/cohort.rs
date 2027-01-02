//! Cross-IP / Host-Wide Cohort Campaign Detector (`DISTRIBUTED_CAMPAIGN_COHORT`).
//! Sharded by host for zero cross-host contention. Matches `src/mtawaf/engines/cohort.py`.

use crate::backtest::{extract_path_prefix, ip_prefix_token, ua_family_token, TrafficPredicate, TrafficSummary};
use crate::normalizer::{is_static_asset, normalize_route};
use crate::schema::{Reason, RequestEvent};
use crate::ueba::HostModel;
use indexmap::IndexMap;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

const COHORT_SHARDS: usize = 32;

static AUTH_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|/)(?:login|signin|auth|token|oauth|session|password|reset)(?:/|$|\.)")
        .unwrap()
});

#[derive(Debug, Clone)]
pub struct CohortSnapshot {
    pub cohort_label: String,
    pub trigger_reason: String,
    pub distinct_ips: usize,
    pub total_events: usize,
    pub err_4xx: usize,
    pub err_5xx: usize,
    pub bad_signals: usize,
    pub dominant_path_prefix: String,
    pub dominant_route_template: String,
    pub dominant_method: String,
    pub dominant_ja4: String,
    pub dominant_asn: Option<u32>,
    pub dominant_ip_prefix: String,
    pub dominant_ua_family: String,
}

impl CohortSnapshot {
    pub fn to_ref_summary(&self, host: &str, ts: f64, country: &str, is_dc: bool) -> TrafficSummary {
        TrafficSummary {
            ts,
            host: host.to_ascii_lowercase(),
            method: self.dominant_method.clone(),
            route_template: self.dominant_route_template.clone(),
            path_prefix: self.dominant_path_prefix.clone(),
            tls_ja4: self.dominant_ja4.clone(),
            asn: self.dominant_asn,
            country: country.to_ascii_uppercase(),
            is_vpn_or_dc: is_dc,
            ua_family: self.dominant_ua_family.clone(),
            client_kind: crate::schema::ClientKind::Other,
            status: 400,
            header_names: Vec::new(),
            ip_prefix: self.dominant_ip_prefix.clone(),
            is_benign: false,
        }
    }
}

#[derive(Clone)]
struct CohortEntry {
    ts: f64,
    ip: String,
    status: i32,
    route: String,
    pfx: String,
    had_bad: bool,
    is_auth_fail: bool,
    surprisal: f64,
    ja4: String,
    asn: Option<u32>,
    method: String,
    ip_pfx: String,
    ua_fam: String,
}

#[derive(Default)]
struct CohortShard {
    windows: IndexMap<(String, String, String), VecDeque<CohortEntry>>,
    cooldowns: IndexMap<(String, String, String), (f64, String)>,
}

fn dominant_str(counts: &HashMap<String, usize>, total: usize, fallback: &str) -> String {
    if counts.is_empty() || total == 0 {
        return fallback.to_string();
    }
    let (k, cnt) = counts.iter().max_by_key(|(_, c)| *c).unwrap();
    if (*cnt as f64 / total as f64) >= 0.50 {
        k.clone()
    } else {
        String::new()
    }
}

fn dominant_u32(counts: &HashMap<u32, usize>, total: usize, fallback: Option<u32>) -> Option<u32> {
    if counts.is_empty() || total == 0 {
        return fallback;
    }
    let (k, cnt) = counts.iter().max_by_key(|(_, c)| *c).unwrap();
    if (*cnt as f64 / total as f64) >= 0.50 {
        Some(*k)
    } else {
        None
    }
}

#[inline]
fn host_shard(host: &str) -> usize {
    let mut h = ahash::AHasher::default();
    host.hash(&mut h);
    (h.finish() as usize) & (COHORT_SHARDS - 1)
}

pub struct CohortCampaignEngine {
    pub enabled: bool,
    pub window_sec: f64,
    pub min_distinct_ips: usize,
    pub min_events: usize,
    pub min_bad_signal_ips: usize,
    pub min_bad_signal_events: usize,
    pub min_4xx_ratio: f64,
    pub min_distinct_404_paths: usize,
    pub min_5xx_events: usize,
    pub min_5xx_ips: usize,
    pub min_auth_fail_events: usize,
    pub min_auth_fail_ips: usize,
    pub min_pay_fail_events: usize,
    pub min_pay_fail_ips: usize,
    pub min_surprisal_bits: f64,
    pub min_surprisal_events: usize,
    max_cohorts_per_shard: usize,
    pub cooldown_sec: f64,
    shards: Vec<Mutex<CohortShard>>,
    pub campaigns_detected_total: AtomicU64,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(default)]
struct CohortConfigSerde {
    enabled: bool,
    window_sec: f64,
    min_distinct_ips: usize,
    min_events: usize,
    min_bad_signal_ips: usize,
    min_bad_signal_events: usize,
    min_4xx_ratio: f64,
    min_distinct_404_paths: usize,
    min_5xx_events: usize,
    min_5xx_ips: usize,
    min_auth_fail_events: usize,
    min_auth_fail_ips: usize,
    min_pay_fail_events: usize,
    min_pay_fail_ips: usize,
    min_surprisal_bits: f64,
    min_surprisal_events: usize,
    max_cohorts: usize,
    cooldown_sec: f64,
}

impl Default for CohortConfigSerde {
    fn default() -> Self {
        Self {
            enabled: true,
            window_sec: 300.0,
            min_distinct_ips: 5,
            min_events: 15,
            min_bad_signal_ips: 4,
            min_bad_signal_events: 8,
            min_4xx_ratio: 0.60,
            min_distinct_404_paths: 10,
            min_5xx_events: 8,
            min_5xx_ips: 4,
            min_auth_fail_events: 12,
            min_auth_fail_ips: 4,
            min_pay_fail_events: 8,
            min_pay_fail_ips: 3,
            min_surprisal_bits: 7.5,
            min_surprisal_events: 12,
            max_cohorts: 1024,
            cooldown_sec: 120.0,
        }
    }
}

impl CohortCampaignEngine {
    fn from_typed(c: CohortConfigSerde) -> Self {
        let max_cohorts = c.max_cohorts.max(64);
        Self {
            enabled: c.enabled,
            window_sec: c.window_sec,
            min_distinct_ips: c.min_distinct_ips,
            min_events: c.min_events,
            min_bad_signal_ips: c.min_bad_signal_ips,
            min_bad_signal_events: c.min_bad_signal_events,
            min_4xx_ratio: c.min_4xx_ratio,
            min_distinct_404_paths: c.min_distinct_404_paths,
            min_5xx_events: c.min_5xx_events,
            min_5xx_ips: c.min_5xx_ips,
            min_auth_fail_events: c.min_auth_fail_events,
            min_auth_fail_ips: c.min_auth_fail_ips,
            min_pay_fail_events: c.min_pay_fail_events,
            min_pay_fail_ips: c.min_pay_fail_ips,
            min_surprisal_bits: c.min_surprisal_bits,
            min_surprisal_events: c.min_surprisal_events,
            max_cohorts_per_shard: (max_cohorts / COHORT_SHARDS).max(16),
            cooldown_sec: c.cooldown_sec,
            shards: (0..COHORT_SHARDS).map(|_| Mutex::new(CohortShard::default())).collect(),
            campaigns_detected_total: AtomicU64::new(0),
        }
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        Self::from_typed(crate::policy::parse_yaml_section(val))
    }

    pub fn from_json(cfg: &Map<String, Value>) -> Self {
        let c: CohortConfigSerde = serde_json::from_value(Value::Object(cfg.clone())).unwrap_or_default();
        Self::from_typed(c)
    }

    pub fn reconfigure(&self, _cfg: &Map<String, Value>) {}
    pub fn reconfigure_yaml(&self, _val: Option<&serde_yaml::Value>) {}

    fn cohort_keys(host: &str, route: &str, ja4: &str, asn: Option<u32>, ip_pfx: &str) -> Vec<(String, String, String)> {
        let mut keys = Vec::with_capacity(4);
        if !ja4.is_empty() && asn.is_some() {
            keys.push(("ja4_asn".into(), host.into(), format!("{ja4}|{}", asn.unwrap())));
        } else if !ja4.is_empty() && !ip_pfx.is_empty() {
            keys.push(("ja4_pfx".into(), host.into(), format!("{ja4}|{ip_pfx}")));
        }
        if !ja4.is_empty() {
            keys.push(("ja4".into(), host.into(), ja4.into()));
        }
        if let Some(a) = asn {
            keys.push(("asn".into(), host.into(), a.to_string()));
        } else if !ip_pfx.is_empty() {
            keys.push(("pfx".into(), host.into(), ip_pfx.into()));
        }
        keys.push(("route".into(), host.into(), route.into()));
        keys
    }

    fn build_predicate(kind: &str, host: &str, val: &str) -> TrafficPredicate {
        let mut p = TrafficPredicate::new();
        p.host = Some(host.to_string());
        match kind {
            "ja4_asn" => {
                if let Some((j, a)) = val.split_once('|') {
                    p.tls_ja4 = Some(j.to_string());
                    p.asn = a.parse::<u32>().ok();
                }
            }
            "ja4_pfx" => {
                if let Some((j, pfx)) = val.split_once('|') {
                    p.tls_ja4 = Some(j.to_string());
                    p.ip_prefix = Some(pfx.to_string());
                }
            }
            "ja4" => p.tls_ja4 = Some(val.to_string()),
            "asn" => p.asn = val.parse::<u32>().ok(),
            "pfx" => p.ip_prefix = Some(val.to_string()),
            _ => p.route_template = Some(val.to_string()),
        }
        p
    }

    pub fn observe_and_score(
        &self,
        event: &RequestEvent,
        host_model: Option<&HostModel>,
        had_bad_signal: bool,
    ) -> (f64, Vec<Reason>, Option<TrafficPredicate>, String, Option<CohortSnapshot>) {
        if !self.enabled
            || event.client_kind.is_trusted()
            || is_static_asset(&event.method, &event.path, &event.query)
        {
            return (0.0, Vec::new(), None, String::new(), None);
        }
        let host = event.host.to_ascii_lowercase();
        let method = event.method.to_ascii_uppercase();
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(&event.path).0
        };
        let pfx = extract_path_prefix(&event.path);
        let ja4 = event.tls_ja4.clone();
        let asn = event.geo.as_ref().and_then(|g| g.asn);
        let ip_pfx = ip_prefix_token(&event.client_ip);
        let ua_fam = ua_family_token(&event.user_agent);
        let status = event.status;
        let is_auth_fail = matches!(status, 401 | 403) && AUTH_ROUTE_RE.is_match(&route.to_ascii_lowercase());
        let is_warm = host_model.map_or(false, |hm| hm.is_warm(200, 5, 900.0));
        let surprisal = if is_warm {
            host_model.map_or(0.0, |hm| hm.route_surprisal(&event.method, &route))
        } else {
            0.0
        };
        let base_5xx = host_model.map_or(0.0, |hm| hm.baseline_5xx_rate());
        let now = event.ts;
        let cutoff = now - self.window_sec;
        let keys = Self::cohort_keys(&host, &route, &ja4, asn, &ip_pfx);
        let entry = CohortEntry {
            ts: now,
            ip: event.client_ip.clone(),
            status,
            route: route.clone(),
            pfx: pfx.clone(),
            had_bad: had_bad_signal,
            is_auth_fail,
            surprisal,
            ja4: ja4.clone(),
            asn,
            method: method.clone(),
            ip_pfx: ip_pfx.clone(),
            ua_fam: ua_fam.clone(),
        };

        let min_ip_floor = self
            .min_distinct_ips
            .min(self.min_bad_signal_ips)
            .min(self.min_5xx_ips)
            .min(self.min_auth_fail_ips)
            .min(self.min_pay_fail_ips);

        let mut shard = self.shards[host_shard(&host)].lock();
        let mut best_hit: Option<(f64, String, String, (String, String, String), TrafficPredicate, CohortSnapshot)> = None;

        for ckey in keys {
            if let Some(idx) = shard.windows.get_index_of(&ckey) {
                let last = shard.windows.len() - 1;
                shard.windows.move_index(idx, last);
            } else {
                if shard.windows.len() >= self.max_cohorts_per_shard {
                    shard.windows.shift_remove_index(0);
                }
                shard.windows.insert(ckey.clone(), VecDeque::new());
            }
            let mut dq = shard.windows.shift_remove(&ckey).unwrap();
            while dq.front().map_or(false, |e| e.ts < cutoff) {
                dq.pop_front();
            }
            if dq.len() >= 256 {
                dq.pop_front();
            }
            dq.push_back(entry.clone());
            shard.windows.insert(ckey.clone(), dq);
            let dq = shard.windows.get(&ckey).unwrap();

            if best_hit.is_some() {
                continue;
            }
            let prev_act_is_other = match shard.cooldowns.get(&ckey) {
                Some((exp, act)) if now < *exp => act.as_str() != "step_up",
                _ => false,
            };
            if prev_act_is_other {
                continue;
            }
            let prev_act = match shard.cooldowns.get(&ckey) {
                Some((exp, act)) if now < *exp => act.clone(),
                _ => String::new(),
            };

            let total = dq.len();
            let mut ips: HashSet<&str> = HashSet::new();
            for it in dq.iter() {
                ips.insert(it.ip.as_str());
            }
            let n_ips = ips.len();
            if n_ips < min_ip_floor {
                continue;
            }

            let mut n_2xx = 0usize;
            let mut n_4xx = 0usize;
            let mut paths_404: HashSet<&str> = HashSet::new();
            let mut n_bad = 0usize;
            let mut bad_ips: HashSet<&str> = HashSet::new();
            let mut n_5xx = 0usize;
            let mut ips_5xx: HashSet<&str> = HashSet::new();
            let mut n_auth = 0usize;
            let mut auth_ips: HashSet<&str> = HashSet::new();
            let mut n_pay = 0usize;
            let mut pay_ips: HashSet<&str> = HashSet::new();
            let mut sum_surp = 0.0f64;
            let mut distinct_ja4s: HashSet<&str> = HashSet::new();
            let mut distinct_asns: HashSet<u32> = HashSet::new();
            let mut distinct_ip_pfxs: HashSet<&str> = HashSet::new();

            for it in dq.iter() {
                if !it.ja4.is_empty() {
                    distinct_ja4s.insert(it.ja4.as_str());
                }
                if let Some(a) = it.asn {
                    distinct_asns.insert(a);
                }
                if !it.ip_pfx.is_empty() {
                    distinct_ip_pfxs.insert(it.ip_pfx.as_str());
                }
                if (200..300).contains(&it.status) {
                    n_2xx += 1;
                } else if it.status == 402 {
                    n_4xx += 1;
                    n_pay += 1;
                    pay_ips.insert(it.ip.as_str());
                } else if (400..500).contains(&it.status) {
                    n_4xx += 1;
                    if it.status == 404 {
                        paths_404.insert(it.route.as_str());
                    }
                } else if it.status == 500 {
                    n_5xx += 1;
                    ips_5xx.insert(it.ip.as_str());
                }
                if it.had_bad {
                    n_bad += 1;
                    bad_ips.insert(it.ip.as_str());
                }
                if it.is_auth_fail {
                    n_auth += 1;
                    auth_ips.insert(it.ip.as_str());
                }
                sum_surp += it.surprisal;
            }

            let kind = ckey.0.as_str();
            let n_src_groups = if !distinct_asns.is_empty() {
                distinct_asns.len()
            } else {
                distinct_ip_pfxs.len()
            };
            if kind == "ja4" && n_src_groups > 0 && n_src_groups < 2 {
                continue;
            }
            if matches!(kind, "asn" | "pfx") && !distinct_ja4s.is_empty() && distinct_ja4s.len() < 3 {
                continue;
            }
            if kind == "route"
                && ((!distinct_ja4s.is_empty() && distinct_ja4s.len() < 3)
                    || (n_src_groups > 0 && n_src_groups < 2))
            {
                continue;
            }

            let mut triggered = String::new();
            let mut score = 0.0f64;
            let mut desired_act = "block";

            if bad_ips.len() >= self.min_bad_signal_ips
                && n_bad >= self.min_bad_signal_events
                && (n_bad * 2 >= total || n_2xx <= n_bad)
            {
                score = 0.86;
                desired_act = "block";
                triggered = format!("exploit pressure ({n_bad} events across {} IPs)", bad_ips.len());
            } else if n_5xx >= self.min_5xx_events
                && ips_5xx.len() >= self.min_5xx_ips
                && base_5xx < 0.10
                && n_5xx * 2 >= total
            {
                score = 0.84;
                desired_act = "block";
                triggered = format!("5xx crash induction ({n_5xx} errors across {} IPs)", ips_5xx.len());
            } else if n_pay >= self.min_pay_fail_events && pay_ips.len() >= self.min_pay_fail_ips && n_2xx == 0 {
                score = 0.84;
                desired_act = "block";
                triggered = format!("payment decline surge ({n_pay} 402s, 0 2xx across {} IPs)", pay_ips.len());
            } else if total >= self.min_events
                && n_ips >= self.min_distinct_ips
                && (n_4xx as f64 / total as f64) >= self.min_4xx_ratio
                && paths_404.len() >= self.min_distinct_404_paths
            {
                score = 0.82;
                desired_act = "block";
                triggered = format!(
                    "4xx/404 fuzzing ({n_4xx}/{total} 4xx, {} 404 routes across {n_ips} IPs)",
                    paths_404.len()
                );
            } else if n_auth >= self.min_auth_fail_events && auth_ips.len() >= self.min_auth_fail_ips && n_2xx == 0 {
                if n_auth >= 16.max(self.min_auth_fail_events + 4)
                    && auth_ips.len() >= 5.max(self.min_auth_fail_ips + 1)
                {
                    score = 0.85;
                    desired_act = "block";
                    triggered = format!("sustained auth failure spray ({n_auth} 401/403, 0 2xx across {} IPs)", auth_ips.len());
                } else {
                    score = 0.64;
                    desired_act = "step_up";
                    triggered = format!("auth failure spray ({n_auth} 401/403, 0 2xx across {} IPs)", auth_ips.len());
                }
            } else if is_warm
                && total >= self.min_surprisal_events
                && n_ips >= self.min_distinct_ips
                && (sum_surp / total as f64) >= self.min_surprisal_bits
                && ((n_4xx + n_5xx) as f64 / total as f64) >= 0.40
            {
                score = 0.62;
                desired_act = "step_up";
                triggered = format!(
                    "high-surprisal sweep (mean={:.2} bits, {}/{total} errors across {n_ips} IPs)",
                    sum_surp / total as f64,
                    n_4xx + n_5xx
                );
            }

            if !triggered.is_empty() {
                if prev_act == "step_up" && desired_act != "block" {
                    continue;
                }
                let mut pfx_c = HashMap::new();
                let mut rt_c = HashMap::new();
                let mut m_c = HashMap::new();
                let mut ja4_c = HashMap::new();
                let mut asn_c = HashMap::new();
                let mut ippfx_c = HashMap::new();
                let mut ua_c = HashMap::new();
                for it in dq.iter() {
                    *pfx_c.entry(it.pfx.clone()).or_insert(0) += 1;
                    *rt_c.entry(it.route.clone()).or_insert(0) += 1;
                    *m_c.entry(it.method.clone()).or_insert(0) += 1;
                    if !it.ja4.is_empty() {
                        *ja4_c.entry(it.ja4.clone()).or_insert(0) += 1;
                    }
                    if let Some(a) = it.asn {
                        *asn_c.entry(a).or_insert(0) += 1;
                    }
                    if !it.ip_pfx.is_empty() {
                        *ippfx_c.entry(it.ip_pfx.clone()).or_insert(0) += 1;
                    }
                    if !it.ua_fam.is_empty() {
                        *ua_c.entry(it.ua_fam.clone()).or_insert(0) += 1;
                    }
                }
                let pred = Self::build_predicate(&ckey.0, &ckey.1, &ckey.2);
                let snap = CohortSnapshot {
                    cohort_label: format!("{}:{}", ckey.0, ckey.2),
                    trigger_reason: triggered.clone(),
                    distinct_ips: n_ips,
                    total_events: total,
                    err_4xx: n_4xx,
                    err_5xx: n_5xx,
                    bad_signals: n_bad,
                    dominant_path_prefix: dominant_str(&pfx_c, total, &pfx),
                    dominant_route_template: dominant_str(&rt_c, total, &route),
                    dominant_method: dominant_str(&m_c, total, &method),
                    dominant_ja4: dominant_str(&ja4_c, total, &ja4),
                    dominant_asn: dominant_u32(&asn_c, total, asn),
                    dominant_ip_prefix: dominant_str(&ippfx_c, total, &ip_pfx),
                    dominant_ua_family: dominant_str(&ua_c, total, &ua_fam),
                };
                best_hit = Some((score, triggered, desired_act.to_string(), ckey, pred, snap));
            }
        }

        let Some((score, triggered, desired_act, ckey, pred, snap)) = best_hit else {
            return (0.0, Vec::new(), None, String::new(), None);
        };

        if shard.cooldowns.len() >= self.max_cohorts_per_shard {
            shard.cooldowns.shift_remove_index(0);
        }
        shard.cooldowns.insert(ckey.clone(), (now + self.cooldown_sec, desired_act.clone()));
        self.campaigns_detected_total.fetch_add(1, Ordering::Relaxed);

        let mut ev = Map::new();
        ev.insert("cohort".into(), Value::String(snap.cohort_label.clone()));
        ev.insert("host".into(), Value::String(host.clone()));
        ev.insert("trigger".into(), Value::String(snap.trigger_reason.clone()));
        ev.insert("triggered".into(), Value::String(triggered.clone()));
        ev.insert("action".into(), Value::String(desired_act.clone()));
        ev.insert("key".into(), serde_json::json!([ckey.0, ckey.1, ckey.2]));
        ev.insert("distinct_ips".into(), Value::from(snap.distinct_ips));
        ev.insert("events".into(), Value::from(snap.total_events));
        ev.insert("err_4xx".into(), Value::from(snap.err_4xx));
        ev.insert("err_5xx".into(), Value::from(snap.err_5xx));
        ev.insert("bad_signals".into(), Value::from(snap.bad_signals));
        ev.insert(
            "dominant".into(),
            serde_json::json!({
                "path_prefix": snap.dominant_path_prefix,
                "route": snap.dominant_route_template,
                "method": snap.dominant_method,
                "ja4": snap.dominant_ja4,
                "asn": snap.dominant_asn,
            }),
        );

        let rsn = Reason::new(
            "cohort",
            "DISTRIBUTED_CAMPAIGN_COHORT",
            score,
            format!("Cohort {} on {host}: {triggered}", snap.cohort_label),
            "",
            ev,
        );
        (score, vec![rsn], Some(pred), desired_act, Some(snap))
    }

    pub fn sweep_expired(&self, now_ts: f64) -> usize {
        let cutoff = now_ts - self.window_sec;
        let mut evicted = 0usize;
        for shard_m in &self.shards {
            let mut shard = shard_m.lock();
            let mut empty_keys = Vec::new();
            for (k, dq) in shard.windows.iter_mut() {
                while dq.front().map_or(false, |e| e.ts < cutoff) {
                    dq.pop_front();
                }
                if dq.is_empty() {
                    empty_keys.push(k.clone());
                }
            }
            for k in empty_keys {
                shard.windows.shift_remove(&k);
                evicted += 1;
            }
            let expired_cd: Vec<(String, String, String)> = shard
                .cooldowns
                .iter()
                .filter(|(_, (exp, _))| *exp <= now_ts)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired_cd {
                shard.cooldowns.shift_remove(&k);
                evicted += 1;
            }
        }
        evicted
    }

    pub fn active_windows_count(&self) -> usize {
        self.shards.iter().map(|s| s.lock().windows.len()).sum()
    }
}
