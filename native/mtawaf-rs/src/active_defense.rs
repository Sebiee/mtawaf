//! Engine 5: Stateless HMAC-SHA256 PoW, Clearance Cookies, Per-Host Canary Traps,
//! Quarantine (`entity` vs `entity_and_ip`), and Composite Cohort Mitigations.
//! Matches `src/mtawaf/engines/active_defense.py`.

use crate::backtest::TrafficPredicate;
use crate::normalizer::{parse_cookies, sha256_hex_prefix};
use crate::policy::parse_yaml_section;
use crate::schema::{round_n, Reason, RequestEvent};
use crate::sqlite::StateDb;
use ahash::RandomState;
use arc_swap::ArcSwap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use indexmap::IndexMap;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const SHARDS: usize = 32;
const QUARANTINE_CAP: usize = 20_000;
const NONCE_CAP: usize = 50_000;
const COHORT_CAP: usize = 512;

#[derive(Clone)]
pub struct ActiveDefenseSettings {
    pub enabled: bool,
    pub secret: Vec<u8>,
    pub pow_enabled: bool,
    pub pow_difficulty: i32,
    pub pow_ttl_sec: i64,
    pub clearance_ttl_sec: i64,
    pub clearance_cookie_name: String,
    pub verify_path: String,
    pub pow_challenge_api: bool,
    pub pow_status_code: i32,
    pub canary_enabled: bool,
    pub canary_cookie_name: String,
    pub canary_trap_prefix: String,
    pub canary_link_header: bool,
    pub canary_inject_in_shadow: bool,
    pub quarantine_ttl_sec: i64,
    pub cohort_ttl_sec: i64,
    pub quarantine_scope: String,
    pub campaign_memory: bool,
    pub campaign_ttl_sec: i64,
    pub campaign_min_ips: i64,
}

const CAMPAIGN_CAP: usize = 20_000;
const CAMPAIGN_MAX_IPS: usize = 16;

fn token_hex(n_bytes: usize) -> String {
    let mut b = vec![0u8; n_bytes];
    for x in &mut b {
        *x = fastrand::u8(..);
    }
    hex::encode(b)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct RawActiveDefenseConfig {
    enabled: bool,
    secret_key: Option<String>,
    secret_key_file: Option<String>,
    pow_enabled: bool,
    pow_difficulty: i64,
    pow_ttl_sec: i64,
    clearance_ttl_sec: i64,
    clearance_cookie_name: String,
    verify_path: String,
    pow_challenge_api: bool,
    pow_status_code: i64,
    canary_enabled: bool,
    canary_cookie_name: String,
    canary_trap_prefix: String,
    canary_link_header: bool,
    canary_inject_in_shadow: bool,
    quarantine_ttl_sec: i64,
    cohort_ttl_sec: i64,
    quarantine_scope: String,
    campaign_memory: bool,
    campaign_ttl_sec: i64,
    campaign_min_ips: i64,
}

impl Default for RawActiveDefenseConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            secret_key: None,
            secret_key_file: None,
            pow_enabled: false,
            pow_difficulty: 16,
            pow_ttl_sec: 120,
            clearance_ttl_sec: 1800,
            clearance_cookie_name: "__mtawaf_clearance".into(),
            verify_path: "/__mtawaf/verify".into(),
            pow_challenge_api: false,
            pow_status_code: 429,
            canary_enabled: true,
            canary_cookie_name: "_mtawaf_pref".into(),
            canary_trap_prefix: "/__mtawaf/trap/".into(),
            canary_link_header: true,
            canary_inject_in_shadow: false,
            quarantine_ttl_sec: 900,
            cohort_ttl_sec: 900,
            quarantine_scope: "entity".into(),
            campaign_memory: true,
            campaign_ttl_sec: 3600,
            campaign_min_ips: 2,
        }
    }
}

fn resolve_secret_raw(
    secret_key: Option<&str>,
    secret_key_file: Option<&str>,
    kv: Option<&StateDb>,
) -> Result<Vec<u8>, String> {
    if let Some(s) = secret_key.map(str::trim) {
        if !s.is_empty() {
            return Ok(s.as_bytes().to_vec());
        }
    }
    if let Some(p) = secret_key_file.map(str::trim) {
        if !p.is_empty() {
            let content = std::fs::read_to_string(p)
                .map_err(|e| format!("failed reading active_defense.secret_key_file {p}: {e}"))?;
            let t = content.trim();
            if t.is_empty() {
                return Err(format!("active_defense.secret_key_file {p} is empty"));
            }
            return Ok(t.as_bytes().to_vec());
        }
    }
    if let Ok(env_s) = std::env::var("MTAWAF_ACTIVE_DEFENSE_SECRET") {
        let t = env_s.trim();
        if !t.is_empty() {
            return Ok(t.as_bytes().to_vec());
        }
    }
    if let Some(db) = kv {
        if let Some(saved) = db.get_kv("active_defense.secret_key") {
            let t = saved.trim();
            if !t.is_empty() {
                return Ok(t.as_bytes().to_vec());
            }
        }
        let gen = token_hex(32);
        db.set_kv_sync("active_defense.secret_key", &gen);
        return Ok(gen.into_bytes());
    }
    Ok(token_hex(32).into_bytes())
}

impl ActiveDefenseSettings {
    fn from_raw(raw: RawActiveDefenseConfig, kv: Option<&StateDb>) -> Result<Self, String> {
        let diff = raw.pow_difficulty as i32;
        if !(1..=32).contains(&diff) {
            return Err(format!("active_defense.pow_difficulty must be in 1..=32, got {diff}"));
        }
        if raw.pow_ttl_sec < 1 {
            return Err("active_defense.pow_ttl_sec must be >= 1".into());
        }
        if raw.clearance_ttl_sec < 1 {
            return Err("active_defense.clearance_ttl_sec must be >= 1".into());
        }
        let pow_status = raw.pow_status_code as i32;
        if !(400..=599).contains(&pow_status) {
            return Err("active_defense.pow_status_code must be in 400..=599".into());
        }
        if raw.quarantine_ttl_sec < 1 {
            return Err("active_defense.quarantine_ttl_sec must be >= 1".into());
        }
        if raw.cohort_ttl_sec < 1 {
            return Err("active_defense.cohort_ttl_sec must be >= 1".into());
        }
        if raw.campaign_ttl_sec < 1 {
            return Err("active_defense.campaign_ttl_sec must be >= 1".into());
        }
        if !(1..=CAMPAIGN_MAX_IPS as i64).contains(&raw.campaign_min_ips) {
            return Err(format!("active_defense.campaign_min_ips must be in 1..={CAMPAIGN_MAX_IPS}"));
        }
        let q_scope = raw.quarantine_scope.trim().to_ascii_lowercase();
        if !matches!(q_scope.as_str(), "entity" | "entity_and_ip") {
            return Err(format!(
                "active_defense.quarantine_scope must be 'entity' or 'entity_and_ip', got {q_scope:?}"
            ));
        }
        let secret = resolve_secret_raw(raw.secret_key.as_deref(), raw.secret_key_file.as_deref(), kv)?;
        Ok(Self {
            enabled: raw.enabled,
            secret,
            pow_enabled: raw.pow_enabled,
            pow_difficulty: diff,
            pow_ttl_sec: raw.pow_ttl_sec,
            clearance_ttl_sec: raw.clearance_ttl_sec,
            clearance_cookie_name: raw.clearance_cookie_name,
            verify_path: raw.verify_path,
            pow_challenge_api: raw.pow_challenge_api,
            pow_status_code: pow_status,
            canary_enabled: raw.canary_enabled,
            canary_cookie_name: raw.canary_cookie_name,
            canary_trap_prefix: raw.canary_trap_prefix,
            canary_link_header: raw.canary_link_header,
            canary_inject_in_shadow: raw.canary_inject_in_shadow,
            quarantine_ttl_sec: raw.quarantine_ttl_sec,
            cohort_ttl_sec: raw.cohort_ttl_sec,
            quarantine_scope: q_scope,
            campaign_memory: raw.campaign_memory,
            campaign_ttl_sec: raw.campaign_ttl_sec,
            campaign_min_ips: raw.campaign_min_ips,
        })
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>, kv: Option<&StateDb>) -> Result<Self, String> {
        Self::from_raw(parse_yaml_section(val), kv)
    }

    pub fn from_json(cfg: &Map<String, Value>, kv: Option<&StateDb>) -> Result<Self, String> {
        let raw: RawActiveDefenseConfig = serde_json::from_value(Value::Object(cfg.clone())).unwrap_or_default();
        Self::from_raw(raw, kv)
    }
}

#[derive(Default)]
struct CohortStore {
    rules: IndexMap<String, (f64, TrafficPredicate, String, String)>,
    by_host: HashMap<String, HashSet<String>>,
}

pub struct ActiveDefenseEngine {
    cfg: ArcSwap<ActiveDefenseSettings>,
    quarantine: Vec<Mutex<LruCache<String, (f64, String), RandomState>>>,
    used_nonces: Vec<Mutex<LruCache<String, f64, RandomState>>>,
    cohorts: RwLock<CohortStore>,
    /// Campaign memory: TLS fingerprint + User-Agent of clients blocked on attack evidence ->
    /// (expiry, the addresses that were blocked). Scanners rotate addresses; their tooling stays.
    campaigns: Vec<Mutex<LruCache<String, (f64, Vec<String>), RandomState>>>,
    pub campaign_hits_total: AtomicU64,
    pub canary_hits_total: AtomicU64,
    pub pow_issued_total: AtomicU64,
    pub pow_passed_total: AtomicU64,
    pub cohort_mitigations_activated_total: AtomicU64,
    pub cohort_mitigations_hits_total: AtomicU64,
}

#[inline]
fn str_shard(k: &str) -> usize {
    let mut h = ahash::AHasher::default();
    k.hash(&mut h);
    (h.finish() as usize) & (SHARDS - 1)
}

#[inline]
fn leading_zero_bits(digest: &[u8]) -> i32 {
    let mut bits = 0i32;
    for &b in digest {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros() as i32;
            break;
        }
    }
    bits
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

impl ActiveDefenseEngine {
    pub fn from_yaml(val: Option<&serde_yaml::Value>, kv: Option<&StateDb>) -> Result<Self, String> {
        let s = ActiveDefenseSettings::from_yaml(val, kv)?;
        let q_cap = NonZeroUsize::new((QUARANTINE_CAP / SHARDS).max(16)).unwrap();
        let n_cap = NonZeroUsize::new((NONCE_CAP / SHARDS).max(32)).unwrap();
        Ok(Self {
            cfg: ArcSwap::from_pointee(s),
            quarantine: (0..SHARDS)
                .map(|_| Mutex::new(LruCache::with_hasher(q_cap, RandomState::new())))
                .collect(),
            used_nonces: (0..SHARDS)
                .map(|_| Mutex::new(LruCache::with_hasher(n_cap, RandomState::new())))
                .collect(),
            cohorts: RwLock::new(CohortStore::default()),
            campaigns: (0..SHARDS)
                .map(|_| Mutex::new(LruCache::with_hasher(NonZeroUsize::new((CAMPAIGN_CAP / SHARDS).max(16)).unwrap(), RandomState::new())))
                .collect(),
            campaign_hits_total: AtomicU64::new(0),
            canary_hits_total: AtomicU64::new(0),
            pow_issued_total: AtomicU64::new(0),
            pow_passed_total: AtomicU64::new(0),
            cohort_mitigations_activated_total: AtomicU64::new(0),
            cohort_mitigations_hits_total: AtomicU64::new(0),
        })
    }

    pub fn from_json(cfg: &Map<String, Value>, kv: Option<&StateDb>) -> Result<Self, String> {
        let s = ActiveDefenseSettings::from_json(cfg, kv)?;
        let q_cap = NonZeroUsize::new((QUARANTINE_CAP / SHARDS).max(16)).unwrap();
        let n_cap = NonZeroUsize::new((NONCE_CAP / SHARDS).max(32)).unwrap();
        Ok(Self {
            cfg: ArcSwap::from_pointee(s),
            quarantine: (0..SHARDS)
                .map(|_| Mutex::new(LruCache::with_hasher(q_cap, RandomState::new())))
                .collect(),
            used_nonces: (0..SHARDS)
                .map(|_| Mutex::new(LruCache::with_hasher(n_cap, RandomState::new())))
                .collect(),
            cohorts: RwLock::new(CohortStore::default()),
            campaigns: (0..SHARDS)
                .map(|_| Mutex::new(LruCache::with_hasher(NonZeroUsize::new((CAMPAIGN_CAP / SHARDS).max(16)).unwrap(), RandomState::new())))
                .collect(),
            campaign_hits_total: AtomicU64::new(0),
            canary_hits_total: AtomicU64::new(0),
            pow_issued_total: AtomicU64::new(0),
            pow_passed_total: AtomicU64::new(0),
            cohort_mitigations_activated_total: AtomicU64::new(0),
            cohort_mitigations_hits_total: AtomicU64::new(0),
        })
    }

    pub fn settings(&self) -> Arc<ActiveDefenseSettings> {
        self.cfg.load_full()
    }

    pub fn reconfigure_yaml(&self, val: Option<&serde_yaml::Value>, kv: Option<&StateDb>) -> Result<(), String> {
        let next = ActiveDefenseSettings::from_yaml(val, kv)?;
        self.cfg.store(Arc::new(next));
        Ok(())
    }

    pub fn reconfigure(&self, cfg: &Map<String, Value>, kv: Option<&StateDb>) -> Result<(), String> {
        let next = ActiveDefenseSettings::from_json(cfg, kv)?;
        self.cfg.store(Arc::new(next));
        Ok(())
    }

    #[inline]
    fn sign(secret: &[u8], payload: &str, length: usize) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
        mac.update(payload.as_bytes());
        let full = hex::encode(mac.finalize().into_bytes());
        full[..length.min(full.len())].to_string()
    }

    #[inline]
    fn b64_host(host: &str) -> String {
        URL_SAFE_NO_PAD.encode(host.to_ascii_lowercase().as_bytes())
    }

    #[inline]
    fn ip_bind(ip: &str) -> String {
        sha256_hex_prefix(ip, 8)
    }

    #[inline]
    fn ua_hash(event: &RequestEvent) -> String {
        sha256_hex_prefix(&event.user_agent, 8)
    }

    #[inline]
    fn is_https(event: &RequestEvent) -> bool {
        for (hk, hv) in &event.headers {
            if hk.eq_ignore_ascii_case("x-forwarded-proto") || hk == ":scheme" {
                let first = hv.split_once(',').map(|(a, _)| a).unwrap_or(hv).trim();
                if first.eq_ignore_ascii_case("https") {
                    return true;
                }
            }
        }
        false
    }

    #[inline]
    pub fn sanitize_return_to(raw: &str) -> String {
        let p = raw.trim();
        if !p.starts_with('/') || p.starts_with("//") || p.contains('\\') {
            return "/".to_string();
        }
        p.chars().take(512).collect()
    }

    pub fn is_browser_request(&self, event: &RequestEvent) -> bool {
        if !event.method.eq_ignore_ascii_case("GET") && !event.method.eq_ignore_ascii_case("HEAD") {
            return false;
        }
        if event.bearer_principal.as_deref().map_or(false, |s| !s.is_empty()) {
            return false;
        }
        let mut saw_html_accept = false;
        for (k, v) in &event.headers {
            if k.eq_ignore_ascii_case("accept") && v.to_ascii_lowercase().contains("text/html") {
                saw_html_accept = true;
            } else if (k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("x-api-key"))
                && !v.trim().is_empty()
            {
                return false;
            } else if k.eq_ignore_ascii_case("x-requested-with")
                && v.trim().eq_ignore_ascii_case("xmlhttprequest")
            {
                return false;
            } else if k.eq_ignore_ascii_case("sec-fetch-mode") {
                let m = v.trim();
                if !m.is_empty()
                    && !m.eq_ignore_ascii_case("navigate")
                    && !m.eq_ignore_ascii_case("nested-navigate")
                {
                    return false;
                }
            }
        }
        if !saw_html_accept {
            return false;
        }
        if !event.user_agent.is_empty() {
            let ua_l = event.user_agent.to_ascii_lowercase();
            if !ua_l.contains("mozilla/") && !ua_l.contains("opera/") {
                return false;
            }
        }
        true
    }

    pub fn issue_pow_challenge(&self, event: &RequestEvent, risk_score: f64) -> (String, i32) {
        let s = self.cfg.load();
        let diff = s.pow_difficulty + if risk_score >= 0.70 { 2 } else { 0 };
        let exp = (event.ts as i64) + s.pow_ttl_sec;
        let nonce = token_hex(8);
        let body = format!(
            "p1.{}.{}.{exp}.{diff}.{nonce}",
            Self::b64_host(&event.host),
            Self::ip_bind(&event.client_ip)
        );
        let sig = Self::sign(&s.secret, &body, 24);
        self.pow_issued_total.fetch_add(1, Ordering::Relaxed);
        (format!("{body}.{sig}"), diff)
    }

    pub fn render_pow_html(&self, challenge: &str, difficulty: i32, return_to: &str) -> String {
        let s = self.cfg.load();
        let safe_ret = Self::sanitize_return_to(return_to);
        let chal_e = html_escape(challenge);
        let ret_e = html_escape(&safe_ret);
        let vp_e = html_escape(&s.verify_path);
        format!(
            r#"<!doctype html><html><head><meta charset=utf-8><title>Verifying request...</title></head><body><p>Verifying your browser session...</p><form id=f method=POST action="{vp_e}"><input type=hidden name=challenge value="{chal_e}"><input type=hidden name=return_to value="{ret_e}"><input type=hidden id=n name=nonce value=0></form><script>(async()=>{{const c=document.querySelector('input[name=challenge]').value,d={difficulty},enc=new TextEncoder();let i=0;while(true){{const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(c+':'+i)));let z=0;for(const b of h){{if(b===0){{z+=8}}else{{z+=Math.clz32(b)-24;break}}}}if(z>=d){{document.getElementById('n').value=String(i);document.getElementById('f').submit();break}}i++}}}})();</script></body></html>"#
        )
    }

    pub fn render_pow_json(&self, challenge: &str, difficulty: i32) -> String {
        let s = self.cfg.load();
        serde_json::json!({
            "challenge": challenge,
            "difficulty": difficulty,
            "verify_path": s.verify_path,
            "algorithm": "sha256-leading-zero-bits",
        })
        .to_string()
    }

    pub fn verify_pow_solution(&self, challenge: &str, sol_nonce: &str, event: &RequestEvent) -> (bool, &'static str) {
        let s = self.cfg.load();
        let ct = challenge.trim();
        let parts: Vec<&str> = ct.split('.').collect();
        if parts.len() != 7 || parts[0] != "p1" {
            return (false, "malformed_challenge");
        }
        if parts[1] != Self::b64_host(&event.host) {
            return (false, "host_mismatch");
        }
        let exp_ip = Self::ip_bind(&event.client_ip);
        if parts[2].as_bytes().ct_eq(exp_ip.as_bytes()).unwrap_u8() == 0 {
            return (false, "ip_mismatch");
        }
        let (Ok(exp), Ok(diff)) = (parts[3].parse::<i64>(), parts[4].parse::<i32>()) else {
            return (false, "invalid_params");
        };
        if (event.ts as i64) > exp {
            return (false, "expired_challenge");
        }
        let body = format!("p1.{}.{}.{exp}.{diff}.{}", parts[1], parts[2], parts[5]);
        let exp_sig = Self::sign(&s.secret, &body, 24);
        if parts[6].as_bytes().ct_eq(exp_sig.as_bytes()).unwrap_u8() == 0 {
            return (false, "invalid_signature");
        }
        let nsh = str_shard(parts[5]);
        {
            let mut ns = self.used_nonces[nsh].lock();
            if let Some(&prev_exp) = ns.get(parts[5]) {
                if event.ts <= prev_exp {
                    return (false, "replayed_challenge");
                }
            }
            let digest = Sha256::digest(format!("{ct}:{sol_nonce}").as_bytes());
            if leading_zero_bits(&digest) < diff {
                return (false, "insufficient_work");
            }
            ns.put(parts[5].to_string(), exp as f64);
        }
        self.pow_passed_total.fetch_add(1, Ordering::Relaxed);
        (true, "ok")
    }

    pub fn mint_clearance_cookie(&self, event: &RequestEvent) -> String {
        let s = self.cfg.load();
        let exp = (event.ts as i64) + s.clearance_ttl_sec;
        let body = format!(
            "k1.{}.{}.{}.{exp}",
            Self::b64_host(&event.host),
            Self::ip_bind(&event.client_ip),
            Self::ua_hash(event)
        );
        let sig = Self::sign(&s.secret, &body, 24);
        let sec = if Self::is_https(event) { "; Secure" } else { "" };
        format!(
            "{}={body}.{sig}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{sec}",
            s.clearance_cookie_name, s.clearance_ttl_sec
        )
    }

    pub fn has_valid_clearance(&self, event: &RequestEvent) -> bool {
        let s = self.cfg.load();
        if !s.enabled || !s.pow_enabled {
            return false;
        }
        let cookies = parse_cookies(&event.headers);
        let Some(cval) = cookies.get(&s.clearance_cookie_name) else {
            return false;
        };
        let parts: Vec<&str> = cval.split('.').collect();
        if parts.len() != 6 || parts[0] != "k1" {
            return false;
        }
        if parts[1] != Self::b64_host(&event.host) {
            return false;
        }
        if parts[2].as_bytes().ct_eq(Self::ip_bind(&event.client_ip).as_bytes()).unwrap_u8() == 0 {
            return false;
        }
        if parts[3].as_bytes().ct_eq(Self::ua_hash(event).as_bytes()).unwrap_u8() == 0 {
            return false;
        }
        let Ok(exp) = parts[4].parse::<i64>() else {
            return false;
        };
        if (event.ts as i64) > exp {
            return false;
        }
        let body = format!("k1.{}.{}.{}.{exp}", parts[1], parts[2], parts[3]);
        let exp_sig = Self::sign(&s.secret, &body, 24);
        parts[5].as_bytes().ct_eq(exp_sig.as_bytes()).unwrap_u8() == 1
    }

    pub fn mint_canary_token(&self, host: &str) -> String {
        let s = self.cfg.load();
        let tid = token_hex(8);
        let sig = Self::sign(&s.secret, &format!("c1:{tid}:{}", host.to_ascii_lowercase()), 12);
        format!("c1.{tid}.{sig}")
    }

    pub fn build_canary_set_cookie(&self, event: &RequestEvent) -> String {
        let s = self.cfg.load();
        let tok = self.mint_canary_token(&event.host);
        let sec = if Self::is_https(event) { "; Secure" } else { "" };
        format!("{}={tok}; Path=/; HttpOnly; SameSite=Lax{sec}", s.canary_cookie_name)
    }

    pub fn build_canary_link_header(&self, tok: &str) -> String {
        let s = self.cfg.load();
        format!("<{}{tok}>; rel=\"nofollow\"", s.canary_trap_prefix)
    }

    pub fn has_canary_cookie(&self, event: &RequestEvent) -> bool {
        let s = self.cfg.load();
        parse_cookies(&event.headers).contains_key(&s.canary_cookie_name)
    }

    fn quarantine_actor(&self, entity_key: &str, client_ip: &str, now_ts: f64, reason: &str) {
        let s = self.cfg.load();
        let exp = now_ts + s.quarantine_ttl_sec as f64;
        let q1 = str_shard(entity_key);
        self.quarantine[q1].lock().put(entity_key.to_string(), (exp, reason.to_string()));
        if s.quarantine_scope == "entity_and_ip" && !client_ip.is_empty() {
            let ipk = format!("ip:{client_ip}");
            let q2 = str_shard(&ipk);
            self.quarantine[q2].lock().put(ipk, (exp, reason.to_string()));
        }
    }

    pub fn check_quarantine(&self, event: &RequestEvent) -> (f64, Vec<Reason>) {
        let s = self.cfg.load();
        if !s.enabled {
            return (0.0, Vec::new());
        }
        let ek = event.entity_key();
        let mut keys = vec![ek.clone()];
        if s.quarantine_scope == "entity_and_ip" && !event.client_ip.is_empty() {
            keys.push(format!("ip:{}", event.client_ip));
        }
        for k in keys {
            let sh = str_shard(&k);
            let mut g = self.quarantine[sh].lock();
            if let Some((exp, why)) = g.get(&k).cloned() {
                if event.ts <= exp {
                    let mut ev = Map::new();
                    ev.insert("quarantined_for".into(), Value::String(why.clone()));
                    ev.insert("entity".into(), Value::String(ek));
                    ev.insert("ip".into(), Value::String(event.client_ip.clone()));
                    ev.insert("ttl_s".into(), Value::from(s.quarantine_ttl_sec));
                    return (
                        0.96,
                        vec![Reason::new(
                            "active_defense",
                            "ACTIVE_QUARANTINE_BLOCK",
                            0.96,
                            format!("Actor/IP is quarantined ({why})"),
                            "",
                            ev,
                        )],
                    );
                } else {
                    g.pop(&k);
                }
            }
        }
        (0.0, Vec::new())
    }

    pub fn check_canary_request(&self, event: &RequestEvent) -> (f64, Vec<Reason>) {
        let s = self.cfg.load();
        if !s.enabled || !s.canary_enabled {
            return (0.0, Vec::new());
        }
        if event.path.starts_with(&s.canary_trap_prefix) {
            self.canary_hits_total.fetch_add(1, Ordering::Relaxed);
            self.quarantine_actor(&event.entity_key(), &event.client_ip, event.ts, "canary_trap_url");
            let trunc: String = event.path.chars().take(96).collect();
            let p200: String = event.path.chars().take(200).collect();
            let mut ev = Map::new();
            ev.insert("trap".into(), Value::String("url".into()));
            ev.insert("path".into(), Value::String(p200));
            ev.insert("trap_prefix".into(), Value::String(s.canary_trap_prefix.clone()));
            return (
                0.98,
                vec![Reason::new(
                    "active_defense",
                    "ACTIVE_CANARY_TRIGGERED",
                    0.98,
                    format!("Client accessed hidden canary trap URL {trunc}"),
                    "",
                    ev,
                )],
            );
        }
        let cookies = parse_cookies(&event.headers);
        if let Some(cval) = cookies.get(&s.canary_cookie_name) {
            if !cval.is_empty() {
                let parts: Vec<&str> = cval.split('.').collect();
                let valid = if parts.len() == 3 && parts[0] == "c1" {
                    let exp_sig = Self::sign(
                        &s.secret,
                        &format!("c1:{}:{}", parts[1], event.host.to_ascii_lowercase()),
                        12,
                    );
                    parts[2].as_bytes().ct_eq(exp_sig.as_bytes()).unwrap_u8() == 1
                } else {
                    false
                };
                if !valid {
                    self.canary_hits_total.fetch_add(1, Ordering::Relaxed);
                    self.quarantine_actor(&event.entity_key(), &event.client_ip, event.ts, "canary_cookie_tamper");
                    let why = if parts.len() == 3 && parts[0] == "c1" {
                        "signature mismatch / tampered"
                    } else {
                        "malformed / fuzzed"
                    };
                    let mut ev = Map::new();
                    ev.insert("trap".into(), Value::String("cookie".into()));
                    ev.insert("cookie".into(), Value::String(s.canary_cookie_name.clone()));
                    ev.insert("value_len".into(), Value::from(cval.len()));
                    ev.insert("value_parts".into(), Value::from(parts.len()));
                    return (
                        0.98,
                        vec![Reason::new(
                            "active_defense",
                            "ACTIVE_CANARY_TRIGGERED",
                            0.98,
                            format!("Canary cookie {} failed verification ({why})", s.canary_cookie_name),
                            "",
                            ev,
                        )],
                    );
                }
            }
        }
        (0.0, Vec::new())
    }

    pub fn activate_cohort_mitigation(
        &self,
        predicate: TrafficPredicate,
        action: &str,
        now_ts: f64,
        ttl_sec: Option<i64>,
        detail: &str,
    ) {
        if !matches!(action, "block" | "step_up") || predicate.targets_public_get_entrypoint() {
            return;
        }
        let s = self.cfg.load();
        let exp = now_ts + ttl_sec.unwrap_or(s.cohort_ttl_sec) as f64;
        let key = predicate.key();
        let h_idx = predicate
            .host
            .as_deref()
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_else(|| "*".to_string());
        let mut g = self.cohorts.write();
        let is_new = !g.rules.contains_key(&key);
        if is_new && g.rules.len() >= COHORT_CAP {
            if let Some((old_k, (_, old_p, _, _))) = g.rules.shift_remove_index(0) {
                let oh = old_p
                    .host
                    .as_deref()
                    .map(|h| h.to_ascii_lowercase())
                    .unwrap_or_else(|| "*".to_string());
                if let Some(set) = g.by_host.get_mut(&oh) {
                    set.remove(&old_k);
                }
            }
        }
        g.rules.insert(key.clone(), (exp, predicate, action.to_string(), detail.to_string()));
        g.by_host.entry(h_idx).or_default().insert(key);
        if is_new {
            self.cohort_mitigations_activated_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn campaign_key(event: &RequestEvent) -> Option<String> {
        if event.tls_ja4.is_empty() || event.user_agent.is_empty() {
            return None;
        }
        let ua: String = event.user_agent.chars().take(256).collect();
        Some(format!("{}|{}", event.tls_ja4, ua))
    }

    /// Remembers the tooling (TLS fingerprint + User-Agent) of a client just blocked on attack
    /// evidence in its own request.
    pub fn mark_campaign(&self, event: &RequestEvent) {
        let s = self.cfg.load();
        if !s.enabled || !s.campaign_memory || event.client_kind.is_trusted() || event.client_ip.is_empty() {
            return;
        }
        let Some(key) = Self::campaign_key(event) else {
            return;
        };
        let exp = event.ts + s.campaign_ttl_sec as f64;
        let mut g = self.campaigns[str_shard(&key)].lock();
        let rec = g.get_or_insert_mut(key, || (exp, Vec::new()));
        if event.ts > rec.0 {
            rec.1.clear();
        }
        rec.0 = exp;
        if !rec.1.iter().any(|ip| ip == &event.client_ip) {
            if rec.1.len() >= CAMPAIGN_MAX_IPS {
                rec.1.remove(0);
            }
            rec.1.push(event.client_ip.clone());
        }
    }

    /// A new address with the tooling of a campaign blocked from `campaign_min_ips` other
    /// addresses is blocked when its own request carries attack evidence too (attack signal 3+:
    /// payload model 0.17+ or a hard protocol finding), before its own history builds up.
    pub fn check_campaign(&self, event: &RequestEvent, attack_signal: i32) -> (f64, Vec<Reason>) {
        let s = self.cfg.load();
        if !s.enabled || !s.campaign_memory || attack_signal < 3 || event.client_kind.is_trusted() {
            return (0.0, Vec::new());
        }
        let Some(key) = Self::campaign_key(event) else {
            return (0.0, Vec::new());
        };
        let mut g = self.campaigns[str_shard(&key)].lock();
        let Some(rec) = g.peek(&key) else {
            return (0.0, Vec::new());
        };
        if event.ts > rec.0 {
            g.pop(&key);
            return (0.0, Vec::new());
        }
        let others = rec.1.iter().filter(|ip| **ip != event.client_ip).count();
        if (others as i64) < s.campaign_min_ips {
            return (0.0, Vec::new());
        }
        let expires_in = rec.0 - event.ts;
        drop(g);
        self.campaign_hits_total.fetch_add(1, Ordering::Relaxed);
        let mut ev = Map::new();
        ev.insert("kind".into(), Value::String("campaign_fingerprint".into()));
        ev.insert("tls_ja4".into(), Value::String(event.tls_ja4.clone()));
        ev.insert("blocked_addresses".into(), Value::from(others as u64));
        ev.insert("attack_signal".into(), Value::from(attack_signal));
        ev.insert("expires_in_s".into(), Value::from((expires_in * 10.0).round() / 10.0));
        (
            0.90,
            vec![Reason::new(
                "active_defense",
                "CAMPAIGN_FINGERPRINT",
                0.90,
                format!("Same TLS fingerprint and User-Agent as a campaign blocked from {others} other addresses, with attack evidence"),
                "",
                ev,
            )],
        )
    }

    pub fn check_cohort_mitigation(&self, event: &RequestEvent) -> (f64, f64, Vec<Reason>) {
        let s = self.cfg.load();
        if !s.enabled || event.client_kind.is_trusted() {
            return (0.0, 0.0, Vec::new());
        }
        let host = event.host.to_ascii_lowercase();
        let mut expired_keys = Vec::new();
        let mut block_hit: Option<(String, String, f64)> = None;
        let mut step_hit: Option<(String, String)> = None;

        {
            let g = self.cohorts.read();
            if g.rules.is_empty() {
                return (0.0, 0.0, Vec::new());
            }
            for bucket in &[host.as_str(), "*"] {
                let Some(set) = g.by_host.get(*bucket) else {
                    continue;
                };
                for k in set {
                    let Some((exp, pred, act, detail)) = g.rules.get(k) else {
                        continue;
                    };
                    if event.ts > *exp {
                        expired_keys.push(((*bucket).to_string(), k.clone()));
                        continue;
                    }
                    if pred.matches_event(event) {
                        if act == "block" {
                            block_hit = Some((k.clone(), detail.clone(), *exp - event.ts));
                            break;
                        } else if step_hit.is_none() {
                            step_hit = Some((k.clone(), detail.clone()));
                        }
                    }
                }
                if block_hit.is_some() {
                    break;
                }
            }
        }

        if !expired_keys.is_empty() {
            let mut g = self.cohorts.write();
            for (h, k) in expired_keys {
                g.rules.shift_remove(&k);
                if let Some(set) = g.by_host.get_mut(&h) {
                    set.remove(&k);
                }
            }
        }

        if let Some((k, detail, rem_s)) = block_hit {
            self.cohort_mitigations_hits_total.fetch_add(1, Ordering::Relaxed);
            let suf = if detail.is_empty() { String::new() } else { format!(" ({detail})") };
            let mut ev = Map::new();
            ev.insert("rule".into(), Value::String(k.clone()));
            ev.insert("action".into(), Value::String("block".into()));
            ev.insert("rule_detail".into(), Value::String(detail));
            ev.insert("expires_in_s".into(), Value::from(round_n(rem_s, 1)));
            return (
                0.94,
                0.0,
                vec![Reason::new(
                    "active_defense",
                    "ACTIVE_COHORT_MITIGATION",
                    0.94,
                    format!("Matched active cohort rule {k}{suf}"),
                    "",
                    ev,
                )],
            );
        }
        if let Some((k, detail)) = step_hit {
            if self.has_valid_clearance(event) {
                return (0.0, 0.0, Vec::new());
            }
            self.cohort_mitigations_hits_total.fetch_add(1, Ordering::Relaxed);
            let suf = if detail.is_empty() { String::new() } else { format!(" ({detail})") };
            let mut ev = Map::new();
            ev.insert("rule".into(), Value::String(k.clone()));
            ev.insert("action".into(), Value::String("step_up".into()));
            ev.insert("rule_detail".into(), Value::String(detail));
            return (
                0.0,
                0.62,
                vec![Reason::new(
                    "active_defense",
                    "ACTIVE_COHORT_STEP_UP",
                    0.62,
                    format!("Matched active cohort step-up {k}{suf}"),
                    "",
                    ev,
                )],
            );
        }
        (0.0, 0.0, Vec::new())
    }

    pub fn export_active_cohorts(&self, now_ts: Option<f64>) -> Value {
        let g = self.cohorts.read();
        let mut out = Vec::new();
        for (exp, pred, act, detail) in g.rules.values() {
            if let Some(now) = now_ts {
                if now > *exp {
                    continue;
                }
            }
            out.push(serde_json::json!({
                "exp": exp,
                "predicate": pred.to_json_map(),
                "action": act,
                "detail": detail,
            }));
        }
        Value::Array(out)
    }

    pub fn load_active_cohorts(&self, data: &Value, now_ts: f64) -> usize {
        let Some(arr) = data.as_array() else {
            return 0;
        };
        let mut loaded = 0usize;
        for row in arr {
            let Some(exp) = row.get("exp").and_then(|v| v.as_f64()) else {
                continue;
            };
            if now_ts > exp {
                continue;
            }
            let Some(pred_v) = row.get("predicate") else {
                continue;
            };
            let Ok(pred) = serde_json::from_value::<TrafficPredicate>(pred_v.clone()) else {
                continue;
            };
            if pred.targets_public_get_entrypoint() {
                continue;
            }
            let act = row.get("action").and_then(|v| v.as_str()).unwrap_or("step_up");
            let detail = row.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            let ttl = ((exp - now_ts).ceil() as i64).max(1);
            self.activate_cohort_mitigation(pred, act, now_ts, Some(ttl), detail);
            loaded += 1;
        }
        loaded
    }

    pub fn sweep_expired(&self, now_ts: f64) -> usize {
        let mut evicted = 0usize;
        for shard in &self.quarantine {
            let mut g = shard.lock();
            let expired: Vec<String> = g
                .iter()
                .filter(|(_, (exp, _))| now_ts > *exp)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired {
                g.pop(&k);
                evicted += 1;
            }
        }
        for shard in &self.used_nonces {
            let mut g = shard.lock();
            let expired: Vec<String> = g
                .iter()
                .filter(|(_, &exp)| now_ts > exp)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired {
                g.pop(&k);
                evicted += 1;
            }
        }
        for shard in &self.campaigns {
            let mut g = shard.lock();
            let expired: Vec<String> = g
                .iter()
                .filter(|(_, (exp, _))| now_ts > *exp)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired {
                g.pop(&k);
                evicted += 1;
            }
        }
        {
            let mut g = self.cohorts.write();
            let expired: Vec<(String, String)> = g
                .rules
                .iter()
                .filter(|(_, (exp, _, _, _))| now_ts > *exp)
                .map(|(k, (_, pred, _, _))| {
                    let h = pred
                        .host
                        .as_deref()
                        .map(|h| h.to_ascii_lowercase())
                        .unwrap_or_else(|| "*".to_string());
                    (h, k.clone())
                })
                .collect();
            for (h, k) in expired {
                g.rules.shift_remove(&k);
                if let Some(set) = g.by_host.get_mut(&h) {
                    set.remove(&k);
                    if set.is_empty() {
                        g.by_host.remove(&h);
                    }
                }
                evicted += 1;
            }
        }
        evicted
    }
}
