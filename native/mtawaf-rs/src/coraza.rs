//! In-process native Coraza v3 + OWASP CRS v4 sensor (`libcoraza_crs.so`) loaded via `dlopen`.
//! Matches `src/mtawaf/engines/embedded_coraza.py`.

use crate::normalizer::{is_binary_content_type, is_static_asset, safe_log_snippet, BOUNDARY_RE};
use crate::policy::parse_yaml_section;
use crate::schema::{CorazaSignal, Reason, RequestEvent, WafBodiesMode};
use ahash::RandomState;
use lru::LruCache;
use parking_lot::Mutex;
use regex::{Regex, RegexSet};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::os::raw::{c_char, c_int, c_longlong, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

const CACHE_SHARDS: usize = 32;
const CACHE_CAP: usize = 8192;

const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const BINARY_MAGIC: &[&[u8]] = &[b"%PDF-", b"\x89PNG", b"PK\x03\x04", b"GIF87a", b"GIF89a", b"\xff\xd8\xff"];
const ACTIVE_MARKUP_BYTES: &[&[u8]] = &[
    b"<?xml", b"<svg", b"<!doctype", b"<!entity", b"<html", b"<script", b"<?php", b"<%", b"<jsp:",
];

static STATIC_UA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:sqlmap|nikto|nmap|masscan|nessus|openvas|dirbuster|gobuster|ffuf|nuclei|wfuzz|feroxbuster|acunetix|netsparker|qualys|w3af|arachni)")
        .unwrap()
});
static STATIC_BR_ENC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|,)\s*br\s*(?:,|$)").unwrap());
const STATIC_URI_PATTERNS: &[(&str, i64, &str)] = &[
    (r"(?i)(?:/etc/(?:passwd|shadow)|/proc/self)", 10002, "static: system file probe"),
    (r"(?i)(?:wp-admin|wp-login|wp-content|wp-includes|xmlrpc\.php)", 10003, "static: WordPress probe"),
    (r"(?i)(?:phpunit|vendor/phpunit)", 10004, "static: phpunit probe"),
    (r"(?i)phpmyadmin", 10009, "static: phpmyadmin probe"),
    (r"(?i)(?:\.env$|/\.git/|/\.svn/|\.htaccess|\.htpasswd)", 10005, "static: sensitive file probe"),
    (r"(?i)(?:shell\.php|c99\.php|r57\.php|eval-stdin)", 10006, "static: web shell probe"),
];
static STATIC_URI_REGEX_SET: LazyLock<RegexSet> =
    LazyLock::new(|| RegexSet::new(STATIC_URI_PATTERNS.iter().map(|&(p, _, _)| p)).unwrap());
static PART_CT_RE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"(?im)^content-type:\s*([^\r\n]+)").unwrap());
static PART_FILENAME_RE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r#"(?i)\bfilename="([^"]*)""#).unwrap());

type FnWafNew = extern "C" fn(c_int, *const c_char, *const c_char, *mut *mut c_char) -> c_longlong;
type FnWafFree = extern "C" fn(c_longlong);
type FnStrFree = extern "C" fn(*mut c_char);
type FnWafEval = extern "C" fn(
    c_longlong,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
    *const c_char,
    c_int,
) -> *mut c_char;

struct CorazaLib {
    _handle: *mut c_void,
    waf_new: FnWafNew,
    waf_free: FnWafFree,
    str_free: FnStrFree,
    waf_eval: FnWafEval,
}

unsafe impl Send for CorazaLib {}
unsafe impl Sync for CorazaLib {}

impl CorazaLib {
    fn default_lib_exists() -> bool {
        [
            "/usr/local/lib/libcoraza_crs.so",
            "src/mtawaf/engines/libcoraza_crs.so",
        ]
        .iter()
        .any(|p| std::path::Path::new(p).is_file())
    }

    fn open(explicit_path: Option<&str>) -> Result<Arc<Self>, String> {
        let mut cands = Vec::new();
        if let Some(p) = explicit_path {
            if !p.is_empty() {
                cands.push(PathBuf::from(p));
            }
        }
        if let Ok(p) = std::env::var("MTAWAF_LIBCORAZA_PATH") {
            if !p.is_empty() {
                cands.push(PathBuf::from(p));
            }
        }
        cands.push(PathBuf::from("/usr/local/lib/libcoraza_crs.so"));
        cands.push(PathBuf::from("src/mtawaf/engines/libcoraza_crs.so"));

        let mut chosen: Option<PathBuf> = None;
        for c in cands {
            if c.is_file() {
                chosen = Some(c);
                break;
            }
        }
        let Some(p) = chosen else {
            return Err("libcoraza_crs.so not found".to_string());
        };
        let cs = CString::new(p.to_string_lossy().as_bytes()).map_err(|_| "bad lib path".to_string())?;
        unsafe {
            let h = libc::dlopen(cs.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if h.is_null() {
                let err = libc::dlerror();
                let msg = if !err.is_null() {
                    CStr::from_ptr(err).to_string_lossy().into_owned()
                } else {
                    "dlopen failed".to_string()
                };
                return Err(msg);
            }
            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let ptr = libc::dlsym(h, concat!($name, "\0").as_ptr() as *const c_char);
                    if ptr.is_null() {
                        return Err(format!("missing symbol {}", $name));
                    }
                    std::mem::transmute::<*mut c_void, $ty>(ptr)
                }};
            }
            Ok(Arc::new(Self {
                _handle: h,
                waf_new: sym!("coraza_waf_new", FnWafNew),
                waf_free: sym!("coraza_waf_free", FnWafFree),
                str_free: sym!("coraza_str_free", FnStrFree),
                waf_eval: sym!("coraza_waf_eval", FnWafEval),
            }))
        }
    }
}

struct WafHandle {
    lib: Arc<CorazaLib>,
    handle: c_longlong,
}

unsafe impl Send for WafHandle {}
unsafe impl Sync for WafHandle {}

impl Drop for WafHandle {
    fn drop(&mut self) {
        if self.handle != 0 {
            (self.lib.waf_free)(self.handle);
        }
    }
}

#[derive(Deserialize, Default)]
struct RawEvalResult {
    #[serde(default)]
    total_score: i32,
    #[serde(default)]
    pl1_score: i32,
    #[serde(default)]
    rules: Vec<[i64; 3]>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    vars: Vec<String>,
    #[serde(default)]
    data: Vec<String>,
    #[serde(default)]
    body_errors: Vec<String>,
}

pub fn strip_large_binary_multipart(raw: &[u8], content_type: &str, keep_bytes: usize) -> (Vec<u8>, usize) {
    let Some(caps) = BOUNDARY_RE.captures(content_type) else {
        return (raw.to_vec(), raw.len());
    };
    let bnd = caps
        .get(1)
        .or_else(|| caps.get(2))
        .map(|m| m.as_str().as_bytes())
        .unwrap_or(b"");
    if bnd.is_empty() {
        return (raw.to_vec(), raw.len());
    }
    let mut delim = Vec::with_capacity(bnd.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(bnd);
    let finder = memchr::memmem::Finder::new(&delim);
    let mut positions = Vec::new();
    let mut off = 0usize;
    while let Some(rel) = finder.find(&raw[off..]) {
        positions.push(off + rel);
        off += rel + delim.len();
    }
    if positions.is_empty() {
        return (raw.to_vec(), raw.len());
    }

    let mut rebuilt = Vec::with_capacity(raw.len().min(65_536));
    rebuilt.extend_from_slice(&raw[..positions[0]]);
    let mut text_fields_bytes = 0usize;

    for i in 0..positions.len() {
        rebuilt.extend_from_slice(&delim);
        let c_start = positions[i] + delim.len();
        let c_end = if i + 1 < positions.len() {
            positions[i + 1]
        } else {
            raw.len()
        };
        let chunk = &raw[c_start..c_end];
        if chunk.is_empty() || chunk.starts_with(b"--") {
            rebuilt.extend_from_slice(chunk);
            continue;
        }
        let (sep_pos, sep_len) = if let Some(p) = memchr::memmem::find(chunk, b"\r\n\r\n") {
            (p, 4)
        } else if let Some(p) = memchr::memmem::find(chunk, b"\n\n") {
            (p, 2)
        } else {
            rebuilt.extend_from_slice(chunk);
            continue;
        };
        let hdr_block = &chunk[..sep_pos];
        let sep = &chunk[sep_pos..sep_pos + sep_len];
        let body = &chunk[sep_pos + sep_len..];
        let p_ct = PART_CT_RE
            .captures(hdr_block)
            .map(|c| String::from_utf8_lossy(&c[1]).trim().to_string())
            .unwrap_or_default();
        let has_file = PART_FILENAME_RE.is_match(hdr_block);
        let body_trim = {
            let mut k = 0;
            while k < body.len() && body[k].is_ascii_whitespace() {
                k += 1;
            }
            &body[k..body.len().min(k + 32)]
        };
        let body_low: Vec<u8> = body_trim.iter().map(|b| b.to_ascii_lowercase()).collect();
        let is_active = ACTIVE_MARKUP_BYTES.iter().any(|p| body_low.starts_with(p));
        let is_bin = !is_active
            && (is_binary_content_type(&p_ct)
                || (has_file && BINARY_MAGIC.iter().any(|m| body.starts_with(m))));
        if is_bin {
            if body.len() > keep_bytes {
                rebuilt.extend_from_slice(hdr_block);
                rebuilt.extend_from_slice(sep);
                rebuilt.extend_from_slice(b"[binary-omitted]");
                if body.ends_with(b"\r\n") {
                    rebuilt.extend_from_slice(b"\r\n");
                } else if body.ends_with(b"\n") {
                    rebuilt.extend_from_slice(b"\n");
                }
            } else {
                rebuilt.extend_from_slice(chunk);
            }
        } else {
            let clean_len = if body.ends_with(b"\r\n") {
                body.len() - 2
            } else if body.ends_with(b"\n") {
                body.len() - 1
            } else {
                body.len()
            };
            text_fields_bytes += clean_len;
            rebuilt.extend_from_slice(chunk);
        }
    }
    (rebuilt, text_fields_bytes)
}

#[derive(Clone)]
pub struct EmbeddedCorazaConfig {
    pub enabled: bool,
    pub max_paranoia: i32,
    pub waf_bodies: WafBodiesMode,
    pub default_body_limit_kib: usize,
    pub multipart_max_kib: usize,
    pub max_combined_fields_kib: usize,
    pub body_exceptions_kib: HashMap<String, usize>,
    pub static_blocklist: bool,
    pub block_cms_probes: bool,
    pub crs_block_threshold: i32,
    pub crs_host_thresholds: HashMap<String, i32>,
    pub extra_pre_crs: String,
    pub extra_post_crs: String,
    pub lib_path: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct RawEmbeddedCorazaConfig {
    enabled: bool,
    max_paranoia: i64,
    waf_bodies: WafBodiesMode,
    default_body_limit_kib: usize,
    multipart_max_kib: usize,
    max_combined_fields_kib: usize,
    body_exceptions_kib: HashMap<String, usize>,
    static_blocklist: bool,
    block_cms_probes: bool,
    crs_block_threshold: i64,
    crs_host_thresholds: HashMap<String, i64>,
    extra_pre_crs: String,
    extra_post_crs: String,
    lib_path: Option<String>,
}

impl Default for RawEmbeddedCorazaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_paranoia: 2,
            waf_bodies: WafBodiesMode::Log,
            default_body_limit_kib: 128,
            multipart_max_kib: 8192,
            max_combined_fields_kib: 512,
            body_exceptions_kib: HashMap::new(),
            static_blocklist: true,
            block_cms_probes: false,
            crs_block_threshold: 5,
            crs_host_thresholds: HashMap::new(),
            extra_pre_crs: String::new(),
            extra_post_crs: String::new(),
            lib_path: None,
        }
    }
}

impl EmbeddedCorazaConfig {
    fn from_raw(raw: RawEmbeddedCorazaConfig) -> Self {
        let def_kib = raw.default_body_limit_kib.max(1);
        let mp_kib = raw.multipart_max_kib.max(def_kib);
        let exc = raw
            .body_exceptions_kib
            .into_iter()
            .filter(|(k, _)| !k.is_empty())
            .collect();
        let host_thrs = raw
            .crs_host_thresholds
            .into_iter()
            .filter_map(|(k, v)| {
                let hk = k.split_once(':').map(|(a, _)| a).unwrap_or(&k).trim().to_ascii_lowercase();
                if hk.is_empty() { None } else { Some((hk, v as i32)) }
            })
            .collect();
        Self {
            enabled: raw.enabled,
            max_paranoia: raw.max_paranoia.clamp(1, 4) as i32,
            waf_bodies: raw.waf_bodies,
            default_body_limit_kib: def_kib,
            multipart_max_kib: mp_kib,
            max_combined_fields_kib: raw.max_combined_fields_kib.max(1),
            body_exceptions_kib: exc,
            static_blocklist: raw.static_blocklist,
            block_cms_probes: raw.block_cms_probes,
            crs_block_threshold: raw.crs_block_threshold as i32,
            crs_host_thresholds: host_thrs,
            extra_pre_crs: raw.extra_pre_crs,
            extra_post_crs: raw.extra_post_crs,
            lib_path: raw.lib_path.filter(|s| !s.is_empty()),
        }
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        Self::from_raw(parse_yaml_section(val))
    }

    pub fn from_json(map: &Map<String, Value>) -> Self {
        let raw: RawEmbeddedCorazaConfig = serde_json::from_value(Value::Object(map.clone())).unwrap_or_default();
        Self::from_raw(raw)
    }
}

pub struct EmbeddedCorazaEngine {
    pub cfg: EmbeddedCorazaConfig,
    waf: Option<Arc<WafHandle>>,
    directive_key: String,
    cache: Vec<Mutex<LruCache<u64, (CorazaSignal, Option<i32>, Vec<Reason>), RandomState>>>,
    pub eval_count: AtomicU64,
    pub cache_hits: AtomicU64,
    pub errors_count: AtomicU64,
}

impl EmbeddedCorazaEngine {
    pub fn from_config(cfg: &EmbeddedCorazaConfig, reuse: Option<&EmbeddedCorazaEngine>) -> Result<Self, String> {
        let pre = if cfg.extra_pre_crs.trim().is_empty() {
            ""
        } else {
            cfg.extra_pre_crs.as_str()
        };
        let post = if cfg.extra_post_crs.trim().is_empty() {
            ""
        } else {
            cfg.extra_post_crs.as_str()
        };
        let dkey = format!(
            "{}|{}|{}|{}",
            cfg.lib_path.as_deref().unwrap_or(""),
            cfg.max_paranoia,
            pre,
            post
        );

        let env_lib_set = std::env::var("MTAWAF_LIBCORAZA_PATH")
            .ok()
            .map_or(false, |s| !s.trim().is_empty());
        let waf = if cfg.enabled {
            if cfg.lib_path.is_none() && !env_lib_set && !CorazaLib::default_lib_exists() {
                eprintln!(
                    "[mtawaf] notice: embedded_coraza.enabled=true ignored (Zero-Coraza v0.8.0 runtime; libcoraza_crs.so not installed)"
                );
                None
            } else if let Some(prev) = reuse {
                if prev.directive_key == dkey && prev.waf.is_some() {
                    prev.waf.clone()
                } else {
                    Some(Self::create_waf(cfg, &pre, &post)?)
                }
            } else {
                Some(Self::create_waf(cfg, &pre, &post)?)
            }
        } else {
            None
        };

        let per_shard = NonZeroUsize::new((CACHE_CAP / CACHE_SHARDS).max(16)).unwrap();
        let cache = (0..CACHE_SHARDS)
            .map(|_| Mutex::new(LruCache::with_hasher(per_shard, RandomState::new())))
            .collect();

        Ok(Self {
            cfg: cfg.clone(),
            waf,
            directive_key: dkey,
            cache,
            eval_count: AtomicU64::new(reuse.map_or(0, |r| r.eval_count.load(Ordering::Relaxed))),
            cache_hits: AtomicU64::new(reuse.map_or(0, |r| r.cache_hits.load(Ordering::Relaxed))),
            errors_count: AtomicU64::new(reuse.map_or(0, |r| r.errors_count.load(Ordering::Relaxed))),
        })
    }

    fn create_waf(cfg: &EmbeddedCorazaConfig, pre: &str, post: &str) -> Result<Arc<WafHandle>, String> {
        let lib = CorazaLib::open(cfg.lib_path.as_deref())?;
        let c_pre = CString::new(pre).map_err(|_| "extra_pre_crs contains NUL".to_string())?;
        let c_post = CString::new(post).map_err(|_| "extra_post_crs contains NUL".to_string())?;
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let h = (lib.waf_new)(cfg.max_paranoia, c_pre.as_ptr(), c_post.as_ptr(), &mut err_ptr);
        if h == 0 {
            let msg = if !err_ptr.is_null() {
                let s = unsafe { CStr::from_ptr(err_ptr).to_string_lossy().into_owned() };
                (lib.str_free)(err_ptr);
                s
            } else {
                "coraza_waf_new failed".to_string()
            };
            return Err(msg);
        }
        Ok(Arc::new(WafHandle { lib, handle: h }))
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled && self.waf.is_some()
    }

    #[inline]
    pub fn body_limit_bytes(&self, path: &str, content_type: &str) -> usize {
        let base_path = path.split_once(';').map(|(a, _)| a).unwrap_or(path);
        if let Some(&exc_kib) = self.cfg.body_exceptions_kib.get(base_path) {
            if content_type.to_ascii_lowercase().contains("multipart/form-data") {
                return self.cfg.multipart_max_kib * 1024;
            }
            return self.cfg.default_body_limit_kib.max(exc_kib) * 1024;
        }
        self.cfg.default_body_limit_kib * 1024
    }

    #[inline]
    pub fn stream_buffer_limit_bytes(&self, event: &RequestEvent, default_max: usize) -> usize {
        if !self.is_enabled() || self.cfg.waf_bodies == WafBodiesMode::Off {
            return default_max;
        }
        let ct = event.header_ci("content-type").unwrap_or("");
        default_max.max(self.body_limit_bytes(&event.path, ct))
    }

    fn check_static_blocklist(
        &self,
        event: &RequestEvent,
        raw_uri: &str,
    ) -> Option<(CorazaSignal, i32, Vec<Reason>)> {
        if !self.cfg.static_blocklist {
            return None;
        }
        let method = if event.method.is_empty() {
            "GET".to_string()
        } else {
            event.method.to_ascii_uppercase()
        };
        if !ALLOWED_METHODS.contains(&method.as_str()) {
            let sig = CorazaSignal {
                total_score: 5,
                pl1_score: 5,
                blocked: true,
                listed_block: true,
                matched_rules: vec![(10007, "static: unusual method".into())],
                tags: vec!["static-block".into()],
                paranoia_levels: vec![1],
                evaluated: true,
                ..Default::default()
            };
            let mut ev = Map::new();
            ev.insert("rule_id".into(), Value::from(10007));
            ev.insert("method".into(), Value::String(method.clone()));
            let rsn = Reason::new(
                "protocol",
                "STATIC_DISALLOWED_METHOD",
                0.98,
                format!("Disallowed HTTP method: {method}"),
                safe_log_snippet(&method, 32),
                ev,
            );
            return Some((sig, 405, vec![rsn]));
        }

        if let Some(enc) = event.header_ci("content-encoding") {
            if STATIC_BR_ENC_RE.is_match(enc) {
                let snip = safe_log_snippet(enc, 64);
                let sig = CorazaSignal {
                    total_score: 5,
                    pl1_score: 5,
                    blocked: true,
                    listed_block: true,
                    matched_rules: vec![(10008, "static: br request body".into())],
                    tags: vec!["static-block".into()],
                    paranoia_levels: vec![1],
                    matched_vars: vec!["REQUEST_HEADERS:Content-Encoding".into()],
                    matched_data: vec![snip.clone()],
                    evaluated: true,
                    ..Default::default()
                };
                let mut ev = Map::new();
                ev.insert("rule_id".into(), Value::from(10008));
                ev.insert("content_encoding".into(), Value::String(snip.clone()));
                let rsn = Reason::new(
                    "protocol",
                    "STATIC_UNSUPPORTED_ENCODING",
                    0.98,
                    format!("Unsupported Brotli request Content-Encoding: {snip}"),
                    snip,
                    ev,
                );
                return Some((sig, 415, vec![rsn]));
            }
        }

        if !event.user_agent.is_empty() && STATIC_UA_RE.is_match(&event.user_agent) {
            let sig = CorazaSignal {
                total_score: 5,
                pl1_score: 5,
                blocked: true,
                listed_block: true,
                matched_rules: vec![(10001, "static: scanner User-Agent".into())],
                tags: vec!["static-block".into()],
                paranoia_levels: vec![1],
                matched_vars: vec!["REQUEST_HEADERS:User-Agent".into()],
                matched_data: vec![safe_log_snippet(&event.user_agent, 160)],
                evaluated: true,
                ..Default::default()
            };
            return Some((sig, 406, Vec::new()));
        }

        for idx in STATIC_URI_REGEX_SET.matches(raw_uri) {
            let (_, rid, msg) = STATIC_URI_PATTERNS[idx];
            if !self.cfg.block_cms_probes && matches!(rid, 10003 | 10009) {
                continue;
            }
            let sig = CorazaSignal {
                total_score: 5,
                pl1_score: 5,
                blocked: true,
                listed_block: true,
                matched_rules: vec![(rid, msg.to_string())],
                tags: vec!["static-block".into()],
                paranoia_levels: vec![1],
                matched_vars: vec!["REQUEST_URI".into()],
                matched_data: vec![safe_log_snippet(raw_uri, 160)],
                evaluated: true,
                ..Default::default()
            };
            return Some((sig, 406, Vec::new()));
        }
        None
    }

    pub fn evaluate(
        &self,
        event: &RequestEvent,
        total_raw_body_len: Option<usize>,
        decompressed_body: Option<&str>,
    ) -> (CorazaSignal, Option<i32>, Vec<Reason>) {
        if !self.is_enabled() {
            return (CorazaSignal::default(), None, Vec::new());
        }
        let raw_uri = if !event.query.is_empty() {
            format!("{}?{}", event.path, event.query)
        } else if !event.path.is_empty() {
            event.path.clone()
        } else {
            "/".to_string()
        };
        if let Some((sig, st, rs)) = self.check_static_blocklist(event, &raw_uri) {
            return (sig, Some(st), rs);
        }
        if is_static_asset(&event.method, &event.path, &event.query)
            && event.query.is_empty()
            && !event.path.contains(';')
        {
            return (
                CorazaSignal {
                    evaluated: true,
                    ..Default::default()
                },
                None,
                Vec::new(),
            );
        }

        let ct = event.header_ci("content-type").unwrap_or("");
        let ct_low = ct.to_ascii_lowercase();
        let raw_body: Vec<u8> = if let Some(dec) = decompressed_body {
            dec.as_bytes().to_vec()
        } else if !event.raw_body.is_empty() {
            event.raw_body.clone()
        } else {
            event.body.as_bytes().to_vec()
        };
        let actual_len = total_raw_body_len.unwrap_or(raw_body.len());
        let mut extra_reasons = Vec::new();
        let mut deny_status = None;
        let mut eval_body = raw_body;
        let mut body_errors = Vec::new();

        if self.cfg.waf_bodies == WafBodiesMode::Off {
            eval_body.clear();
        } else {
            let limit_bytes = self.body_limit_bytes(&event.path, ct);
            if actual_len > limit_bytes {
                body_errors.push(format!("body_over_limit:{actual_len}>{limit_bytes}"));
                let sc = if self.cfg.waf_bodies == WafBodiesMode::Reject { 0.95 } else { 0.45 };
                let mut ev = Map::new();
                ev.insert("body_bytes".into(), Value::from(actual_len));
                ev.insert("limit_bytes".into(), Value::from(limit_bytes));
                ev.insert("mode".into(), Value::String(self.cfg.waf_bodies.as_str().into()));
                extra_reasons.push(Reason::new(
                    "protocol",
                    "PROTOCOL_BODY_LIMIT_EXCEEDED",
                    sc,
                    format!("Request body {actual_len} bytes exceeds limit {limit_bytes} bytes on {}", event.path),
                    safe_log_snippet(&event.path, 120),
                    ev,
                ));
                if self.cfg.waf_bodies == WafBodiesMode::Reject {
                    return (
                        CorazaSignal {
                            body_errors,
                            evaluated: true,
                            ..Default::default()
                        },
                        Some(413),
                        extra_reasons,
                    );
                }
                eval_body.truncate(limit_bytes);
            } else if ct_low.contains("multipart/form-data") && !eval_body.is_empty() {
                let (stripped, text_bytes) = strip_large_binary_multipart(&eval_body, ct, 4096);
                eval_body = stripped;
                let max_fields = self.cfg.max_combined_fields_kib * 1024;
                if text_bytes > max_fields {
                    body_errors.push(format!("multipart_fields_over_limit:{text_bytes}>{max_fields}"));
                    let sc = if self.cfg.waf_bodies == WafBodiesMode::Reject { 0.95 } else { 0.45 };
                    let mut ev = Map::new();
                    ev.insert("field_bytes".into(), Value::from(text_bytes));
                    ev.insert("limit_bytes".into(), Value::from(max_fields));
                    ev.insert("mode".into(), Value::String(self.cfg.waf_bodies.as_str().into()));
                    ev.insert("rule_id".into(), Value::from(10213));
                    extra_reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_BODY_LIMIT_EXCEEDED",
                        sc,
                        format!("Multipart form fields {text_bytes} bytes exceed limit {max_fields} bytes"),
                        safe_log_snippet(&event.path, 120),
                        ev,
                    ));
                    let st = if self.cfg.waf_bodies == WafBodiesMode::Reject { Some(413) } else { None };
                    return (
                        CorazaSignal {
                            body_errors,
                            evaluated: true,
                            ..Default::default()
                        },
                        st,
                        extra_reasons,
                    );
                }
            }
        }

        let Some(ref waf) = self.waf else {
            return (
                CorazaSignal {
                    body_errors,
                    ..Default::default()
                },
                deny_status,
                extra_reasons,
            );
        };

        let mut hdr_pairs: Vec<(&str, String)> = Vec::with_capacity(event.headers.len() + 2);
        let mut has_host = false;
        let mut has_cl = false;
        let mut has_te = false;
        for (hk, hv) in &event.headers {
            if hk.starts_with(':') {
                continue;
            }
            if hk.eq_ignore_ascii_case("host") {
                has_host = true;
            } else if hk.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            } else if hk.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            }
            hdr_pairs.push((hk.as_str(), hv.clone()));
        }
        if !has_host && !event.host.is_empty() {
            hdr_pairs.push(("Host", event.host.clone()));
        }
        if !eval_body.is_empty() && !has_cl && !has_te {
            hdr_pairs.push(("Content-Length", eval_body.len().to_string()));
        }

        let cache_key: Option<u64> = if eval_body.is_empty() && actual_len == 0 && body_errors.is_empty() {
            let mut h = ahash::AHasher::default();
            self.cfg.max_paranoia.hash(&mut h);
            self.cfg.waf_bodies.as_str().hash(&mut h);
            let hc = event.host.split_once(':').map(|(a, _)| a).unwrap_or(&event.host).trim().to_ascii_lowercase();
            hc.hash(&mut h);
            event.method.to_ascii_uppercase().hash(&mut h);
            raw_uri.hash(&mut h);
            let mut sorted_hdrs: Vec<(String, &str)> = hdr_pairs
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
                .collect();
            sorted_hdrs.sort();
            sorted_hdrs.hash(&mut h);
            Some(h.finish())
        } else {
            None
        };

        if let Some(ck) = cache_key {
            let sh = (ck as usize) & (CACHE_SHARDS - 1);
            if let Some(hit) = self.cache[sh].lock().get(&ck).cloned() {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return hit;
            }
        }

        let json_pairs: Vec<[&str; 2]> = hdr_pairs.iter().map(|(k, v)| [*k, v.as_str()]).collect();
        let hdr_json = serde_json::to_string(&json_pairs).unwrap_or_else(|_| "[]".to_string());
        let c_ip = CString::new(if event.client_ip.is_empty() { "127.0.0.1" } else { &event.client_ip })
            .unwrap_or_else(|_| CString::new("127.0.0.1").unwrap());
        let c_m = CString::new(if event.method.is_empty() { "GET" } else { &event.method })
            .unwrap_or_else(|_| CString::new("GET").unwrap());
        let c_uri = CString::new(raw_uri.replace('\0', "")).unwrap_or_else(|_| CString::new("/").unwrap());
        let c_hdr = CString::new(hdr_json).unwrap_or_else(|_| CString::new("[]").unwrap());

        let ptr = (waf.lib.waf_eval)(
            waf.handle,
            c_ip.as_ptr(),
            c_m.as_ptr(),
            c_uri.as_ptr(),
            c_hdr.as_ptr(),
            if eval_body.is_empty() {
                ptr::null()
            } else {
                eval_body.as_ptr() as *const c_char
            },
            eval_body.len() as c_int,
        );
        if ptr.is_null() {
            self.errors_count.fetch_add(1, Ordering::Relaxed);
            return (
                CorazaSignal {
                    body_errors,
                    ..Default::default()
                },
                deny_status,
                extra_reasons,
            );
        }
        let raw_json = unsafe {
            let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            (waf.lib.str_free)(ptr);
            s
        };
        self.eval_count.fetch_add(1, Ordering::Relaxed);

        let Ok(mut parsed) = serde_json::from_str::<RawEvalResult>(&raw_json) else {
            self.errors_count.fetch_add(1, Ordering::Relaxed);
            return (
                CorazaSignal {
                    body_errors,
                    ..Default::default()
                },
                deny_status,
                extra_reasons,
            );
        };

        // RFC 9113 empty-body invariant: strip CRS 920180 on verified 0-byte body without TE.
        if actual_len == 0 && !has_te && parsed.rules.iter().any(|r| r[0] == 920180) {
            parsed.rules.retain(|r| r[0] != 920180);
            parsed.pl1_score = parsed.rules.iter().filter(|r| r[1] <= 1).map(|r| r[2] as i32).sum();
            parsed.total_score = parsed.rules.iter().map(|r| r[2] as i32).sum();
            if parsed.rules.is_empty() {
                parsed.tags.clear();
                parsed.vars.clear();
                parsed.data.clear();
            }
        }

        let matched_rules: Vec<(i64, String)> = parsed
            .rules
            .iter()
            .map(|r| (r[0], format!("pl{}", r[1])))
            .collect();
        let paranoia_levels: Vec<i32> = parsed.rules.iter().map(|r| r[1] as i32).collect();

        let mut cz_body_errs = parsed.body_errors;
        let ct_media = ct_low.split_once(';').map(|(a, _)| a).unwrap_or(&ct_low).trim();
        if self.cfg.waf_bodies != WafBodiesMode::Off
            && !eval_body.is_empty()
            && (ct_media == "application/json" || ct_media.ends_with("+json"))
            && body_errors.is_empty()
        {
            if let Err(e) = serde_json::from_slice::<Value>(&eval_body) {
                let es = e.to_string();
                let trunc: String = es.chars().take(80).collect();
                cz_body_errs.push(format!("reqbody_error:JSON: ValueError: {trunc}"));
            }
        }
        let had_limit_err = !body_errors.is_empty();
        let mut all_body_errs = body_errors;
        all_body_errs.extend(cz_body_errs.clone());

        if !cz_body_errs.is_empty() && self.cfg.waf_bodies == WafBodiesMode::Reject && !had_limit_err {
            deny_status = Some(400);
            let mut ev = Map::new();
            ev.insert(
                "body_errors".into(),
                Value::Array(cz_body_errs.iter().take(4).cloned().map(Value::String).collect()),
            );
            ev.insert("mode".into(), Value::String(self.cfg.waf_bodies.as_str().into()));
            extra_reasons.push(Reason::new(
                "protocol",
                "PROTOCOL_MALFORMED_BODY",
                0.92,
                format!(
                    "Strict request body parsing failed: {}",
                    cz_body_errs.iter().take(2).cloned().collect::<Vec<_>>().join(", ")
                ),
                safe_log_snippet(&cz_body_errs[0], 120),
                ev,
            ));
        }

        let host_clean = event
            .host
            .split_once(':')
            .map(|(a, _)| a)
            .unwrap_or(&event.host)
            .trim()
            .to_ascii_lowercase();
        let eff_thr = *self
            .cfg
            .crs_host_thresholds
            .get(&host_clean)
            .unwrap_or(&self.cfg.crs_block_threshold);
        let sig = CorazaSignal {
            total_score: parsed.total_score,
            pl1_score: parsed.pl1_score,
            blocked: eff_thr > 0 && parsed.pl1_score >= eff_thr,
            listed_block: false,
            matched_rules,
            tags: parsed.tags,
            paranoia_levels,
            matched_vars: parsed.vars,
            matched_data: parsed.data,
            body_errors: all_body_errs,
            evaluated: true,
        };
        if let Some(ck) = cache_key {
            let sh = (ck as usize) & (CACHE_SHARDS - 1);
            self.cache[sh]
                .lock()
                .put(ck, (sig.clone(), deny_status, extra_reasons.clone()));
        }
        (sig, deny_status, extra_reasons)
    }
}
