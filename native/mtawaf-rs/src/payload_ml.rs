//! Engine 3: Two-stage ONNX byte-level payload encoder + verifier cascade, leaf gating,
//! multi-windowing, dual sharded LRU caches, and threshold-only hot-reload.
//! Matches `src/mtawaf/engines/payload_ml.py`.

use crate::normalizer::{
    extract_payload_leaves, has_suspect_path_chars, is_static_asset, safe_log_snippet,
    zone_token_id, SUSPECT_STD_HDR_RE,
};
use crate::onnx::OrtSession;
use crate::policy::parse_yaml_section;
use crate::schema::{round_n, Reason, RequestEvent};
use crate::verifiers::{verify_leaf, VerifierAction};
use ahash::RandomState;
use lru::LruCache;
use parking_lot::Mutex;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::UNIX_EPOCH;

const CACHE_SHARDS: usize = 32;

const BENIGN_STD_HEADERS: &[&str] = &[
    ":authority", ":method", ":path", ":scheme", "host", "accept", "accept-encoding",
    "accept-language", "cache-control", "connection", "content-length", "content-type",
    "dnt", "expect", "if-modified-since", "if-none-match", "pragma", "priority", "range",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-dest",
    "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "te", "traceparent",
    "upgrade-insecure-requests", "user-agent", "x-b3-sampled", "x-b3-spanid", "x-b3-traceid",
    "x-envoy-external-address", "x-forwarded-for", "x-forwarded-proto", "x-request-id",
    "x-tls-ja4",
];

const STRICT_STD_HEADERS: &[&str] = &[
    "content-type", "accept", "accept-encoding", "accept-language", "host", ":authority",
];

static UA_EXPLOIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:\$\{\s*(?:jndi|env|sys|lower|upper):|\{\{|\$\(|`[^`\r\n]{2,80}`|\(\s*\)\s*\{|<\s*(?:script|svg|img|iframe|body|details|marquee|math|object|embed)\b|\bon[a-z]{3,16}\s*=|(?:java|vb)script:|%250[ad]|%e5%98%8[ad]|%ef%bc%8[da]|%c4%8[da]|\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|['"]\s*(?:or|and)\s+['"0-9a-z]|\bunion\b.{0,12}\bselect\b|;\s*(?:cat|id|whoami|curl|wget)\b|\.\./\.\.)"#)
        .unwrap()
});
static MUST_INSPECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:(?:php|gopher|dict|ldap|ldaps|rmi|file|phar|jar|netdoc|expect|iiop|corba)://|data:(?:text/html|image/svg)|169\.254\.\d{1,3}\.\d{1,3}|169\.254\.170\.2|168\.63\.129\.16|100\.100\.100\.200|192\.0\.0\.192|2852039166|0xa9fea9fe|0251\.0376|a9fe:a9fe|metadata\.google\.internal|metadata\.azure|fd00:ec2::254|://(?:127\.|localhost\b|0\.0\.0\.0|\[::1?\]|0x7f|017700000001|2130706433|localtest\.me)|(?:nip|sslip|xip)\.io\b|^(?:rO0AB|AAEAAAD/////|aced0005)|powershell|encodedcommand|objectdataprovider|scriptenginemanager|java\.lang:|--(?:upload-pack|receive-pack|exec|config|git-dir|work-tree|no-index|proxy-header|post-file|interactive|inspect|eval)\b|(?:^|\s)-[ce]\s+(?:/|exec|eval)|(?:^|[/\\])(?:etc|proc|var|root|boot|usr|opt|home|tmp|dev|sys|srv|mnt|windows|winnt|system32|syswow64|inetpub|web-inf|meta-inf)[/\\]|(?:^|[/\\])(?:passwd|shadow|gshadow|sudoers|fstab|crontab|win\.ini|system\.ini|boot\.ini|ntuser\.dat|id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts|httpd\.conf|nginx\.conf|my\.cnf|php\.ini|tomcat-users\.xml|application\.properties|database\.ya?ml)(?:$|[.?#;/\\])|\.(?:ini|conf|cfg|cnf|pem|key|p12|pfx|jks|kdbx|sqlite3?|htpasswd|htaccess)(?:$|[?#;\s])|(?:^|[=\s"'])(?:[A-Za-z]:[/\\]|\\\\[A-Za-z0-9._-]+\\|//[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/|https?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/)|(?:^|[/\\])\.(?:env|git|svn|hg|aws|ssh|kube|docker|htaccess|htpasswd|netrc|pgpass)\b|(?:wp-config\.php|docker-compose\.ya?ml|sftp-config\.json|appsettings\.json|web\.config)|\.(?:bak|old|orig|save|swp)\b|(?:file|php|jar|zip|phar|expect|netdoc|gopher|dict|ldap|ldaps|rmi):/)"#)
        .unwrap()
});
static SUSPECT_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)://(?:\[?(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|localhost|::)|[^/\s:@]{1,128}:\d{2,5}(?:[/?#]|$)|[^/\s:@]*(?:oastify|oast\.|burpcollaborator|interact\.?sh|dnslog|ceye|requestbin|webhook\.site|pipedream|canarytokens|ngrok)|[^/\s:@]*\.(?:internal|local|svc|cluster\.local)(?:[:/?#]|$))")
        .unwrap()
});
static PURE_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").unwrap());
static SAFE_NO_SCHEME_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._/-]{1,64}$").unwrap());
static JWT_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$").unwrap()
});
static HEX_SIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:sha(?:1|256|384|512)=|v\d+=)?[0-9a-fA-F]{16,256}$").unwrap()
});
static URN_OR_OPAQUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:urn:[A-Za-z0-9_.:-]{4,256}|[A-Za-z0-9_.-]{1,512})$").unwrap()
});
static TRUE_B64_STD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+/]{18,}={0,2}$").unwrap());
static TRUE_B64_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{20,}={0,2}$").unwrap());

fn is_opaque_auth_or_b64_token(tok: &str) -> bool {
    if tok.is_empty() || tok.len() > 1024 {
        return false;
    }
    if JWT_TOKEN_RE.is_match(tok) || HEX_SIG_RE.is_match(tok) || URN_OR_OPAQUE_RE.is_match(tok) {
        return true;
    }
    if (20..=1024).contains(&tok.len()) && !tok.starts_with('/') && !tok.contains("//") {
        if TRUE_B64_STD_RE.is_match(tok) || TRUE_B64_URL_RE.is_match(tok) {
            let has_up = tok.bytes().any(|b| b.is_ascii_uppercase());
            let has_lo = tok.bytes().any(|b| b.is_ascii_lowercase());
            let has_dig = tok.bytes().any(|b| b.is_ascii_digit());
            return has_up && has_lo && has_dig;
        }
    }
    false
}
static MULTIWORD_SQL_KW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:select|union|sleep|pg_sleep|waitfor|benchmark|case\s+when|where|from|having|order\s+by|and|or|xor|rlike|regexp|div|drop|delete|insert|update|alter|create|truncate|grant|revoke|exec|execute|declare|into\s+(?:outfile|dumpfile))\b")
        .unwrap()
});
static META_CHAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['"<>;`${}|\\()\[\]]"#).unwrap());
static WINDOW_EXPLOIT_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bunion\b|\bselect\b|\bsleep\s*\(|\bpg_sleep\s*\(|\bwaitfor\b|\bbenchmark\s*\(|<script|<svg|<iframe|<img|onerror\s*=|onload\s*=|onfocus\s*=|javascript:|vbscript:|\$\{\s*(?:jndi|env|sys|lower|upper)|\$\([^)]+\)|<!entity|<!doctype|php://|file://|gopher://|dict://|ldap://|169\.254\.169\.254|metadata\.google\.internal|/etc/(?:passwd|shadow)|\.\./\.\.|%2e%2e|__proto__|constructor\.prototype|\$where|\$ne\b|;\s*(?:cat|id|whoami|curl|wget|nc|bash|sh)\b)")
        .unwrap()
});

#[inline]
fn logit(p: f64) -> f64 {
    let q = p.clamp(1e-6, 1.0 - 1e-6);
    (q / (1.0 - q)).ln()
}

#[inline]
fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-(x.clamp(-20.0, 20.0))).exp())
}

#[inline]
fn shard_for_key(zone_id: i64, text: &str) -> usize {
    let mut h = ahash::AHasher::default();
    zone_id.hash(&mut h);
    text.hash(&mut h);
    (h.finish() as usize) & (CACHE_SHARDS - 1)
}

pub fn bundle_file_signature(onnx_path: &str) -> String {
    if onnx_path.is_empty() {
        return String::new();
    }
    let p = Path::new(onnx_path);
    if !p.exists() {
        return format!("missing:{onnx_path}");
    }
    if p.is_file() {
        let meta = match std::fs::metadata(p) {
            Ok(m) => m,
            Err(_) => return format!("missing:{onnx_path}"),
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        return format!("file:{}:{}:{mtime}", p.display(), meta.len());
    }
    let mut entries = Vec::new();
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "manifest.json" || name.ends_with(".onnx") {
                if let Ok(meta) = e.metadata() {
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    entries.push(format!("{name}:{}:{mtime}", meta.len()));
                }
            }
        }
    }
    entries.sort();
    format!("dir:{}|{}", p.display(), entries.join("|"))
}

const GRAPH_MAX_BYTES: usize = 384;
const GRAPH_MAX_LEAVES: usize = 8;
const GRAPH_MAX_LEAF_BYTES: usize = 60;

static STRONG_SPLIT_KW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:union|select|sleep|pg_sleep|waitfor|script|javascript|onerror|onload|onfocus|ontoggle|jndi|ldap|rmi|gopher|php|python3?|bash|sh|cmd\.exe|powershell|curl|wget|nc)\b")
        .unwrap()
});

#[inline]
fn is_graph_zone_allowed(zone: &str) -> bool {
    zone.starts_with("ARGS_GET:")
        || zone.starts_with("ARGS_POST:")
        || zone.starts_with("MULTIPART:")
        || zone.starts_with("body:")
        || zone.starts_with("BODY_JSON:")
        || zone.starts_with("JSON_KEY:")
}

#[inline]
fn carrier_byte_for_zone(zone: &str, zone_counts: &HashMap<&str, usize>) -> u8 {
    if zone.starts_with("ARGS_GET:") {
        b'Q'
    } else if zone.starts_with("ARGS_POST:") || zone.starts_with("MULTIPART:") {
        b'F'
    } else if zone.starts_with("body:") {
        if zone_counts.get(zone).copied().unwrap_or(0) >= 2 { b'A' } else { b'J' }
    } else if zone.starts_with("BODY_JSON:") {
        if zone.contains('[') { b'A' } else { b'J' }
    } else if zone.starts_with("JSON_KEY:") {
        b'K'
    } else if zone.starts_with("REQUEST_HEADERS:") {
        b'H'
    } else {
        b'U'
    }
}

fn frame_multi_leaves(leaves: &[(&str, &str)], max_bytes: usize, zone_counts: &HashMap<&str, usize>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(max_bytes.min(384));
    for &(zone, val) in leaves.iter().take(GRAPH_MAX_LEAVES) {
        let vb = val.as_bytes();
        let take = vb.len().min(GRAPH_MAX_LEAF_BYTES);
        if buf.len() + 3 + take > max_bytes {
            let rem = max_bytes.saturating_sub(buf.len() + 3);
            if rem == 0 {
                break;
            }
            buf.push(0x1E);
            buf.push(carrier_byte_for_zone(zone, zone_counts));
            buf.push(0x1F);
            buf.extend_from_slice(&vb[..rem]);
            break;
        }
        buf.push(0x1E);
        buf.push(carrier_byte_for_zone(zone, zone_counts));
        buf.push(0x1F);
        buf.extend_from_slice(&vb[..take]);
    }
    buf
}

fn has_sql_comment_dash(val: &str) -> bool {
    let bytes = val.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' {
            if i + 2 == bytes.len()
                || matches!(bytes[i + 2], b' ' | b'\t' | b'\r' | b'\n' | b'+')
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_strong_split_leaf(zone: &str, val: &str) -> bool {
    if zone.starts_with("JSON_KEY:") {
        return true;
    }
    let tr = val.trim();
    if matches!(
        tr,
        "-c" | "/c" | "/C" | "-e" | "-Command" | "-command" | "-enc" | "-EncodedCommand" | "--eval"
    ) {
        return true;
    }
    if val.bytes().any(|b| {
        matches!(b, b'\'' | b'"' | b'<' | b'>' | b';' | b'`' | b'$' | b'|' | b'\\')
    }) || val.contains("{{")
        || val.contains("}}")
        || val.contains("/*")
        || val.contains("*/")
        || has_sql_comment_dash(val)
        || val.contains("..")
        || val.contains("__proto__")
        || val.contains("constructor")
    {
        return true;
    }
    STRONG_SPLIT_KW_RE.is_match(val)
}

pub struct OnnxBytePayloadModel {
    sess: OrtSession,
    verifier_sess: Option<OrtSession>,
    pub max_bytes: usize,
    pub verifier_max_bytes: usize,
    pub zone_conditioned: bool,
    pub verifier_zone_conditioned: bool,
    pub alert_threshold: Option<f64>,
    pub block_threshold: Option<f64>,
    pub stage1_gate_threshold: Option<f64>,
    pub cascade_s1_weight: f64,
    pub model_sha256: String,
    pub has_taxonomy_heads: bool,
    pub attack_families: Vec<String>,
    cache: Vec<Mutex<LruCache<(i64, String), f64, RandomState>>>,
    v_cache: Vec<Mutex<LruCache<(i64, String), f64, RandomState>>>,
    pub inferences: AtomicU64,
    pub cache_hits: AtomicU64,
    pub verifier_inferences: AtomicU64,
    pub verifier_confirmations: AtomicU64,
    pub verifier_suppressions: AtomicU64,
}

fn sha256_file_hex(p: &Path) -> Result<String, String> {
    let bytes = std::fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

impl OnnxBytePayloadModel {
    pub fn load(
        onnx_or_bundle: &str,
        verify_sha256: bool,
        intra_threads: usize,
        cache_size: usize,
        prefer_int8: bool,
        ort_lib_path: Option<&str>,
    ) -> Result<Self, String> {
        let p = Path::new(onnx_or_bundle);
        if !p.exists() {
            return Err(format!("payload model path does not exist: {onnx_or_bundle}"));
        }

        let (
            model_p,
            verifier_p,
            max_bytes,
            verifier_max_bytes,
            zone_cond,
            v_zone_cond,
            alert_thr,
            block_thr,
            s1_gate,
            s1_w,
            model_sha,
            has_taxonomy_heads,
            attack_families,
        ) = if p.is_dir() {
            let man_p = p.join("manifest.json");
            let man_raw = std::fs::read_to_string(&man_p)
                .map_err(|e| format!("read {}: {e}", man_p.display()))?;
            let man: Value = serde_json::from_str(&man_raw)
                .map_err(|e| format!("parse {}: {e}", man_p.display()))?;

            let max_b = man.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(512) as usize;
            let v_max_b = man
                .get("verifier_max_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(1024) as usize;
            let zc = man.get("zone_conditioned").and_then(|v| v.as_bool()).unwrap_or(false);
            let vzc = man
                .get("verifier_zone_conditioned")
                .and_then(|v| v.as_bool())
                .unwrap_or(zc);
            let a_thr = man.get("alert_threshold").and_then(|v| v.as_f64());
            let b_thr = man.get("block_threshold").and_then(|v| v.as_f64());
            let g_thr = man.get("stage1_gate_threshold").and_then(|v| v.as_f64());
            let w1 = man.get("cascade_s1_weight").and_then(|v| v.as_f64()).unwrap_or(0.35);
            let has_tax = man.get("has_taxonomy_heads").and_then(|v| v.as_bool()).unwrap_or(false);
            let fams: Vec<String> = man
                .get("attack_families")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();

            let model_name = if prefer_int8 {
                man.get("int8_model")
                    .and_then(|v| v.as_str())
                    .or_else(|| man.get("default_model").and_then(|v| v.as_str()))
                    .unwrap_or("payload_encoder.onnx")
            } else {
                man.get("default_model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("payload_encoder.onnx")
            };
            let mp = p.join(model_name);
            let sha_map = man.get("sha256").and_then(|v| v.as_object());
            let expected_sha = sha_map
                .and_then(|m| m.get(model_name))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if verify_sha256 && !expected_sha.is_empty() {
                let got = sha256_file_hex(&mp)?;
                if got != expected_sha {
                    return Err(format!("SHA-256 mismatch for {}: got {got}, expected {expected_sha}", mp.display()));
                }
            }

            let vp = man
                .get("verifier_model")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|vn| {
                    let full = p.join(vn);
                    (vn.to_string(), full)
                })
                .filter(|(_, full)| full.is_file());
            let verified_vp = if let Some((vn, full)) = vp {
                if verify_sha256 {
                    if let Some(exp_v) = sha_map.and_then(|m| m.get(&vn)).and_then(|v| v.as_str()) {
                        let got = sha256_file_hex(&full)?;
                        if got != exp_v {
                            return Err(format!("SHA-256 mismatch for verifier {}: got {got}, expected {exp_v}", full.display()));
                        }
                    }
                }
                Some(full)
            } else {
                None
            };
            (mp, verified_vp, max_b, v_max_b, zc, vzc, a_thr, b_thr, g_thr, w1, expected_sha.to_string(), has_tax, fams)
        } else {
            (p.to_path_buf(), None, 512, 1024, false, false, None, None, None, 0.35, String::new(), false, Vec::new())
        };

        let sess = OrtSession::load(&model_p, intra_threads, ort_lib_path)?;
        let verifier_sess = match verifier_p {
            Some(vp) => Some(OrtSession::load(&vp, intra_threads, ort_lib_path)?),
            None => None,
        };

        let per_shard = NonZeroUsize::new((cache_size / CACHE_SHARDS).max(16)).unwrap();
        let make_shards = || {
            (0..CACHE_SHARDS)
                .map(|_| Mutex::new(LruCache::with_hasher(per_shard, RandomState::new())))
                .collect::<Vec<_>>()
        };

        Ok(Self {
            sess,
            verifier_sess,
            max_bytes,
            verifier_max_bytes,
            zone_conditioned: zone_cond,
            verifier_zone_conditioned: v_zone_cond,
            alert_threshold: alert_thr,
            block_threshold: block_thr,
            stage1_gate_threshold: s1_gate,
            cascade_s1_weight: s1_w,
            model_sha256: model_sha,
            has_taxonomy_heads,
            attack_families,
            cache: make_shards(),
            v_cache: make_shards(),
            inferences: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            verifier_inferences: AtomicU64::new(0),
            verifier_confirmations: AtomicU64::new(0),
            verifier_suppressions: AtomicU64::new(0),
        })
    }

    #[inline]
    pub fn has_verifier(&self) -> bool {
        self.verifier_sess.is_some()
    }

    fn encode_ids(text: &str, max_len: usize, zone_id: i64, use_zone: bool) -> Vec<i64> {
        let byte_cap = if use_zone { max_len.saturating_sub(1).max(1) } else { max_len };
        let bytes = text.as_bytes();
        let take = bytes.len().min(byte_cap);
        let mut out = Vec::with_capacity(take + usize::from(use_zone));
        if use_zone {
            out.push(zone_id);
        }
        for &b in &bytes[..take] {
            out.push(b as i64 + 1);
        }
        out
    }

    fn candidate_windows(&self, text: &str) -> Vec<(usize, String)> {
        let m = self.max_bytes;
        let chars: Vec<char> = text.chars().collect();
        let l = chars.len();
        if l <= m {
            return vec![(0, text.to_string())];
        }
        if l <= m * 2 {
            let tail_off = l - m;
            return vec![
                (0, chars[..m].iter().collect()),
                (tail_off, chars[tail_off..l].iter().collect()),
            ];
        }
        let mut windows: Vec<(usize, String)> = vec![
            (0, chars[..m].iter().collect()),
            (l - m, chars[l - m..l].iter().collect()),
        ];
        let mut selected_offs: Vec<usize> = vec![0, l - m];

        let start_scan = m / 2;
        let limit = l.min(131_072);
        let scan_str: String = chars[start_scan..limit].iter().collect();
        let n_buckets = ((limit - start_scan) + 255).div_ceil(256).max(1);
        let mut meta_buckets = vec![0i32; n_buckets];
        let mut tok_buckets = vec![0i32; n_buckets];

        // Map byte offset -> char offset for exact Python bucket parity.
        if scan_str.is_ascii() {
            for m_hit in META_CHAR_RE.find_iter(&scan_str) {
                let bi = m_hit.start() / 256;
                if bi < n_buckets {
                    meta_buckets[bi] += 1;
                }
            }
            for m_hit in WINDOW_EXPLOIT_TOKEN_RE.find_iter(&scan_str) {
                let bi = m_hit.start() / 256;
                if bi < n_buckets {
                    tok_buckets[bi] += 1;
                }
            }
        } else {
            for m_hit in META_CHAR_RE.find_iter(&scan_str) {
                let c_off = scan_str[..m_hit.start()].chars().count();
                let bi = c_off / 256;
                if bi < n_buckets {
                    meta_buckets[bi] += 1;
                }
            }
            for m_hit in WINDOW_EXPLOIT_TOKEN_RE.find_iter(&scan_str) {
                let c_off = scan_str[..m_hit.start()].chars().count();
                let bi = c_off / 256;
                if bi < n_buckets {
                    tok_buckets[bi] += 1;
                }
            }
        }

        let mut sorted_meta = meta_buckets.clone();
        sorted_meta.sort_unstable();
        let med_meta = sorted_meta[n_buckets / 2];

        let mut scored: Vec<(i32, usize)> = Vec::new();
        for bi in 0..n_buckets {
            let excess = (meta_buckets[bi] - med_meta).max(0);
            let sc = excess + 10 * tok_buckets[bi];
            if sc > 0 {
                scored.push((sc, start_scan + bi * 256));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let max_middle = 6usize;
        let min_gap = (m / 2) as isize;
        for (_, best_off) in scored {
            if windows.len() >= 2 + max_middle {
                break;
            }
            let start = best_off.saturating_sub(128).min(l - m);
            if selected_offs
                .iter()
                .any(|&ex| (start as isize - ex as isize).abs() < min_gap)
            {
                continue;
            }
            selected_offs.push(start);
            windows.push((start, chars[start..start + m].iter().collect()));
        }
        windows
    }

    fn model_view(&self, win: &str) -> String {
        let cap = if self.zone_conditioned {
            self.max_bytes.saturating_sub(1).max(1)
        } else {
            self.max_bytes
        };
        let bytes = win.as_bytes();
        let take = bytes.len().min(cap);
        match std::str::from_utf8(&bytes[..take]) {
            Ok(s) => s.to_string(),
            Err(e) => {
                let valid = e.valid_up_to();
                String::from_utf8_lossy(&bytes[..valid]).into_owned()
            }
        }
    }

    fn score_windows_batch(&self, items: &[(i64, String)]) -> Vec<f64> {
        if items.is_empty() {
            return Vec::new();
        }
        let encoded: Vec<Vec<i64>> = items
            .iter()
            .map(|(zid, w)| Self::encode_ids(w, self.max_bytes, *zid, self.zone_conditioned))
            .collect();
        let max_l = encoded.iter().map(|v| v.len()).max().unwrap_or(0);
        let seq_len = if self.sess.dynamic_seq {
            ((max_l + 15) / 16 * 16).clamp(32, self.max_bytes)
        } else {
            self.max_bytes
        };
        let batch = items.len();
        let mut flat = vec![0i64; batch * seq_len];
        for (i, enc) in encoded.iter().enumerate() {
            let take = enc.len().min(seq_len);
            flat[i * seq_len..i * seq_len + take].copy_from_slice(&enc[..take]);
        }
        match self.sess.run_logits(&mut flat, batch, seq_len) {
            Ok(logits) => logits.into_iter().map(|l| sigmoid(l as f64)).collect(),
            Err(_) => vec![0.0; batch],
        }
    }

    pub fn verify_window(&self, zone_id: i64, full_text: &str, peak_offset: usize) -> f64 {
        let Some(ref v_sess) = self.verifier_sess else {
            return 0.0;
        };
        let v_max = self.verifier_max_bytes;
        let chars: Vec<char> = full_text.chars().collect();
        let win: String = if chars.len() <= v_max {
            full_text.to_string()
        } else {
            let center = peak_offset + self.max_bytes / 2;
            let start = center.saturating_sub(v_max / 2).min(chars.len() - v_max);
            chars[start..start + v_max].iter().collect()
        };
        let ck_zone = if self.verifier_zone_conditioned { zone_id } else { 0 };
        let sh = shard_for_key(ck_zone, &win);
        let ck = (ck_zone, win.clone());
        {
            let mut c = self.v_cache[sh].lock();
            if let Some(&hit) = c.get(&ck) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return hit;
            }
        }
        let enc = Self::encode_ids(&win, v_max, zone_id, self.verifier_zone_conditioned);
        let seq_len = if v_sess.dynamic_seq {
            ((enc.len() + 15) / 16 * 16).clamp(64, v_max)
        } else {
            v_max
        };
        let mut flat = vec![0i64; seq_len];
        let take = enc.len().min(seq_len);
        flat[..take].copy_from_slice(&enc[..take]);
        let prob = match v_sess.run_logits(&mut flat, 1, seq_len) {
            Ok(logits) => sigmoid(logits[0] as f64),
            Err(_) => 0.0,
        };
        self.verifier_inferences.fetch_add(1, Ordering::Relaxed);
        self.v_cache[sh].lock().put(ck, prob);
        prob
    }

    pub fn score_windows(
        &self,
        text: &str,
        zone_id: i64,
        budget: Option<usize>,
    ) -> (f64, usize, String, Vec<(usize, usize, f64)>, usize, bool) {
        let candidates = self.candidate_windows(text);
        let ck_zone = if self.zone_conditioned { zone_id } else { 0 };
        let mut probs: Vec<Option<f64>> = vec![None; candidates.len()];
        let mut to_run_idx: Vec<usize> = Vec::new();
        let mut to_run_items: Vec<(i64, String)> = Vec::new();
        let mut exhausted = false;

        for (i, (_, w)) in candidates.iter().enumerate() {
            let sh = shard_for_key(ck_zone, w);
            let hit = {
                let mut c = self.cache[sh].lock();
                c.get(&(ck_zone, w.clone())).copied()
            };
            if let Some(p) = hit {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                probs[i] = Some(p);
            } else if let Some(b) = budget {
                if to_run_idx.len() >= b {
                    exhausted = true;
                    continue;
                }
                to_run_idx.push(i);
                to_run_items.push((zone_id, w.clone()));
            } else {
                to_run_idx.push(i);
                to_run_items.push((zone_id, w.clone()));
            }
        }

        let used = to_run_items.len();
        if used > 0 {
            let batch_probs = self.score_windows_batch(&to_run_items);
            self.inferences.fetch_add(batch_probs.len() as u64, Ordering::Relaxed);
            for (k, &idx) in to_run_idx.iter().enumerate() {
                let pr = batch_probs[k];
                probs[idx] = Some(pr);
                let w = &candidates[idx].1;
                let sh = shard_for_key(ck_zone, w);
                self.cache[sh].lock().put((ck_zone, w.clone()), pr);
            }
        }

        let mut best = 0.0f64;
        let mut best_off = 0usize;
        let mut best_win = String::new();
        let mut win_log = Vec::with_capacity(candidates.len());
        for (i, (off, w)) in candidates.into_iter().enumerate() {
            if let Some(pr) = probs[i] {
                let wlen = w.chars().count();
                win_log.push((off, wlen, round_n(pr, 4)));
                if pr > best {
                    best = pr;
                    best_off = off;
                    best_win = w;
                }
            }
        }
        let mv = if best_win.is_empty() {
            String::new()
        } else {
            self.model_view(&best_win)
        };
        (best, best_off, mv, win_log, used, exhausted)
    }

    pub fn predict_proba(&self, text: &str) -> f64 {
        self.score_windows(text, 0, None).0
    }

    pub fn predict_taxonomy(&self, text: &str, zone_id: i64) -> Option<(String, f64, usize)> {
        if !self.has_taxonomy_heads || self.attack_families.len() < 2 {
            return None;
        }
        let enc = Self::encode_ids(text, self.max_bytes, zone_id, self.zone_conditioned);
        let seq_len = if self.sess.dynamic_seq {
            ((enc.len() + 15) / 16 * 16).clamp(32, self.max_bytes)
        } else {
            self.max_bytes
        };
        let mut flat = vec![0i64; seq_len];
        let take = enc.len().min(seq_len);
        flat[..take].copy_from_slice(&enc[..take]);
        let n_fam = self.attack_families.len();
        let (_logits, fam_logits, peaks) = self
            .sess
            .run_logits_and_taxonomy(&mut flat, 1, seq_len, n_fam)
            .ok()?;
        if fam_logits.len() < n_fam || peaks.is_empty() {
            return None;
        }
        let max_l = fam_logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let mut exp_sum = 0.0_f64;
        for &l in &fam_logits {
            exp_sum += ((l - max_l) as f64).exp();
        }
        let mut best_idx = 1usize;
        let mut best_l = fam_logits[1];
        for (i, &l) in fam_logits.iter().enumerate().skip(2) {
            if l > best_l {
                best_l = l;
                best_idx = i;
            }
        }
        let conf = ((best_l - max_l) as f64).exp() / exp_sum.max(1e-12);
        let peak_off = peaks[0].max(0) as usize;
        Some((self.attack_families[best_idx].clone(), conf, peak_off))
    }
}

pub fn has_only_benign_standard_headers(event: &RequestEvent) -> bool {
    for (hk, hv) in &event.headers {
        let kl = hk.to_ascii_lowercase();
        if !BENIGN_STD_HEADERS.contains(&kl.as_str()) {
            return false;
        }
        if !kl.starts_with(':') && SUSPECT_STD_HDR_RE.is_match(hv) {
            return false;
        }
        if STRICT_STD_HEADERS.contains(&kl.as_str())
            && hv.bytes().any(|b| {
                matches!(
                    b,
                    b'\'' | b'"' | b'<' | b'>' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\' | b'\r' | b'\n'
                )
            })
        {
            return false;
        }
    }
    true
}

pub fn should_inspect_leaf(zone: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if zone.starts_with("JSON_KEY:")
        || zone.starts_with("MULTIPART_FILENAME:")
        || zone.starts_with("MULTIPART_MISMATCH:")
        || zone.starts_with("B64_DECODED:")
        || zone.starts_with("DATA_URI_DECODED:")
    {
        return true;
    }
    if zone.contains("User-Agent") {
        return UA_EXPLOIT_RE.is_match(value);
    }
    if zone.contains("Referer") {
        let vl = value.to_ascii_lowercase();
        return value.contains("..")
            || value.contains("--")
            || value.contains("/*")
            || value.chars().any(|c| {
                matches!(
                    c,
                    '\'' | '"' | '<' | '>' | ';' | '(' | ')' | '`' | '$' | '{' | '}' | '|' | '\\' | '\r' | '\n'
                        | '\u{560d}' | '\u{ff0d}' | '\u{010d}' | '\u{020d}'
                )
            })
            || ["%0", "%250", "%e5%98", "%27", "%22", "%3c", "%3e"]
                .iter()
                .any(|m| vl.contains(m))
            || MULTIWORD_SQL_KW_RE.is_match(value);
    }
    if zone.eq_ignore_ascii_case("request_headers:authorization") {
        let trimmed = value.trim();
        let tok = match trimmed.split_once(|c: char| c.is_ascii_whitespace()) {
            Some((scheme, rest))
                if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic") =>
            {
                rest.trim()
            }
            _ => trimmed,
        };
        if tok.contains("..") || tok.contains('\0') {
            return true;
        }
        if is_opaque_auth_or_b64_token(tok) {
            return false;
        }
        return true;
    }
    if value.contains("..") || value.contains('\0') {
        return true;
    }
    let c_len = value.chars().count();
    if c_len < 3 {
        return false;
    }
    if MUST_INSPECT_RE.is_match(value) {
        return true;
    }
    if value.contains("://") && SUSPECT_URL_RE.is_match(value) {
        return true;
    }
    if value.starts_with("--") && c_len >= 4 {
        return true;
    }
    if PURE_WORD_RE.is_match(value) {
        return false;
    }
    if SAFE_NO_SCHEME_PATH_RE.is_match(value) || is_opaque_auth_or_b64_token(value) {
        return false;
    }
    if (zone.starts_with("ARGS_") || zone.starts_with("body:") || zone.starts_with("MULTIPART:"))
        && value.contains(' ')
        && (value.contains('/') || value.contains('\\'))
        && c_len <= 256
    {
        return true;
    }
    if value.bytes().any(|b| {
        matches!(
            b,
            b'\'' | b'"' | b'<' | b'>' | b';' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\' | b'(' | b')'
                | b'\r' | b'\n' | b'&' | b'=' | b'[' | b'%'
        )
    }) || value.contains("--") || value.contains("/*") {
        return true;
    }
    if value.bytes().filter(|&b| b == b' ').count() >= 2 && MULTIWORD_SQL_KW_RE.is_match(value) {
        return true;
    }
    false
}

fn leaf_priority(zone: &str, value: &str) -> (u8, usize) {
    let tier = if zone.starts_with("JSON_KEY:")
        || zone.starts_with("MULTIPART_FILENAME:")
        || MUST_INSPECT_RE.is_match(value)
    {
        4
    } else if zone.starts_with("REQUEST_URI")
        || zone.starts_with("QUERY_STRING")
        || zone.starts_with("ARGS_")
        || zone.starts_with("XML")
        || zone.starts_with("MULTIPART:")
        || zone.starts_with("body:")
        || zone.starts_with("REQUEST_BODY")
    {
        3
    } else {
        2
    };
    let end = value.char_indices().nth(512).map(|(i, _)| i).unwrap_or(value.len());
    let meta = value[..end]
        .bytes()
        .filter(|&b| {
            matches!(
                b,
                b'\'' | b'"' | b'<' | b'>' | b';' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\' | b'(' | b')'
                    | b'&' | b'\r' | b'\n'
            )
        })
        .count();
    (tier, meta)
}

#[derive(Clone)]
pub struct PayloadMlConfig {
    pub enabled: bool,
    pub onnx_model_path: String,
    pub request_graph_model_path: String,
    pub ort_lib_path: Option<String>,
    pub explicit_alert_threshold: Option<f64>,
    pub explicit_block_threshold: Option<f64>,
    pub max_leaf_length: usize,
    pub max_inferences_per_request: Option<usize>,
    pub intra_threads: usize,
    pub cache_size: usize,
    pub prefer_int8: bool,
    pub verify_sha256: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct RawPayloadMlConfig {
    enabled: bool,
    onnx_model_path: String,
    request_graph_model_path: String,
    ort_lib_path: Option<String>,
    alert_threshold: Option<f64>,
    block_threshold: Option<f64>,
    max_leaf_length: usize,
    max_inferences_per_request: i64,
    intra_threads: usize,
    cache_size: usize,
    prefer_int8: bool,
    verify_sha256: bool,
}

impl Default for RawPayloadMlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            onnx_model_path: String::new(),
            request_graph_model_path: String::new(),
            ort_lib_path: None,
            alert_threshold: None,
            block_threshold: None,
            max_leaf_length: 131_072,
            max_inferences_per_request: 16,
            intra_threads: 2,
            cache_size: 16_384,
            prefer_int8: false,
            verify_sha256: true,
        }
    }
}

impl PayloadMlConfig {
    fn from_raw(raw: RawPayloadMlConfig) -> Self {
        Self {
            enabled: raw.enabled,
            onnx_model_path: raw.onnx_model_path.trim().to_string(),
            request_graph_model_path: raw.request_graph_model_path.trim().to_string(),
            ort_lib_path: raw.ort_lib_path.filter(|s| !s.is_empty()),
            explicit_alert_threshold: raw.alert_threshold,
            explicit_block_threshold: raw.block_threshold,
            max_leaf_length: raw.max_leaf_length,
            max_inferences_per_request: if raw.max_inferences_per_request > 0 {
                Some(raw.max_inferences_per_request as usize)
            } else {
                None
            },
            intra_threads: raw.intra_threads,
            cache_size: raw.cache_size,
            prefer_int8: raw.prefer_int8,
            verify_sha256: raw.verify_sha256,
        }
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        Self::from_raw(parse_yaml_section(val))
    }

    pub fn from_json(map: &Map<String, Value>) -> Self {
        let raw: RawPayloadMlConfig = serde_json::from_value(Value::Object(map.clone())).unwrap_or_default();
        Self::from_raw(raw)
    }
}

pub struct PayloadMlEngine {
    pub enabled: bool,
    pub model: Option<Arc<OnnxBytePayloadModel>>,
    pub onnx_path: String,
    pub bundle_sig: String,
    pub graph_sess: Option<Arc<OrtSession>>,
    pub graph_path: String,
    pub graph_alert_thr: f64,
    pub graph_block_thr: f64,
    pub alert_thr: f64,
    pub block_thr: f64,
    pub max_leaf_len: usize,
    pub max_inferences_per_req: Option<usize>,
    pub events_inspected: AtomicU64,
    pub budget_exceeded_requests: AtomicU64,
}

impl PayloadMlEngine {
    pub fn from_config(cfg: &PayloadMlConfig, reuse: Option<&PayloadMlEngine>) -> Result<Self, String> {
        let sig = bundle_file_signature(&cfg.onnx_model_path);
        let model = if !cfg.onnx_model_path.is_empty() {
            if let Some(prev) = reuse {
                if prev.onnx_path == cfg.onnx_model_path && prev.bundle_sig == sig {
                    prev.model.clone()
                } else {
                    Some(Arc::new(OnnxBytePayloadModel::load(
                        &cfg.onnx_model_path,
                        cfg.verify_sha256,
                        cfg.intra_threads,
                        cfg.cache_size,
                        cfg.prefer_int8,
                        cfg.ort_lib_path.as_deref(),
                    )?))
                }
            } else {
                match OnnxBytePayloadModel::load(
                    &cfg.onnx_model_path,
                    cfg.verify_sha256,
                    cfg.intra_threads,
                    cfg.cache_size,
                    cfg.prefer_int8,
                    cfg.ort_lib_path.as_deref(),
                ) {
                    Ok(m) => Some(Arc::new(m)),
                    Err(e) => {
                        eprintln!(
                            "{{\"level\":\"warn\",\"component\":\"mtawaf-payload-ml\",\"msg\":\"failed loading ONNX model {:?}: {}\"}}",
                            cfg.onnx_model_path, e
                        );
                        None
                    }
                }
            }
        } else {
            None
        };

        let alert_thr = cfg
            .explicit_alert_threshold
            .or_else(|| model.as_ref().and_then(|m| m.alert_threshold))
            .unwrap_or(0.62);
        let block_thr = cfg
            .explicit_block_threshold
            .or_else(|| model.as_ref().and_then(|m| m.block_threshold))
            .unwrap_or(0.88);

        let mut graph_sess: Option<Arc<OrtSession>> = None;
        let mut graph_alert_thr = 0.85_f64;
        let mut graph_block_thr = 0.96_f64;
        if !cfg.request_graph_model_path.is_empty() {
            if let Some(prev) = reuse {
                if prev.graph_path == cfg.request_graph_model_path && prev.graph_sess.is_some() {
                    graph_sess = prev.graph_sess.clone();
                    graph_alert_thr = prev.graph_alert_thr;
                    graph_block_thr = prev.graph_block_thr;
                }
            }
            if graph_sess.is_none() {
                let gp = Path::new(&cfg.request_graph_model_path);
                let onnx_gp = if gp.is_dir() {
                    let man_p = gp.join("manifest.json");
                    let mut m_name = "request_graph.onnx".to_string();
                    if let Ok(raw) = std::fs::read_to_string(&man_p) {
                        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                            let raw_alert = v.get("alert_threshold").and_then(Value::as_f64).unwrap_or(0.85);
                            let raw_block = v.get("block_threshold").and_then(Value::as_f64).unwrap_or(0.96);
                            graph_alert_thr = raw_alert.clamp(0.70, 0.999);
                            graph_block_thr = raw_block.max(0.92).max(graph_alert_thr + 0.10).min(0.9995);
                            if let Some(dm) = v.get("default_model").and_then(Value::as_str) {
                                m_name = dm.to_string();
                            }
                        }
                    }
                    gp.join(m_name)
                } else {
                    gp.to_path_buf()
                };
                if onnx_gp.is_file() {
                    if let Ok(s) = OrtSession::load(&onnx_gp, 2, cfg.ort_lib_path.as_deref()) {
                        graph_sess = Some(Arc::new(s));
                    }
                }
            }
        }

        Ok(Self {
            enabled: cfg.enabled,
            model,
            onnx_path: cfg.onnx_model_path.clone(),
            bundle_sig: sig,
            graph_sess,
            graph_path: cfg.request_graph_model_path.clone(),
            graph_alert_thr,
            graph_block_thr,
            alert_thr,
            block_thr,
            max_leaf_len: cfg.max_leaf_length,
            max_inferences_per_req: cfg.max_inferences_per_request,
            events_inspected: AtomicU64::new(reuse.map_or(0, |r| r.events_inspected.load(Ordering::Relaxed))),
            budget_exceeded_requests: AtomicU64::new(reuse.map_or(0, |r| r.budget_exceeded_requests.load(Ordering::Relaxed))),
        })
    }

    fn score_request_graph(&self, leaves: &[(String, String)]) -> Option<(f64, usize)> {
        let sess = self.graph_sess.as_ref()?;
        let mut zone_counts: HashMap<&str, usize> = HashMap::new();
        for (z, v) in leaves {
            if !v.is_empty() && z.starts_with("body:") {
                *zone_counts.entry(z.as_str()).or_insert(0) += 1;
            }
        }
        let mut g_leaves: Vec<(&str, &str)> = Vec::with_capacity(GRAPH_MAX_LEAVES);
        let mut n_strong = 0usize;
        for (z, v) in leaves {
            if !is_graph_zone_allowed(z) || v.is_empty() || v.len() > 160 {
                continue;
            }
            let is_strong = is_strong_split_leaf(z, v);
            let is_arr_leaf = (z.starts_with("BODY_JSON:") && z.contains('['))
                || (z.starts_with("body:") && zone_counts.get(z.as_str()).copied().unwrap_or(0) >= 2);
            if !is_strong && !is_arr_leaf {
                continue;
            }
            if is_strong {
                n_strong += 1;
            }
            g_leaves.push((z.as_str(), v.as_str()));
            if g_leaves.len() >= GRAPH_MAX_LEAVES {
                break;
            }
        }
        if g_leaves.len() < 2 || n_strong < 2 {
            return None;
        }
        let framed = frame_multi_leaves(&g_leaves, GRAPH_MAX_BYTES, &zone_counts);
        if framed.is_empty() {
            return None;
        }
        let seq_len = ((framed.len() + 15) / 16 * 16).clamp(32, GRAPH_MAX_BYTES);
        let mut flat = vec![0i64; seq_len];
        for (i, &b) in framed.iter().take(seq_len).enumerate() {
            flat[i] = b as i64 + 1;
        }
        let logits = sess.run_logits(&mut flat, 1, seq_len).ok()?;
        let logit = logits.first().copied()? as f64;
        Some((sigmoid(logit), g_leaves.len()))
    }

    #[inline]
    pub fn calibrate_score(&self, prob: f64) -> f64 {
        if prob <= 0.0 {
            return 0.0;
        }
        let p = prob.clamp(0.0, 1.0);
        let a = self.alert_thr.clamp(1e-6, 0.999999);
        let b = self.block_thr.clamp(a, 0.999999);
        if p < a {
            0.20 * (p / a)
        } else if p < b && (b - a) > 1e-6 {
            0.42 + 0.42 * (p - a) / (b - a)
        } else {
            0.88 + 0.11 * (p - b) / (1.0 - b).max(1e-6)
        }
    }

    pub fn model_id(&self) -> String {
        let base = if !self.onnx_path.is_empty() {
            Path::new(&self.onnx_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            String::new()
        };
        if let Some(ref m) = self.model {
            if !m.model_sha256.is_empty() {
                let s = &m.model_sha256[..m.model_sha256.len().min(12)];
                return format!("{base}@{s}");
            }
        }
        base
    }

    pub fn score_detailed(
        &self,
        event: &RequestEvent,
        body_override: Option<&str>,
    ) -> (f64, Vec<Reason>, bool) {
        let Some(ref model) = self.model else {
            return (0.0, Vec::new(), false);
        };
        if !self.enabled {
            return (0.0, Vec::new(), false);
        }
        if is_static_asset(&event.method, &event.path, &event.query) {
            return (0.0, Vec::new(), false);
        }
        let eff_body = body_override.unwrap_or(event.body.as_str());
        if event.query.is_empty()
            && eff_body.is_empty()
            && has_only_benign_standard_headers(event)
            && !has_suspect_path_chars(&event.path)
            && (event.user_agent.is_empty() || !UA_EXPLOIT_RE.is_match(&event.user_agent))
        {
            return (0.0, Vec::new(), true);
        }

        let leaves = extract_payload_leaves(event, 64, body_override);
        let mut candidates: Vec<(String, String)> = leaves
            .iter()
            .filter(|(z, v)| should_inspect_leaf(z, v))
            .cloned()
            .collect();
        if candidates.is_empty() {
            return (0.0, Vec::new(), true);
        }
        if candidates.len() > 1 {
            candidates.sort_by(|a, b| leaf_priority(&b.0, &b.1).cmp(&leaf_priority(&a.0, &a.1)));
        }

        self.events_inspected.fetch_add(1, Ordering::Relaxed);
        let mut rem_budget = self.max_inferences_per_req;
        let mut budget_hit = false;
        let mut inspected_any = false;

        let mut best_score = 0.0f64;
        let mut best_zone = String::new();
        let mut best_val = String::new();
        let mut best_off = 0usize;
        let mut best_win = String::new();
        let mut best_leaf_len = 0usize;
        let mut best_s1 = 0.0f64;
        let mut best_s2: Option<f64> = None;
        let mut best_verifier = String::new();
        let mut best_wins: Vec<(usize, usize, f64)> = Vec::new();
        let mut leaf_records: Vec<Value> = Vec::new();

        for (zone, raw_val) in &candidates {
            if let Some(0) = rem_budget {
                budget_hit = true;
                break;
            }
            let leaf_end = raw_val
                .char_indices()
                .nth(self.max_leaf_len)
                .map(|(i, _)| i)
                .unwrap_or(raw_val.len());
            let leaf_val = &raw_val[..leaf_end];
            let leaf_len = leaf_val.chars().count();
            let z_id = zone_token_id(zone);

            let (s1_sc, off, win, wins, used, exhausted) =
                model.score_windows(leaf_val, z_id, rem_budget);
            if !wins.is_empty() {
                inspected_any = true;
            }
            if let Some(ref mut r) = rem_budget {
                *r = r.saturating_sub(used);
            }
            if exhausted {
                budget_hit = true;
            }

            let verdict = verify_leaf(zone, leaf_val);
            let mut sc = s1_sc;
            let mut s2_prob: Option<f64> = None;

            match verdict.action {
                VerifierAction::ConfirmAttack => {
                    sc = sc.max((self.block_thr + 0.002).min(0.9999));
                    model.verifier_confirmations.fetch_add(1, Ordering::Relaxed);
                }
                VerifierAction::SuppressBenign => {
                    sc = sc.min(0.05);
                    model.verifier_suppressions.fetch_add(1, Ordering::Relaxed);
                }
                VerifierAction::None | VerifierAction::SoftenMarkup => {
                    let gate_thr = model
                        .stage1_gate_threshold
                        .unwrap_or_else(|| (0.5 * self.alert_thr).min(0.45));
                    if model.has_verifier() && s1_sc >= gate_thr {
                        let p2 = model.verify_window(z_id, leaf_val, off);
                        s2_prob = Some(p2);
                        let mut fused = model.cascade_s1_weight * logit(s1_sc)
                            + (1.0 - model.cascade_s1_weight) * logit(p2);
                        if verdict.action == VerifierAction::SoftenMarkup && p2 < 0.995 {
                            fused -= 1.5;
                        }
                        sc = sigmoid(fused);
                    } else if verdict.action == VerifierAction::SoftenMarkup && s1_sc < 0.995 {
                        sc = sigmoid(logit(s1_sc) - 1.5);
                    }
                }
            }

            leaf_records.push(serde_json::json!({
                "zone": zone,
                "prob": round_n(sc, 4),
                "s1": round_n(s1_sc, 4),
                "s2": s2_prob.map(|p| round_n(p, 4)),
                "len": leaf_len,
                "offset": off,
                "verifier": verdict.reason,
            }));

            if sc > best_score {
                best_score = sc;
                best_zone = zone.clone();
                best_val = leaf_val.to_string();
                best_off = off;
                best_win = win;
                best_leaf_len = leaf_len;
                best_s1 = s1_sc;
                best_s2 = s2_prob;
                best_verifier = verdict.reason;
                best_wins = wins;
            }
            if best_score >= self.block_thr {
                break;
            }
        }

        if budget_hit {
            self.budget_exceeded_requests.fetch_add(1, Ordering::Relaxed);
        }

        let mut cal = self.calibrate_score(best_score);
        let mut reasons = Vec::new();
        if best_score >= self.alert_thr {
            let sample_src = if !best_win.is_empty() {
                best_win.as_str()
            } else {
                best_val.as_str()
            };
            let sample = safe_log_snippet(sample_src, 180);
            let mut detail = format!(
                "Byte/char payload model flagged {best_zone} (p={best_score:.3}, s1={best_s1:.3}"
            );
            if let Some(p2) = best_s2 {
                detail.push_str(&format!(", s2={p2:.3}"));
            }
            if !best_verifier.is_empty() {
                detail.push_str(&format!(", verifier={best_verifier}"));
            }
            detail.push(')');
            if !sample.is_empty() {
                detail.push_str(&format!(" sample={sample:?}"));
            }

            let mut ev = Map::new();
            let best_zone_id = zone_token_id(&best_zone);
            ev.insert("zone".into(), Value::String(best_zone));
            ev.insert("raw_prob".into(), Value::from(round_n(best_score, 4)));
            ev.insert("stage1_prob".into(), Value::from(round_n(best_s1, 4)));
            if let Some(p2) = best_s2 {
                ev.insert("stage2_prob".into(), Value::from(round_n(p2, 4)));
            }
            if !best_verifier.is_empty() {
                ev.insert("verifier".into(), Value::String(best_verifier));
            }
            ev.insert("alert_threshold".into(), Value::from(round_n(self.alert_thr, 4)));
            ev.insert("block_threshold".into(), Value::from(round_n(self.block_thr, 4)));
            ev.insert("window".into(), Value::String(sample.clone()));
            ev.insert("window_offset".into(), Value::from(best_off));
            ev.insert("leaf_len".into(), Value::from(best_leaf_len));
            ev.insert(
                "windows".into(),
                Value::Array(
                    best_wins
                        .into_iter()
                        .map(|(o, l, p)| serde_json::json!([o, l, p]))
                        .collect(),
                ),
            );
            ev.insert("leaves".into(), Value::Array(leaf_records));
            ev.insert("model".into(), Value::String(self.model_id()));
            if model.has_taxonomy_heads {
                if let Some((fam_name, fam_conf, rel_peak)) = model.predict_taxonomy(&best_win, best_zone_id) {
                    let peak_byte_off = best_off + rel_peak;
                    detail.push_str(&format!(" family={fam_name}({fam_conf:.2}) peak@{peak_byte_off}"));
                    ev.insert("attack_family".into(), Value::String(fam_name));
                    ev.insert("family_confidence".into(), Value::from(round_n(fam_conf, 4)));
                    ev.insert("peak_byte_offset".into(), Value::from(peak_byte_off));
                }
            }

            reasons.push(Reason::new(
                "payload_ml",
                "PAYLOAD_EXPLOIT_ML",
                cal,
                detail,
                sample,
                ev,
            ));
        }
        if best_score < self.block_thr && self.graph_sess.is_some() {
            if let Some((g_prob, g_count)) = self.score_request_graph(&leaves) {
                if g_prob >= self.graph_alert_thr {
                    let cal_g = if g_prob >= self.graph_block_thr {
                        let denom = (1.0 - self.graph_block_thr).max(1e-6);
                        0.88 + 0.11 * ((g_prob - self.graph_block_thr) / denom).min(1.0)
                    } else {
                        let denom = (self.graph_block_thr - self.graph_alert_thr).max(1e-6);
                        0.44 + 0.40 * ((g_prob - self.graph_alert_thr) / denom).min(1.0)
                    };
                    cal = cal.max(cal_g);
                    let mut ev = Map::new();
                    ev.insert("raw_prob".into(), Value::from(round_n(g_prob, 5)));
                    ev.insert("calibrated".into(), Value::from(round_n(cal_g, 4)));
                    ev.insert("leaf_count".into(), Value::from(g_count as u64));
                    ev.insert("alert_threshold".into(), Value::from(self.graph_alert_thr));
                    ev.insert("block_threshold".into(), Value::from(self.graph_block_thr));
                    reasons.push(Reason::with_evidence(
                        "payload_ml",
                        "PAYLOAD_SPLIT_GRAPH_ML",
                        cal_g,
                        format!(
                            "Cross-leaf request graph model flagged split payload across {g_count} leaves (raw={g_prob:.4}, cal={cal_g:.3})"
                        ),
                        ev,
                    ));
                }
            }
        }
        (cal, reasons, inspected_any || (candidates.is_empty() && !budget_hit))
    }

    pub fn score(&self, event: &RequestEvent) -> (f64, Vec<Reason>) {
        let (sc, rs, _) = self.score_detailed(event, None);
        (sc, rs)
    }
}

#[allow(dead_code)]
fn _unused_hash_check(_: &HashMap<String, f64>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onnx_payload_model_matches_python_reference() {
        let p = std::env::var("MTAWAF_TEST_PAYLOAD_MODEL").unwrap_or_else(|_| "models/payload_v13".into());
        if !Path::new(&p).is_dir() {
            return;
        }
        let m = OnnxBytePayloadModel::load(&p, true, 2, 1024, false, None).expect("load payload model");
        assert!(m.has_verifier());
        let p_sqli = m.predict_proba("1' UNION SELECT 1,2,3--");
        assert!(p_sqli > 0.99, "expected >0.99 on SQLi, got {p_sqli}");
        let p_benign = m.predict_proba("hello world regular search query");
        assert!(p_benign < 0.05, "expected <0.05 on benign, got {p_benign}");
        let p2_sqli = m.verify_window(258, "1' UNION SELECT 1,2,3--", 0);
        assert!(p2_sqli > 0.99, "expected verifier >0.99 on SQLi, got {p2_sqli}");
    }
}
