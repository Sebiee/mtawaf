//! Engine 0: RFC Protocol Sanity, Positive-Security Envelope, and Outbound Secret Leak Guard.
//! Matches `src/mtawaf/engines/protocol.py`.

use crate::normalizer::{
    decompress_bounded, is_skip_header, is_static_asset, normalize_route, percent_decode,
    safe_log_snippet,
};
use crate::policy::parse_yaml_section;
use crate::schema::{round_n, ClientKind, Reason, RequestEvent};
use crate::ueba::HostModel;
use aho_corasick::AhoCorasick;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::LazyLock;

const VALID_TE_TOKENS: &[&str] = &["chunked", "compress", "deflate", "gzip", "x-gzip", "identity"];
const SENSITIVE_HOP_BY_HOP: &[&str] = &[
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
    "true-client-ip", "cf-connecting-ip", "x-client-ip", "authorization",
    "proxy-authorization", "cookie", "host", "x-api-key", "x-auth-token",
    "x-original-url", "x-rewrite-url",
];
const STANDARD_PRESENCE_HEADERS: &[&str] = &[
    "referer", "range", "if-match", "if-unmodified-since", "accept-charset",
    "from", "via", "forwarded", "upgrade", "amp-cache-transform",
];
const BENIGN_FILE_EXTS: &[&str] = &[
    "js", "mjs", "cjs", "css", "ecss", "map", "png", "jpg", "jpeg", "gif",
    "svg", "webp", "ico", "woff", "woff2", "ttf", "eot", "html", "htm",
    "php", "jsp", "jspx", "asp", "aspx", "jsf", "do", "action", "cgi",
    "json", "xml", "txt", "csv", "pdf", "zip", "gz",
];
const NATIVE_ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const URL_DIFF_TRIGGERS: &[&str] = &[
    "@", "%40", "\r", "%0d", "\u{3002}", "\u{ff0e}", "\u{ff61}", "%e3%80%82", "%ef%bc%8e", "%ef%bd%a1",
];

static PATH_DIFF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\.\.;|;\.\.|%2e%2e|%252e%252e|%00|\x00|\.\.\\|%5c\.\.|%3f[a-z0-9_.-]{1,32}(?:=|%3d)[^/]*%25(?:2f|5c)|[\x00-\x1f\x7f]|%(?:0[0-9a-f]|1[0-9a-f]|7f))")
        .unwrap()
});
static ENCODED_OUTER_SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:https?|mailto)(?:%3a|:)%2f%2f").unwrap());
static PROTO_REL_HOST_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/{2,}([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?:[:/?#]|$)").unwrap());
static VALID_HOST_AUTH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?$").unwrap());
static USERINFO_DOMAIN_SPOOF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)https?://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d{1,5})?@[A-Za-z0-9.-]+").unwrap());
static EMAIL_PATH_SMUGGLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[?&\s"=:])([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\.(?:json|xml|jsp|jspx|asp|aspx|ashx|asmx|php|svc|action|do)@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"#)
        .unwrap()
});
static COMPAT_DOT_SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("(?i)https?://[A-Za-z0-9.-]*[\u{3002}\u{ff0e}\u{ff61}][A-Za-z0-9.-]+").unwrap()
});
static URL_PARAM_COMPAT_DOT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[?&])(?:url|uri|redirect|redirect_uri|redirect_url|next|next_url|return|return_url|dest|destination|target|callback|continue|goto|link|u|out)=([^&\s]+)")
        .unwrap()
});
static COMPAT_DOT_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("[A-Za-z0-9-]+[\u{3002}\u{ff0e}\u{ff61}][A-Za-z0-9-]+").unwrap());
static HEADER_CTRL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x08\x0a-\x1f\x7f]").unwrap());
static RAW_HIGH_BIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x7f\x80-\x9f]").unwrap());
static PCT_RUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:%[0-9a-fA-F]{2})+").unwrap());
static BYPASS_META_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:["'<>]|--|%22|%27|%3c|%3e|%2522|%2527|\bon[a-z]{2,16}=|\baccesskey=)"#)
        .unwrap()
});
static PASSWD_LEAK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^(?:root|nobody|daemon|www-data):[x*!]:\d+:\d+:").unwrap());
static PEM_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap());
static AWS_KEY_LEAK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap());
static AWS_SECRET_CTX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:aws_secret_access_key|secretaccesskey)").unwrap());
static GCP_SA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)"type"\s*:\s*"service_account".{0,400}"private_key"\s*:"#).unwrap());
static ENV_SECRET_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r##"(?m)^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]{1,48}_(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|KEY|DSN|URL|CREDENTIALS?)|DB_PASS|DB_PASSWORD|API_KEY|APP_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_TOKEN|JWT_SECRET|DATABASE_URL|REDIS_URL|MONGO_URL|SMTP_PASS)[ \t]*=[ \t]*['"]?([^\s'"#]{6,})"##)
        .unwrap()
});
static CREDENTIALED_DSN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^\s:@/'"]{1,64}:[^\s@/'"]{4,128}@[^\s/'"]{2,128}"#)
        .unwrap()
});
static LIVE_SECRET_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:sk_(?:live|test)_[0-9A-Za-z]{16,}|gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,}|xox[baprs]-[0-9A-Za-z-]{16,}|AIza[0-9A-Za-z_-]{35}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{20,})\b")
        .unwrap()
});
static DUMMY_SECRET_VAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:example|placeholder|changeme|your[_-]|redacted|dummy|xxxx+|\$\{|\{\{|<[a-z_-]+>)")
        .unwrap()
});
static NATIVE_SCANNER_UA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:sqlmap|nikto|nmap|masscan|nessus|openvas|dirbuster|gobuster|ffuf|nuclei|wfuzz|feroxbuster|acunetix|netsparker|qualys|w3af|arachni)")
        .unwrap()
});
static NATIVE_STATIC_URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:/etc/(?:passwd|shadow|sudoers|my\.cnf)|/proc/self|/\.env(?:\.[a-z0-9._-]+)?(?:$|[/?#;])|/\.(?:git|svn|hg|bzr)(?:/|$|[?#;])|/\.(?:aws|ssh|kube|docker|gnupg)/|/\.(?:netrc|npmrc|pypirc|pgpass|bash_history|htaccess|htpasswd)(?:$|[/?#;])|(?:^|/)(?:web-inf|meta-inf)(?:/|$|[?#;])|(?:^|/)(?:c99|r57|shell|eval-stdin)\.php(?:$|[/?#;])|vendor/phpunit|(?:^|/)(?:docker-compose(?:\.[a-z0-9._-]+)?\.ya?ml|sftp-config\.json|wp-config\.php(?:\.[a-z0-9_~-]+)?|appsettings(?:\.[a-z0-9._-]+)?\.json|local\.settings\.json|id_rsa|id_ed25519|server\.key)(?:$|[/?#;])|(?:^|/)[a-z0-9_.-]+\.(?:php|jsp|asp|aspx|env|ini|cfg|conf|ya?ml)\.(?:bak|old|orig|save|swp|tmp)(?:$|[/?#;])|(?:^|/)(?:dump|backup|db|database)\.(?:sql|sql\.gz|bak)(?:$|[/?#;])|%c0%af|%e0%80%af|%c0%ae|%e0%80%ae)")
        .unwrap()
});
/// Paths that only probes ask for, whatever runs behind mtawaf: phpinfo pages, sensitive Spring
/// actuator endpoints, Jolokia, the Symfony profiler, Apache server-status, .DS_Store, router
/// exploits. Matched on the path only. Paths that are probes only where a product is absent
/// (WordPress, Movable Type, VPN portals) belong in `protocol.static_probe_patterns`.
static NATIVE_STATIC_PROBE_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:phpinfo|/actuator/(?:env|heapdump|configprops|beans|mappings|threaddump|jolokia|gateway|loggers|httptrace|logfile)(?:$|[/;])|/jolokia(?:$|[/;])|/_profiler/(?:phpinfo|open)(?:$|[/;])|/server-status(?:\.php)?(?:$|[/;])|/\.ds_store(?:$|[/;])|/boaform/|/hnap1(?:$|[/;])|/cgi-bin/luci(?:$|[/;]))")
        .unwrap()
});

/// Compiles `protocol.static_probe_patterns` (regular expressions, matched case-insensitively
/// on the request path) into one expression. An empty list gives `None`.
pub fn compile_static_probe_patterns(patterns: &[String]) -> Result<Option<Regex>, String> {
    if patterns.is_empty() {
        return Ok(None);
    }
    for p in patterns {
        Regex::new(p).map_err(|e| format!("protocol.static_probe_patterns: invalid pattern {p:?}: {e}"))?;
    }
    let joined = patterns.iter().map(|p| format!("(?:{p})")).collect::<Vec<_>>().join("|");
    Regex::new(&format!("(?i){joined}"))
        .map(Some)
        .map_err(|e| format!("protocol.static_probe_patterns: {e}"))
}

/// The configured probe patterns of a `protocol` config section, compiled.
pub fn static_probe_patterns_from_yaml(val: Option<&serde_yaml::Value>) -> Result<Option<Regex>, String> {
    let c: ProtocolConfigSerde = parse_yaml_section(val);
    compile_static_probe_patterns(&c.static_probe_patterns)
}

static STATIC_BR_ENC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|,)\s*br\s*(?:,|$)").unwrap());
static ENCODED_HDR_CRLF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:%(?:25)?0[ad]\s*(?:set-cookie|location|content-length|content-type|transfer-encoding|refresh|access-control-allow-[a-z-]+|content-security-policy|cache-control|content-disposition|www-authenticate|pragma|bcc|cc|reply-to|http/1\.[01]|x-[a-z0-9-]+\s*:)|%(?:25)?0d%(?:25)?0a%(?:25)?0d%(?:25)?0a\s*(?:<|%3c|http/)|%(?:e5%98%8[ad]|ef%bc%8[da]|c4%8[da]))")
        .unwrap()
});
static UNICODE_HDR_CRLF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("[\u{560d}\u{ff0d}\u{010d}\u{020d}\u{560a}\u{ff0a}\u{010a}\u{020a}]{2}|[\u{560d}\u{ff0d}\u{010d}\u{020d}\u{560a}\u{ff0a}\u{010a}\u{020a}]\\s*[A-Za-z][A-Za-z0-9-]{1,32}\\s*:").unwrap()
});

fn is_range_amplification(range_val: &str) -> (bool, usize, usize) {
    let rv = range_val.trim().to_ascii_lowercase();
    let Some(spec_part) = rv.strip_prefix("bytes=") else {
        return (false, 0, 0);
    };
    let mut n_specs = 0usize;
    let mut inverted = 0usize;
    let mut commas = 0usize;
    for b in rv.bytes() {
        if b == b',' {
            commas += 1;
        }
    }
    for sp in spec_part.split(',') {
        let s = sp.trim();
        if s.is_empty() {
            continue;
        }
        n_specs += 1;
        if let Some((a, b)) = s.split_once('-') {
            if !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
            {
                if let (Ok(an), Ok(bn)) = (a.parse::<u64>(), b.parse::<u64>()) {
                    if an > bn {
                        inverted += 1;
                    }
                }
            }
        }
    }
    (commas >= 10 || inverted >= 4, n_specs, inverted)
}
static PHPCGI_ARG_INJ_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^(?:-|%2d|%ad)\s*[dsr]\b|(?:^|[+&%20])(?:-|%2d|%ad)d(?:%20|\+|\s)*(?:allow_url_include|auto_prepend_file|safe_mode|suhosin|disable_functions))")
        .unwrap()
});
static LOOPBACK_SPOOF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:\[?(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1|localhost|0\.0\.0\.0|169\.254\.169\.254)\]?)$")
        .unwrap()
});
static BARE_CR_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)https?://[^\s\x22'<>]{1,120}\r").unwrap());
static BARE_CR_DOMAIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b[A-Za-z0-9-]{2,}\.[A-Za-z]{1,8}\r").unwrap());

fn find_bare_cr_host_split(s: &str) -> Option<&str> {
    if !s.contains('\r') {
        return None;
    }
    for m in BARE_CR_HOST_RE.find_iter(s) {
        let rest = &s[m.end()..];
        if !rest.starts_with('\n') && rest.bytes().next().map_or(false, |b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b'<' | b'>')) {
            return Some(m.as_str());
        }
    }
    for m in BARE_CR_DOMAIN_RE.find_iter(s) {
        let rest = &s[m.end()..];
        if !rest.starts_with('\n') && rest.bytes().next().map_or(false, |b| b.is_ascii_alphabetic()) {
            return Some(m.as_str());
        }
    }
    None
}

fn find_invalid_high_bit_or_ctrl(target: &str) -> Option<(String, usize)> {
    if let Some(m) = RAW_HIGH_BIT_RE.find(target) {
        return Some((m.as_str().to_string(), m.start()));
    }
    for m in PCT_RUN_RE.find_iter(target) {
        let run = m.as_str();
        let hex_only: String = run.bytes().filter(|&b| b != b'%').map(|b| b as char).collect();
        if let Ok(raw) = hex::decode(&hex_only) {
            if raw.contains(&0x7F) || raw.contains(&0xFF) {
                return Some((run.to_string(), m.start()));
            }
            match std::str::from_utf8(&raw) {
                Err(_) => return Some((run.to_string(), m.start())),
                Ok(dec) => {
                    if dec.chars().any(|ch| {
                        let cp = ch as u32;
                        cp == 0x7F || (0x80..=0x9F).contains(&cp)
                    }) {
                        return Some((run.to_string(), m.start()));
                    }
                }
            }
        }
    }
    None
}

#[derive(Clone)]
pub struct ProtocolEnvelopeEngine {
    pub enabled: bool,
    pub static_guards: bool,
    pub block_br_encoding: bool,
    pub max_decompressed_bytes: usize,
    pub min_host_events: i64,
    pub min_host_clients: usize,
    pub min_host_span_sec: f64,
    pub sensitive_patterns: Vec<String>,
    /// `protocol.static_probe_patterns`, swapped on config reload.
    pub static_probe_patterns: std::sync::Arc<arc_swap::ArcSwap<Option<Regex>>>,
}

impl Default for ProtocolEnvelopeEngine {
    fn default() -> Self {
        Self::from_json(&Map::new())
    }
}

static URL_DIFF_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(URL_DIFF_TRIGGERS)
        .unwrap()
});

static OUTBOUND_LEAK_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        "=",                   // 0: env secret assign
        "://",                 // 1: credentialed DSN
        "sk_live_",            // 2: live tokens
        "sk_test_",            // 3
        "ghp_",                // 4
        "gho_",                // 5
        "ghu_",                // 6
        "ghs_",                // 7
        "ghr_",                // 8
        "github_pat_",         // 9
        "xoxb-",               // 10
        "xoxa-",               // 11
        "xoxp-",               // 12
        "xoxr-",               // 13
        "xoxs-",               // 14
        "AIza",                // 15
        "SG.",                 // 16
        ":0:0:",               // 17: /etc/passwd
        "PRIVATE KEY-----",    // 18: PEM key
        "AKIA",                // 19: AWS key
        "ASIA",                // 20
        "\"service_account\"", // 21: GCP SA
    ])
    .unwrap()
});

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct ProtocolConfigSerde {
    enabled: bool,
    static_guards: bool,
    block_br_encoding: bool,
    max_decompressed_bytes: usize,
    min_host_events_for_envelope: i64,
    min_host_clients_for_envelope: usize,
    min_host_span_sec_for_envelope: f64,
    sensitive_route_patterns: Option<Vec<String>>,
    static_probe_patterns: Vec<String>,
}

impl Default for ProtocolConfigSerde {
    fn default() -> Self {
        Self {
            enabled: true,
            static_guards: true,
            block_br_encoding: false,
            max_decompressed_bytes: 65_536,
            min_host_events_for_envelope: 200,
            min_host_clients_for_envelope: 5,
            min_host_span_sec_for_envelope: 900.0,
            sensitive_route_patterns: None,
            static_probe_patterns: Vec::new(),
        }
    }
}

impl ProtocolEnvelopeEngine {
    fn from_typed(c: ProtocolConfigSerde) -> Self {
        let sens = c
            .sensitive_route_patterns
            .map(|v| v.into_iter().map(|s| s.to_ascii_lowercase()).collect())
            .unwrap_or_else(|| {
                [
                    "/export", "/dump", "/backup", "/admin", "/api-keys", "/tokens",
                    "/users/all", "/billing", "/audit", "/download",
                ]
                .iter()
                .map(|s| (*s).to_string())
                .collect()
            });
        Self {
            enabled: c.enabled,
            static_guards: c.static_guards,
            block_br_encoding: c.block_br_encoding,
            max_decompressed_bytes: c.max_decompressed_bytes,
            min_host_events: c.min_host_events_for_envelope,
            min_host_clients: c.min_host_clients_for_envelope,
            min_host_span_sec: c.min_host_span_sec_for_envelope,
            sensitive_patterns: sens,
            static_probe_patterns: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
                compile_static_probe_patterns(&c.static_probe_patterns).ok().flatten(),
            )),
        }
    }

    pub fn set_static_probe_patterns(&self, re: Option<Regex>) {
        self.static_probe_patterns.store(std::sync::Arc::new(re));
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        Self::from_typed(parse_yaml_section(val))
    }

    pub fn from_json(cfg: &Map<String, Value>) -> Self {
        let c: ProtocolConfigSerde = serde_json::from_value(Value::Object(cfg.clone())).unwrap_or_default();
        Self::from_typed(c)
    }

    pub fn try_decompress_body(&self, event: &RequestEvent) -> (Option<String>, bool) {
        if !self.enabled || event.headers.is_empty() {
            return (None, true);
        }
        let Some(enc_raw) = event.header_ci("content-encoding") else {
            return (None, true);
        };
        let enc = enc_raw
            .split_once(',')
            .map(|(a, _)| a)
            .unwrap_or(enc_raw)
            .trim()
            .to_ascii_lowercase();
        if enc.is_empty() || enc == "identity" {
            return (None, true);
        }
        let raw_bytes: Vec<u8> = if !event.raw_body.is_empty() {
            event.raw_body.clone()
        } else {
            event.body.as_bytes().to_vec()
        };
        if raw_bytes.is_empty() {
            return (None, true);
        }
        let (out_b, ok) = decompress_bounded(&raw_bytes, &enc, self.max_decompressed_bytes);
        if !ok {
            return (None, false);
        }
        (
            out_b.map(|b| String::from_utf8_lossy(&b).into_owned()),
            true,
        )
    }

    fn check_envelope_deviations(
        &self,
        event: &RequestEvent,
        host_model: &HostModel,
        route: &str,
    ) -> Vec<(&'static str, String)> {
        if event.headers.is_empty()
            || !host_model.is_warm(self.min_host_events.max(0) as u64, self.min_host_clients, self.min_host_span_sec)
            || host_model.header_counts.is_empty()
        {
            return Vec::new();
        }
        let mut devs = Vec::new();
        let is_write = matches!(event.method.as_str(), "POST" | "PUT" | "PATCH");
        for (hk, hv) in &event.headers {
            let hkl = hk.to_ascii_lowercase();
            if hkl == "content-encoding" {
                let enc = hv.split_once(',').map(|(a, _)| a).unwrap_or(hv).trim().to_ascii_lowercase();
                let enc = if enc.is_empty() { "identity" } else { enc.as_str() };
                if let Some(known) = host_model.route_encodings.get(route) {
                    if !known.is_empty() && enc != "identity" && !known.contains(enc) {
                        devs.push(("unseen_encoding", format!("unseen Content-Encoding={enc} on {route}")));
                    }
                }
                continue;
            }
            if hkl == "content-type" {
                if is_write && host_model.route_write_counts.get(route).copied().unwrap_or(0) >= 10 {
                    let media = hv.split_once(';').map(|(a, _)| a).unwrap_or(hv).trim().to_ascii_lowercase();
                    if let Some(known) = host_model.route_content_types.get(route) {
                        if !media.is_empty() && !known.is_empty() && !known.contains(&media) {
                            devs.push(("unseen_content_type", format!("unseen Content-Type={media} on {route}")));
                        }
                    }
                }
                continue;
            }
            if is_skip_header(&hkl) {
                continue;
            }
            let seen_cnt = host_model.header_counts.get(&hkl).copied().unwrap_or(0);
            if seen_cnt == 0 {
                if !STANDARD_PRESENCE_HEADERS.contains(&hkl.as_str()) {
                    devs.push(("unseen_header", format!("unseen header {hkl}")));
                }
            } else {
                let base_max = host_model.header_max_len.get(&hkl).copied().unwrap_or(0);
                if hv.len() >= 512.max(4 * base_max.max(64)) {
                    devs.push(("header_len_outlier", format!("header {hkl} len={} >> baseline max={base_max}", hv.len())));
                }
            }
        }
        devs
    }

    pub fn score_request(
        &self,
        event: &RequestEvent,
        host_model: &HostModel,
        payload_score: f64,
        decompressed_ok: bool,
    ) -> (f64, f64, Vec<Reason>, bool) {
        if !self.enabled {
            return (0.0, 0.0, Vec::new(), false);
        }
        let p = event.path.as_str();
        let q = event.query.as_str();
        let h = event.host.as_str();
        let raw_uri = if !q.is_empty() {
            format!("{p}?{q}")
        } else if !p.is_empty() {
            p.to_string()
        } else {
            "/".to_string()
        };

        if self.static_guards {
            let method_up = if event.method.is_empty() {
                "GET".to_string()
            } else {
                event.method.to_ascii_uppercase()
            };
            if !NATIVE_ALLOWED_METHODS.contains(&method_up.as_str()) {
                let mut ev = Map::new();
                ev.insert("method".into(), Value::String(method_up.clone()));
                return (
                    0.98,
                    0.0,
                    vec![Reason::new(
                        "protocol",
                        "STATIC_DISALLOWED_METHOD",
                        0.98,
                        format!("Disallowed HTTP method: {method_up}"),
                        safe_log_snippet(&method_up, 32),
                        ev,
                    )],
                    false,
                );
            }
            if self.block_br_encoding {
                if let Some(enc) = event.header_ci("content-encoding") {
                    if STATIC_BR_ENC_RE.is_match(enc) {
                        let snip = safe_log_snippet(enc, 64);
                        let mut ev = Map::new();
                        ev.insert("content_encoding".into(), Value::String(snip.clone()));
                        return (
                            0.98,
                            0.0,
                            vec![Reason::new(
                                "protocol",
                                "STATIC_UNSUPPORTED_ENCODING",
                                0.98,
                                format!("Unsupported Brotli request Content-Encoding: {snip}"),
                                snip,
                                ev,
                            )],
                            false,
                        );
                    }
                }
            }
            if !event.user_agent.is_empty() && NATIVE_SCANNER_UA_RE.is_match(&event.user_agent) {
                let mut ev = Map::new();
                ev.insert("kind".into(), Value::String("scanner_ua".into()));
                return (
                    0.98,
                    0.0,
                    vec![Reason::new(
                        "protocol",
                        "STATIC_PROBE_BLOCK",
                        0.98,
                        "Known vulnerability scanner User-Agent",
                        safe_log_snippet(&event.user_agent, 120),
                        ev,
                    )],
                    false,
                );
            }
            if let Some(m) = NATIVE_STATIC_URI_RE.find(&raw_uri) {
                let ms = safe_log_snippet(m.as_str(), 80);
                let mut ev = Map::new();
                ev.insert("kind".into(), Value::String("static_uri".into()));
                ev.insert("matched".into(), Value::String(ms.clone()));
                return (
                    0.98,
                    0.0,
                    vec![Reason::new(
                        "protocol",
                        "STATIC_PROBE_BLOCK",
                        0.98,
                        format!("Static DMZ sensitive/probe path blocked: {ms}"),
                        safe_log_snippet(&raw_uri, 160),
                        ev,
                    )],
                    false,
                );
            }
            let configured = self.static_probe_patterns.load();
            let probe = NATIVE_STATIC_PROBE_PATH_RE
                .find(p)
                .map(|m| ("builtin", m.as_str().to_string()))
                .or_else(|| {
                    configured
                        .as_ref()
                        .as_ref()
                        .and_then(|re| re.find(p))
                        .map(|m| ("config", m.as_str().to_string()))
                });
            if let Some((source, matched)) = probe {
                let ms = safe_log_snippet(&matched, 80);
                let mut ev = Map::new();
                ev.insert("kind".into(), Value::String("static_probe_path".into()));
                ev.insert("source".into(), Value::String(source.into()));
                ev.insert("matched".into(), Value::String(ms.clone()));
                return (
                    0.98,
                    0.0,
                    vec![Reason::new(
                        "protocol",
                        "STATIC_PROBE_BLOCK",
                        0.98,
                        format!("Static probe path blocked ({source}): {ms}"),
                        safe_log_snippet(&raw_uri, 160),
                        ev,
                    )],
                    false,
                );
            }
        }

        if is_static_asset(&event.method, p, q) {
            return (0.0, 0.0, Vec::new(), false);
        }

        // Clean request fast-exit
        if event.headers.is_empty()
            && event.body.is_empty()
            && event.raw_body.is_empty()
            && decompressed_ok
            && (h.is_empty() || VALID_HOST_AUTH_RE.is_match(h.trim()))
            && !p.starts_with("//")
            && !p.contains("..")
            && !p.contains(';')
            && !p.contains('%')
            && !q.contains('%')
            && !p.contains('\\')
            && !p.bytes().any(|b| b < 0x20 || b == 0x7F)
            && !q.contains('@')
            && !q.contains('\r')
            && !q.contains('\u{3002}')
            && !q.contains('\u{ff0e}')
            && !q.contains('\u{ff61}')
            && !RAW_HIGH_BIT_RE.is_match(p)
            && !RAW_HIGH_BIT_RE.is_match(q)
        {
            return (0.0, 0.0, Vec::new(), false);
        }

        let mut hard_score = 0.0f64;
        let mut soft_score = 0.0f64;
        let mut reasons = Vec::new();

        // 1. Path differentials
        let mut m_diff = None;
        for cand in PATH_DIFF_RE.find_iter(p) {
            if cand.as_str().len() >= 3
                && cand.as_str().as_bytes()[..3].eq_ignore_ascii_case(b"%3f")
                && ENCODED_OUTER_SCHEME_RE.is_match(&p[..cand.start()])
            {
                continue;
            }
            m_diff = Some(cand);
            break;
        }
        if let Some(m) = m_diff {
            hard_score = hard_score.max(0.80);
            let sample = safe_log_snippet(p, 180);
            let mut ev = Map::new();
            ev.insert("matched".into(), Value::String(safe_log_snippet(m.as_str(), 120)));
            ev.insert("offset".into(), Value::from(m.start()));
            ev.insert("path_len".into(), Value::from(p.len()));
            reasons.push(Reason::new(
                "protocol",
                "PROTOCOL_PATH_DIFFERENTIAL",
                0.80,
                format!("Path contains parser-differential, control byte, or encoded traversal sequence: {sample}"),
                sample,
                ev,
            ));
        } else if let Some(caps) = PROTO_REL_HOST_PATH_RE.captures(p) {
            let ext = caps[1].rsplit_once('.').map(|(_, e)| e).unwrap_or("").to_ascii_lowercase();
            if !BENIGN_FILE_EXTS.contains(&ext.as_str()) {
                hard_score = hard_score.max(0.80);
                let sample = safe_log_snippet(p, 180);
                let mut ev = Map::new();
                ev.insert("matched".into(), Value::String(safe_log_snippet(&caps[0], 120)));
                ev.insert("offset".into(), Value::from(0));
                ev.insert("path_len".into(), Value::from(p.len()));
                reasons.push(Reason::new(
                    "protocol",
                    "PROTOCOL_PATH_DIFFERENTIAL",
                    0.80,
                    format!("Path starts with protocol-relative multi-slash external host authority: {sample}"),
                    sample,
                    ev,
                ));
            }
        }

        // 1b. PHP-CGI argument injection (CVE-2012-1823 / CVE-2024-4577)
        if !q.is_empty() {
            let before_eq = q.split_once('=').map(|(a, _)| a).unwrap_or(q);
            if (!q.contains('=') || before_eq.contains('+') || before_eq.contains("%20") || before_eq.starts_with('-') || before_eq.starts_with("%2d") || before_eq.starts_with("%ad"))
                && PHPCGI_ARG_INJ_RE.is_match(q)
            {
                hard_score = hard_score.max(0.92);
                let sample = safe_log_snippet(q, 180);
                let mut ev = Map::new();
                ev.insert("kind".into(), Value::String("php_cgi_arg_injection".into()));
                reasons.push(Reason::new(
                    "protocol",
                    "PROTOCOL_PATH_DIFFERENTIAL",
                    0.92,
                    format!("PHP-CGI argument injection query sequence: {sample}"),
                    sample,
                    ev,
                ));
            }
        }

        // 2. Host / X-Forwarded-Host / host-override authority validation
        let mut bad_host_name = "";
        let mut bad_host_val = String::new();
        if !h.is_empty() && !VALID_HOST_AUTH_RE.is_match(h.trim()) {
            bad_host_name = "Host";
            bad_host_val = h.to_string();
        } else {
            for (hk, hv) in &event.headers {
                if hk.eq_ignore_ascii_case("host") {
                    if !VALID_HOST_AUTH_RE.is_match(hv.trim()) {
                        bad_host_name = hk.as_str();
                        bad_host_val = hv.clone();
                        break;
                    }
                } else if matches!(
                    hk.to_ascii_lowercase().as_str(),
                    "x-forwarded-host" | "x-host" | "x-http-host-override" | "x-forwarded-server"
                ) {
                    for part in hv.split(',') {
                        let ps = part.trim();
                        if !ps.is_empty() && !VALID_HOST_AUTH_RE.is_match(ps) {
                            bad_host_name = hk.as_str();
                            bad_host_val = ps.to_string();
                            break;
                        }
                    }
                    if !bad_host_val.is_empty() {
                        break;
                    }
                }
            }
        }
        if !bad_host_val.is_empty() {
            hard_score = hard_score.max(0.86);
            let sample = safe_log_snippet(&format!("{bad_host_name}: {bad_host_val}"), 180);
            let mut ev = Map::new();
            ev.insert("header".into(), Value::String(bad_host_name.to_string()));
            ev.insert("value".into(), Value::String(safe_log_snippet(&bad_host_val, 140)));
            reasons.push(Reason::new(
                "protocol",
                "PROTOCOL_INVALID_HOST_HEADER",
                0.86,
                format!("Invalid {bad_host_name} authority syntax (RFC 9110 §7.2): {sample}"),
                sample,
                ev,
            ));
        }

        // 3. URL / routing parser differentials
        let b_head = if !event.body.is_empty() && event.body.len() <= 8192 {
            event.body.as_str()
        } else {
            ""
        };
        let carrier: Cow<'_, str> = if !q.is_empty() && !b_head.is_empty() {
            Cow::Owned(format!("{q}\n{b_head}"))
        } else if !q.is_empty() {
            Cow::Borrowed(q)
        } else {
            Cow::Borrowed(b_head)
        };
        if !carrier.is_empty() && URL_DIFF_AC.is_match(carrier.as_ref()) {
            let uq = percent_decode(carrier.as_ref());
                let mut kind = "";
                let mut matched = String::new();
                if let Some(m) = USERINFO_DOMAIN_SPOOF_RE.find(&uq) {
                    kind = "userinfo_authority_spoof";
                    matched = m.as_str().to_string();
                } else if let Some(caps) = EMAIL_PATH_SMUGGLE_RE.captures(&uq) {
                    kind = "email_path_routing_injection";
                    matched = caps[1].to_string();
                } else if let Some(m) = COMPAT_DOT_SCHEME_RE.find(&uq) {
                    kind = "unicode_compat_dot_url";
                    matched = m.as_str().to_string();
                } else if let Some(m) = find_bare_cr_host_split(&uq) {
                    kind = "bare_cr_host_split";
                    matched = m.to_string();
                } else {
                    for caps in URL_PARAM_COMPAT_DOT_RE.captures_iter(&uq) {
                        if COMPAT_DOT_HOST_RE.is_match(&caps[1]) {
                            kind = "unicode_compat_dot_host_param";
                            matched = caps[1].to_string();
                            break;
                        }
                    }
                }
                if !kind.is_empty() {
                    hard_score = hard_score.max(0.80);
                    let sample = safe_log_snippet(&matched, 180);
                    let mut ev = Map::new();
                    ev.insert("kind".into(), Value::String(kind.into()));
                    ev.insert("matched".into(), Value::String(sample.clone()));
                    reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_URL_PARSER_DIFFERENTIAL",
                        0.80,
                        format!("URL/routing parser differential ({kind}): {sample}"),
                        sample,
                        ev,
                    ));
                }
        }

        // 4. High-bit / invalid UTF-8 + metachar bypass
        let target_pq = if !q.is_empty() { format!("{p}?{q}") } else { p.to_string() };
        if ENCODED_HDR_CRLF_RE.is_match(&target_pq) || UNICODE_HDR_CRLF_RE.is_match(&target_pq) {
            hard_score = hard_score.max(0.88);
            let sample = safe_log_snippet(&target_pq, 180);
            let mut ev = Map::new();
            ev.insert("in".into(), Value::String("request_target".into()));
            reasons.push(Reason::new(
                "protocol",
                "PROTOCOL_HEADER_CONTROL_CHARS",
                0.88,
                "Request target contains encoded or Unicode CRLF splitting sequence",
                sample,
                ev,
            ));
        }
        if let Some((hb_text, hb_off)) = find_invalid_high_bit_or_ctrl(&target_pq) {
            if let Some(m_meta) = BYPASS_META_RE.find(&target_pq) {
                hard_score = hard_score.max(0.76);
                let sample = safe_log_snippet(&target_pq, 180);
                let mut ev = Map::new();
                ev.insert("high_bit".into(), Value::String(safe_log_snippet(&hb_text, 60)));
                ev.insert("high_bit_offset".into(), Value::from(hb_off));
                ev.insert(
                    "high_bit_codepoints".into(),
                    Value::Array(
                        hb_text
                            .chars()
                            .take(8)
                            .map(|c| Value::String(format!("U+{:04X}", c as u32)))
                            .collect(),
                    ),
                );
                ev.insert("metachar".into(), Value::String(safe_log_snippet(m_meta.as_str(), 60)));
                ev.insert("metachar_offset".into(), Value::from(m_meta.start()));
                ev.insert("target_len".into(), Value::from(target_pq.len()));
                reasons.push(Reason::new(
                    "protocol",
                    "PROTOCOL_BYPASS_ENCODING",
                    0.76,
                    format!("Request target mixes non-standard control/high-bit bytes with markup/SQL metacharacters: {sample}"),
                    sample,
                    ev,
                ));
            }
        }

        // 5. Header smuggling / control / hop-by-hop / auth-bypass / range / Basic auth
        if !event.headers.is_empty() {
            let mut cl_vals = Vec::new();
            let mut te_vals = Vec::new();
            for (hk, hv) in &event.headers {
                if hk.eq_ignore_ascii_case("content-length") {
                    for part in hv.split(',') {
                        let t = part.trim();
                        if !t.is_empty() {
                            cl_vals.push(t.to_string());
                        }
                    }
                } else if hk.eq_ignore_ascii_case("transfer-encoding") {
                    for part in hv.split(',') {
                        let t = part.trim().to_ascii_lowercase();
                        if !t.is_empty() {
                            te_vals.push(t);
                        }
                    }
                }
            }
            let smug_reason = if !cl_vals.is_empty() && !te_vals.is_empty() {
                format!("Both Content-Length ({cl_vals:?}) and Transfer-Encoding ({te_vals:?}) present")
            } else if cl_vals.len() > 1 || cl_vals.iter().any(|v| !v.bytes().all(|b| b.is_ascii_digit())) {
                format!("Duplicate, conflicting, or invalid Content-Length values: {cl_vals:?}")
            } else if te_vals.len() > 1 || te_vals.iter().any(|v| !VALID_TE_TOKENS.contains(&v.as_str())) {
                format!("Duplicate or non-standard Transfer-Encoding values: {te_vals:?}")
            } else {
                String::new()
            };
            if !smug_reason.is_empty() {
                hard_score = hard_score.max(0.90);
                let sample = safe_log_snippet(&smug_reason, 180);
                let mut ev = Map::new();
                ev.insert(
                    "content_length".into(),
                    Value::Array(cl_vals.iter().take(6).cloned().map(Value::String).collect()),
                );
                ev.insert(
                    "transfer_encoding".into(),
                    Value::Array(te_vals.iter().take(6).cloned().map(Value::String).collect()),
                );
                reasons.push(Reason::new(
                    "protocol",
                    "PROTOCOL_REQUEST_SMUGGLING",
                    0.90,
                    smug_reason,
                    sample,
                    ev,
                ));
            }

            for (hk, hv) in &event.headers {
                let m_name = HEADER_CTRL_RE.find(hk);
                let in_name = m_name.is_some();
                if let Some(m) = m_name.or_else(|| HEADER_CTRL_RE.find(hv)) {
                    hard_score = hard_score.max(0.88);
                    let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                    let mut ev = Map::new();
                    ev.insert("header".into(), Value::String(safe_log_snippet(hk, 80)));
                    ev.insert("in".into(), Value::String(if in_name { "name" } else { "value" }.into()));
                    ev.insert("offset".into(), Value::from(m.start()));
                    ev.insert(
                        "codepoints".into(),
                        Value::Array(
                            m.as_str()
                                .chars()
                                .take(8)
                                .map(|c| Value::String(format!("U+{:04X}", c as u32)))
                                .collect(),
                        ),
                    );
                    reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_HEADER_CONTROL_CHARS",
                        0.88,
                        format!("Header {hk} contains forbidden control/CRLF characters"),
                        sample,
                        ev,
                    ));
                    break;
                }
                if ENCODED_HDR_CRLF_RE.is_match(hv) || UNICODE_HDR_CRLF_RE.is_match(hv) {
                    hard_score = hard_score.max(0.88);
                    let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                    let mut ev = Map::new();
                    ev.insert("header".into(), Value::String(safe_log_snippet(hk, 80)));
                    ev.insert("in".into(), Value::String("encoded_value".into()));
                    reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_HEADER_CONTROL_CHARS",
                        0.88,
                        format!("Header {hk} contains encoded or Unicode CRLF splitting sequence"),
                        sample,
                        ev,
                    ));
                    break;
                }
            }

            for (hk, hv) in &event.headers {
                let hkl = hk.to_ascii_lowercase();
                if hkl == "connection" {
                    let mut stripped_sens: Vec<&str> = hv
                        .split(',')
                        .map(|p| p.trim().to_ascii_lowercase())
                        .filter_map(|tok| SENSITIVE_HOP_BY_HOP.iter().copied().find(|&s| s == tok))
                        .collect();
                    stripped_sens.sort_unstable();
                    stripped_sens.dedup();
                    if !stripped_sens.is_empty() {
                        hard_score = hard_score.max(0.90);
                        let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                        let mut ev = Map::new();
                        ev.insert(
                            "headers".into(),
                            Value::Array(stripped_sens.iter().map(|s| Value::String((*s).into())).collect()),
                        );
                        reasons.push(Reason::new(
                            "protocol",
                            "PROTOCOL_HOP_BY_HOP_ABUSE",
                            0.90,
                            format!("Connection header attempts to strip sensitive headers: {stripped_sens:?}"),
                            sample,
                            ev,
                        ));
                    }
                } else if hkl == "x-middleware-subrequest" && event.client_kind != ClientKind::Internal && !hv.trim().is_empty() {
                    hard_score = hard_score.max(0.92);
                    let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                    let mut ev = Map::new();
                    ev.insert("header".into(), Value::String(hkl));
                    reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_AUTH_BYPASS_HEADER",
                        0.92,
                        "External client supplied internal x-middleware-subrequest header",
                        sample,
                        ev,
                    ));
                } else if hkl == "proxy" && event.client_kind != ClientKind::Internal && !hv.trim().is_empty() {
                    hard_score = hard_score.max(0.92);
                    let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                    let mut ev = Map::new();
                    ev.insert("header".into(), Value::String(hkl));
                    reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_AUTH_BYPASS_HEADER",
                        0.92,
                        "External client supplied Proxy header (HTTPoxy CVE-2016-5385)",
                        sample,
                        ev,
                    ));
                } else if matches!(
                    hkl.as_str(),
                    "x-http-method-override" | "x-method-override" | "x-http-method"
                ) && !hv.trim().is_empty()
                {
                    let ov_m = hv.trim().to_ascii_uppercase();
                    let req_m = if event.method.is_empty() {
                        "GET".to_string()
                    } else {
                        event.method.to_ascii_uppercase()
                    };
                    if !NATIVE_ALLOWED_METHODS.contains(&ov_m.as_str())
                        || (matches!(req_m.as_str(), "GET" | "HEAD")
                            && matches!(ov_m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"))
                    {
                        hard_score = hard_score.max(0.90);
                        let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                        let mut ev = Map::new();
                        ev.insert("header".into(), Value::String(hkl));
                        ev.insert("override_method".into(), Value::String(ov_m.clone()));
                        reasons.push(Reason::new(
                            "protocol",
                            "PROTOCOL_AUTH_BYPASS_HEADER",
                            0.90,
                            format!("Disallowed or mutating method override ({req_m} -> {ov_m})"),
                            sample,
                            ev,
                        ));
                    }
                } else if matches!(
                    hkl.as_str(),
                    "x-original-url" | "x-rewrite-url" | "x-forwarded-url" | "x-original-uri" | "x-rewrite-uri"
                ) && event.client_kind != ClientKind::Internal
                {
                    let ov_path = hv.trim().split_once('?').map(|(a, _)| a).unwrap_or(hv.trim());
                    if !ov_path.is_empty() && ov_path != (if p.is_empty() { "/" } else { p }) {
                        hard_score = hard_score.max(0.92);
                        let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                        let mut ev = Map::new();
                        ev.insert("header".into(), Value::String(hkl.clone()));
                        ev.insert("override_path".into(), Value::String(safe_log_snippet(ov_path, 120)));
                        reasons.push(Reason::new(
                            "protocol",
                            "PROTOCOL_AUTH_BYPASS_HEADER",
                            0.92,
                            format!("External client supplied path-override header {hkl}"),
                            sample,
                            ev,
                        ));
                    }
                } else if hkl == "spring.cloud.function.routing-expression"
                    && event.client_kind != ClientKind::Internal
                    && !hv.trim().is_empty()
                {
                    hard_score = hard_score.max(0.92);
                    let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                    let mut ev = Map::new();
                    ev.insert("header".into(), Value::String(hkl));
                    reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_AUTH_BYPASS_HEADER",
                        0.92,
                        "External client supplied spring.cloud.function.routing-expression header",
                        sample,
                        ev,
                    ));
                } else if matches!(
                    hkl.as_str(),
                    "x-custom-ip-authorization" | "x-originating-ip" | "x-remote-ip" | "x-client-ip" | "x-real-ip"
                ) && event.client_kind != ClientKind::Internal
                    && !LOOPBACK_SPOOF_RE.is_match(event.client_ip.trim())
                    && LOOPBACK_SPOOF_RE.is_match(hv.split(',').next().unwrap_or("").trim())
                {
                    hard_score = hard_score.max(0.90);
                    let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                    let mut ev = Map::new();
                    ev.insert("header".into(), Value::String(hkl.clone()));
                    reasons.push(Reason::new(
                        "protocol",
                        "PROTOCOL_AUTH_BYPASS_HEADER",
                        0.90,
                        format!("External client spoofed loopback/metadata IP in {hkl}"),
                        sample,
                        ev,
                    ));
                } else if hkl == "range" {
                    let (is_amp, cnt, n_inv) = is_range_amplification(hv);
                    if is_amp {
                        hard_score = hard_score.max(0.88);
                        let sample = safe_log_snippet(&format!("{hk}: {hv}"), 180);
                        let mut ev = Map::new();
                        ev.insert("ranges".into(), Value::from(cnt));
                        ev.insert("inverted".into(), Value::from(n_inv));
                        reasons.push(Reason::new(
                            "protocol",
                            "PROTOCOL_RANGE_AMPLIFICATION",
                            0.88,
                            format!("Excessive or inverted HTTP Range byte-range specs ({cnt} ranges, {n_inv} inverted)"),
                            sample,
                            ev,
                        ));
                    }
                }
            }

            if let Some(auth) = event.header_ci("authorization") {
                if let Some((scheme, rest)) = auth.trim().split_once(|c: char| c.is_ascii_whitespace()) {
                    if scheme.eq_ignore_ascii_case("basic") {
                        let tok = rest.trim();
                        if !tok.is_empty() && tok != "REDACTED_SECRET" {
                            let valid_b64 = if tok.contains("===") || (tok.len() % 4) != 0 {
                                false
                            } else {
                                STANDARD.decode(tok).map_or(false, |b| b.contains(&b':'))
                            };
                            if !valid_b64 {
                                hard_score = hard_score.max(0.76);
                                let mut ev = Map::new();
                                ev.insert("token_len".into(), Value::from(tok.len()));
                                ev.insert("len_mod_4".into(), Value::from(tok.len() % 4));
                                ev.insert("triple_padding".into(), Value::Bool(tok.contains("===")));
                                reasons.push(Reason::new(
                                    "protocol",
                                    "PROTOCOL_MALFORMED_ENCODING",
                                    0.76,
                                    "Malformed Authorization Basic base64 token",
                                    "Authorization: Basic <malformed>",
                                    ev,
                                ));
                            }
                        }
                    }
                }
            }
        }

        if !decompressed_ok {
            hard_score = hard_score.max(0.76);
            let enc_hdr = event.header_ci("content-encoding").unwrap_or("");
            let enc_sample = if !enc_hdr.is_empty() {
                format!("Content-Encoding: {enc_hdr}")
            } else {
                "Content-Encoding".to_string()
            };
            let sample = safe_log_snippet(&enc_sample, 180);
            let mut ev = Map::new();
            ev.insert("content_encoding".into(), Value::String(safe_log_snippet(enc_hdr, 60)));
            ev.insert("body_len".into(), Value::from(event.raw_body.len()));
            reasons.push(Reason::new(
                "protocol",
                "PROTOCOL_MALFORMED_ENCODING",
                0.76,
                "Declared Content-Encoding stream failed decompression validation",
                sample,
                ev,
            ));
        }

        // 6. Soft Learned Positive-Security Envelope
        let route = if !event.route_template.is_empty() {
            event.route_template.clone()
        } else {
            normalize_route(p).0
        };
        let devs = if event.client_kind == ClientKind::Other {
            self.check_envelope_deviations(event, host_model, &route)
        } else {
            Vec::new()
        };
        let had_devs = !devs.is_empty();
        if had_devs {
            let asn = event.geo.as_ref().and_then(|g| g.asn);
            let country = event.geo.as_ref().map(|g| g.country.as_str()).unwrap_or("");
            let is_dc = event.geo.as_ref().map_or(false, |g| g.is_vpn_or_dc);
            let (rare_origin, origin_lbl) = host_model.is_rare_origin(asn.map(|a| a as i64), country, is_dc);
            let r_surp = host_model.route_surprisal(&event.method, &route);
            let route_low = route.to_ascii_lowercase();
            let is_sensitive = self.sensitive_patterns.iter().any(|sp| route_low.contains(sp));
            let dev_summary = devs
                .iter()
                .take(3)
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>()
                .join(", ");

            let mut env_ev = Map::new();
            env_ev.insert(
                "deviations".into(),
                Value::Array(
                    devs.iter()
                        .take(8)
                        .map(|(k, v)| serde_json::json!([k, safe_log_snippet(v, 160)]))
                        .collect(),
                ),
            );
            env_ev.insert("route".into(), Value::String(route.clone()));
            env_ev.insert("status".into(), Value::from(event.status));
            env_ev.insert("rare_origin".into(), Value::Bool(rare_origin));
            env_ev.insert("origin".into(), Value::String(origin_lbl.clone()));
            env_ev.insert("route_surprisal_bits".into(), Value::from(round_n(r_surp, 2)));
            env_ev.insert("sensitive_route".into(), Value::Bool(is_sensitive));
            env_ev.insert("payload_score".into(), Value::from(round_n(payload_score, 4)));

            if event.status >= 500 && host_model.baseline_5xx_rate() < 0.10 {
                let sc = (0.56 + 0.08 * devs.len() as f64 + if rare_origin { 0.08 } else { 0.0 }).min(0.76);
                soft_score = soft_score.max(sc);
                env_ev.insert("baseline_5xx_rate".into(), Value::from(round_n(host_model.baseline_5xx_rate(), 4)));
                reasons.push(Reason::new(
                    "protocol",
                    "HTTP_ENVELOPE_CRASH_COMPOUND",
                    sc,
                    format!("Envelope deviation ({dev_summary}) triggered upstream {}", event.status),
                    "",
                    env_ev,
                ));
            } else if payload_score >= 0.25 {
                let sc = (0.42 + 0.10 * devs.len() as f64).min(0.65);
                soft_score = soft_score.max(sc);
                reasons.push(Reason::new(
                    "protocol",
                    "HTTP_ENVELOPE_EXPLOIT_BOOST",
                    sc,
                    format!("Envelope deviation ({dev_summary}) corroborated payload signal"),
                    "",
                    env_ev,
                ));
            } else if devs.len() >= 2 && (rare_origin || r_surp >= 7.0 || event.status >= 400) {
                let sc = 0.56;
                soft_score = soft_score.max(sc);
                let origin_note = if rare_origin {
                    format!(" from {origin_lbl}")
                } else {
                    String::new()
                };
                reasons.push(Reason::new(
                    "protocol",
                    "HTTP_ENVELOPE_ANOMALY",
                    sc,
                    format!("Multiple envelope deviations ({dev_summary}){origin_note}"),
                    "",
                    env_ev,
                ));
            } else if devs.iter().any(|(k, _)| *k == "unseen_header")
                && rare_origin
                && (is_sensitive || r_surp >= 7.5)
            {
                let sc = 0.54;
                soft_score = soft_score.max(sc);
                reasons.push(Reason::new(
                    "protocol",
                    "HTTP_ENVELOPE_ANOMALY",
                    sc,
                    format!("Unseen header on sensitive/rare route ({dev_summary}) from {origin_lbl}"),
                    "",
                    env_ev,
                ));
            }
        }

        (hard_score, soft_score, reasons, had_devs)
    }

    pub fn score_response(
        &self,
        event: &RequestEvent,
        host_model: &HostModel,
        had_envelope_deviations: bool,
    ) -> (f64, f64, Vec<Reason>) {
        if !self.enabled {
            return (0.0, 0.0, Vec::new());
        }
        let mut hard_score = 0.0f64;
        let mut soft_score = 0.0f64;
        let mut reasons = Vec::new();

        if !event.response_body.is_empty() {
            let end = event
                .response_body
                .char_indices()
                .nth(32_768)
                .map(|(i, _)| i)
                .unwrap_or(event.response_body.len());
            let rb = &event.response_body[..end];
            // Single-pass Aho-Corasick prefilter over all leak anchors.
            let mut gmask = 0u8;
            for m in OUTBOUND_LEAK_AC.find_overlapping_iter(rb) {
                let pid = m.pattern().as_usize();
                let bit = match pid {
                    0 => 1 << 0,       // '='
                    1 => 1 << 1,       // '://'
                    2..=16 => 1 << 2,  // live secret tokens
                    17 => 1 << 3,      // ':0:0:'
                    18 => 1 << 4,      // 'PRIVATE KEY-----'
                    19 | 20 => 1 << 5, // 'AKIA' | 'ASIA'
                    21 => 1 << 6,      // '"service_account"'
                    _ => 0,
                };
                gmask |= bit;
            }
            let mut leak_kind = "";
            let mut leak_off: isize = -1;
            let mut leak_len: usize = 0;

            if gmask != 0 {
                let mut env_hits: Vec<(usize, usize)> = Vec::new();
                if (gmask & (1 << 0)) != 0 {
                    let mut seen_keys = HashSet::new();
                    for caps in ENV_SECRET_ASSIGN_RE.captures_iter(rb) {
                        let k = caps[1].to_string();
                        let v = &caps[2];
                        if !seen_keys.contains(&k) && !DUMMY_SECRET_VAL_RE.is_match(v) {
                            seen_keys.insert(k);
                            let m = caps.get(0).unwrap();
                            env_hits.push((m.start(), m.end() - m.start()));
                        }
                    }
                }
                let m_dsn = if (gmask & (1 << 1)) != 0 {
                    CREDENTIALED_DSN_RE
                        .find(rb)
                        .filter(|m| !DUMMY_SECRET_VAL_RE.is_match(m.as_str()))
                } else {
                    None
                };
                let m_tok = if (gmask & (1 << 2)) != 0 {
                    LIVE_SECRET_TOKEN_RE
                        .find(rb)
                        .filter(|m| !DUMMY_SECRET_VAL_RE.is_match(m.as_str()))
                } else {
                    None
                };

                if (gmask & (1 << 3)) != 0 {
                    if let Some(m) = PASSWD_LEAK_RE.find(rb) {
                        leak_kind = "unix /etc/passwd";
                        leak_off = m.start() as isize;
                        leak_len = m.end() - m.start();
                    }
                }
                if leak_kind.is_empty() && (gmask & (1 << 4)) != 0 {
                    if let Some(m) = PEM_KEY_RE.find(rb) {
                        leak_kind = "PEM private key";
                        leak_off = m.start() as isize;
                        leak_len = m.end() - m.start();
                    }
                }
                if leak_kind.is_empty() && (gmask & (1 << 5)) != 0 && AWS_SECRET_CTX_RE.is_match(rb) {
                    if let Some(m) = AWS_KEY_LEAK_RE.find(rb) {
                        leak_kind = "AWS credentials";
                        leak_off = m.start() as isize;
                        leak_len = m.end() - m.start();
                    }
                }
                if leak_kind.is_empty() && (gmask & (1 << 6)) != 0 {
                    if let Some(m) = GCP_SA_RE.find(rb) {
                        leak_kind = "GCP service account key";
                        leak_off = m.start() as isize;
                        leak_len = m.end() - m.start();
                    }
                }
                if leak_kind.is_empty()
                    && (env_hits.len() >= 2 || (!env_hits.is_empty() && (m_dsn.is_some() || m_tok.is_some())))
                {
                    leak_kind = ".env secret bundle";
                    leak_off = env_hits[0].0 as isize;
                    leak_len = env_hits[0].1;
                }
                if leak_kind.is_empty() {
                    if let Some(m) = m_dsn {
                        leak_kind = "credentialed database/service DSN";
                        leak_off = m.start() as isize;
                        leak_len = m.end() - m.start();
                    } else if let Some(m) = m_tok {
                        leak_kind = "live secret API token";
                        leak_off = m.start() as isize;
                        leak_len = m.end() - m.start();
                    }
                }
            }

            if !leak_kind.is_empty() {
                hard_score = 0.92;
                let mut ev = Map::new();
                ev.insert("kind".into(), Value::String(leak_kind.into()));
                ev.insert("offset".into(), Value::from(leak_off));
                ev.insert("match_len".into(), Value::from(leak_len));
                ev.insert("response_len".into(), Value::from(event.response_body.len()));
                reasons.push(Reason::new(
                    "protocol",
                    "OUTBOUND_SECRET_LEAK",
                    0.92,
                    format!("Outbound response leaked {leak_kind}"),
                    "",
                    ev,
                ));
            }
        }

        if had_envelope_deviations && event.status >= 500 && host_model.baseline_5xx_rate() < 0.10 {
            let route = if !event.route_template.is_empty() {
                event.route_template.clone()
            } else {
                normalize_route(&event.path).0
            };
            let devs = if event.client_kind == ClientKind::Other {
                self.check_envelope_deviations(event, host_model, &route)
            } else {
                Vec::new()
            };
            if !devs.is_empty() {
                let dev_summary = devs.iter().take(3).map(|(_, v)| v.as_str()).collect::<Vec<_>>().join(", ");
                let mut ev = Map::new();
                ev.insert(
                    "deviations".into(),
                    Value::Array(
                        devs.iter()
                            .take(8)
                            .map(|(k, v)| serde_json::json!([k, safe_log_snippet(v, 160)]))
                            .collect(),
                    ),
                );
                ev.insert("route".into(), Value::String(route));
                ev.insert("status".into(), Value::from(event.status));
                ev.insert("baseline_5xx_rate".into(), Value::from(round_n(host_model.baseline_5xx_rate(), 4)));
                let sc = (0.56 + 0.08 * devs.len() as f64).min(0.76);
                soft_score = soft_score.max(sc);
                reasons.push(Reason::new(
                    "protocol",
                    "HTTP_ENVELOPE_CRASH_COMPOUND",
                    sc,
                    format!("Envelope deviation ({dev_summary}) triggered upstream {}", event.status),
                    "",
                    ev,
                ));
            }
        }

        (hard_score, soft_score, reasons)
    }
}
