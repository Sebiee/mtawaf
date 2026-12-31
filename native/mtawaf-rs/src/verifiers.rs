//! Deterministic structural verifiers matching `src/mtawaf/engines/payload_verifiers.py`.
//! Zero lookarounds: strictly linear-time Rust `regex` + recursive-descent parsers.

use crate::geo::is_global_ip;
use crate::normalizer::{contains_ascii_ci, ParsedZone, ZoneCarrier, ZoneKind};
use aho_corasick::AhoCorasick;
use regex::Regex;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierAction {
    None,
    ConfirmAttack,
    SuppressBenign,
    SoftenMarkup,
}

impl VerifierAction {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            VerifierAction::None => "none",
            VerifierAction::ConfirmAttack => "confirm_attack",
            VerifierAction::SuppressBenign => "suppress_benign",
            VerifierAction::SoftenMarkup => "soften_markup",
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifierVerdict {
    pub action: VerifierAction,
    pub reason: String,
    pub confidence: f64,
}

impl VerifierVerdict {
    #[inline]
    pub fn none() -> Self {
        Self {
            action: VerifierAction::None,
            reason: String::new(),
            confidence: 0.0,
        }
    }

    #[inline]
    pub fn confirm(reason: impl Into<String>, confidence: f64) -> Self {
        Self {
            action: VerifierAction::ConfirmAttack,
            reason: reason.into(),
            confidence,
        }
    }

    #[inline]
    pub fn suppress(reason: impl Into<String>, confidence: f64) -> Self {
        Self {
            action: VerifierAction::SuppressBenign,
            reason: reason.into(),
            confidence,
        }
    }

    #[inline]
    pub fn soften(reason: impl Into<String>, confidence: f64) -> Self {
        Self {
            action: VerifierAction::SoftenMarkup,
            reason: reason.into(),
            confidence,
        }
    }
}

const DANGEROUS_TAGS: &[&str] = &[
    "script", "iframe", "frame", "frameset", "object", "embed", "applet", "base",
    "foreignobject", "animate", "animatetransform", "animatemotion", "set", "handler",
    "listener", "xss",
];

const DANGEROUS_SCHEMES: &[&str] = &[
    "gopher", "dict", "file", "php", "phar", "jar", "netdoc", "expect", "iiop", "corba",
];

const ALLOWED_SSRF_SCHEMES: &[&str] = &["http", "https", "ftp", "ldap", "ldaps"];

const CLOUD_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.internal",
    "metadata.azure.com",
    "metadata.azure.internal",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "168.63.129.16",
    "100.100.100.200",
    "192.0.0.192",
    "fd00:ec2::254",
    "kubernetes.default.svc",
    "kubernetes.default.svc.cluster.local",
    "localtest.me",
    "lvh.me",
    "vcap.me",
];

static EXEC_FILENAME_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:(?:^|[/\\])web\.config(?:$|[.;%\x00:/\\ ])|\.(?:php[34578]?|phtml|pht|phar|jsp[ax]?|asp[x]?|ashx|asmx|cfc|cfm|shtml|htaccess|htpasswd|user\.ini|cgi|pl|py|rb|sh|bat|cmd|ps1|war|ear|cshtml|vbhtml)(?:[. ]+$|[;%\x00:/\\]|\.(?:jpe?g|png|gif|webp|txt|pdf|csv)$|$)|::\$data\b)")
        .unwrap()
});
static FILENAME_TRAVERSAL_OR_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\.\.[/\\]|%2e%2e|%00|\x00|\$\(|`[^`]+`|(?:[;|]|&&|\|\|)\s*(?:/(?:bin|usr|etc|tmp|var|dev|proc)\b|(?:sh|bash|dash|zsh|ksh|cmd|powershell|pwsh|cat|id|whoami|uname|curl|wget|nc|ncat|python[23]?|perl|php|ruby|awk|sed|chmod|chown|rm|cp|mv|nslookup|dig|ping|sleep|echo|env|printenv)\b))")
        .unwrap()
});
static URI_ATTR_BREAKOUT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["']\s*[A-Za-z][A-Za-z0-9_:-]{0,24}\s*=\s*["']"#).unwrap());
static STRICT_JSON_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:["']?(?:__proto__|constructor\s*(?:\.|\[["']?prototype|["']\s*:\s*\{\s*["']prototype))["']?|(?:\.|\[)__proto__(?:\.|\]|$)|class\.module\.classloader|(?:^|[\[\."'])\$(?:where|function|accumulator|ne|gt|gte|lt|lte|nin|regex|expr)(?:$|[\]\."':]))"#)
        .unwrap()
});
static SVG_EXT_SSRF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<\s*svg\b.*?\b(?:xlink:href|href|src)\s*=\s*["']\s*(?:https?:|//|(?:file|gopher|dict|ldap|ldaps|ftp|jar|netdoc):)"#)
        .unwrap()
});
static JSFUCK_RUN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[!+\[\]()]{24,}").unwrap());
static JJENCODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$=~\[\];\s*\$=\{[^}]{20,}\}").unwrap());
static DANGEROUS_CLI_FLAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^--(?:upload-pack|receive-pack|exec|config|git-dir|work-tree|no-index|proxy-header|post-file|interactive|inspect|inspect-brk|prof-process|eval)(?:=|\s|$)")
        .unwrap()
});
static STANDALONE_BACKTICK_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^\s*(?:[;&|($=<>'"]\s*)?`(?:cat|id|whoami|uname|curl|wget|nc|ncat|bash|sh|nslookup|dig|ping|sleep|env|printenv|ls|pwd|chmod|rm)\s+[^`\r\n]{1,120}`\s*(?:[;&|)'"]\s*)?$"#)
        .unwrap()
});
static UNICODE_CRLF_TRUNC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("[\u{560d}\u{ff0d}\u{010d}\u{020d}\u{560a}\u{ff0a}\u{010a}\u{020a}]{2}|[\u{560d}\u{ff0d}\u{010d}\u{020d}\u{560a}\u{ff0a}\u{010a}\u{020a}]\\s*[A-Za-z][A-Za-z0-9-]{1,32}\\s*:").unwrap()
});
static DOUBLE_CRLF_BODY_SPLIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\r\n\r\n|\n\n)\s*(?:<(?:!doctype|html|head|body|script|svg|img|iframe|meta)\b|HTTP/1\.[01]\s+\d{3})").unwrap()
});
static UTF7_BYPASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<\?xml[^>]{0,120}\bencoding\s*=\s*["']?utf-7\b|\+ADw-(?:!DOCTYPE|!ENTITY|script|iframe|svg|img|body)\b|\+ADwAIQ-(?:DOCTYPE|ENTITY)\b"#)
        .unwrap()
});
static LFI_OS_TRAVERSAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:(?:\.\.[/\\]|^|[\s"'=:]|file:/)[^\s"'<>]{0,120}?(?:etc[/\\](?:passwd|shadow|issue|hosts|group|hostname|fstab|sudoers|crontab|my\.cnf|resolv\.conf|ssh[/\\]|nginx[/\\]|apache2[/\\]|httpd[/\\]|pam\.d[/\\]|security[/\\])|proc[/\\](?:self|\d+)[/\\](?:environ|cmdline|maps|mounts|status|fd|cgroup|net)|windows[/\\](?:win\.ini|system\.ini|debug[/\\]|repair[/\\]|panther[/\\]|system32[/\\])|boot\.ini|inetpub[/\\]|ntuser\.dat|(?:web-inf|meta-inf)[/\\](?:web\.xml|classes|lib|manifest\.mf|application\.properties)|root[/\\]\.(?:ssh|bash_history|kube|aws)|var[/\\]run[/\\]secrets[/\\]kubernetes\.io[/\\])|(?:^|[\s"'=])\\\\[A-Za-z0-9:._-]+\\[A-Za-z]\$\\|(?:^|[\s"'=])(?:php://(?:filter|input|fd|memory|temp)|expect://|phar://|zip://|compress\.(?:zlib|bzip2)://))"#)
        .unwrap()
});
static DIR_TRAVERSAL_2X_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\.\.[/\\]){2,}").unwrap());
static URI_SINGLE_HOP_TRAV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[/\\])\.\.(?:[/\\;]|$)").unwrap());
static JS_OPT_CHAIN_SINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:alert|confirm|prompt|eval|Function)\s*\?\.\s*\(").unwrap()
});
static SHELLSHOCK_FUNC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\(\s*\)\s*\{(?s:[^}]{0,160}[;\r\n}][^}]{0,40}|\s*\([A-Za-z0-9_]+\)\s*=>)")
        .unwrap()
});
static MARKDOWN_FENCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"```[\s\S]*?```|`[^`\r\n]{1,200}`").unwrap());
static BODY_RESP_SMTP_SPLIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)(?:\r\n|\n|\r)HTTP/1\.[01][ \t]+\d{3}|(?:\r\n|\n|\r)[ \t]*(?:rcpt[ \t]+to|mail[ \t]+from)[ \t]*:|(?:\r\n)[ \t]*data[ \t]*\r\n")
        .unwrap()
});
static RAW_CRLF_SPLIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)(?:\r\n|\n|\r)[ \t]*(?:set-cookie|location|content-length|transfer-encoding|x-forwarded-for)[ \t]*:|(?:\r\n|\n|\r)HTTP/1\.[01][ \t]+\d{3}|(?:\r\n|\n|\r)[ \t]*(?:rcpt[ \t]+to|mail[ \t]+from)[ \t]*:|(?:\r\n)[ \t]*data[ \t]*\r\n")
        .unwrap()
});
static ANY_HDR_CRLF_SPLIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)(?:\r\n|\n|\r)[ \t]*[A-Za-z][A-Za-z0-9-]{1,40}[ \t]*:[ \t]*\S").unwrap());

static SSRF_EXACT_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)^\s*[a-z][a-z0-9+.-]{1,12}://[^\s"'<>]+\s*$"#).unwrap());
static SSRF_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b([a-z][a-z0-9+.-]{1,12})://([^\s/?#'"<>]+)"#).unwrap());
static REBIND_FIXED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|\.)(?:localtest\.me|lvh\.me|vcap\.me|1u\.ms|rbndr\.us)$").unwrap());
static REBIND_WILD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\.?(?:nip\.io|sslip\.io|xip\.io)$").unwrap());
static REBIND_IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:(?:\d{1,3}[.-]){3}\d{1,3}|0x[0-9a-f]{8})").unwrap());
static PURE_HEX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^0x[0-9a-f]+$").unwrap());
static PURE_OCT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^0[0-7]{7,}$").unwrap());
static PURE_DEC_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{7,}$").unwrap());
static MULTI_RADIX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fx.]+$").unwrap());

static PHP_SER_START_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[aOC]:\d+:|[sRridb]:-?\d|N;)").unwrap());
static PHP_OBJ_ANY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:^|[;{}])(?:O|C):\d+:"#).unwrap());
static PHP_OBJ_GADGET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:^|[;{}])(?:O|C):\d+:"[A-Za-z_\\][A-Za-z0-9_\\]{1,128}":\d+:"#).unwrap());
static PHP_INT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?\d+$").unwrap());
static PHP_FLT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|INF|-INF|NAN)$").unwrap());
static PHP_STRING_EXPLOIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:<\s*(?:script|iframe|svg|object|embed|applet)\b|\bon[a-z]{3,}\s*=|(?:java|vb)script\s*:|\bunion\b.{0,20}\bselect\b|\bselect\b.{1,40}\bfrom\b|\b(?:pg_)?sleep\s*\(|\bwaitfor\s+delay\b|\bxp_cmdshell\b|'\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|'\w+'\s*=\s*'\w+')|\$\{\s*(?:jndi|env|sys|lower|upper)|\$\([^)]{1,120}\)|`[^`]{1,120}`|(?:php|gopher|dict|phar|ldap|rmi|file)://|/etc/(?:passwd|shadow)|\.\./\.\.|<!entity\b|<!doctype\b|\b(?:system|passthru|shell_exec|eval|exec|popen|unserialize)\s*\()"#)
        .unwrap()
});

static GQL_OP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:#[^\n]*\n\s*)*(?:(?:query|mutation|subscription)\b[^{]*\{|\{\s*(?:\.\.\.\s*(?:on\s+)?)?[A-Za-z_])")
        .unwrap()
});
static GQL_DANGEROUS_INTRO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b__(?:schema|type)\b").unwrap());
static GQL_STR_LIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""""[\s\S]*?"""|"(?:\\.|[^"\\\r\n])*""#).unwrap());
static GQL_CODE_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^[A-Za-z0-9_${}()\[\]:,!=@\-\s"]+$"#).unwrap());
static GQL_FIELD_OPEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\s*(?:\.\.\.\s*(?:on\s+)?)?[A-Za-z_][A-Za-z0-9_]*").unwrap());
static GQL_COMMENT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#[^\r\n]*").unwrap());
static GQL_DEC_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d+\.\d+\b").unwrap());
static GQL_TYPENAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b__typename\b").unwrap());

static ACTIVE_DOM_TAG_SINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?ix)
      <\s*(?:script|iframe|frame|frameset|object|embed|applet)\b(?:\s[^>]*)?>
    | <\s*(?:marquee|video|audio|img|svg|math|details|body|input|select|textarea|button|form|a|div|span|style|link|base|meta|source|track|table|td|p|h[1-6]|section|label|fieldset|xss|handler|listener|foreignobject|animate|animatetransform|animatemotion|set)\b[^>]*?\bon[a-z]{3,24}\s*=
    | <\s*style\b[^>]*>[\s\S]{0,600}(?:@keyframes[\s\S]{0,300}onanimation|expression\s*\(|javascript\s*:)
    | <\s*link\b[^>]*?\brel\s*=\s*["']?(?:stylesheet|import|preload)["']?[^>]*?\bhref\s*=\s*["']?\s*(?:https?:|//)
    | <\s*base\b[^>]*?\bhref\s*=\s*["']?\s*(?:https?:|//)
    | <\s*[a-z][a-z0-9:_-]*\b[^>]*?\b(?:href|src|action|data|xlink:href|formaction|poster|background)\s*=\s*["']?\s*(?:javascript|vbscript|livescript|data\s*:\s*(?:text/html|image/svg|application/xhtml))\s*:
    | <\s*[a-z][a-z0-9:_-]*\b[^>]*?\bsrcdoc\s*=
    | <!entity\b[^>]*\b(?:system|public)\b
    | <!doctype\b[^>]*\[[\s\S]{0,400}<!entity\b
    | <!doctype\b[^>]*\b(?:system|public)\b
    | <\s*(?:xi:include|[a-z0-9_-]+:include)\b[^>]*\bhref\s*=
    | xmlns(?::[a-z0-9_-]+)?\s*=\s*["']http://www\.w3\.org/2001/xinclude["']
    | <\s*xsl:(?:stylesheet|transform|include|import)\b
    "#)
        .unwrap()
});
static MARKUP_TAG_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:<\?xml\b|<!doctype\s+html\b|<(?:svg|html|body|div|p|section|article|table|soap|soapenv|bundle|patient|invoice|feed|rss|urlset|plist|xliff|[a-z][a-z0-9:_-]*[\s/>]))")
        .unwrap()
});
static MARKUP_ACTIVE_RAW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:<!(?:doctype|entity)\b|<\?(?:php|=)|<%|<asp:|<\#(?:assign|import|include)\b|\bon[a-z]{3,}\s*=|\b(?:srcdoc|formaction)\s*=|\bxlink:href\s*=\s*["']\s*(?:https?:|//)|(?:java|vb)script\s*:|data\s*:\s*(?:text/html|image/svg|application/xhtml)|\$\{\s*(?:jndi|env|sys|lower|upper|T\()|\{\{[^}]*(?:__class__|__mro__|getruntime|constructor)|\b(?:union\s+(?:all\s+)?select|sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|xp_cmdshell)\b|\$\([^)]{1,80}\)|`(?:id|whoami|uname|cat|curl|wget|bash|sh)\b|(?:php|gopher|dict|phar|ldap|rmi|file|expect|netdoc)://|/etc/(?:passwd|shadow)|\b(?:document\.(?:cookie|domain|location|write)|window\.location|eval\s*\(|alert\s*\()\b|xsl:(?:value-of|stylesheet|include|import)\b|xi:include\b|\bphp:function\b|\bdocument\s*\(\s*['"]https?:)"#)
        .unwrap()
});
static DANGEROUS_URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:javascript|vbscript|livescript|mocha|data\s*:\s*(?:text/html|image/svg|application/xhtml))")
        .unwrap()
});

static STRICT_HDR_PARAM_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([
            "utf-7",
            "+adw",
            "..",
            "\\\\",
            "?.(",
            "()",
            "\r",
            "\n",
            "\u{560d}",
            "\u{ff0d}",
            "\u{010d}",
            "\u{020d}",
            "web-inf",
            "meta-inf",
            "php://",
            "expect://",
            "phar://",
            "zip://",
            "/etc/",
            "/proc/",
            "compress.",
            "win.ini",
            "system.ini",
            "boot.ini",
            "inetpub",
            "ntuser.dat",
            "kubernetes.io",
            "bash_history",
            "(",
        ])
        .unwrap()
});

const SSRF_EXCLUDED_HEADERS: &[&str] = &[
    "host",
    "origin",
    "referer",
    "x-forwarded-host",
    "x-envoy-external-address",
    "x-real-ip",
    "user-agent",
    "accept",
    "cookie",
    "authorization",
];

#[inline]
fn ssrf_is_excluded_zone(pz: ParsedZone<'_>) -> bool {
    match pz.kind {
        ZoneKind::RequestUri | ZoneKind::Cookies => true,
        ZoneKind::RequestHeaders => SSRF_EXCLUDED_HEADERS.iter().any(|&h| pz.target.eq_ignore_ascii_case(h)),
        _ => false,
    }
}

#[inline]
fn truncate_chars(s: &str, max_chars: usize) -> &str {
    if s.len() <= max_chars {
        return s;
    }
    s.char_indices().nth(max_chars).map(|(i, _)| &s[..i]).unwrap_or(s)
}

pub fn verify_strict_zone_invariants(zone: &str, text: &str) -> VerifierVerdict {
    if text.is_empty() {
        return VerifierVerdict::none();
    }
    let pz = ParsedZone::parse(zone);

    if pz.kind == ZoneKind::MultipartMismatch {
        return VerifierVerdict::confirm("multipart_mime_or_magic_spoofing", 0.999);
    }

    if pz.kind == ZoneKind::MultipartFilename {
        if EXEC_FILENAME_EXT_RE.is_match(text) {
            return VerifierVerdict::confirm("multipart_executable_filename", 0.999);
        }
        if FILENAME_TRAVERSAL_OR_CMD_RE.is_match(text) {
            return VerifierVerdict::confirm("multipart_filename_traversal_or_cmd", 0.998);
        }
        if URI_ATTR_BREAKOUT_RE.is_match(text) {
            return VerifierVerdict::confirm("uri_or_filename_attr_breakout", 0.998);
        }
    } else if pz.kind == ZoneKind::RequestUri {
        let path_only = text.split_once('?').map(|(p, _)| p).unwrap_or(text);
        if URI_ATTR_BREAKOUT_RE.is_match(path_only) {
            return VerifierVerdict::confirm("uri_or_filename_attr_breakout", 0.998);
        }
    } else if pz.kind == ZoneKind::JsonKey {
        if STRICT_JSON_KEY_RE.is_match(text) || STRICT_JSON_KEY_RE.is_match(pz.target) {
            return VerifierVerdict::confirm("dangerous_json_key", 0.999);
        }
    }

    if pz.kind == ZoneKind::MultipartBody || pz.carrier == ZoneCarrier::DataUriDecoded {
        if contains_ascii_ci(text, "<svg") && SVG_EXT_SSRF_RE.is_match(text) {
            return VerifierVerdict::confirm("svg_upload_external_ssrf", 0.998);
        }
    }

    if text.contains('[') || text.contains("$=~") {
        for m in JSFUCK_RUN_RE.find_iter(text) {
            let s = m.as_str();
            if s.contains("[]") && s.contains('!') && s.contains('+') {
                return VerifierVerdict::confirm("non_alnum_js_obfuscation", 0.999);
            }
        }
        if JJENCODE_RE.is_match(text) {
            return VerifierVerdict::confirm("non_alnum_js_obfuscation", 0.999);
        }
    }

    if text.starts_with("--")
        && text.chars().count() <= 256
        && matches!(
            pz.kind,
            ZoneKind::ArgsGet | ZoneKind::ArgsPost | ZoneKind::BodyJsonVal | ZoneKind::QueryString
        )
        && DANGEROUS_CLI_FLAG_RE.is_match(text)
    {
        return VerifierVerdict::confirm("cli_flag_injection", 0.997);
    }

    if text.contains('`')
        && !text.contains("```")
        && text.chars().count() <= 256
        && matches!(
            pz.kind,
            ZoneKind::ArgsGet
                | ZoneKind::ArgsPost
                | ZoneKind::Xml
                | ZoneKind::XmlAttr
                | ZoneKind::Cookies
                | ZoneKind::RequestUri
                | ZoneKind::RequestHeaders
                | ZoneKind::RequestBody
                | ZoneKind::BodyJsonVal
        )
        && STANDALONE_BACKTICK_CMD_RE.is_match(text)
    {
        return VerifierVerdict::confirm("backtick_command_substitution", 0.998);
    }

    if pz.is_hdr_or_param() {
        let is_body_like = pz.is_body_like();
        let chk_cow = if is_body_like && text.contains("```") {
            MARKDOWN_FENCE_RE.replace_all(text, " ")
        } else {
            std::borrow::Cow::Borrowed(text)
        };
        let chk_t = chk_cow.as_ref();

        // Single-pass case-insensitive Aho-Corasick trigger mask (zero allocations).
        let mut mask = 0u32;
        for m in STRICT_HDR_PARAM_AC.find_overlapping_iter(chk_t) {
            mask |= 1u32 << m.pattern().as_usize();
        }
        const M_UTF7: u32 = (1 << 0) | (1 << 1);
        const M_TRAV: u32 = (1 << 2) | (1 << 3)
            | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 17)
            | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 23)
            | (1 << 24) | (1 << 25) | (1 << 26) | (1 << 27);
        const M_DOTS: u32 = 1 << 2;
        const M_OPT: u32 = 1 << 4;
        const M_SS: u32 = (1 << 5) | (1 << 28);
        const M_CRLF: u32 = (1 << 6) | (1 << 7);
        const M_UCRLF: u32 = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11);

        if mask == 0 && !(text.contains('\r') || text.contains('\n') || !text.is_ascii()) {
            return VerifierVerdict::none();
        }

        if (mask & M_UTF7) != 0 && UTF7_BYPASS_RE.is_match(chk_t) {
            return VerifierVerdict::confirm("utf7_encoding_bypass", 0.999);
        }
        if (mask & M_TRAV) != 0 && LFI_OS_TRAVERSAL_RE.is_match(chk_t) {
            return VerifierVerdict::confirm("lfi_os_path_traversal", 0.999);
        }
        if (mask & M_DOTS != 0 || text.contains(".."))
            && (matches!(
                pz.kind,
                ZoneKind::ArgsGet | ZoneKind::QueryString | ZoneKind::RequestUri | ZoneKind::MultipartFilename
            ) || (pz.kind == ZoneKind::ArgsPost && !text.chars().any(|c| c.is_whitespace())))
            && text.contains("..")
            && (DIR_TRAVERSAL_2X_RE.is_match(text)
                || (pz.kind == ZoneKind::RequestUri && URI_SINGLE_HOP_TRAV_RE.is_match(text)))
        {
            return VerifierVerdict::confirm("directory_traversal", 0.998);
        }
        if (mask & M_OPT) != 0 && JS_OPT_CHAIN_SINK_RE.is_match(chk_t) {
            return VerifierVerdict::confirm("js_optional_chain_sink", 0.998);
        }
        if (mask & M_SS) != 0 && chk_t.contains('{') {
            for m in SHELLSHOCK_FUNC_RE.find_iter(chk_t) {
                let prev = &chk_t[..m.start()];
                if prev
                    .bytes()
                    .last()
                    .map_or(false, |b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                {
                    continue;
                }
                if prev.trim_end().to_ascii_lowercase().ends_with("function") {
                    continue;
                }
                let matched = m.as_str();
                let after = &chk_t[m.end()..];
                let has_sep = matched.contains(';') || matched.contains("=>");
                let has_redir = after
                    .bytes()
                    .next()
                    .map_or(false, |b| matches!(b, b'>' | b';' | b'|' | b'&' | b'$' | b'(' | b'/' | b' ' | b'\t') || b.is_ascii_alphabetic());
                if has_sep || has_redir {
                    return VerifierVerdict::confirm("shellshock_func_def", 0.999);
                }
            }
        }
        if (mask & M_UCRLF != 0 || !text.is_ascii()) && UNICODE_CRLF_TRUNC_RE.is_match(text) {
            return VerifierVerdict::confirm("crlf_unicode_truncation_splitting", 0.999);
        }
        if (mask & M_CRLF) != 0 || text.contains('\r') || text.contains('\n') {
            if is_body_like {
                if (contains_ascii_ci(chk_t, "http/1.")
                    || contains_ascii_ci(chk_t, "rcpt to:")
                    || contains_ascii_ci(chk_t, "mail from:")
                    || contains_ascii_ci(chk_t, "data\r\n"))
                    && BODY_RESP_SMTP_SPLIT_RE.is_match(chk_t)
                {
                    return VerifierVerdict::confirm("crlf_header_or_smtp_splitting", 0.999);
                }
            } else {
                if DOUBLE_CRLF_BODY_SPLIT_RE.is_match(text) {
                    return VerifierVerdict::confirm("crlf_response_body_splitting", 0.999);
                }
                if (contains_ascii_ci(text, "set-cookie:")
                    || contains_ascii_ci(text, "location:")
                    || contains_ascii_ci(text, "content-length:")
                    || contains_ascii_ci(text, "transfer-encoding:")
                    || contains_ascii_ci(text, "rcpt to:")
                    || contains_ascii_ci(text, "mail from:")
                    || contains_ascii_ci(text, "http/1."))
                    && RAW_CRLF_SPLIT_RE.is_match(text)
                {
                    return VerifierVerdict::confirm("crlf_header_or_smtp_splitting", 0.999);
                }
                if ANY_HDR_CRLF_SPLIT_RE.is_match(text) {
                    if matches!(pz.kind, ZoneKind::ArgsGet | ZoneKind::QueryString)
                        && text.contains('{')
                        && verify_graphql_safety(text).action == VerifierAction::SuppressBenign
                    {
                        return VerifierVerdict::none();
                    }
                    return VerifierVerdict::confirm("crlf_header_injection", 0.999);
                }
            }
        }
    }

    VerifierVerdict::none()
}

fn parse_obfuscated_ip(host_raw: &str) -> Option<(IpAddr, bool)> {
    let h = host_raw.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Some((IpAddr::V4(v4), true))
                } else {
                    Some((IpAddr::V6(v6), false))
                }
            }
            v4 => Some((v4, false)),
        };
    }
    if PURE_HEX_RE.is_match(&h) {
        if let Ok(val) = u32::from_str_radix(&h[2..], 16) {
            return Some((IpAddr::V4(Ipv4Addr::from(val)), true));
        }
        return None;
    }
    if PURE_OCT_RE.is_match(&h) {
        if let Ok(val) = u32::from_str_radix(&h, 8) {
            return Some((IpAddr::V4(Ipv4Addr::from(val)), true));
        }
        return None;
    }
    if PURE_DEC_RE.is_match(&h) {
        if let Ok(val) = h.parse::<u32>() {
            return Some((IpAddr::V4(Ipv4Addr::from(val)), true));
        }
        return None;
    }
    if h.contains('.') && MULTI_RADIX_RE.is_match(&h) {
        let parts: Vec<&str> = h.split('.').collect();
        if (1..=4).contains(&parts.len()) {
            let mut vals = Vec::with_capacity(parts.len());
            let mut was_obf = parts.len() < 4;
            for p in &parts {
                if p.is_empty() {
                    return None;
                }
                let v = if let Some(hx) = p.strip_prefix("0x") {
                    was_obf = true;
                    u32::from_str_radix(hx, 16).ok()?
                } else if p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                    was_obf = true;
                    u32::from_str_radix(p, 8).ok()?
                } else if p.bytes().all(|b| b.is_ascii_digit()) {
                    p.parse::<u32>().ok()?
                } else {
                    return None;
                };
                vals.push(v);
            }
            let ip_u32 = match vals.as_slice() {
                [a] => *a,
                [a, b] if *a <= 255 && *b <= 0x00ff_ffff => (a << 24) | b,
                [a, b, c] if *a <= 255 && *b <= 255 && *c <= 0xffff => (a << 24) | (b << 16) | c,
                [a, b, c, d] if *a <= 255 && *b <= 255 && *c <= 255 && *d <= 255 => {
                    (a << 24) | (b << 16) | (c << 8) | d
                }
                _ => return None,
            };
            return Some((IpAddr::V4(Ipv4Addr::from(ip_u32)), was_obf));
        }
    }
    None
}

pub fn verify_ssrf_target(zone: &str, text: &str) -> VerifierVerdict {
    if !text.contains("://") {
        return VerifierVerdict::none();
    }
    let pz = ParsedZone::parse(zone);
    if ssrf_is_excluded_zone(pz) {
        return VerifierVerdict::none();
    }
    let is_exact_url = SSRF_EXACT_URL_RE.is_match(text);
    let head = truncate_chars(text, 4096);
    for caps in SSRF_URL_RE.captures_iter(head) {
        let scheme = caps[1].to_ascii_lowercase();
        let authority = &caps[2];
        if DANGEROUS_SCHEMES.contains(&scheme.as_str()) {
            return VerifierVerdict::confirm(format!("ssrf_dangerous_scheme:{scheme}"), 0.999);
        }
        if !ALLOWED_SSRF_SCHEMES.contains(&scheme.as_str()) {
            continue;
        }
        let after_at = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
        let host_slice = if after_at.starts_with('[') {
            match after_at.find(']') {
                Some(rb) => &after_at[..=rb],
                None => after_at,
            }
        } else {
            after_at.split_once(':').map(|(h, _)| h).unwrap_or(after_at)
        };
        let host_low = host_slice.trim().trim_end_matches('.').to_ascii_lowercase();
        let host_unbracket = host_low.trim_matches(|c| c == '[' || c == ']');
        if CLOUD_METADATA_HOSTS.contains(&host_low.as_str())
            || CLOUD_METADATA_HOSTS.contains(&host_unbracket)
        {
            return VerifierVerdict::confirm("ssrf_cloud_metadata", 0.999);
        }
        if REBIND_FIXED_RE.is_match(&host_low) {
            return VerifierVerdict::confirm("ssrf_dns_rebind_localhost", 0.999);
        }
        if let Some(m_wild) = REBIND_WILD_RE.find(&host_low) {
            let prefix = &host_low[..m_wild.start()];
            for m_ip in REBIND_IPV4_RE.find_iter(prefix) {
                let cand = m_ip.as_str().replace('-', ".");
                if let Some((ip, _)) = parse_obfuscated_ip(&cand) {
                    if !is_global_ip(ip) {
                        return VerifierVerdict::confirm("ssrf_dns_rebind_non_global", 0.999);
                    }
                }
            }
        }
        if let Some((ip, was_obf)) = parse_obfuscated_ip(&host_low) {
            let meta_lit = matches!(
                ip,
                IpAddr::V4(v4) if matches!(
                    v4.octets(),
                    [169, 254, 169, 254] | [169, 254, 170, 2] | [100, 100, 100, 200] | [168, 63, 129, 16]
                )
            );
            if !is_global_ip(ip) && (was_obf || is_exact_url || ip.is_ipv6() || meta_lit) {
                return VerifierVerdict::confirm("ssrf_non_global_ip", 0.999);
            }
        } else if is_exact_url && host_low == "localhost" {
            return VerifierVerdict::confirm("ssrf_localhost_target", 0.995);
        }
    }
    VerifierVerdict::none()
}

struct PhpSerializeParser<'a> {
    s: &'a str,
    pos: usize,
    has_object: bool,
    strings: Vec<String>,
}

impl<'a> PhpSerializeParser<'a> {
    fn parse_value(&mut self, depth: u8) -> bool {
        if depth > 12 || self.pos >= self.s.len() {
            return false;
        }
        let b = self.s.as_bytes()[self.pos];
        if b == b'N' {
            if self.s[self.pos..].starts_with("N;") {
                self.pos += 2;
                return true;
            }
            return false;
        }
        if self.pos + 1 >= self.s.len() || self.s.as_bytes()[self.pos + 1] != b':' {
            return false;
        }
        match b {
            b'b' => {
                let rem = &self.s[self.pos + 2..];
                if rem.starts_with("0;") || rem.starts_with("1;") {
                    self.pos += 4;
                    true
                } else {
                    false
                }
            }
            b'i' | b'R' | b'r' => {
                let Some(rel) = self.s[self.pos + 2..].find(';') else {
                    return false;
                };
                let num = &self.s[self.pos + 2..self.pos + 2 + rel];
                if !PHP_INT_RE.is_match(num) {
                    return false;
                }
                self.pos += 2 + rel + 1;
                true
            }
            b'd' => {
                let Some(rel) = self.s[self.pos + 2..].find(';') else {
                    return false;
                };
                let num = &self.s[self.pos + 2..self.pos + 2 + rel];
                if !PHP_FLT_RE.is_match(num) {
                    return false;
                }
                self.pos += 2 + rel + 1;
                true
            }
            b's' => {
                let Some(rel) = self.s[self.pos + 2..].find(':') else {
                    return false;
                };
                let len_s = &self.s[self.pos + 2..self.pos + 2 + rel];
                let Ok(byte_len) = len_s.parse::<usize>() else {
                    return false;
                };
                if byte_len > 65_536 {
                    return false;
                }
                let q_pos = self.pos + 2 + rel + 1;
                if q_pos >= self.s.len() || self.s.as_bytes()[q_pos] != b'"' {
                    return false;
                }
                let content_start = q_pos + 1;
                let rem = &self.s[content_start..];
                // Primary: UTF-8 byte length
                if rem.len() >= byte_len + 2
                    && rem.is_char_boundary(byte_len)
                    && rem.as_bytes()[byte_len] == b'"'
                    && rem.as_bytes()[byte_len + 1] == b';'
                {
                    self.strings.push(rem[..byte_len].to_string());
                    self.pos = content_start + byte_len + 2;
                    return true;
                }
                // Fallback: Unicode char length
                if let Some((end_byte, _)) = rem.char_indices().nth(byte_len) {
                    if rem.len() >= end_byte + 2
                        && rem.as_bytes()[end_byte] == b'"'
                        && rem.as_bytes()[end_byte + 1] == b';'
                    {
                        self.strings.push(rem[..end_byte].to_string());
                        self.pos = content_start + end_byte + 2;
                        return true;
                    }
                }
                false
            }
            b'a' => {
                let Some(rel) = self.s[self.pos + 2..].find(':') else {
                    return false;
                };
                let cnt_s = &self.s[self.pos + 2..self.pos + 2 + rel];
                let Ok(cnt) = cnt_s.parse::<usize>() else {
                    return false;
                };
                if cnt > 512 {
                    return false;
                }
                let brace_pos = self.pos + 2 + rel + 1;
                if brace_pos >= self.s.len() || self.s.as_bytes()[brace_pos] != b'{' {
                    return false;
                }
                self.pos = brace_pos + 1;
                for _ in 0..(cnt * 2) {
                    if !self.parse_value(depth + 1) {
                        return false;
                    }
                }
                if self.pos >= self.s.len() || self.s.as_bytes()[self.pos] != b'}' {
                    return false;
                }
                self.pos += 1;
                true
            }
            b'O' | b'C' => {
                self.has_object = true;
                false
            }
            _ => false,
        }
    }
}

pub fn verify_php_serialized(text: &str) -> VerifierVerdict {
    let s = text.trim();
    if s.chars().count() < 6 || !PHP_SER_START_RE.is_match(s) {
        return VerifierVerdict::none();
    }
    if PHP_OBJ_ANY_RE.is_match(s) {
        if PHP_OBJ_GADGET_RE.is_match(s) {
            return VerifierVerdict::confirm("php_serialized_object_gadget", 0.999);
        }
        return VerifierVerdict::none();
    }
    if !matches!(s.as_bytes()[0], b'a' | b's' | b'i' | b'd' | b'b' | b'N') {
        return VerifierVerdict::none();
    }
    let mut parser = PhpSerializeParser {
        s,
        pos: 0,
        has_object: false,
        strings: Vec::new(),
    };
    if !parser.parse_value(0) || parser.pos != s.len() || parser.has_object {
        return VerifierVerdict::none();
    }
    for sv in &parser.strings {
        if PHP_STRING_EXPLOIT_RE.is_match(sv) {
            return VerifierVerdict {
                action: VerifierAction::None,
                reason: "php_serialized_scalar_contains_suspect_text".to_string(),
                confidence: 0.0,
            };
        }
    }
    VerifierVerdict::suppress("php_serialized_scalar_only", 0.99)
}

pub fn verify_graphql_safety(text: &str) -> VerifierVerdict {
    if !text.contains('{') || !text.contains('}') {
        return VerifierVerdict::none();
    }
    let n_chars = text.chars().count();
    if !(5..=32_768).contains(&n_chars) {
        return VerifierVerdict::none();
    }
    let s = text.trim();
    if s.contains("{{") || s.contains("}}") || !GQL_OP_RE.is_match(s) {
        return VerifierVerdict::none();
    }
    if GQL_DANGEROUS_INTRO_RE.is_match(s) {
        return VerifierVerdict::none();
    }
    let mut depth = 0i32;
    let mut max_depth = 0i32;
    let mut p_depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
            }
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return VerifierVerdict::none();
                }
            }
            '(' => p_depth += 1,
            ')' => {
                p_depth -= 1;
                if p_depth < 0 {
                    return VerifierVerdict::none();
                }
            }
            _ => {}
        }
    }
    if in_str || depth != 0 || p_depth != 0 || !(1..=10).contains(&max_depth) {
        return VerifierVerdict::none();
    }
    let code_only = GQL_STR_LIT_RE.replace_all(s, "\"\"");
    let code_norm = GQL_COMMENT_RE.replace_all(&code_only, " ");
    let code_norm = code_norm.replace("...", " ");
    let code_norm = GQL_DEC_RE.replace_all(&code_norm, "0");
    if !GQL_CODE_CHARS_RE.is_match(&code_norm) {
        return VerifierVerdict::none();
    }
    if GQL_TYPENAME_RE.replace_all(&code_norm, "typename").contains("__") {
        return VerifierVerdict::none();
    }
    if !GQL_FIELD_OPEN_RE.is_match(&code_only) {
        return VerifierVerdict::none();
    }
    for m in GQL_STR_LIT_RE.find_iter(s) {
        if PHP_STRING_EXPLOIT_RE.is_match(m.as_str()) {
            return VerifierVerdict::none();
        }
    }
    VerifierVerdict::suppress("clean_graphql_operation", 0.96)
}

pub fn verify_markup_safety(text: &str) -> VerifierVerdict {
    if text.len() < 8 || !text.contains('<') || !text.contains('>') {
        return VerifierVerdict::none();
    }
    let stripped_cow = if text.contains('`') {
        MARKDOWN_FENCE_RE.replace_all(text, " ")
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    let stripped = stripped_cow.as_ref();
    if stripped.contains('<') && stripped.contains('>') {
        let head = truncate_chars(stripped, 16_384);
        if ACTIVE_DOM_TAG_SINK_RE.is_match(head) {
            return VerifierVerdict::confirm("active_dom_sink", 0.999);
        }
    }
    let s = text.trim_start_matches('\u{feff}').trim();
    if !MARKUP_TAG_HINT_RE.is_match(s) || MARKUP_ACTIVE_RAW_RE.is_match(s) {
        return VerifierVerdict::none();
    }
    let scan = truncate_chars(s, 16_384);
    if !html_tags_are_clean(scan) {
        return VerifierVerdict::none();
    }
    VerifierVerdict::soften("clean_markup_no_active_sinks", 0.90)
}

fn html_tags_are_clean(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel_lt) = memchr::memchr(b'<', &bytes[i..]) else {
            break;
        };
        let start = i + rel_lt;
        let Some(rel_gt) = memchr::memchr(b'>', &bytes[start + 1..]) else {
            return true;
        };
        let inner = s[start + 1..start + 1 + rel_gt].trim();
        i = start + rel_gt + 2;
        if inner.is_empty() || inner.starts_with('/') {
            continue;
        }
        if inner.starts_with("!--") {
            continue;
        }
        if let Some(decl) = inner.strip_prefix('!') {
            let dl = decl.trim().to_ascii_lowercase();
            if dl.contains("<!entity") || dl.contains('[') {
                return false;
            }
            if !dl.is_empty() && !dl.starts_with("doctype html") {
                return false;
            }
            continue;
        }
        if let Some(pi) = inner.strip_prefix('?') {
            let pl = pi.trim().to_ascii_lowercase();
            if !pl.starts_with("xml ") {
                return false;
            }
            continue;
        }
        let inner = inner.trim_end_matches('/').trim();
        let (tag, mut rest) = match inner.find(|c: char| c.is_ascii_whitespace()) {
            Some(sp) => (&inner[..sp], inner[sp..].trim()),
            None => (inner, ""),
        };
        let tl = tag.to_ascii_lowercase();
        let t_short = tl.rsplit_once(':').map(|(_, t)| t).unwrap_or(&tl);
        if DANGEROUS_TAGS.contains(&t_short)
            || tl.starts_with("xsl:")
            || tl.starts_with("xi:")
            || tl.starts_with("asp:")
        {
            return false;
        }
        while !rest.is_empty() {
            rest = rest.trim_start();
            let mut end_k = 0usize;
            for (idx, ch) in rest.char_indices() {
                if ch == '=' || ch.is_ascii_whitespace() {
                    break;
                }
                end_k = idx + ch.len_utf8();
            }
            if end_k == 0 {
                break;
            }
            let kl = rest[..end_k].to_ascii_lowercase();
            rest = rest[end_k..].trim_start();
            let val = if let Some(after_eq) = rest.strip_prefix('=') {
                let a = after_eq.trim_start();
                if let Some(q) = a.chars().next().filter(|&c| c == '"' || c == '\'') {
                    let tail = &a[1..];
                    match tail.find(q) {
                        Some(pos) => {
                            let v = &tail[..pos];
                            rest = &tail[pos + 1..];
                            v
                        }
                        None => {
                            rest = "";
                            tail
                        }
                    }
                } else {
                    match a.find(|c: char| c.is_ascii_whitespace()) {
                        Some(sp) => {
                            let v = &a[..sp];
                            rest = &a[sp..];
                            v
                        }
                        None => {
                            rest = "";
                            a
                        }
                    }
                }
            } else {
                ""
            };
            let vl = val.trim();
            if kl.starts_with("on") && kl.len() >= 4 {
                return false;
            }
            if matches!(kl.as_str(), "srcdoc" | "formaction") {
                return false;
            }
            if kl == "http-equiv" {
                let vlow = vl.to_ascii_lowercase();
                if matches!(vlow.as_str(), "refresh" | "set-cookie" | "content-security-policy") {
                    return false;
                }
            }
            if matches!(
                kl.as_str(),
                "href" | "src" | "action" | "data" | "xlink:href" | "poster" | "background" | "dynsrc" | "lowsrc"
            ) && DANGEROUS_URI_RE.is_match(vl)
            {
                return false;
            }
            if kl == "style" {
                let vlow = vl.to_ascii_lowercase();
                if vlow.contains("expression(")
                    || vlow.contains("javascript:")
                    || DANGEROUS_URI_RE.is_match(vl)
                {
                    return false;
                }
            }
        }
    }
    true
}

pub fn verify_leaf(zone: &str, text: &str) -> VerifierVerdict {
    if text.is_empty() {
        return VerifierVerdict::none();
    }
    let v = verify_strict_zone_invariants(zone, text);
    if v.action != VerifierAction::None {
        return v;
    }
    let v = verify_ssrf_target(zone, text);
    if v.action != VerifierAction::None {
        return v;
    }
    let v = verify_php_serialized(text);
    if v.action != VerifierAction::None {
        return v;
    }
    let v = verify_graphql_safety(text);
    if v.action != VerifierAction::None {
        return v;
    }
    if text.contains('<') && text.contains('>') {
        let v = verify_markup_safety(text);
        if v.action != VerifierAction::None {
            return v;
        }
    }
    VerifierVerdict::none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifiers_parity() {
        assert_eq!(verify_markup_safety("<marquee onstart=alert(1)>hi</marquee>").action, VerifierAction::ConfirmAttack);
        assert_eq!(
            verify_markup_safety("<svg><animate onbegin=window['al'+'ert'](99) attributeName=x dur=1s></svg>").action,
            VerifierAction::ConfirmAttack
        );
        assert_eq!(verify_markup_safety("<article><h2>Notes</h2><p><a href=\"https://example.org\">docs</a></p></article>").action, VerifierAction::SoftenMarkup);
        assert_ne!(verify_markup_safety("```html\n<script>alert(1)</script>\n```").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_ssrf_target("ARGS_GET:url", "gopher://127.0.0.1:6379/_INFO").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_ssrf_target("ARGS_GET:url", "http://100.100.100.200/latest/meta-data/").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_ssrf_target("ARGS_GET:url", "http://0x7f000001/admin").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_ssrf_target("REQUEST_HEADERS:Origin", "http://127.0.0.1:8080/app").action, VerifierAction::None);
        assert_eq!(verify_graphql_safety("query GetUser($id: ID!) { user(id: $id) { id name } }").action, VerifierAction::SuppressBenign);
        assert_eq!(verify_graphql_safety("query { __schema { types { name } } }").action, VerifierAction::None);
        assert_eq!(verify_php_serialized(r#"O:8:"Exploit":1:{s:1:"x";s:2:"id";}"#).action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_php_serialized(r#"a:1:{s:4:"name";s:5:"alice";}"#).action, VerifierAction::SuppressBenign);
        assert_eq!(verify_leaf("MULTIPART_FILENAME:f", "web.config").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_leaf("JSON_KEY:constructor.prototype", r#""prototype": {"isAdmin": true}"#).action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_leaf("JSON_KEY:$schema", r#""$schema": "https://json-schema.org/draft/2020-12/schema""#).action, VerifierAction::None);
        assert_eq!(verify_leaf("REQUEST_HEADERS:Referer", "https://example.org/\r\nSet-Cookie: a=1").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_leaf("body:content", "Agenda\nLocation: Austin\n").action, VerifierAction::None);
    }

    #[test]
    fn v064_verifiers_parity() {
        assert_eq!(
            verify_strict_zone_invariants("ARGS_GET:p", r#"<?xml version="1.0" encoding="UTF-7"?>+ADwAIQ-DOCTYPE foo+AFs +ADwAIQ-ELEMENT foo ANY +AD4+"#).action,
            VerifierAction::ConfirmAttack
        );
        assert_eq!(verify_strict_zone_invariants("ARGS_GET:p", "../../etc/issue").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_strict_zone_invariants("ARGS_GET:p", r"..\windows\system32\drivers\etc\hosts").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_strict_zone_invariants("ARGS_GET:p", r"\\::1\c$\users\default\ntuser.dat").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_strict_zone_invariants("ARGS_GET:p", "../../foo/bar").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_strict_zone_invariants("ARGS_GET:p", "confirm?.(document?.cookie)").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_strict_zone_invariants("ARGS_GET:p", "prompt?.(document?.cookie)").action, VerifierAction::ConfirmAttack);
        assert_eq!(verify_strict_zone_invariants("ARGS_GET:p", "() { :; }; /bin/eject").action, VerifierAction::ConfirmAttack);
        assert_eq!(
            verify_strict_zone_invariants("ARGS_GET:query", "query GetItem {\n  item(id: 1) {\n    name\n    price\n  }\n}").action,
            VerifierAction::None
        );
    }
}
