//! Route normalization, syntax-safe PII redaction, multi-pass leaf decoding, and response token
//! extraction matching `src/mtawaf/normalizer.py`.

use crate::schema::RequestEvent;
use aho_corasick::AhoCorasick;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::LazyLock;

/// Zero-allocation ASCII case-insensitive prefix strip.
#[inline]
pub fn strip_prefix_ci<'a>(s: &'a str, pfx: &str) -> Option<&'a str> {
    if s.len() >= pfx.len() && s.is_char_boundary(pfx.len()) && s[..pfx.len()].eq_ignore_ascii_case(pfx) {
        Some(&s[pfx.len()..])
    } else {
        None
    }
}

/// Zero-allocation ASCII case-insensitive substring search.
#[inline]
pub fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    let hb = haystack.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if hb.len() < nb.len() {
        return false;
    }
    let first = nb[0];
    let mut i = 0usize;
    let limit = hb.len() - nb.len();
    while i <= limit {
        let b = hb[i].to_ascii_lowercase();
        if b == first && hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return true;
        }
        i += 1;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneCarrier {
    Direct,
    B64Decoded,
    DataUriDecoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneKind {
    Generic,
    JsonKey,
    MultipartFilename,
    MultipartMismatch,
    MultipartBody,
    ArgsGet,
    ArgsPost,
    QueryString,
    BodyJsonVal,
    RequestBody,
    Xml,
    XmlAttr,
    Cookies,
    RequestHeaders,
    RequestUri,
    GraphqlArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedZone<'a> {
    pub carrier: ZoneCarrier,
    pub kind: ZoneKind,
    pub target: &'a str,
    pub inner: &'a str,
}

impl<'a> ParsedZone<'a> {
    #[inline]
    pub fn parse(zone: &'a str) -> Self {
        if zone.is_empty() {
            return Self {
                carrier: ZoneCarrier::Direct,
                kind: ZoneKind::Generic,
                target: "",
                inner: "",
            };
        }
        let (carrier, inner) = if let Some(rest) = strip_prefix_ci(zone, "DATA_URI_DECODED:") {
            (ZoneCarrier::DataUriDecoded, rest)
        } else if let Some(rest) = strip_prefix_ci(zone, "B64_DECODED:") {
            (ZoneCarrier::B64Decoded, rest)
        } else {
            (ZoneCarrier::Direct, zone)
        };
        let (kind, target) = if let Some(t) = strip_prefix_ci(inner, "JSON_KEY:") {
            (ZoneKind::JsonKey, t)
        } else if let Some(t) = strip_prefix_ci(inner, "MULTIPART_FILENAME:") {
            (ZoneKind::MultipartFilename, t)
        } else if let Some(t) = strip_prefix_ci(inner, "MULTIPART_MISMATCH:") {
            (ZoneKind::MultipartMismatch, t)
        } else if let Some(t) = strip_prefix_ci(inner, "MULTIPART:") {
            (ZoneKind::MultipartBody, t)
        } else if let Some(t) = strip_prefix_ci(inner, "ARGS_GET:") {
            (ZoneKind::ArgsGet, t)
        } else if let Some(t) = strip_prefix_ci(inner, "ARGS_POST:") {
            (ZoneKind::ArgsPost, t)
        } else if let Some(t) = strip_prefix_ci(inner, "QUERY_STRING") {
            (ZoneKind::QueryString, t)
        } else if let Some(t) = strip_prefix_ci(inner, "BODY:") {
            (ZoneKind::BodyJsonVal, t)
        } else if let Some(t) = strip_prefix_ci(inner, "XML_ATTR:") {
            (ZoneKind::XmlAttr, t)
        } else if let Some(t) = strip_prefix_ci(inner, "XML:") {
            (ZoneKind::Xml, t)
        } else if let Some(t) = strip_prefix_ci(inner, "COOKIES:") {
            (ZoneKind::Cookies, t)
        } else if let Some(t) = strip_prefix_ci(inner, "REQUEST_HEADERS:") {
            (ZoneKind::RequestHeaders, t)
        } else if let Some(t) = strip_prefix_ci(inner, "REQUEST_URI") {
            (ZoneKind::RequestUri, t)
        } else if inner.eq_ignore_ascii_case("REQUEST_BODY") {
            (ZoneKind::RequestBody, "")
        } else if let Some(t) = strip_prefix_ci(inner, "GRAPHQL_ARG:") {
            (ZoneKind::GraphqlArg, t)
        } else {
            (ZoneKind::Generic, inner)
        };
        Self {
            carrier,
            kind,
            target,
            inner,
        }
    }

    #[inline]
    pub const fn token_id(self) -> i64 {
        match self.kind {
            ZoneKind::JsonKey => ZONE_TOKEN_JSON_KEY,
            ZoneKind::MultipartFilename | ZoneKind::MultipartMismatch => ZONE_TOKEN_FILENAME,
            ZoneKind::ArgsGet | ZoneKind::QueryString => ZONE_TOKEN_QUERY,
            ZoneKind::ArgsPost | ZoneKind::MultipartBody => ZONE_TOKEN_FORM,
            ZoneKind::BodyJsonVal => ZONE_TOKEN_JSON_VAL,
            ZoneKind::Xml | ZoneKind::XmlAttr => ZONE_TOKEN_XML,
            ZoneKind::Cookies => ZONE_TOKEN_COOKIE,
            ZoneKind::RequestHeaders => ZONE_TOKEN_HEADER,
            ZoneKind::RequestUri => ZONE_TOKEN_PATH,
            ZoneKind::RequestBody => ZONE_TOKEN_BODY,
            ZoneKind::Generic | ZoneKind::GraphqlArg => ZONE_TOKEN_GENERIC,
        }
    }

    #[inline]
    pub const fn is_body_like(self) -> bool {
        matches!(
            self.kind,
            ZoneKind::BodyJsonVal
                | ZoneKind::Xml
                | ZoneKind::XmlAttr
                | ZoneKind::ArgsPost
                | ZoneKind::MultipartBody
                | ZoneKind::RequestBody
                | ZoneKind::GraphqlArg
        )
    }

    #[inline]
    pub const fn is_hdr_or_param(self) -> bool {
        matches!(
            self.kind,
            ZoneKind::RequestHeaders
                | ZoneKind::Cookies
                | ZoneKind::ArgsGet
                | ZoneKind::ArgsPost
                | ZoneKind::QueryString
                | ZoneKind::RequestUri
                | ZoneKind::BodyJsonVal
                | ZoneKind::Xml
                | ZoneKind::XmlAttr
                | ZoneKind::MultipartBody
                | ZoneKind::RequestBody
                | ZoneKind::GraphqlArg
        )
    }
}

pub const ZONE_VOCAB_SIZE: usize = 272;
pub const ZONE_TOKEN_GENERIC: i64 = 257;
pub const ZONE_TOKEN_QUERY: i64 = 258;
pub const ZONE_TOKEN_FORM: i64 = 259;
pub const ZONE_TOKEN_JSON_VAL: i64 = 260;
pub const ZONE_TOKEN_JSON_KEY: i64 = 261;
pub const ZONE_TOKEN_FILENAME: i64 = 262;
pub const ZONE_TOKEN_HEADER: i64 = 263;
pub const ZONE_TOKEN_COOKIE: i64 = 264;
pub const ZONE_TOKEN_XML: i64 = 265;
pub const ZONE_TOKEN_PATH: i64 = 266;
pub const ZONE_TOKEN_BODY: i64 = 267;

pub const API_TOKEN_QUERY_KEYS: &[&str] = &["access_token", "token", "api_key", "apikey", "auth_token"];
const API_TOKEN_HEADERS: &[&str] = &["x-api-key", "x-auth-token", "api-key", "x-access-token"];

pub const SKIP_HEADERS: &[&str] = &[
    ":method",
    ":path",
    ":authority",
    ":scheme",
    "host",
    "connection",
    "keep-alive",
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "pragma",
    "upgrade-insecure-requests",
    "dnt",
    "te",
    "content-length",
    "content-type",
    "content-encoding",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "sec-fetch-storage-access",
    "sec-gpc",
    "sec-purpose",
    "purpose",
    "priority",
    "save-data",
    "dpr",
    "viewport-width",
    "device-memory",
    "ect",
    "rtt",
    "downlink",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "if-none-match",
    "if-modified-since",
    "x-request-id",
    "x-envoy-external-address",
    "x-envoy-internal",
    "x-envoy-decorator-operation",
    "x-envoy-expected-rq-timeout-ms",
    "x-envoy-downstream-service-cluster",
    "x-envoy-downstream-service-node",
    "x-forwarded-proto",
    "x-forwarded-port",
    "cookie2",
    "traceparent",
    "tracestate",
    "user-agent",
];

pub const SKIP_HEADER_PREFIXES: &[&str] = &["x-mtawaf-", "sec-ch-ua-"];

const OPAQUE_SESSION_COOKIES: &[&str] = &[
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "connect.sid",
    "_oauth2_proxy",
    "sessionid",
    "csrftoken",
    "xsrf-token",
    "_ga",
    "_gid",
    "_gat",
    "__mtawaf_clearance",
    "_mtawaf_pref",
];

const BINARY_CT_PREFIXES: &[&str] = &["image/", "video/", "audio/", "font/"];
const BINARY_CTS: &[&str] = &[
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/x-zip-compressed",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/gzip",
    "application/x-gzip",
    "application/x-bzip2",
    "application/x-xz",
    "application/x-tar",
    "application/wasm",
    "application/msword",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
];

const ACTIVE_MARKUP_PREFIXES: &[&str] = &[
    "<?xml",
    "<svg",
    "<!doctype",
    "<!entity",
    "<html",
    "<script",
    "<?php",
    "<%",
    "<jsp:",
];

const ACTIVE_SPOOF_MIMES: &[&str] = &[
    "image/svg+xml",
    "text/html",
    "application/xhtml+xml",
    "text/xml",
    "application/xml",
    "text/javascript",
    "application/javascript",
];

const STATIC_ENC_RISK_MARKERS: &[&str] = &["%25", "%3f", "%23", "%2f", "%5c", "%00"];
const STATIC_B64_RISK_MARKERS: &[&str] = &["://", "..", "/etc/", "<", "'", "\"", ";", "$", "`"];

static SEG_UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap()
});
static SEG_HEX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{16,}$").unwrap());
static SEG_COMPOSITE_NUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{1,12}(?:-\d{2,16})+$").unwrap());
static SEG_PREFIXED_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[A-Z]{2,8}[-_]\d{2,16}|[A-Za-z]{1,6}[-_]\d{4,16})$").unwrap());
static SEG_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{24,}$").unwrap());
static API_VERSION_SEG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^v\d{1,2}(?:\.\d+)*$").unwrap());
static MATRIX_PARAM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r";[^/?#]*").unwrap());
static JSESSIONID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i);jsessionid=[A-Za-z0-9._-]+").unwrap());
static JSESSIONID_TOK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i);jsessionid=([A-Za-z0-9._-]{8,128})").unwrap());
static COOKIE_SESS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[;\s])(?:JSESSIONID|PHPSESSID|sessionid|connect\.sid|_oauth2_proxy)=([^;\s]{8,128})")
        .unwrap()
});
static MULTI_SLASH_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/{2,}").unwrap());
pub static BOUNDARY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)boundary=(?:"([^"]+)"|([^;\s]+))"#).unwrap());
static CD_NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\bname="([^"]*)""#).unwrap());
static CD_FILENAME_ALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bfilename(\*(?:\d+\*?|\s*))?\s*=\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([^;\r\n]+))"#).unwrap()
});
static RFC2047_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"=\?([^?]+)\?([BbQq])\?([^?]*)\?=").unwrap());
static RFC2231_CONT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bfilename\*(\d+)(\*)?\s*=\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([^;\r\n]+))"#).unwrap()
});
static PART_CT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^content-type:\s*([^\r\n]+)").unwrap());
pub static SUSPECT_STD_HDR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "(?i)(?:%0[ad0]|%250[ad]|%e5%98%8[ad]|%ef%bc%8[da]|%c4%8[da]|[\\r\\n\\x00\u{560d}\u{ff0d}\u{010d}\u{020d}\u{560a}\u{ff0a}\u{010a}\u{020a}]|[$%#]\\{|\\{\\{|\\$\\(|`[^`\\r\\n]{2,80}`|\\(\\s*\\)\\s*\\{|<\\s*(?:script|svg|img|iframe|body|details|marquee|math|object|embed)\\b|\\bon[a-z]{3,16}\\s*=|(?:java|vb)script:|\\b(?:sleep|pg_sleep|benchmark)\\s*\\(|\\bwaitfor\\s+delay\\b|['\"]\\s*(?:or|and)\\s+['\"0-9a-z]|\\.\\.[/\\\\]|%2e%2e)",
    )
    .unwrap()
});
static PROTO_OR_MONGO_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:(?:^|[.\[])(?:__proto__|prototype|constructor)(?:$|[.\]])|(?:^|[.\[])\$[a-zA-Z]{2,20}\b|class\.module\.classloader)")
        .unwrap()
});
static SAFE_AMP_TRANSFORM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^[a-z0-9._-]+(?:;\s*[a-z0-9._-]+=(?:"[a-z0-9._-]+"|[a-z0-9._-]+))*$"#).unwrap()
});
static STATIC_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^/(?:org\.richfaces\.resources|javax\.faces\.resource)/[^;]+|^/(?:favicon|apple-touch-icon(?:-precomposed)?)$|\.(?:js|css|ecss|png|gif|jpe?g|ico|svg|woff2?|ttf|map)(?:\.jsf)?$)")
        .unwrap()
});
static JSF_BENIGN_QUERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_=&./-]{0,128}$").unwrap());
static B64_CAND_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+/_-]+={0,2}$").unwrap());
static PASSIVE_EXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\.(?:png|jpe?g|gif|webp|bmp|ico|tiff?|pdf|txt|csv)$").unwrap());
static EXPLOIT_META_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:['"`<>|;$\\{}\[\]()]|\.\.|%00|--|/\*|\*/|\b(?:select|union|drop|insert|update|delete|exec|script|javascript|onload|onerror|jndi|ldap|etc/passwd)\b)"#)
        .unwrap()
});
static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b").unwrap()
});
static BEARER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(bearer\s+)([A-Za-z0-9\-._~+/]{16,}=*)").unwrap());
static BASIC_AUTH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(basic\s+)([^\s&,;]{8,})").unwrap());
static BASIC_TOK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+/]{8,}={0,2}$").unwrap());
static SENSITIVE_JSON_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)("(?:password|passwd|client_secret|api_key|access_token|refresh_token)"\s*:\s*")([^"]{3,128})(")"#)
        .unwrap()
});
static SENSITIVE_FORM_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(password|passwd|client_secret|api_key|access_token|refresh_token)=([^&\s]{3,128})")
        .unwrap()
});
static AWS_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b").unwrap());
static SSN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap());
static PAN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){2,3}").unwrap()
});
static BEARER_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*bearer\s+([A-Za-z0-9\-._~+/]+=*)\s*$").unwrap());
static API_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9\-._~+/]{16,4096}=*$").unwrap());
static OVERLONG_UTF8_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%(?:c0%a|e0%80%a)([ef])").unwrap());
static OVERLONG_MULTI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)%(?:e0|f0%80|f8%80%80|fc%80%80%80)%(8[01])%([89ab][0-9a-f])").unwrap()
});
static OVERLONG_2B_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%(c[01])%([0-9a-f]{2})").unwrap());
static DANGLING_C0C1_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%c[01]([/\\.])").unwrap());
static IIS_UNICODE_ESC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%u([0-9a-f]{4})").unwrap());
static SHELL_VAR_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\$[A-Za-z_][A-Za-z0-9_]{0,15}/((?:bin|usr|etc|sbin|tmp|var|proc|dev)\b|(?:cat|sh|bash|dash|zsh|passwd|shadow|nc|curl|wget|id|whoami)\b)").unwrap()
});
static SHELL_VAR_TAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(/(?:bin|etc)/(?:cat|sh|bash|passwd|shadow))\$[A-Za-z_][A-Za-z0-9_]{0,15}\b").unwrap()
});
static MYSQL_VER_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/\*!\d*\s*([\s\S]{0,512}?)\s*\*/").unwrap());
static INLINE_BLOCK_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/\*[^*]{0,256}\*+(?:[^/*][^*]{0,256}\*+)*/").unwrap());
static STR_CONCAT_SQ_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"'([A-Za-z0-9_./:-]{1,32})'\s*(?:\+|\|\|)\s*'([A-Za-z0-9_./:-]{1,32})'").unwrap()
});
static STR_CONCAT_DQ_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""([A-Za-z0-9_./:-]{1,32})"\s*\+\s*"([A-Za-z0-9_./:-]{1,32})""#).unwrap()
});
static SHELL_IFS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\$\{IFS\}|\$IFS(?:\$\d)?").unwrap());
static GQL_DOC_HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:#[^\n]*\n\s*)*(?:(?:query|mutation|subscription)\b[^{]*\{|\{\s*[A-Za-z_])")
        .unwrap()
});
static GQL_STR_LIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""""([\s\S]{0,1024}?)"""|"((?:\\.|[^"\\\r\n]){1,512})""#).unwrap()
});
static ESC_UNICODE_HEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\(?:u00|x)([0-9a-fA-F]{2})").unwrap());
static DOUBLE_ESC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\\\(?:u00|x)([0-9a-fA-F]{2})").unwrap());
static ACTIVE_DATA_URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)data:(image/svg(?:\+xml|\s+xml)|text/html|application/xhtml\+xml|application/xml|text/xml)(?:;[^,;]{1,40})*;base64,([A-Za-z0-9+/=_\-\s]{8,8192})")
        .unwrap()
});
static TOKEN_SCALAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\d{1,20}|[A-Za-z0-9][A-Za-z0-9._:-]{1,95})$").unwrap());
static HTML_URL_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:href|action|data-url|data-href)\s*=\s*["']([^"'#]+)["']"#).unwrap()
});
static HTML_ID_SEG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/(\d{1,20}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,64}|[A-Za-z0-9_-]{8,64})(?:[/?]|$)").unwrap()
});

#[inline]
pub fn is_api_token_query_key(k: &str) -> bool {
    API_TOKEN_QUERY_KEYS.iter().any(|&x| k.eq_ignore_ascii_case(x))
}

#[inline]
pub fn is_skip_header(name_lower: &str) -> bool {
    SKIP_HEADERS.contains(&name_lower)
        || SKIP_HEADER_PREFIXES.iter().any(|p| name_lower.starts_with(p))
}

static PII_KEYWORDS_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([
            "bearer ",
            "basic ",
            "password",
            "passwd",
            "client_secret",
            "api_key",
            "access_token",
            "refresh_token",
            "eyj",
            "akia",
            "asia",
            "agpa",
            "aida",
        ])
        .unwrap()
});

#[inline]
pub fn zone_token_id(zone: &str) -> i64 {
    ParsedZone::parse(zone).token_id()
}

#[inline]
pub fn split_path_query(raw_path: &str) -> (&str, &str) {
    if raw_path.is_empty() {
        return ("/", "");
    }
    match raw_path.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, q),
        None => (raw_path, ""),
    }
}

pub fn normalize_route(path: &str) -> (String, String) {
    let p_raw = path.split_once('?').map(|(a, _)| a).unwrap_or(path);
    let p_raw = if p_raw.is_empty() { "/" } else { p_raw };
    if p_raw.len() >= 6 && p_raw.as_bytes()[..6].eq_ignore_ascii_case(b"/data:") {
        return ("/data:{data_uri}".to_string(), String::new());
    }
    let p_nom = if p_raw.contains(';') {
        MATRIX_PARAM_RE.replace_all(p_raw, "").into_owned()
    } else {
        p_raw.to_string()
    };
    let p_clean = if p_nom.contains("//") {
        MULTI_SLASH_RE.replace_all(&p_nom, "/").into_owned()
    } else {
        p_nom
    };

    let mut extracted = String::new();
    let mut out = String::with_capacity(p_clean.len() + 8);
    let mut first = true;
    for seg in p_clean.split('/') {
        if !first {
            out.push('/');
        }
        first = false;
        if seg.is_empty() {
            continue;
        }
        if is_id_segment(seg) {
            extracted = seg.to_string();
            out.push_str("{id}");
        } else if SEG_TOKEN_RE.is_match(seg) {
            extracted = seg.to_string();
            out.push_str("{token}");
        } else {
            out.push_str(seg);
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    (out, extracted)
}

#[inline]
pub fn is_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    SEG_UUID_RE.is_match(seg)
        || SEG_HEX_RE.is_match(seg)
        || SEG_COMPOSITE_NUM_RE.is_match(seg)
        || SEG_PREFIXED_ID_RE.is_match(seg)
}

#[inline]
pub fn is_dynamic_segment(seg: &str) -> bool {
    is_id_segment(seg) || SEG_TOKEN_RE.is_match(seg)
}

#[inline]
pub fn is_opaque_high_entropy_id(res_id: &str) -> bool {
    if res_id.is_empty() {
        return false;
    }
    if SEG_UUID_RE.is_match(res_id) {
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
pub fn resource_family(route_template: &str) -> String {
    if route_template.is_empty() {
        return "/".to_string();
    }
    let mut out = String::with_capacity(route_template.len().max(1));
    for seg in route_template.split('/') {
        if seg.is_empty() || (seg.starts_with('{') && seg.ends_with('}')) {
            continue;
        }
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

pub fn decode_opportunistic_b64(val: &str) -> Option<String> {
    let s = val.trim();
    let n = s.len();
    if !(20..=4096).contains(&n) || (n % 4) == 1 {
        return None;
    }
    if SEG_UUID_RE.is_match(s) || SEG_HEX_RE.is_match(s) || !B64_CAND_RE.is_match(s) {
        return None;
    }
    let mut has_up = false;
    let mut has_lo = false;
    let mut has_extra = false;
    for b in s.bytes() {
        if b.is_ascii_uppercase() {
            has_up = true;
        } else if b.is_ascii_lowercase() {
            has_lo = true;
        } else if b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_') {
            has_extra = true;
        }
        if has_up && has_lo && has_extra {
            break;
        }
    }
    if !(has_up && has_lo && has_extra) {
        return None;
    }
    let unpadded = s.trim_end_matches('=');
    let raw = if unpadded.contains('-') || unpadded.contains('_') {
        URL_SAFE_NO_PAD.decode(unpadded).ok()?
    } else {
        STANDARD_NO_PAD.decode(unpadded).ok()?
    };
    if raw.len() < 10 {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    if text.is_empty() {
        return None;
    }
    let mut printable = 0usize;
    let mut total = 0usize;
    let mut has_struct = false;
    for ch in text.chars() {
        total += 1;
        let cp = ch as u32;
        if (0x20..=0x7E).contains(&cp) || matches!(ch, '\t' | '\r' | '\n') {
            printable += 1;
        }
        if matches!(
            ch,
            ' ' | ':' | '/' | '?' | '=' | '&' | '\'' | '"' | '<' | '>' | ';' | '(' | ')' | '`' | '$' | '{' | '}' | '[' | ']' | '\\'
        ) {
            has_struct = true;
        }
    }
    if (printable as f64 / total as f64) < 0.92 || !has_struct {
        return None;
    }
    Some(text)
}

#[inline]
pub fn has_static_asset_extension(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let p = path.split_once('?').map(|(a, _)| a).unwrap_or(path);
    let cleaned = if p.contains(';') {
        JSESSIONID_RE.replace_all(p, "").into_owned()
    } else {
        p.to_string()
    };
    if cleaned.contains(';') {
        return false;
    }
    STATIC_EXT_RE.is_match(&cleaned)
}

pub fn is_static_asset(method: &str, path: &str, query: &str) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let cleaned_cow = if path.contains(';') {
        JSESSIONID_RE.replace_all(path, "")
    } else {
        std::borrow::Cow::Borrowed(path)
    };
    let cleaned = cleaned_cow.as_ref();
    if cleaned.contains(';') || cleaned.starts_with("//") || cleaned.contains("..") {
        return false;
    }
    if cleaned.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return false;
    }
    if !STATIC_EXT_RE.is_match(cleaned) {
        return false;
    }
    if cleaned.contains('%') {
        let low = cleaned.to_ascii_lowercase();
        if STATIC_ENC_RISK_MARKERS.iter().any(|m| low.contains(m)) {
            return false;
        }
        let unq = percent_decode(cleaned);
        if unq.contains("..")
            || unq.bytes().any(|b| {
                b < 0x20
                    || b == 0x7F
                    || matches!(b, b'\'' | b'"' | b'<' | b'>' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\')
            })
        {
            return false;
        }
    }
    for seg in cleaned.split('/') {
        if (20..=512).contains(&seg.len()) {
            let unq = if seg.contains('%') {
                percent_decode(seg)
            } else {
                seg.to_string()
            };
            if let Some(dec) = decode_opportunistic_b64(&unq) {
                let dlow = dec.to_ascii_lowercase();
                if STATIC_B64_RISK_MARKERS.iter().any(|m| dlow.contains(m)) {
                    return false;
                }
            }
        }
    }
    if !query.is_empty() {
        let cl_low = cleaned.to_ascii_lowercase();
        if !(cleaned.contains("/javax.faces.resource/")
            || cleaned.contains("/org.richfaces.resources/")
            || cl_low.ends_with(".jsf"))
        {
            return false;
        }
        return (JSESSIONID_RE.find(query).map_or(false, |m| m.start() == 0)
            || JSF_BENIGN_QUERY_RE.is_match(query))
            && !query.contains("..");
    }
    true
}

pub fn has_suspect_path_chars(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let cleaned_cow = if path.contains(';') {
        JSESSIONID_RE.replace_all(path, "")
    } else {
        std::borrow::Cow::Borrowed(path)
    };
    let cleaned = cleaned_cow.as_ref();
    if cleaned.starts_with("//") || cleaned.contains("..") {
        return true;
    }
    if !cleaned.is_ascii() {
        return true;
    }
    if cleaned.bytes().any(|b| {
        b < 0x20
            || b == 0x7F
            || matches!(
                b,
                b';' | b'%' | b'\'' | b'"' | b'<' | b'>' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\' | b'(' | b')' | b'[' | b']' | b':'
            )
    }) {
        return true;
    }
    let cl_low = cleaned.to_ascii_lowercase();
    if [
        "/web-inf/", "/meta-inf/", "/etc/", "/proc/", "/actuator/",
        "/var/", "/root/", "/boot", "/usr/", "/opt/", "/home/", "/tmp/", "/dev/", "/sys/", "/srv/",
        "/windows/", "/winnt/", "/inetpub/",
        ".env", ".bak", ".swp", ".old", ".sql",
        ".ini", ".conf", ".cfg", ".pem", ".key", ".htpasswd", ".htaccess",
        "id_rsa", "id_ed25519", "passwd", "shadow",
    ]
    .iter()
    .any(|m| cl_low.contains(m))
    {
        return true;
    }
    for seg in cleaned.split('/') {
        if (20..=512).contains(&seg.len()) {
            let unq = if seg.contains('%') {
                percent_decode(seg)
            } else {
                seg.to_string()
            };
            if decode_opportunistic_b64(&unq).is_some() {
                return true;
            }
        }
    }
    false
}

#[inline]
pub fn is_binary_content_type(content_type: &str) -> bool {
    if content_type.is_empty() {
        return false;
    }
    let media = content_type
        .split_once(';')
        .map(|(a, _)| a)
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    if media.is_empty() || media == "image/svg+xml" || media.ends_with("+xml") {
        return false;
    }
    BINARY_CT_PREFIXES.iter().any(|p| media.starts_with(p)) || BINARY_CTS.contains(&media.as_str())
}

pub fn decode_http_body(raw: &[u8], content_type: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if raw.starts_with(&[0xff, 0xfe]) {
        return decode_utf16_le(&raw[2..]);
    }
    if raw.starts_with(&[0xfe, 0xff]) {
        return decode_utf16_be(&raw[2..]);
    }
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("charset=utf-16le") || ct.contains("charset=\"utf-16le\"") {
        return decode_utf16_le(raw);
    }
    if ct.contains("charset=utf-16be") || ct.contains("charset=\"utf-16be\"") {
        return decode_utf16_be(raw);
    }
    if ct.contains("charset=utf-16") || ct.contains("charset=\"utf-16\"") {
        return decode_utf16_le(raw);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn decode_utf16_le(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16_be(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[inline]
pub fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

#[inline]
pub fn percent_decode_plus(s: &str) -> String {
    if !s.contains('+') {
        return percent_decode(s);
    }
    let replaced = s.replace('+', " ");
    percent_decode(&replaced)
}

#[inline]
fn c_nibble_overflow_byte(c1: u8, c2: u8) -> u8 {
    let hi = if c1.is_ascii_digit() {
        (c1 - b'0') as u16
    } else {
        (c1.to_ascii_lowercase() - b'a' + 10) as u16
    };
    let lo = if c2.is_ascii_digit() {
        (c2 - b'0') as u16
    } else {
        (c2.to_ascii_lowercase() - b'a' + 10) as u16
    };
    (((hi << 4) + lo) & 0xFF) as u8
}

#[inline]
fn is_non_hex_alnum(b: u8) -> bool {
    matches!(b, b'g'..=b'z' | b'G'..=b'Z')
}

fn decode_nibble_overflow_overlong(val: &str) -> Cow<'_, str> {
    let bytes = val.as_bytes();
    if bytes.len() < 6 {
        return Cow::Borrowed(val);
    }
    let mut has_non_hex_pct = false;
    let mut k = 0usize;
    while k + 2 < bytes.len() {
        if bytes[k] == b'%'
            && bytes[k + 1].is_ascii_alphanumeric()
            && bytes[k + 2].is_ascii_alphanumeric()
            && (is_non_hex_alnum(bytes[k + 1]) || is_non_hex_alnum(bytes[k + 2]))
        {
            has_non_hex_pct = true;
            break;
        }
        k += 1;
    }
    if !has_non_hex_pct {
        return Cow::Borrowed(val);
    }

    let mut out = String::with_capacity(val.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 5 < bytes.len()
            && bytes[i + 1].is_ascii_alphanumeric()
            && bytes[i + 2].is_ascii_alphanumeric()
            && bytes[i + 3] == b'%'
            && bytes[i + 4].is_ascii_alphanumeric()
            && bytes[i + 5].is_ascii_alphanumeric()
        {
            let start = i;
            let mut n_trips = 0usize;
            let mut run_has_non_hex = false;
            while i + 2 < bytes.len()
                && bytes[i] == b'%'
                && bytes[i + 1].is_ascii_alphanumeric()
                && bytes[i + 2].is_ascii_alphanumeric()
            {
                if is_non_hex_alnum(bytes[i + 1]) || is_non_hex_alnum(bytes[i + 2]) {
                    run_has_non_hex = true;
                }
                n_trips += 1;
                i += 3;
            }
            if !run_has_non_hex {
                out.push_str(&val[start..i]);
                continue;
            }
            let mut bs = Vec::with_capacity(n_trips);
            for t in 0..n_trips {
                let off = start + 3 * t;
                bs.push(c_nibble_overflow_byte(bytes[off + 1], bytes[off + 2]));
            }
            let mut ti = 0usize;
            while ti < n_trips {
                let b0 = bs[ti];
                if (b0 == 0xC0 || b0 == 0xC1) && ti + 1 < n_trips {
                    let b1 = bs[ti + 1];
                    let ch_code = if (0x20..=0x7E).contains(&b1) {
                        b1 as u32
                    } else {
                        (((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32)
                    };
                    if (0x20..=0x7E).contains(&ch_code) {
                        out.push(ch_code as u8 as char);
                        ti += 2;
                        continue;
                    }
                } else if matches!(b0, 0xE0 | 0xF0 | 0xF8 | 0xFC) {
                    let pad = match b0 {
                        0xE0 => 0usize,
                        0xF0 => 1usize,
                        0xF8 => 2usize,
                        _ => 3usize,
                    };
                    if ti + pad + 2 < n_trips
                        && (0..pad).all(|p| bs[ti + 1 + p] == 0x80)
                        && (bs[ti + pad + 1] == 0x80 || bs[ti + pad + 1] == 0x81)
                        && (0x80..=0xBF).contains(&bs[ti + pad + 2])
                    {
                        let ch_code = ((bs[ti + pad + 1] & 0x01) << 6) | (bs[ti + pad + 2] & 0x3F);
                        if (0x20..=0x7E).contains(&ch_code) {
                            out.push(ch_code as char);
                            ti += pad + 3;
                            continue;
                        }
                    }
                }
                let off = start + 3 * ti;
                out.push_str(&val[off..off + 3]);
                ti += 1;
            }
            continue;
        }
        let ch = val[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Cow::Owned(out)
}

fn replace_bare_overlong_cont(s: &str) -> String {
    let bytes = s.as_bytes();
    if bytes.len() < 5 {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last = 0usize;
    while i + 3 <= bytes.len() {
        if bytes[i] == b'%' {
            let hx = &bytes[i + 1..i + 3];
            let is_af = hx.eq_ignore_ascii_case(b"af");
            let is_bs = hx.eq_ignore_ascii_case(b"9c") || hx.eq_ignore_ascii_case(b"dc");
            if is_af || is_bs {
                let pre_dots = i >= 2 && &bytes[i - 2..i] == b"..";
                let post_dots = i + 5 <= bytes.len() && &bytes[i + 3..i + 5] == b"..";
                if pre_dots || post_dots {
                    out.push_str(&s[last..i]);
                    out.push(if is_af { '/' } else { '\\' });
                    i += 3;
                    last = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    if last == 0 {
        return s.to_string();
    }
    out.push_str(&s[last..]);
    out
}

fn replace_latin1_overlong_2b(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c0) = it.next() {
        if c0 == '\u{00c0}' || c0 == '\u{00c1}' {
            if let Some(&c1) = it.peek() {
                let u1 = c1 as u32;
                if (0x80..=0xBF).contains(&u1) {
                    let code = (((c0 as u32) & 0x1F) << 6) | (u1 & 0x3F);
                    if matches!(code, 0x2E | 0x2F | 0x5C) {
                        out.push(code as u8 as char);
                        it.next();
                        continue;
                    }
                }
            }
        }
        out.push(c0);
    }
    out
}

#[inline]
fn decode_overlong_utf8_slashes(val: &str) -> String {
    if !val.contains('%') {
        return val.to_string();
    }
    let step0 = decode_nibble_overflow_overlong(val);
    let out = OVERLONG_MULTI_RE.replace_all(&step0, |caps: &regex::Captures| {
        let b_hi = u8::from_str_radix(&caps[1], 16).unwrap_or(0) & 0x01;
        let b_lo = u8::from_str_radix(&caps[2], 16).unwrap_or(0) & 0x3F;
        let code = (b_hi << 6) | b_lo;
        if code >= 0x20 {
            (code as char).to_string()
        } else {
            String::new()
        }
    });
    let out = OVERLONG_2B_RE.replace_all(&out, |caps: &regex::Captures| {
        let b0 = u8::from_str_radix(&caps[1], 16).unwrap_or(0);
        let b1 = u8::from_str_radix(&caps[2], 16).unwrap_or(0);
        if (0x20..=0x7E).contains(&b1) {
            (b1 as char).to_string()
        } else {
            let code = (((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32);
            if code >= 0x20 {
                char::from_u32(code).map_or_else(String::new, |c| c.to_string())
            } else {
                String::new()
            }
        }
    });
    let out = DANGLING_C0C1_RE.replace_all(&out, "$1");
    let mut out = OVERLONG_UTF8_RE
        .replace_all(&out, |caps: &regex::Captures| {
            if caps[1].eq_ignore_ascii_case("e") {
                "."
            } else {
                "/"
            }
        })
        .into_owned();
    if out.contains("..") && out.contains('%') {
        out = replace_bare_overlong_cont(&out);
    }
    if out.contains("%u") || out.contains("%U") {
        out = IIS_UNICODE_ESC_RE
            .replace_all(&out, |caps: &regex::Captures| {
                let code = u32::from_str_radix(&caps[1], 16).unwrap_or(0);
                if code == 0 || (0xD800..=0xDFFF).contains(&code) {
                    String::new()
                } else {
                    char::from_u32(code).map_or_else(String::new, |c| c.to_string())
                }
            })
            .into_owned();
    }
    out
}

fn replace_hex_lit_sep(s: &str, pat_lower: &str, sep: char) -> String {
    const AFTER_HINTS: &[&str] = &[
        "..", "etc", "windows", "system32", "drivers", "passwd", "issue", "hosts",
    ];
    let bytes = s.as_bytes();
    let pat = pat_lower.as_bytes();
    if bytes.len() < pat.len() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last = 0usize;
    while i + pat.len() <= bytes.len() {
        if bytes[i..i + pat.len()].eq_ignore_ascii_case(pat) {
            let before_dots = s[..i].ends_with("..");
            let after = &bytes[i + pat.len()..];
            let after_hit = AFTER_HINTS
                .iter()
                .any(|h| after.len() >= h.len() && after[..h.len()].eq_ignore_ascii_case(h.as_bytes()));
            if before_dots || after_hit {
                out.push_str(&s[last..i]);
                out.push(sep);
                i += pat.len();
                last = i;
                continue;
            }
        }
        i += 1;
    }
    if last == 0 {
        return s.to_string();
    }
    out.push_str(&s[last..]);
    out
}

#[inline]
pub fn url_decode_twice(val: &str) -> String {
    let s1 = decode_overlong_utf8_slashes(val);
    let s2 = percent_decode_plus(&s1);
    let s3 = decode_overlong_utf8_slashes(&s2);
    percent_decode_plus(&s3)
}

#[inline]
fn replace_compat_ascii_dots(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    let mut out = String::with_capacity(val.len());
    for i in 0..chars.len() {
        let ch = chars[i];
        if matches!(ch, '\u{3002}' | '\u{ff0e}' | '\u{ff61}')
            && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].is_ascii_alphanumeric()
            && chars[i + 1].is_ascii_alphanumeric()
        {
            out.push('.');
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn fold_syntax_obfuscation(val: &str) -> Cow<'_, str> {
    if val.is_empty() {
        return Cow::Borrowed("");
    }
    if !val.bytes().any(|b| matches!(b, b'/' | b'$' | b'\'' | b'"')) {
        return Cow::Borrowed(val);
    }
    let mut out: Cow<'_, str> = Cow::Borrowed(val);
    if out.contains("/*") && out.contains("*/") {
        let s1 = MYSQL_VER_COMMENT_RE.replace_all(&out, |caps: &regex::Captures| format!(" {} ", &caps[1]));
        let mut owned = s1.into_owned();
        let trimmed = owned.trim_start();
        if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
            if let Cow::Owned(s2) = INLINE_BLOCK_COMMENT_RE.replace_all(&owned, " ") {
                owned = s2;
            }
        }
        out = Cow::Owned(owned);
    }
    if out.len() >= 4 && contains_ascii_ci(&out, "$ifs") {
        if let Cow::Owned(s) = SHELL_IFS_RE.replace_all(&out, " ") {
            out = Cow::Owned(s);
        }
    }
    if out.contains('$') && out.contains('/') {
        if let Cow::Owned(s) = SHELL_VAR_PATH_RE.replace_all(&out, "/$1") {
            out = Cow::Owned(s);
        }
        if let Cow::Owned(s) = SHELL_VAR_TAIL_RE.replace_all(&out, "$1") {
            out = Cow::Owned(s);
        }
    }
    if out.contains('\'') && (out.contains("'+") || out.contains("' +") || out.contains("'||") || out.contains("' ||")) {
        let mut owned = out.into_owned();
        for _ in 0..4 {
            let nxt = STR_CONCAT_SQ_RE.replace_all(&owned, "'$1$2'");
            if matches!(nxt, Cow::Borrowed(_)) {
                break;
            }
            owned = nxt.into_owned();
        }
        out = Cow::Owned(owned);
    }
    if out.contains('"') && (out.contains("\"+") || out.contains("\" +")) {
        let mut owned = out.into_owned();
        for _ in 0..4 {
            let nxt = STR_CONCAT_DQ_RE.replace_all(&owned, "\"$1$2\"");
            if matches!(nxt, Cow::Borrowed(_)) {
                break;
            }
            owned = nxt.into_owned();
        }
        out = Cow::Owned(owned);
    }
    out
}

pub fn extract_graphql_string_args(doc: &str, max_args: usize) -> Vec<String> {
    if doc.is_empty() || !doc.contains('{') || !doc.contains('}') || !GQL_DOC_HEAD_RE.is_match(doc) {
        return Vec::new();
    }
    let mut args = Vec::new();
    for caps in GQL_STR_LIT_RE.captures_iter(doc) {
        let val = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()).unwrap_or("");
        if !val.is_empty() {
            args.push(val.to_string());
            if args.len() >= max_args {
                break;
            }
        }
    }
    args
}

fn html_unescape_basic(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = bytes[i + 1..bytes.len().min(i + 12)].iter().position(|&b| b == b';') {
                let ent = &s[i + 1..i + 1 + rel_semi];
                let decoded = if let Some(num) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    u32::from_str_radix(num, 16).ok().and_then(char::from_u32)
                } else if let Some(num) = ent.strip_prefix('#') {
                    num.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    match ent {
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "amp" => Some('&'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some('\u{00a0}'),
                        "sol" => Some('/'),
                        "bsol" => Some('\\'),
                        "semi" => Some(';'),
                        "lpar" => Some('('),
                        "rpar" => Some(')'),
                        "lbrace" | "lcub" => Some('{'),
                        "rbrace" | "rcub" => Some('}'),
                        "newline" => Some('\n'),
                        "tab" => Some('\t'),
                        _ => None,
                    }
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel_semi + 2;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn unescape_carrier_escapes(zone: &str, val: &str) -> String {
    if val.is_empty() {
        return String::new();
    }
    let mut out = val.to_string();
    let low = out.to_ascii_lowercase();
    if low.contains("\\u00") || low.contains("\\x") {
        out = ESC_UNICODE_HEX_RE
            .replace_all(&out, |caps: &regex::Captures| {
                if let Ok(code) = u8::from_str_radix(&caps[1], 16) {
                    if (0x20..=0x7E).contains(&code) {
                        return (code as char).to_string();
                    }
                }
                caps[0].to_string()
            })
            .into_owned();
    }
    if out.contains('&')
        && (zone.is_empty()
            || zone.starts_with("ARGS_")
            || zone.starts_with("QUERY_STRING")
            || zone.starts_with("REQUEST_URI")
            || zone.starts_with("XML:")
            || zone.starts_with("XML_ATTR:")
            || zone.starts_with("REQUEST_HEADERS:")
            || zone.starts_with("COOKIES:")
            || zone.starts_with("MULTIPART:")
            || zone.starts_with("body:")
            || zone.starts_with("REQUEST_BODY"))
    {
        let low2 = out.to_ascii_lowercase();
        if !low2.contains("<pre") && !low2.contains("<code") && (out.contains(';') || out.contains("&#")) {
            out = html_unescape_basic(&out);
        }
    }
    out
}

fn maybe_decode_utf16_leaf(val: &str) -> Cow<'_, str> {
    if val.len() < 4 {
        return Cow::Borrowed(val);
    }
    if val.starts_with("\u{00ff}\u{00fe}") || val.starts_with("\u{00fe}\u{00ff}") {
        let raw: Vec<u8> = val.chars().filter(|&c| (c as u32) <= 0xff).map(|c| c as u8).collect();
        return Cow::Owned(decode_http_body(&raw, ""));
    }
    if val.contains('\0') {
        let sample_end = val.char_indices().nth(256).map(|(i, _)| i).unwrap_or(val.len());
        let sample = &val[..sample_end];
        let n_chars = sample.chars().count().max(1);
        let nul_cnt = sample.chars().filter(|&c| c == '\0').count();
        if (nul_cnt as f64 / n_chars as f64) >= 0.35 && val.chars().count() % 2 == 0 {
            let raw: Vec<u8> = val.chars().filter(|&c| (c as u32) <= 0xff).map(|c| c as u8).collect();
            let lim = raw.len().min(256);
            let even_nul = (0..lim).step_by(2).filter(|&i| raw[i] == 0).count();
            let odd_nul = (1..lim).step_by(2).filter(|&i| raw[i] == 0).count();
            let dec = if even_nul > odd_nul {
                decode_utf16_be(&raw)
            } else {
                decode_utf16_le(&raw)
            };
            let head_end = dec.char_indices().nth(128).map(|(i, _)| i).unwrap_or(dec.len());
            if !dec[..head_end].contains('\0') {
                return Cow::Owned(dec);
            }
        }
    }
    Cow::Borrowed(val)
}

#[inline]
fn needs_canonicalize_pass(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut prev_zero = false;
    for &b in bytes {
        if matches!(b, 0x00..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f | b'%' | b'+' | b'\\' | b'&') {
            return true;
        }
        if prev_zero && (b == b'x' || b == b'X') {
            return true;
        }
        prev_zero = b == b'0';
    }
    if !s.is_ascii() {
        return s.chars().any(|c| {
            matches!(
                c,
                '\u{00ff}'
                    | '\u{00fe}'
                    | '\u{00c0}'
                    | '\u{00c1}'
                    | '\u{3002}'
                    | '\u{ff0e}'
                    | '\u{ff61}'
                    | '\u{2215}'
                    | '\u{2044}'
                    | '\u{ff0f}'
                    | '\u{2216}'
                    | '\u{ff3c}'
            )
        });
    }
    false
}

pub fn canonicalize_leaf<'a>(zone: &str, val: &'a str, max_passes: usize) -> Cow<'a, str> {
    if val.is_empty() {
        return Cow::Borrowed("");
    }
    let skip_fold = zone.starts_with("MULTIPART_FILENAME:") || zone.starts_with("DATA_URI_DECODED:");
    if !needs_canonicalize_pass(val) {
        return if skip_fold {
            Cow::Borrowed(val)
        } else {
            fold_syntax_obfuscation(val)
        };
    }
    let mut out = maybe_decode_utf16_leaf(val).into_owned();
    for _ in 0..max_passes {
        let prev = out.clone();
        if out.contains('%') || out.contains('+') {
            out = decode_overlong_utf8_slashes(&out);
            out = if contains_ascii_ci(&out, "base64,") {
                percent_decode(&out)
            } else {
                percent_decode_plus(&out)
            };
            out = decode_overlong_utf8_slashes(&out);
        }
        if !out.is_ascii() {
            if out.contains('\u{00c0}') || out.contains('\u{00c1}') {
                out = replace_latin1_overlong_2b(&out);
            }
            if out.contains('\u{3002}') || out.contains('\u{ff0e}') || out.contains('\u{ff61}') {
                out = out.replace('\u{ff0e}', ".");
                out = replace_compat_ascii_dots(&out);
            }
            if out.chars().any(|c| matches!(c, '\u{2215}' | '\u{2044}' | '\u{ff0f}')) {
                out = out
                    .chars()
                    .map(|c| if matches!(c, '\u{2215}' | '\u{2044}' | '\u{ff0f}') { '/' } else { c })
                    .collect();
            }
            if out.contains('\u{2216}') || out.contains('\u{ff3c}') {
                out = out
                    .chars()
                    .map(|c| if matches!(c, '\u{2216}' | '\u{ff3c}') { '\\' } else { c })
                    .collect();
            }
        }
        if out.bytes().any(|b| matches!(b, 0x00..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f)) {
            out.retain(|c| !matches!(c, '\x00'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f'));
        }
        if contains_ascii_ci(&out, "0x2f") {
            out = replace_hex_lit_sep(&out, "0x2f", '/');
        }
        if contains_ascii_ci(&out, "0x5c") {
            out = replace_hex_lit_sep(&out, "0x5c", '\\');
        }
        if contains_ascii_ci(&out, "\\\\u00") || contains_ascii_ci(&out, "\\\\x") {
            out = DOUBLE_ESC_RE
                .replace_all(&out, |caps: &regex::Captures| {
                    if let Ok(code) = u8::from_str_radix(&caps[1], 16) {
                        if (0x20..=0x7E).contains(&code) {
                            return (code as char).to_string();
                        }
                    }
                    caps[0].to_string()
                })
                .into_owned();
        }
        if contains_ascii_ci(&out, "\\u00") || contains_ascii_ci(&out, "\\x") || out.contains('&') {
            out = unescape_carrier_escapes(zone, &out);
        }
        if let Cow::Owned(dec) = maybe_decode_utf16_leaf(&out) {
            out = dec;
        }
        if out == prev {
            break;
        }
    }
    if !skip_fold {
        if let Cow::Owned(folded) = fold_syntax_obfuscation(&out) {
            out = folded;
        }
    }
    Cow::Owned(out)
}

fn is_luhn_valid(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut total = 0u32;
    let mut alt = false;
    for b in digits.bytes().rev() {
        let mut d = (b - b'0') as u32;
        if alt {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
        alt = !alt;
    }
    total % 10 == 0
}

pub fn redact_pii<'a>(text: &'a str) -> Cow<'a, str> {
    if text.len() < 11 {
        return Cow::Borrowed(text);
    }
    let digit_cnt = text.bytes().filter(|b| b.is_ascii_digit()).count();
    let has_kw = PII_KEYWORDS_AC.is_match(text);
    if !has_kw && digit_cnt < 9 {
        return Cow::Borrowed(text);
    }
    let mut out: Cow<'a, str> = Cow::Borrowed(text);
    if has_kw {
        if contains_ascii_ci(&out, "bearer ") {
            if let Cow::Owned(s) = BEARER_RE.replace_all(&out, |caps: &regex::Captures| {
                let tok = &caps[2];
                if EXPLOIT_META_RE.is_match(tok) {
                    caps[0].to_string()
                } else {
                    format!("{}REDACTED_SECRET", &caps[1])
                }
            }) {
                out = Cow::Owned(s);
            }
        }
        if contains_ascii_ci(&out, "basic ") {
            if let Cow::Owned(s) = BASIC_AUTH_RE.replace_all(&out, |caps: &regex::Captures| {
                let tok = &caps[2];
                if !BASIC_TOK_RE.is_match(tok) || EXPLOIT_META_RE.is_match(tok) {
                    caps[0].to_string()
                } else {
                    format!("{}REDACTED_SECRET", &caps[1])
                }
            }) {
                out = Cow::Owned(s);
            }
        }
        if contains_ascii_ci(&out, "password")
            || contains_ascii_ci(&out, "passwd")
            || contains_ascii_ci(&out, "client_secret")
            || contains_ascii_ci(&out, "api_key")
            || contains_ascii_ci(&out, "access_token")
            || contains_ascii_ci(&out, "refresh_token")
        {
            if let Cow::Owned(s) = SENSITIVE_JSON_KV_RE.replace_all(&out, |caps: &regex::Captures| {
                let val = &caps[2];
                if val == "REDACTED_SECRET" || EXPLOIT_META_RE.is_match(val) {
                    caps[0].to_string()
                } else {
                    format!("{}REDACTED_SECRET{}", &caps[1], &caps[3])
                }
            }) {
                out = Cow::Owned(s);
            }
            if let Cow::Owned(s) = SENSITIVE_FORM_KV_RE.replace_all(&out, |caps: &regex::Captures| {
                let val = &caps[2];
                if val == "REDACTED_SECRET" || EXPLOIT_META_RE.is_match(val) {
                    caps[0].to_string()
                } else {
                    format!("{}=REDACTED_SECRET", &caps[1])
                }
            }) {
                out = Cow::Owned(s);
            }
        }
        if out.contains("eyJ") {
            if let Cow::Owned(s) = JWT_RE.replace_all(&out, "REDACTED_JWT") {
                out = Cow::Owned(s);
            }
        }
        if out.len() >= 20
            && (out.contains("AKIA") || out.contains("ASIA") || out.contains("AGPA") || out.contains("AIDA"))
        {
            if let Cow::Owned(s) = AWS_KEY_RE.replace_all(&out, "REDACTED_SECRET") {
                out = Cow::Owned(s);
            }
        }
    }
    if digit_cnt >= 9 && out.contains('-') {
        if let Cow::Owned(s) = SSN_RE.replace_all(&out, "REDACTED_SSN") {
            out = Cow::Owned(s);
        }
    }
    if digit_cnt >= 13 && out.len() >= 13 {
        let src = out.as_ref();
        let bytes = src.as_bytes();
        let mut rebuilt = String::new();
        let mut last = 0usize;
        for m in PAN_RE.find_iter(src) {
            let prev_digit = m.start() > 0 && bytes[m.start() - 1].is_ascii_digit();
            let next_digit = m.end() < bytes.len() && bytes[m.end()].is_ascii_digit();
            if !prev_digit && !next_digit {
                let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
                if is_luhn_valid(&digits) {
                    if rebuilt.is_empty() {
                        rebuilt.reserve(src.len());
                    }
                    rebuilt.push_str(&src[last..m.start()]);
                    rebuilt.push_str("REDACTED_CC");
                    last = m.end();
                }
            }
        }
        if last > 0 {
            rebuilt.push_str(&src[last..]);
            out = Cow::Owned(rebuilt);
        }
    }
    out
}

pub fn safe_log_snippet(text: &str, max_len: usize) -> String {
    if text.is_empty() {
        return String::new();
    }
    let cleaned = redact_pii(text);
    let mut escaped = String::with_capacity(cleaned.len().min(max_len + 16));
    for ch in cleaned.chars() {
        let code = ch as u32;
        match ch {
            '\r' => escaped.push_str("\\r"),
            '\n' => escaped.push_str("\\n"),
            '\t' => escaped.push_str("\\t"),
            _ if code < 0x20 || code == 0x7F => {
                escaped.push_str(&format!("\\x{code:02x}"));
            }
            _ => escaped.push(ch),
        }
    }
    let char_cnt = escaped.chars().count();
    if max_len > 3 && char_cnt > max_len {
        let end = escaped.char_indices().nth(max_len - 3).map(|(i, _)| i).unwrap_or(escaped.len());
        format!("{}...", &escaped[..end])
    } else if char_cnt > max_len {
        let end = escaped.char_indices().nth(max_len).map(|(i, _)| i).unwrap_or(escaped.len());
        escaped[..end].to_string()
    } else {
        escaped
    }
}

#[inline]
pub fn sha256_hex_prefix(input: &str, hex_len: usize) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let full = hex::encode(digest);
    full[..hex_len.min(full.len())].to_string()
}

pub fn parse_cookies(headers: &[(String, String)]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (hk, hv) in headers {
        if !hk.eq_ignore_ascii_case("cookie") || hv.is_empty() {
            continue;
        }
        for part in hv.split(';') {
            let p = part.trim();
            if let Some((k, v)) = p.split_once('=') {
                let kt = k.trim();
                if !kt.is_empty() {
                    out.insert(kt.to_string(), v.trim().to_string());
                }
            }
        }
    }
    out
}

pub fn extract_hashed_session_id(
    host: &str,
    path: &str,
    headers: &[(String, String)],
    raw_session: Option<&str>,
) -> Option<String> {
    if !path.contains(';') && headers.is_empty() && raw_session.is_none() {
        return None;
    }
    let mut tok = String::new();
    if path.contains(';') {
        if let Some(caps) = JSESSIONID_TOK_RE.captures(path) {
            tok = caps[1].to_string();
        }
    }
    if tok.is_empty() && !headers.is_empty() {
        for (hk, hv) in headers {
            if hk.eq_ignore_ascii_case("cookie") {
                if let Some(caps) = COOKIE_SESS_RE.captures(hv) {
                    tok = caps[1].to_string();
                    break;
                }
            }
        }
    }
    if tok.is_empty() {
        if let Some(raw) = raw_session {
            let t = raw.trim();
            if let Some(stripped) = t.strip_prefix("sha256:") {
                return Some(stripped.chars().take(16).collect());
            }
            tok = t.to_string();
        }
    }
    if tok.is_empty() {
        return None;
    }
    Some(sha256_hex_prefix(&format!("{}:{tok}", host.to_ascii_lowercase()), 16))
}

pub fn extract_bearer_principal(headers: &[(String, String)], query: &str) -> Option<String> {
    let mut tok = String::new();
    if !headers.is_empty() {
        let mut auth = "";
        let mut api_hdr = "";
        for (hk, hv) in headers {
            if hk.eq_ignore_ascii_case("authorization") && auth.is_empty() {
                auth = hv.as_str();
            } else if API_TOKEN_HEADERS.iter().any(|h| hk.eq_ignore_ascii_case(h)) && api_hdr.is_empty() {
                api_hdr = hv.trim();
            }
        }
        let auth_cut = if auth.len() > 8192 {
            auth.char_indices().nth(8192).map(|(i, _)| &auth[..i]).unwrap_or(auth)
        } else {
            auth
        };
        if let Some(caps) = BEARER_TOKEN_RE.captures(auth_cut) {
            tok = caps[1].to_string();
        } else if !api_hdr.is_empty() && API_TOKEN_RE.is_match(api_hdr) {
            tok = api_hdr.to_string();
        }
    }
    if tok.is_empty() && !query.is_empty() {
        let ql = query.to_ascii_lowercase();
        if ql.contains("token") || ql.contains("key") {
            for (k, v) in form_urlencoded::parse(query.as_bytes()) {
                let kl = k.to_ascii_lowercase();
                if API_TOKEN_QUERY_KEYS.contains(&kl.as_str()) {
                    let cand = v.trim();
                    if !cand.is_empty() && API_TOKEN_RE.is_match(cand) {
                        tok = cand.to_string();
                        break;
                    }
                }
            }
        }
    }
    if tok.is_empty() {
        return None;
    }
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() == 3 && !parts[1].is_empty() {
        let seg = parts[1].trim_end_matches('=');
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(seg) {
            if let Ok(Value::Object(claims)) = serde_json::from_slice::<Value>(&decoded) {
                if let Some(Value::String(sub)) = claims.get("sub") {
                    if !sub.is_empty() {
                        let iss = claims.get("iss").and_then(|v| v.as_str()).unwrap_or("");
                        let ident = format!("{iss}|{sub}");
                        return Some(format!("bearer:jwt:{}", sha256_hex_prefix(&ident, 16)));
                    }
                }
            }
        }
    }
    Some(format!("bearer:opq:{}", sha256_hex_prefix(&format!("token|{tok}"), 16)))
}

pub fn id_entropy_bits(res_id: &str) -> f64 {
    if res_id.is_empty() || res_id.bytes().all(|b| b.is_ascii_digit()) {
        return 0.0;
    }
    let core: Cow<'_, str> = if SEG_UUID_RE.is_match(res_id) {
        Cow::Owned(res_id.replace('-', ""))
    } else {
        Cow::Borrowed(res_id)
    };
    let core_s = core.as_ref();
    let n = if core_s.is_ascii() {
        core_s.len()
    } else {
        core_s.chars().count()
    };
    if n < 16 {
        return 0.0;
    }
    let has_digit = core_s.chars().any(|c| c.is_ascii_digit());
    let has_alpha = core_s.chars().any(|c| c.is_alphabetic());
    if !(has_digit && has_alpha) {
        return 0.0;
    }
    (n as f64) * shannon_entropy(core_s)
}

#[inline]
pub fn shannon_entropy(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    if text.is_ascii() {
        let mut counts = [0u32; 128];
        let bytes = text.as_bytes();
        for &b in bytes {
            counts[b as usize] += 1;
        }
        let nf = bytes.len() as f64;
        let mut ent = 0.0_f64;
        for &c in &counts {
            if c > 0 {
                let p = c as f64 / nf;
                ent -= p * p.log2();
            }
        }
        return ent;
    }
    let mut counts: ahash::AHashMap<char, u32> = ahash::AHashMap::new();
    let mut n = 0usize;
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        n += 1;
    }
    let nf = n as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / nf;
            -p * p.log2()
        })
        .sum()
}

pub fn decompress_bounded(raw: &[u8], content_encoding: &str, max_out: usize) -> (Option<Vec<u8>>, bool) {
    let enc = content_encoding
        .split_once(',')
        .map(|(a, _)| a)
        .unwrap_or(content_encoding)
        .trim()
        .to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" || raw.is_empty() {
        let take = raw.len().min(max_out);
        return (if take > 0 { Some(raw[..take].to_vec()) } else { None }, true);
    }
    if enc == "gzip" || enc == "x-gzip" {
        let mut dec = GzDecoder::new(raw).take(max_out as u64);
        let mut out = Vec::new();
        return match dec.read_to_end(&mut out) {
            Ok(_) if !out.is_empty() => (Some(out), true),
            _ => (None, false),
        };
    }
    if enc == "deflate" {
        let mut dec1 = ZlibDecoder::new(raw).take(max_out as u64);
        let mut out1 = Vec::new();
        if dec1.read_to_end(&mut out1).is_ok() && !out1.is_empty() {
            return (Some(out1), true);
        }
        let mut dec2 = DeflateDecoder::new(raw).take(max_out as u64);
        let mut out2 = Vec::new();
        if dec2.read_to_end(&mut out2).is_ok() && !out2.is_empty() {
            return (Some(out2), true);
        }
        return (None, false);
    }
    if enc == "br" {
        let mut dec = brotli::Decompressor::new(raw, 4096).take(max_out as u64);
        let mut out = Vec::new();
        return match dec.read_to_end(&mut out) {
            Ok(_) if !out.is_empty() => (Some(out), true),
            _ => (None, false),
        };
    }
    let take = raw.len().min(max_out);
    (Some(raw[..take].to_vec()), true)
}

fn extract_decoded_data_uris<'a>(val: &'a str) -> (Cow<'a, str>, Vec<String>) {
    if !contains_ascii_ci(val, "base64,") {
        return (Cow::Borrowed(val), Vec::new());
    }
    let mut decoded_parts = Vec::new();
    let masked = ACTIVE_DATA_URI_RE
        .replace_all(val, |caps: &regex::Captures| {
            let mime = &caps[1];
            let mut b64_raw = caps[2]
                .trim()
                .replace(['\r', '\n', '\t'], "")
                .replace(' ', "+");
            while b64_raw.ends_with('=') {
                b64_raw.pop();
            }
            if let Ok(raw) = STANDARD_NO_PAD
                .decode(&b64_raw)
                .or_else(|_| STANDARD.decode(&b64_raw))
                .or_else(|_| URL_SAFE.decode(&b64_raw))
            {
                if !raw.is_empty() {
                    let text = decode_http_body(&raw[..raw.len().min(8192)], "");
                    if !text.trim().is_empty() {
                        decoded_parts.push(text);
                        return format!("data:{mime};base64,[DECODED]");
                    }
                }
            }
            caps[0].to_string()
        });
    (masked, decoded_parts)
}

fn json_leaf_priority(item: &(String, String)) -> (u8, usize) {
    let (zone, val) = item;
    let tier = if zone.starts_with("JSON_KEY:") {
        3
    } else if EXPLOIT_META_RE.is_match(val) {
        2
    } else {
        1
    };
    let end = val.char_indices().nth(512).map(|(i, _)| i).unwrap_or(val.len());
    let meta_cnt = val[..end]
        .bytes()
        .filter(|&b| {
            matches!(
                b,
                b'\'' | b'"' | b'<' | b'>' | b';' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\' | b'(' | b')' | b'[' | b']'
            )
        })
        .count();
    (tier, meta_cnt)
}

fn collect_json_leaves(
    obj: &Value,
    prefix: &str,
    out: &mut Vec<(String, String)>,
    limit: usize,
    depth: usize,
) {
    if out.len() >= limit || depth > 14 {
        return;
    }
    match obj {
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= limit {
                    break;
                }
                let kp = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                let is_susp_key = k.starts_with("__")
                    || k.starts_with('$')
                    || k.contains("..")
                    || (k == "prototype" && kp.ends_with("constructor.prototype"))
                    || (k == "constructor" && matches!(v, Value::Object(m) if m.contains_key("prototype")))
                    || PROTO_OR_MONGO_KEY_RE.is_match(k)
                    || PROTO_OR_MONGO_KEY_RE.is_match(&kp)
                    || EXPLOIT_META_RE.is_match(k);
                if is_susp_key {
                    let v_raw = serde_json::to_string(v).unwrap_or_default();
                    let v_end = v_raw.char_indices().nth(160).map(|(i, _)| i).unwrap_or(v_raw.len());
                    out.push((format!("JSON_KEY:{kp}"), format!("\"{k}\": {}", &v_raw[..v_end])));
                }
                collect_json_leaves(v, &kp, out, limit, depth + 1);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(32) {
                if out.len() >= limit {
                    break;
                }
                collect_json_leaves(item, prefix, out, limit, depth + 1);
            }
        }
        Value::String(s) if !s.is_empty() => {
            let st = s.trim();
            if depth < 6
                && st.len() >= 4
                && ((st.starts_with('{') && st.ends_with('}')) || (st.starts_with('[') && st.ends_with(']')))
            {
                if let Ok(nested) = serde_json::from_str::<Value>(st) {
                    collect_json_leaves(&nested, prefix, out, limit, depth + 1);
                    return;
                }
            }
            let z = if prefix.is_empty() {
                "body:root".to_string()
            } else {
                format!("body:{prefix}")
            };
            out.push((z, s.clone()));
        }
        _ => {}
    }
}

/// Lightweight streaming XML leaf extractor matching ElementTree behavior (skips DOCTYPE/ENTITY).
fn collect_xml_leaves(raw_xml: &str, out: &mut Vec<(String, String)>, limit: usize) -> bool {
    let s = raw_xml.trim_start_matches('\u{feff}');
    let low = s.to_ascii_lowercase();
    if low.contains("<!doctype") || low.contains("<!entity") {
        return false;
    }
    let mut stack: Vec<String> = Vec::new();
    let mut i = 0usize;
    let bytes = s.as_bytes();
    while i < bytes.len() && out.len() < limit {
        if bytes[i] == b'<' {
            let Some(rel_gt) = memchr::memchr(b'>', &bytes[i + 1..]) else {
                return false;
            };
            let tag_inner = s[i + 1..i + 1 + rel_gt].trim();
            i += rel_gt + 2;
            if tag_inner.starts_with('?') || tag_inner.starts_with('!') {
                continue;
            }
            if let Some(closing) = tag_inner.strip_prefix('/') {
                let _ = closing;
                stack.pop();
                continue;
            }
            let self_closing = tag_inner.ends_with('/');
            let body_part = tag_inner.trim_end_matches('/').trim();
            let (raw_name, rest_attrs) = match body_part.find(|c: char| c.is_ascii_whitespace()) {
                Some(sp) => (&body_part[..sp], body_part[sp..].trim()),
                None => (body_part, ""),
            };
            let tag_short = raw_name.rsplit_once(':').map(|(_, t)| t).unwrap_or(raw_name);
            let tag_clean = tag_short.rsplit_once('}').map(|(_, t)| t).unwrap_or(tag_short);
            if !rest_attrs.is_empty() {
                parse_xml_attrs(tag_clean, rest_attrs, out, limit);
            }
            if !self_closing {
                stack.push(tag_clean.to_string());
            }
        } else {
            let next_lt = memchr::memchr(b'<', &bytes[i..]).unwrap_or(bytes.len() - i);
            let txt = s[i..i + next_lt].trim();
            if !txt.is_empty() {
                if let Some(tag) = stack.last() {
                    let dec = html_unescape_basic(txt);
                    if !dec.is_empty() && out.len() < limit {
                        out.push((format!("XML:{tag}"), dec));
                    }
                }
            }
            i += next_lt;
        }
    }
    !out.is_empty()
}

fn parse_xml_attrs(tag: &str, attrs: &str, out: &mut Vec<(String, String)>, limit: usize) {
    let mut s = attrs;
    while !s.is_empty() && out.len() < limit {
        s = s.trim_start();
        let Some(eq) = s.find('=') else { break };
        let ak = s[..eq].trim();
        let ak_short = ak.rsplit_once(':').map(|(_, t)| t).unwrap_or(ak);
        let ak_clean = ak_short.rsplit_once('}').map(|(_, t)| t).unwrap_or(ak_short);
        s = s[eq + 1..].trim_start();
        let (val, rest) = if let Some(q) = s.chars().next().filter(|&c| c == '"' || c == '\'') {
            let tail = &s[1..];
            match tail.find(q) {
                Some(end) => (&tail[..end], &tail[end + 1..]),
                None => (tail, ""),
            }
        } else {
            match s.find(|c: char| c.is_ascii_whitespace()) {
                Some(sp) => (&s[..sp], &s[sp..]),
                None => (s, ""),
            }
        };
        s = rest;
        let akl = ak_clean.to_ascii_lowercase();
        if matches!(akl.as_str(), "type" | "encodingstyle" | "mustunderstand" | "actor")
            || ak.starts_with("xmlns")
        {
            continue;
        }
        let dec = html_unescape_basic(val.trim());
        if !dec.is_empty() {
            out.push((format!("XML_ATTR:{tag}.{ak_clean}"), dec));
        }
    }
}

pub fn parse_multipart_parts_detailed(
    content_type: &str,
    body: &str,
    max_parts: usize,
) -> Vec<(String, String, String, String)> {
    if body.is_empty() {
        return Vec::new();
    }
    let mut boundary = String::new();
    if !content_type.is_empty() {
        if let Some(caps) = BOUNDARY_RE.captures(content_type) {
            boundary = caps
                .get(1)
                .or_else(|| caps.get(2))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
        }
    }
    if boundary.is_empty()
        && body.starts_with("--")
        && body[..body.floor_char_boundary(512)].contains("Content-Disposition:")
    {
        let first_line = body.split_once('\n').map(|(a, _)| a).unwrap_or(body).trim_end_matches('\r');
        if first_line.len() > 2 {
            boundary = first_line[2..].trim().to_string();
        }
    }
    if boundary.is_empty() {
        return Vec::new();
    }
    let delim = format!("--{boundary}");
    let mut parts = Vec::new();
    for chunk in body.split(&delim).skip(1).take(max_parts + 1) {
        if chunk.is_empty() || chunk.starts_with("--") {
            continue;
        }
        let chunk = chunk.trim_start_matches(['\r', '\n']);
        let (hdr_block, part_body) = if let Some((h, b)) = chunk.split_once("\r\n\r\n") {
            (h, b)
        } else if let Some((h, b)) = chunk.split_once("\n\n") {
            (h, b)
        } else {
            continue;
        };
        let part_body = part_body.trim_end_matches(['\r', '\n']);
        let fname = CD_NAME_RE
            .captures(hdr_block)
            .map(|c| c[1].to_string())
            .unwrap_or_else(|| "part".to_string());
        fn unescape_quoted_pair(s: &str) -> String {
            if !s.contains('\\') {
                return s.to_string();
            }
            let mut out = String::with_capacity(s.len());
            let mut chars = s.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(&nx) = chars.peek() {
                        if nx == '"' || nx == '\\' {
                            out.push(nx);
                            chars.next();
                            continue;
                        }
                    }
                }
                out.push(c);
            }
            out
        }

        fn decode_rfc2047(s: &str) -> String {
            if !s.contains("=?") {
                return s.to_string();
            }
            RFC2047_WORD_RE
                .replace_all(s, |caps: &regex::Captures| {
                    let kind = &caps[2];
                    let data = &caps[3];
                    if kind.eq_ignore_ascii_case("b") {
                        let unpad = data.trim_end_matches('=');
                        if let Ok(raw) = STANDARD_NO_PAD.decode(unpad).or_else(|_| STANDARD.decode(data)) {
                            return String::from_utf8_lossy(&raw).into_owned();
                        }
                    } else if kind.eq_ignore_ascii_case("q") {
                        let mut bytes = Vec::with_capacity(data.len());
                        let db = data.as_bytes();
                        let mut i = 0;
                        while i < db.len() {
                            if db[i] == b'_' {
                                bytes.push(b' ');
                                i += 1;
                            } else if db[i] == b'=' && i + 2 < db.len() {
                                if let (Some(h), Some(l)) = (
                                    (db[i + 1] as char).to_digit(16),
                                    (db[i + 2] as char).to_digit(16),
                                ) {
                                    bytes.push(((h << 4) | l) as u8);
                                    i += 3;
                                    continue;
                                }
                                bytes.push(db[i]);
                                i += 1;
                            } else {
                                bytes.push(db[i]);
                                i += 1;
                            }
                        }
                        return String::from_utf8_lossy(&bytes).into_owned();
                    }
                    caps[0].to_string()
                })
                .into_owned()
        }

        let mut fn_vals: Vec<String> = Vec::new();
        for caps in CD_FILENAME_ALL_RE.captures_iter(hdr_block) {
            let suffix = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            if suffix.starts_with('*') && suffix.len() > 1 && suffix.as_bytes()[1].is_ascii_digit() {
                continue;
            }
            let raw_fn = caps
                .get(2)
                .or_else(|| caps.get(3))
                .or_else(|| caps.get(4))
                .map(|m| unescape_quoted_pair(m.as_str().trim()))
                .unwrap_or_default();
            let decoded = if suffix == "*" {
                if let Some((_, right)) = raw_fn.split_once("''") {
                    percent_decode(right)
                } else {
                    percent_decode(&raw_fn)
                }
            } else {
                raw_fn
            };
            let decoded = decode_rfc2047(&decoded);
            if !decoded.is_empty() && !fn_vals.contains(&decoded) {
                fn_vals.push(decoded);
            }
        }
        let mut cont_parts: Vec<(usize, bool, String)> = Vec::new();
        for caps in RFC2231_CONT_RE.captures_iter(hdr_block) {
            let idx_c = caps[1].parse::<usize>().unwrap_or(0);
            let is_ext_c = caps.get(2).is_some();
            let val_c = caps
                .get(3)
                .or_else(|| caps.get(4))
                .or_else(|| caps.get(5))
                .map(|m| unescape_quoted_pair(m.as_str().trim()))
                .unwrap_or_default();
            cont_parts.push((idx_c, is_ext_c, val_c));
        }
        if !cont_parts.is_empty() {
            cont_parts.sort_by_key(|t| t.0);
            let any_ext = cont_parts.iter().any(|t| t.1);
            let mut joined: String = cont_parts.into_iter().map(|t| t.2).collect();
            if any_ext {
                joined = if let Some((_, right)) = joined.split_once("''") {
                    percent_decode(right)
                } else {
                    percent_decode(&joined)
                };
            }
            let joined = decode_rfc2047(&joined);
            if !joined.is_empty() && !fn_vals.contains(&joined) {
                fn_vals.push(joined);
            }
        }
        let filename = fn_vals.join("\n");
        let part_ct = PART_CT_RE
            .captures(hdr_block)
            .map(|c| c[1].trim().to_string())
            .unwrap_or_default();
        parts.push((fname, filename, part_ct, part_body.to_string()));
        if parts.len() >= max_parts {
            break;
        }
    }
    parts
}

pub fn extract_payload_leaves(
    event: &RequestEvent,
    max_leaves: usize,
    body_override: Option<&str>,
) -> Vec<(String, String)> {
    let mut leaves: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    fn add_leaf(
        leaves: &mut Vec<(String, String)>,
        seen: &mut HashSet<(String, String)>,
        max_leaves: usize,
        zone: &str,
        val: &str,
    ) {
        if leaves.len() >= max_leaves || val.is_empty() {
            return;
        }
        let (pre_masked, pre_dec) = extract_decoded_data_uris(val);
        let canon = canonicalize_leaf(zone, pre_masked.as_ref(), 4);
        let (masked, post_dec) = extract_decoded_data_uris(canon.as_ref());
        let cleaned = redact_pii(masked.as_ref());
        let cleaned_s = cleaned.as_ref();
        let head_len = cleaned_s.char_indices().nth(512).map(|(i, _)| i).unwrap_or(cleaned_s.len());
        let key = (zone.to_string(), cleaned_s[..head_len].to_string());
        if seen.insert(key) {
            leaves.push((zone.to_string(), cleaned_s.to_string()));
        }
        for dec in pre_dec.into_iter().chain(post_dec.into_iter()) {
            if leaves.len() >= max_leaves {
                break;
            }
            let dz = format!("DATA_URI_DECODED:{zone}");
            let dec_canon = canonicalize_leaf(&dz, &dec, 4);
            let dec_clean = redact_pii(dec_canon.as_ref());
            let dec_s = dec_clean.as_ref();
            let dh = dec_s.char_indices().nth(512).map(|(i, _)| i).unwrap_or(dec_s.len());
            let dkey = (dz.clone(), dec_s[..dh].to_string());
            if seen.insert(dkey) {
                leaves.push((dz, dec_s.to_string()));
            }
        }
        if leaves.len() < max_leaves
            && !zone.starts_with("DATA_URI_DECODED:")
            && !zone.starts_with("B64_DECODED:")
            && !zone.starts_with("MULTIPART_MISMATCH:")
            && !zone.starts_with("REQUEST_HEADERS:")
        {
            let mut b64_txt = decode_opportunistic_b64(cleaned_s);
            if b64_txt.is_none()
                && val.contains(' ')
                && val.len() >= 20
                && (zone.starts_with("ARGS_GET:") || zone.starts_with("ARGS_POST:"))
            {
                b64_txt = decode_opportunistic_b64(&val.replace(' ', "+"));
            }
            if let Some(bt_full) = b64_txt {
                let bt = bt_full.trim();
                let mut pushed_json = false;
                if (bt.starts_with('{') && bt.ends_with('}')) || (bt.starts_with('[') && bt.ends_with(']')) {
                    if let Ok(parsed_b64) = serde_json::from_str::<Value>(bt) {
                        let mut tmp_b64 = Vec::new();
                        collect_json_leaves(&parsed_b64, "", &mut tmp_b64, 16, 0);
                        if !tmp_b64.is_empty() {
                            pushed_json = true;
                            for (bz, bv) in tmp_b64 {
                                if leaves.len() >= max_leaves {
                                    break;
                                }
                                let dz = format!("B64_DECODED:{bz}");
                                let dcanon_c = canonicalize_leaf(&dz, &bv, 4);
                                let dcanon = redact_pii(dcanon_c.as_ref());
                                let d_s = dcanon.as_ref();
                                let dh = d_s.char_indices().nth(512).map(|(i, _)| i).unwrap_or(d_s.len());
                                let dkey = (dz.clone(), d_s[..dh].to_string());
                                if seen.insert(dkey) {
                                    leaves.push((dz, d_s.to_string()));
                                }
                            }
                        }
                    }
                }
                if !pushed_json && leaves.len() < max_leaves {
                    let dz = format!("B64_DECODED:{zone}");
                    let dcanon_c = canonicalize_leaf(&dz, &bt_full, 4);
                    let dcanon = redact_pii(dcanon_c.as_ref());
                    let d_s = dcanon.as_ref();
                    let dh = d_s.char_indices().nth(512).map(|(i, _)| i).unwrap_or(d_s.len());
                    let dkey = (dz.clone(), d_s[..dh].to_string());
                    if seen.insert(dkey) {
                        leaves.push((dz, d_s.to_string()));
                    }
                }
            }
        }
    }
    macro_rules! add {
        ($z:expr, $v:expr $(,)?) => {
            add_leaf(&mut leaves, &mut seen, max_leaves, $z, $v)
        };
    }

    if !event.query.is_empty() {
        let q_pre = decode_overlong_utf8_slashes(&event.query);
        for (k, v) in form_urlencoded::parse(q_pre.as_bytes()) {
            let kr = k.as_ref();
            let vr = v.as_ref();
            if !kr.is_empty() && PROTO_OR_MONGO_KEY_RE.is_match(kr) {
                add!(&format!("JSON_KEY:{kr}"), kr);
            }
            if !kr.is_empty()
                && kr.bytes().any(|b| {
                    matches!(
                        b,
                        b'\'' | b'"' | b'<' | b'>' | b';' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\' | b'(' | b')'
                    )
                })
            {
                add!(&format!("ARGS_GET:{kr}"), &format!("{kr}={vr}"));
            }
            add!(&format!("ARGS_GET:{kr}"), vr);
        }
        if leaves.is_empty() {
            add!("QUERY_STRING", &event.query);
        }
    }

    if has_suspect_path_chars(&event.path) {
        add!("REQUEST_URI", &event.path);
        let cleaned = JSESSIONID_RE.replace_all(&event.path, "");
        for seg in cleaned.split('/') {
            if leaves.len() >= max_leaves {
                break;
            }
            if (20..=512).contains(&seg.len()) {
                let unq = if seg.contains('%') {
                    percent_decode(seg)
                } else {
                    seg.to_string()
                };
                if let Some(dec_seg) = decode_opportunistic_b64(&unq) {
                    add!("B64_DECODED:REQUEST_URI", &dec_seg);
                }
            }
        }
    }

    let body_text = body_override.unwrap_or(event.body.as_str());
    if !body_text.is_empty() {
        let mut b = body_text.trim_start_matches('\u{feff}').trim();
        let ct_raw = event.header_ci("content-type").unwrap_or("");
        if is_binary_content_type(ct_raw) {
            b = "";
        }
        let is_multipart = ct_raw.to_ascii_lowercase().contains("multipart/form-data")
            || (ct_raw.is_empty()
                && b.starts_with("--")
                && b[..b.floor_char_boundary(512)].contains("Content-Disposition:"));
        if b.is_empty() {
            // skipped
        } else if is_multipart {
            let mp_parts = parse_multipart_parts_detailed(ct_raw, body_text, max_leaves);
            if !mp_parts.is_empty() {
                for (pname, pfile, p_ct, pbody) in mp_parts {
                    let fn_list: Vec<&str> = pfile.split('\n').filter(|f| !f.is_empty()).collect();
                    if !fn_list.is_empty() {
                        for fn_item in &fn_list {
                            add!(&format!("MULTIPART_FILENAME:{pname}"), fn_item);
                        }
                        if fn_list.len() >= 2 {
                            add!(
                                &format!("MULTIPART_MISMATCH:{pname}"),
                                &format!("duplicate_filenames={fn_list:?}"),
                            );
                        }
                    }
                    let pb_strip = pbody.trim_start_matches('\u{feff}').trim();
                    let head32 = pb_strip.chars().take(32).collect::<String>().to_ascii_lowercase();
                    let bin_magic = pbody.starts_with("%PDF-")
                        || pbody.starts_with("\u{89}PNG")
                        || pbody.as_bytes().starts_with(b"\x89PNG")
                        || pbody.starts_with("PK\x03\x04");
                    let starts_active = ACTIVE_MARKUP_PREFIXES.iter().any(|p| head32.starts_with(p))
                        || (!bin_magic
                            && pb_strip.starts_with('<')
                            && pb_strip.len() >= 8
                            && pb_strip
                                .as_bytes()
                                .get(1)
                                .map_or(false, |&c| c.is_ascii_alphabetic() || c == b'?' || c == b'!'));
                    let p_media = p_ct
                        .split_once(';')
                        .map(|(a, _)| a)
                        .unwrap_or(&p_ct)
                        .trim()
                        .to_ascii_lowercase();
                    if !pfile.is_empty()
                        && PASSIVE_EXT_RE.is_match(&pfile)
                        && (ACTIVE_SPOOF_MIMES.contains(&p_media.as_str()) || starts_active)
                    {
                        let head96: String = pb_strip.chars().take(96).collect();
                        add!(
                            &format!("MULTIPART_MISMATCH:{pname}"),
                            &format!("filename={pfile}; content-type={p_ct}; head={head96}"),
                        );
                    }
                    if !starts_active
                        && (is_binary_content_type(&p_ct) || (!pfile.is_empty() && bin_magic))
                    {
                        continue;
                    }
                    if (pb_strip.starts_with('{') && pb_strip.ends_with('}'))
                        || (pb_strip.starts_with('[') && pb_strip.ends_with(']'))
                    {
                        if let Ok(parsed) = serde_json::from_str::<Value>(pb_strip) {
                            let mut tmp = Vec::new();
                            collect_json_leaves(&parsed, &pname, &mut tmp, 256, 0);
                            if tmp.len() > max_leaves {
                                tmp.sort_by(|a, b| json_leaf_priority(b).cmp(&json_leaf_priority(a)));
                            }
                            for (z, v) in tmp.into_iter().take(max_leaves) {
                                add!(&z, &v);
                            }
                            continue;
                        }
                    }
                    if !pbody.is_empty() {
                        add!(&format!("MULTIPART:{pname}"), &pbody);
                    }
                }
            } else {
                add!("REQUEST_BODY", b);
            }
        } else if (b.starts_with('{') && b.ends_with('}')) || (b.starts_with('[') && b.ends_with(']')) {
            if let Ok(parsed) = serde_json::from_str::<Value>(b) {
                let mut tmp = Vec::new();
                collect_json_leaves(&parsed, "", &mut tmp, 256, 0);
                if tmp.len() > max_leaves {
                    tmp.sort_by(|a, b| json_leaf_priority(b).cmp(&json_leaf_priority(a)));
                }
                for (z, v) in tmp.into_iter().take(max_leaves) {
                    add!(&z, &v);
                    if z.to_ascii_lowercase().ends_with("query") && v.contains('{') && v.contains('}') {
                        for (g_idx, g_arg) in extract_graphql_string_args(&v, 16).into_iter().enumerate() {
                            add!(&format!("GRAPHQL_ARG:{g_idx}"), &g_arg);
                        }
                    }
                }
            } else {
                add!("REQUEST_BODY", b);
            }
        } else if (ct_raw.to_ascii_lowercase().contains("xml") || b.starts_with("<?xml")) && b.starts_with('<') {
            let mut tmp_xml = Vec::new();
            if collect_xml_leaves(b, &mut tmp_xml, max_leaves) {
                for (z, v) in tmp_xml {
                    add!(&z, &v);
                }
            } else {
                add!("REQUEST_BODY", b);
            }
        } else if b.contains('=') && !b.contains('\n') && !GQL_DOC_HEAD_RE.is_match(b) {
            let b_pre = decode_overlong_utf8_slashes(b);
            for (k, v) in form_urlencoded::parse(b_pre.as_bytes()) {
                let kr = k.as_ref();
                let vr = v.as_ref();
                if !kr.is_empty() && PROTO_OR_MONGO_KEY_RE.is_match(kr) {
                    add!(&format!("JSON_KEY:{kr}"), kr);
                }
                if !kr.is_empty()
                    && kr.bytes().any(|c| {
                        matches!(
                            c,
                            b'\'' | b'"' | b'<' | b'>' | b';' | b'`' | b'$' | b'{' | b'}' | b'|' | b'\\' | b'(' | b')'
                        )
                    })
                {
                    add!(&format!("ARGS_POST:{kr}"), &format!("{kr}={vr}"));
                }
                add!(&format!("ARGS_POST:{kr}"), vr);
            }
        } else {
            add!("REQUEST_BODY", b);
            if b.contains('{') && b.contains('}') {
                for (g_idx, g_arg) in extract_graphql_string_args(b, 16).into_iter().enumerate() {
                    add!(&format!("GRAPHQL_ARG:{g_idx}"), &g_arg);
                }
            }
        }
    }

    if !event.user_agent.is_empty() {
        add!("REQUEST_HEADERS:User-Agent", &event.user_agent);
    }

    for (hk, hv) in &event.headers {
        let hkl = hk.to_ascii_lowercase();
        if hkl.starts_with(':') || SKIP_HEADER_PREFIXES.iter().any(|p| hkl.starts_with(p)) {
            continue;
        }
        if SKIP_HEADERS.contains(&hkl.as_str()) && !SUSPECT_STD_HDR_RE.is_match(hv) {
            continue;
        }
        if hkl == "cookie" {
            for part in hv.split(';') {
                let Some((ck_r, cv_r)) = part.split_once('=') else {
                    continue;
                };
                let ck = ck_r.trim();
                let cv = cv_r.trim().trim_matches('"');
                if cv.is_empty() {
                    continue;
                }
                let ckl = ck.to_ascii_lowercase();
                if (OPAQUE_SESSION_COOKIES.contains(&ckl.as_str())
                    || ckl.starts_with("_ga_")
                    || ckl.starts_with("__host-")
                    || ckl.starts_with("__secure-"))
                    && !EXPLOIT_META_RE.is_match(cv)
                {
                    continue;
                }
                add!(&format!("COOKIES:{ck}"), cv);
            }
            continue;
        }
        if hkl == "amp-cache-transform" && SAFE_AMP_TRANSFORM_RE.is_match(hv.trim()) {
            continue;
        }
        add!(&format!("REQUEST_HEADERS:{hk}"), hv);
    }

    leaves
}

#[inline]
pub fn is_non_id_path_word(seg: &str) -> bool {
    if API_VERSION_SEG_RE.is_match(seg) {
        return true;
    }
    if seg.len() < 20
        && seg.chars().all(|c| c.is_alphabetic())
        && (seg.chars().all(|c| c.is_lowercase()) || seg.chars().all(|c| c.is_uppercase()))
    {
        return true;
    }
    false
}

#[inline]
fn is_candidate_token(val: &str) -> bool {
    if val.is_empty() || val.len() > 96 {
        return false;
    }
    let low = val.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "true" | "false" | "null" | "none" | "ok" | "error" | "success"
    ) {
        return false;
    }
    TOKEN_SCALAR_RE.is_match(val)
}

pub fn extract_response_tokens(
    body: &str,
    content_type: &str,
    max_bytes: usize,
    max_tokens: usize,
) -> Vec<(String, String)> {
    if body.is_empty() {
        return Vec::new();
    }
    let text = &body[..body.floor_char_boundary(max_bytes)];
    let stripped = text.trim_start();
    if stripped.is_empty() {
        return Vec::new();
    }
    let ct = content_type.to_ascii_lowercase();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    fn emit_tok(
        out: &mut Vec<(String, String)>,
        seen: &mut HashSet<(String, String)>,
        max_tokens: usize,
        spath: &str,
        val: &str,
    ) {
        if out.len() >= max_tokens || !is_candidate_token(val) {
            return;
        }
        let pair = (spath.to_string(), val.to_string());
        if seen.insert(pair.clone()) {
            out.push(pair);
        }
    }
    macro_rules! emit {
        ($p:expr, $v:expr $(,)?) => {
            emit_tok(&mut out, &mut seen, max_tokens, $p, $v)
        };
    }

    if ct.contains("json") || stripped.starts_with('{') || stripped.starts_with('[') {
        if let Ok(obj) = serde_json::from_str::<Value>(stripped) {
            let mut stack: Vec<(String, &Value, usize)> = vec![(String::new(), &obj, 0)];
            while let Some((spath, cur, depth)) = stack.pop() {
                if out.len() >= max_tokens || depth > 8 {
                    continue;
                }
                match cur {
                    Value::Object(map) => {
                        let items: Vec<_> = map.iter().collect();
                        for (k, v) in items.into_iter().rev() {
                            let child = if spath.is_empty() {
                                k.clone()
                            } else {
                                format!("{spath}.{k}")
                            };
                            stack.push((child, v, depth + 1));
                        }
                    }
                    Value::Array(arr) => {
                        let child = if spath.is_empty() {
                            "[]".to_string()
                        } else {
                            format!("{spath}[]")
                        };
                        for item in arr.iter().take(128).rev() {
                            stack.push((child.clone(), item, depth + 1));
                        }
                    }
                    Value::Bool(_) => {}
                    Value::Number(n) => {
                        if let Some(i) = n.as_i64() {
                            if i > 0 {
                                let p = if spath.is_empty() { "$" } else { &spath };
                                emit!(p, &i.to_string());
                            }
                        }
                    }
                    Value::String(s) => {
                        let st = s.trim();
                        if is_candidate_token(st) {
                            let p = if spath.is_empty() { "$" } else { &spath };
                            emit!(p, st);
                        } else if st.starts_with('/') && st.len() <= 256 {
                            for caps in HTML_ID_SEG_RE.captures_iter(st) {
                                let seg_val = &caps[1];
                                if !is_non_id_path_word(seg_val) {
                                    let p = if spath.is_empty() {
                                        "$.path".to_string()
                                    } else {
                                        format!("{spath}.path")
                                    };
                                    emit!(&p, seg_val);
                                }
                            }
                        }
                    }
                    Value::Null => {}
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    if (ct.contains("xml") || stripped.starts_with('<'))
        && !ct.contains("html")
        && !stripped[..stripped.floor_char_boundary(128)]
            .to_ascii_lowercase()
            .starts_with("<!doctype html")
        && !stripped[..stripped.floor_char_boundary(128)]
            .to_ascii_lowercase()
            .starts_with("<html")
        && !stripped[..stripped.floor_char_boundary(2048)]
            .to_ascii_uppercase()
            .contains("<!ENTITY")
    {
        let mut xtmp = Vec::new();
        if collect_xml_leaves(stripped, &mut xtmp, max_tokens) {
            for (z, v) in xtmp {
                let sp = z
                    .strip_prefix("XML_ATTR:")
                    .or_else(|| z.strip_prefix("XML:"))
                    .unwrap_or(&z);
                emit!(sp, v.trim());
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    for caps in HTML_URL_ATTR_RE.captures_iter(text) {
        if out.len() >= max_tokens {
            break;
        }
        let url_val = caps[1].trim();
        let (p_part, q_part) = split_path_query(url_val);
        for sm in HTML_ID_SEG_RE.captures_iter(p_part) {
            let seg_val = &sm[1];
            if !is_non_id_path_word(seg_val) {
                emit!("html.link", seg_val);
            }
        }
        if !q_part.is_empty() {
            for (k, v) in form_urlencoded::parse(q_part.as_bytes()) {
                let vt = v.trim();
                if !vt.is_empty() {
                    emit!(&format!("html.query.{k}"), vt);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multibyte_char_across_fixed_cut_points_never_panics() {
        // Prod 2026-12-30: a binary response starting with '<' had U+FFFD at bytes 127..130.
        for pad in [126usize, 127, 2046, 2047] {
            let body = format!("<{}\u{FFFD}\u{FFFD} rest", "a".repeat(pad));
            let _ = extract_response_tokens(&body, "application/xml", 1 << 20, 64);
            let _ = extract_response_tokens(&body, "", 129, 64);
            let mp = format!("--{}\u{20AC}Content-Disposition:", "b".repeat(pad.min(509)));
            let _ = parse_multipart_parts_detailed("", &mp, 64);
        }
        let _ = normalize_route("/data\u{20AC}x");
    }

    #[test]
    fn route_normalization_and_zone_tokens() {
        assert_eq!(normalize_route("/api/v1/orders/ORD-500000"), ("/api/v1/orders/{id}".into(), "ORD-500000".into()));
        assert_eq!(normalize_route("/missing-10"), ("/missing-10".into(), String::new()));
        assert_eq!(zone_token_id("JSON_KEY:constructor.prototype"), ZONE_TOKEN_JSON_KEY);
        assert_eq!(zone_token_id("DATA_URI_DECODED:MULTIPART_FILENAME:f"), ZONE_TOKEN_FILENAME);
        assert_eq!(zone_token_id("body:user.name"), ZONE_TOKEN_JSON_VAL);
        assert!(is_static_asset("GET", "/static/app.js", ""));
        assert!(!is_static_asset("GET", "/static/..%2fapp.js", ""));
    }

    #[test]
    fn v064_universal_canonicalization() {
        assert_eq!(canonicalize_leaf("ARGS_GET:p", "%fc%80%80%80%80%ae%fc%80%80%80%80%ae%c0/etc%c0/passwd", 2), "../etc/passwd");
        assert_eq!(canonicalize_leaf("ARGS_GET:p", "..%01%c0%5C..%01%c0%5Cetc%c0%5Cissue", 2), r"..\..\etc\issue");
        assert_eq!(canonicalize_leaf("ARGS_GET:p", "..%01%c1%1cetc%c1%1cissue", 2), r"..\etc\issue");
        assert_eq!(canonicalize_leaf("ARGS_GET:p", "..%01%u2215..%01%u2215etc%u2215issue", 2), "../../etc/issue");
        assert_eq!(canonicalize_leaf("ARGS_GET:p", "%uff0e%uff0e/etc/issue", 2), "../etc/issue");
        assert_eq!(canonicalize_leaf("ARGS_GET:p", "..%010x2f..%010x2fetc0x2fpasswd", 2), "../../etc/passwd");
        assert_eq!(
            canonicalize_leaf("ARGS_GET:p", "..%010x5cwindows0x5csystem320x5cdrivers0x5cetc0x5chosts", 2),
            r"..\windows\system32\drivers\etc\hosts"
        );
        assert_eq!(
            canonicalize_leaf("ARGS_GET:p", "$u/bin$u/cat$u $u/etc$u/passwd$u", 2),
            "/bin/cat /etc/passwd"
        );
    }

    #[test]
    fn borrow_first_fast_paths_do_not_allocate() {
        assert!(matches!(canonicalize_leaf("ARGS_GET:q", "page1", 2), Cow::Borrowed("page1")));
        assert!(matches!(redact_pii("hello world regular search query"), Cow::Borrowed(_)));
        assert_eq!(redact_pii("Bearer eyJhbGciOiJIUzI1NiJ9.abcdefgh.ijklmnop"), "Bearer REDACTED_SECRET");
        assert_eq!(redact_pii("tok=eyJhbGciOiJIUzI1NiJ9.abcdefgh.ijklmnop"), "tok=REDACTED_JWT");
        let pz = ParsedZone::parse("DATA_URI_DECODED:MULTIPART_FILENAME:avatar");
        assert_eq!(pz.carrier, ZoneCarrier::DataUriDecoded);
        assert_eq!(pz.kind, ZoneKind::MultipartFilename);
        assert_eq!(pz.target, "avatar");
        assert_eq!(pz.token_id(), ZONE_TOKEN_FILENAME);
        let ent = shannon_entropy("abcd");
        assert!((ent - 2.0).abs() < 1e-9);
    }
}
