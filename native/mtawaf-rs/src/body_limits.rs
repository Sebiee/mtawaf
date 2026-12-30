//! Request body size limits (config section `body_limits`). Matches `src/mtawaf/engines/body_limits.py`.
//!
//! Active unless `mode: off`. `log` adds a 0.45 reason; `reject` adds a 0.95 reason and asks for 413.

use crate::normalizer::{is_binary_content_type, is_static_asset, safe_log_snippet, BOUNDARY_RE};
use crate::policy::parse_yaml_section;
use crate::schema::{Reason, RequestEvent};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::LazyLock;

const BINARY_MAGIC: &[&[u8]] = &[b"%PDF-", b"\x89PNG", b"PK\x03\x04", b"GIF87a", b"GIF89a", b"\xff\xd8\xff"];
const ACTIVE_MARKUP_BYTES: &[&[u8]] = &[
    b"<?xml", b"<svg", b"<!doctype", b"<!entity", b"<html", b"<script", b"<?php", b"<%", b"<jsp:",
];
/// Binary multipart parts larger than this are replaced by a placeholder.
const MULTIPART_BINARY_KEEP_BYTES: usize = 4096;

static PART_CT_RE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"(?im)^content-type:\s*([^\r\n]+)").unwrap());
static PART_FILENAME_RE: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r#"(?i)\bfilename="([^"]*)""#).unwrap());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BodyLimitMode {
    Off,
    #[default]
    Log,
    Reject,
}

impl BodyLimitMode {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            BodyLimitMode::Off => "off",
            BodyLimitMode::Log => "log",
            BodyLimitMode::Reject => "reject",
        }
    }

    #[inline]
    pub fn from_str_lossy(s: &str) -> Self {
        let t = s.trim();
        if t.eq_ignore_ascii_case("off") {
            BodyLimitMode::Off
        } else if t.eq_ignore_ascii_case("reject") {
            BodyLimitMode::Reject
        } else {
            BodyLimitMode::Log
        }
    }
}

impl Serialize for BodyLimitMode {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for BodyLimitMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // YAML `off` without quotes is a boolean false in YAML 1.1 parsers; accept both.
        let v = serde_yaml::Value::deserialize(deserializer)?;
        Ok(match v {
            serde_yaml::Value::Bool(false) => BodyLimitMode::Off,
            serde_yaml::Value::String(s) => BodyLimitMode::from_str_lossy(&s),
            _ => BodyLimitMode::Log,
        })
    }
}

/// Rebuilds a multipart body with large binary parts replaced by `[binary-omitted]`.
/// Returns the rebuilt body and the combined size of the text (non-binary) fields.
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

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct RawBodyLimitsConfig {
    mode: BodyLimitMode,
    default_kib: usize,
    multipart_kib: usize,
    max_fields_kib: usize,
    exceptions_kib: HashMap<String, usize>,
}

impl Default for RawBodyLimitsConfig {
    fn default() -> Self {
        Self {
            mode: BodyLimitMode::Log,
            default_kib: 128,
            multipart_kib: 8192,
            max_fields_kib: 512,
            exceptions_kib: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BodyLimits {
    pub mode: BodyLimitMode,
    pub default_kib: usize,
    pub multipart_kib: usize,
    pub max_fields_kib: usize,
    pub exceptions_kib: HashMap<String, usize>,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self::from_raw(RawBodyLimitsConfig::default())
    }
}

impl BodyLimits {
    fn from_raw(raw: RawBodyLimitsConfig) -> Self {
        let def_kib = raw.default_kib.max(1);
        Self {
            mode: raw.mode,
            default_kib: def_kib,
            multipart_kib: raw.multipart_kib.max(def_kib),
            max_fields_kib: raw.max_fields_kib.max(1),
            exceptions_kib: raw.exceptions_kib.into_iter().filter(|(k, _)| !k.is_empty()).collect(),
        }
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        Self::from_raw(parse_yaml_section(val))
    }

    pub fn from_json(map: &Map<String, Value>) -> Self {
        let raw: RawBodyLimitsConfig = serde_json::from_value(Value::Object(map.clone())).unwrap_or_default();
        Self::from_raw(raw)
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.mode != BodyLimitMode::Off
    }

    /// Limit for a path (without query; `;params` are ignored) and content type.
    #[inline]
    pub fn body_limit_bytes(&self, path: &str, content_type: &str) -> usize {
        let base_path = path.split_once(';').map(|(a, _)| a).unwrap_or(path);
        if let Some(&exc_kib) = self.exceptions_kib.get(base_path) {
            if content_type.to_ascii_lowercase().contains("multipart/form-data") {
                return self.multipart_kib * 1024;
            }
            return self.default_kib.max(exc_kib) * 1024;
        }
        self.default_kib * 1024
    }

    /// How much of a request body ext_proc buffers: at least `default_max`, more on exception paths.
    #[inline]
    pub fn stream_buffer_limit_bytes(&self, event: &RequestEvent, default_max: usize) -> usize {
        if !self.is_active() {
            return default_max;
        }
        let ct = event.header_ci("content-type").unwrap_or("");
        default_max.max(self.body_limit_bytes(&event.path, ct))
    }

    fn reason_score(&self) -> f64 {
        if self.mode == BodyLimitMode::Reject {
            0.95
        } else {
            0.45
        }
    }

    /// Checks the request body. Returns the deny status (413 in reject mode) and the reasons.
    /// `total_raw_body_len` is the size Envoy received when the buffered body was cut.
    pub fn check(
        &self,
        event: &RequestEvent,
        total_raw_body_len: Option<usize>,
        decompressed_body: Option<&str>,
    ) -> (Option<i32>, Vec<Reason>) {
        if !self.is_active() {
            return (None, Vec::new());
        }
        if is_static_asset(&event.method, &event.path, &event.query) && event.query.is_empty() && !event.path.contains(';')
        {
            return (None, Vec::new());
        }
        let ct = event.header_ci("content-type").unwrap_or("");
        let body: &[u8] = if let Some(dec) = decompressed_body {
            dec.as_bytes()
        } else if !event.raw_body.is_empty() {
            &event.raw_body
        } else {
            event.body.as_bytes()
        };
        let actual_len = total_raw_body_len.unwrap_or(body.len());
        let deny = if self.mode == BodyLimitMode::Reject { Some(413) } else { None };

        let limit_bytes = self.body_limit_bytes(&event.path, ct);
        if actual_len > limit_bytes {
            let mut ev = Map::new();
            ev.insert("body_bytes".into(), Value::from(actual_len));
            ev.insert("limit_bytes".into(), Value::from(limit_bytes));
            ev.insert("mode".into(), Value::String(self.mode.as_str().into()));
            let r = Reason::new(
                "protocol",
                "PROTOCOL_BODY_LIMIT_EXCEEDED",
                self.reason_score(),
                format!("Request body {actual_len} bytes exceeds limit {limit_bytes} bytes on {}", event.path),
                safe_log_snippet(&event.path, 120),
                ev,
            );
            return (deny, vec![r]);
        }
        if ct.to_ascii_lowercase().contains("multipart/form-data") && !body.is_empty() {
            let (_, text_bytes) = strip_large_binary_multipart(body, ct, MULTIPART_BINARY_KEEP_BYTES);
            let max_fields = self.max_fields_kib * 1024;
            if text_bytes > max_fields {
                let mut ev = Map::new();
                ev.insert("field_bytes".into(), Value::from(text_bytes));
                ev.insert("limit_bytes".into(), Value::from(max_fields));
                ev.insert("mode".into(), Value::String(self.mode.as_str().into()));
                let r = Reason::new(
                    "protocol",
                    "PROTOCOL_BODY_LIMIT_EXCEEDED",
                    self.reason_score(),
                    format!("Multipart form fields {text_bytes} bytes exceed limit {max_fields} bytes"),
                    safe_log_snippet(&event.path, 120),
                    ev,
                );
                return (deny, vec![r]);
            }
        }
        (None, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(path: &str, ct: &str, body: Vec<u8>) -> RequestEvent {
        RequestEvent {
            method: "POST".into(),
            host: "app.example.org".into(),
            path: path.into(),
            headers: vec![("content-type".into(), ct.into())],
            raw_body: body,
            ..Default::default()
        }
    }

    fn limits(yaml: &str) -> BodyLimits {
        let v: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        BodyLimits::from_yaml(Some(&v))
    }

    fn multipart(field_bytes: usize, file_bytes: usize) -> (String, Vec<u8>) {
        let ct = "multipart/form-data; boundary=XyZ".to_string();
        let mut b = Vec::new();
        b.extend_from_slice(b"--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n");
        b.extend(std::iter::repeat(b'a').take(field_bytes));
        b.extend_from_slice(b"\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-");
        b.extend(std::iter::repeat(b'b').take(file_bytes));
        b.extend_from_slice(b"\r\n--XyZ--\r\n");
        (ct, b)
    }

    #[test]
    fn defaults_are_log_128k() {
        let bl = BodyLimits::default();
        assert_eq!(bl.mode, BodyLimitMode::Log);
        assert_eq!(bl.body_limit_bytes("/x", "application/json"), 128 * 1024);
    }

    #[test]
    fn under_and_over_default_limit() {
        let bl = limits("mode: reject\ndefault_kib: 1");
        let (st, rs) = bl.check(&post("/api", "application/json", vec![b'x'; 1024]), None, None);
        assert!(st.is_none() && rs.is_empty());
        let (st, rs) = bl.check(&post("/api", "application/json", vec![b'x'; 1025]), None, None);
        assert_eq!(st, Some(413));
        assert_eq!(rs.len(), 1);
        assert_eq!(rs[0].code.as_ref(), "PROTOCOL_BODY_LIMIT_EXCEEDED");
        assert!((rs[0].score - 0.95).abs() < 1e-9);
    }

    #[test]
    fn total_len_from_envoy_wins_over_buffered_len() {
        let bl = limits("mode: reject\ndefault_kib: 1");
        let (st, _) = bl.check(&post("/api", "text/plain", vec![b'x'; 10]), Some(4096), None);
        assert_eq!(st, Some(413));
    }

    #[test]
    fn exception_path_and_params() {
        let bl = limits("mode: reject\ndefault_kib: 1\nexceptions_kib: {/home.jsf: 4}");
        let (st, _) = bl.check(&post("/home.jsf;jsessionid=abc", "application/x-www-form-urlencoded", vec![b'x'; 3000]), None, None);
        assert!(st.is_none());
        let (st, _) = bl.check(&post("/home.jsf", "application/x-www-form-urlencoded", vec![b'x'; 5000]), None, None);
        assert_eq!(st, Some(413));
        let (st, _) = bl.check(&post("/other", "application/x-www-form-urlencoded", vec![b'x'; 3000]), None, None);
        assert_eq!(st, Some(413));
    }

    #[test]
    fn multipart_on_exception_path_uses_multipart_limit() {
        let bl = limits("mode: reject\ndefault_kib: 1\nmultipart_kib: 64\nexceptions_kib: {/upload: 2}");
        let (ct, body) = multipart(100, 20_000);
        let (st, rs) = bl.check(&post("/upload", &ct, body.clone()), None, None);
        assert!(st.is_none() && rs.is_empty(), "{rs:?}");
        assert_eq!(bl.body_limit_bytes("/upload", &ct), 64 * 1024);
        let (st, _) = bl.check(&post("/elsewhere", &ct, body), None, None);
        assert_eq!(st, Some(413));
    }

    #[test]
    fn combined_form_fields_limit() {
        let bl = limits("mode: reject\ndefault_kib: 1\nmultipart_kib: 64\nmax_fields_kib: 1\nexceptions_kib: {/upload: 2}");
        let (ct, body) = multipart(1500, 20_000);
        let (st, rs) = bl.check(&post("/upload", &ct, body), None, None);
        assert_eq!(st, Some(413));
        assert_eq!(rs[0].evidence.get("field_bytes").and_then(Value::as_u64), Some(1500));
    }

    #[test]
    fn log_mode_scores_without_deny() {
        let bl = limits("mode: log\ndefault_kib: 1");
        let (st, rs) = bl.check(&post("/api", "application/json", vec![b'x'; 2048]), None, None);
        assert!(st.is_none());
        assert!((rs[0].score - 0.45).abs() < 1e-9);
    }

    #[test]
    fn off_mode_does_nothing() {
        for y in ["mode: off\ndefault_kib: 1", "mode: 'off'\ndefault_kib: 1"] {
            let bl = limits(y);
            assert!(!bl.is_active());
            let (st, rs) = bl.check(&post("/api", "application/json", vec![b'x'; 4096]), None, None);
            assert!(st.is_none() && rs.is_empty());
            let ev = post("/api", "application/json", Vec::new());
            assert_eq!(bl.stream_buffer_limit_bytes(&ev, 1000), 1000);
        }
    }

    #[test]
    fn stream_buffer_grows_on_exception_path() {
        let bl = limits("default_kib: 16\nmultipart_kib: 64\nexceptions_kib: {/upload: 2}");
        let ev = post("/upload", "multipart/form-data; boundary=a", Vec::new());
        assert_eq!(bl.stream_buffer_limit_bytes(&ev, 1000), 64 * 1024);
        let ev = post("/x", "application/json", Vec::new());
        assert_eq!(bl.stream_buffer_limit_bytes(&ev, 512 * 1024), 512 * 1024);
    }
}
