//! What a refused client sees: the body of a block (406, 413, ...) or throttle (429).
//!
//! A browser (Accept: text/html) gets an HTML page: the operator's template
//! (`ext_proc.block_page_file`, `ext_proc.throttle_page_file`) or a plain built-in one.
//! Other clients get JSON. Both carry the request's reference (x-request-id), so a
//! person refused by mistake can quote it and the operator can find the request and
//! its finding. Neither says why: the reasons and the score stay in the logs.
//!
//! Template placeholders, each replaced HTML-escaped: `{{status}}`, `{{request_id}}`,
//! `{{time}}` (UTC), `{{host}}`.

use std::sync::Arc;

use crate::schema::RequestEvent;

/// A page larger than this is refused at load (a template, not a site).
pub const MAX_PAGE_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalKind {
    Block,
    Throttle,
}

/// Reads a page template; `None` or an empty path means no template.
pub fn load_page(path: Option<&str>) -> Result<Option<Arc<str>>, String> {
    let Some(p) = path.map(str::trim).filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    let meta = std::fs::metadata(p).map_err(|e| format!("page {p:?}: {e}"))?;
    if meta.len() as usize > MAX_PAGE_BYTES {
        return Err(format!("page {p:?}: {} bytes, over {MAX_PAGE_BYTES}", meta.len()));
    }
    let txt = std::fs::read_to_string(p).map_err(|e| format!("page {p:?}: {e}"))?;
    Ok(Some(Arc::from(txt)))
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// The client may send its own x-request-id: keep only what an ID is made of.
pub fn clean_request_id(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(80)
        .collect()
}

fn clean_host(host: &str) -> String {
    host.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':' | '[' | ']'))
        .take(253)
        .collect()
}

fn utc_time(ts: f64) -> String {
    let secs = if ts.is_finite() && ts > 0.0 { ts as i64 } else { 0 };
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_default()
}

pub fn wants_html(ev: Option<&RequestEvent>) -> bool {
    ev.and_then(|e| e.header_ci("accept"))
        .map_or(false, |a| a.to_ascii_lowercase().contains("text/html"))
}

const BUILTIN_BLOCK: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
<title>Request blocked</title></head><body style=\"font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem\">\
<h1>Request blocked</h1><p>This request was stopped by the site's security filter. \
If you were doing normal work, contact the site's operator and give this reference.</p>\
<p>Reference: <code>{{request_id}}</code><br>Time: {{time}}<br>Site: {{host}}</p></body></html>\n";

const BUILTIN_THROTTLE: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
<title>Too many requests</title></head><body style=\"font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem\">\
<h1>Too many requests</h1><p>Please wait a minute, then try again. \
If this keeps happening during normal work, contact the site's operator and give this reference.</p>\
<p>Reference: <code>{{request_id}}</code><br>Time: {{time}}<br>Site: {{host}}</p></body></html>\n";

/// The body and content type of a refusal. `now_ts` is used when there is no event.
pub fn render(
    kind: RefusalKind,
    status: i32,
    template: Option<&str>,
    ev: Option<&RequestEvent>,
    now_ts: f64,
) -> (Vec<u8>, &'static str) {
    let rid = ev.map(|e| clean_request_id(&e.request_id)).unwrap_or_default();
    if !wants_html(ev) {
        let body = serde_json::json!({
            "error": match kind { RefusalKind::Block => "blocked", RefusalKind::Throttle => "too_many_requests" },
            "status": status,
            "request_id": rid,
        });
        return (body.to_string().into_bytes(), "application/json");
    }
    let tpl = template.unwrap_or(match kind {
        RefusalKind::Block => BUILTIN_BLOCK,
        RefusalKind::Throttle => BUILTIN_THROTTLE,
    });
    let ts = ev.map(|e| e.ts).filter(|t| *t > 0.0).unwrap_or(now_ts);
    let host = ev.map(|e| clean_host(&e.host)).unwrap_or_default();
    let html = tpl
        .replace("{{status}}", &status.to_string())
        .replace("{{request_id}}", &html_escape(&rid))
        .replace("{{time}}", &html_escape(&utc_time(ts)))
        .replace("{{host}}", &html_escape(&host));
    (html.into_bytes(), "text/html; charset=utf-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(accept: &str, rid: &str, host: &str) -> RequestEvent {
        RequestEvent {
            ts: 1_767_200_000.0,
            host: host.into(),
            request_id: rid.into(),
            headers: vec![("accept".into(), accept.into())],
            ..Default::default()
        }
    }

    #[test]
    fn browser_gets_page_with_reference_escaped() {
        let e = ev("text/html,application/xhtml+xml", "abc-123<script>", "x.example.org<b>");
        let (b, ct) = render(RefusalKind::Block, 406, Some("<p>{{status}} {{request_id}} {{host}} {{time}}</p>"), Some(&e), 0.0);
        let s = String::from_utf8(b).unwrap();
        assert_eq!(ct, "text/html; charset=utf-8");
        assert_eq!(s, "<p>406 abc-123script x.example.orgb 2025-12-31 16:53:20 UTC</p>");
    }

    #[test]
    fn api_client_gets_json() {
        let e = ev("application/json", "r-1", "api.example.org");
        let (b, ct) = render(RefusalKind::Throttle, 429, Some("<html>"), Some(&e), 0.0);
        assert_eq!(ct, "application/json");
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["error"], "too_many_requests");
        assert_eq!(v["status"], 429);
        assert_eq!(v["request_id"], "r-1");
    }

    #[test]
    fn builtin_page_without_template() {
        let e = ev("text/html", "r-2", "h");
        let (b, _) = render(RefusalKind::Block, 406, None, Some(&e), 0.0);
        let s = String::from_utf8(b).unwrap();
        assert!(s.contains("Request blocked") && s.contains("<code>r-2</code>"));
    }
}
