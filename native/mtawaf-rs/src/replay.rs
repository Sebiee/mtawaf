//! Pure-Rust offline replay loaders and evaluator matching `src/mtawaf/eval/replay.py`
//! and `src/mtawaf/adapters/{envoy_jsonl,coraza,nginx}.py`.

use crate::normalizer::{
    extract_bearer_principal, extract_hashed_session_id, normalize_route, split_path_query,
};
use crate::pipeline::MtawafPipeline;
use crate::policy::PolicyConfig;
use crate::schema::{ClientKind, CorazaSignal, RequestEvent};
use ahash::{AHashMap, AHashSet};
use chrono::DateTime;
use flate2::read::MultiGzDecoder;
use ipnet::IpNet;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const CRS_MIN_ID: i64 = 900_000;
const CRS_MAX_ID: i64 = 999_999;
const CRS_SUMMARY_MIN: i64 = 949_000;

static CORAZA_FIELD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\[(\w+) "((?:[^"\\]|\\.)*)"\]"#).unwrap());
static CORAZA_SCORE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:CRS score|Inbound Anomaly Score Exceeded.*?Total Score:)\s*(\d+)").unwrap()
});
static CORAZA_PL_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"paranoia-level/(\d+)").unwrap());
static CORAZA_VAR_DATA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)Matched Data:\s*(.*?)\s+found within\s+([^:]+?):").unwrap());

static LOGFMT_PAIR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"([a-zA-Z0-9_.-]+)="((?:\\.|[^"\\])*)""#).unwrap());
static NGINX_COMBINED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?"#,
    )
    .unwrap()
});

pub fn parse_ts_value(v: Option<&Value>) -> f64 {
    match v {
        None | Some(Value::Null) => 0.0,
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => parse_ts_str(s),
        _ => 0.0,
    }
}

pub fn parse_ts_str(raw: &str) -> f64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0.0;
    }
    if s.len() >= 19 && s.as_bytes()[4] == b'-' {
        if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
            return dt.timestamp() as f64 + dt.timestamp_subsec_nanos() as f64 * 1e-9;
        }
        if let Some(stem) = s.strip_suffix('Z') {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&format!("{stem}+00:00")) {
                return dt.timestamp() as f64 + dt.timestamp_subsec_nanos() as f64 * 1e-9;
            }
        }
    }
    s.parse::<f64>().unwrap_or(0.0)
}

fn parse_nginx_time(raw: &str) -> f64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0.0;
    }
    if let Ok(f) = s.parse::<f64>() {
        return f;
    }
    if s.contains('/') && s.contains(':') {
        if let Ok(dt) = DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z") {
            return dt.timestamp() as f64 + dt.timestamp_subsec_nanos() as f64 * 1e-9;
        }
    }
    parse_ts_str(s)
}

fn first_non_empty<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(v) = obj.get(k) {
            match v {
                Value::Null => continue,
                Value::String(s) if s.is_empty() || s == "-" || s == "null" => continue,
                Value::String(s) => return Some(s.clone()),
                other => {
                    let s = other.to_string();
                    if !s.is_empty() && s != "-" && s != "null" {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn int_field(obj: &Map<String, Value>, keys: &[&str], default: i64) -> i64 {
    for &k in keys {
        if let Some(v) = obj.get(k) {
            match v {
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        return i;
                    }
                    if let Some(f) = n.as_f64() {
                        return f as i64;
                    }
                }
                Value::String(s) if !s.is_empty() && s != "-" => {
                    if let Ok(f) = s.parse::<f64>() {
                        return f as i64;
                    }
                }
                _ => {}
            }
        }
    }
    default
}

fn float_field(obj: &Map<String, Value>, keys: &[&str], default: f64) -> f64 {
    for &k in keys {
        if let Some(v) = obj.get(k) {
            match v {
                Value::Number(n) => {
                    if let Some(f) = n.as_f64() {
                        return f;
                    }
                }
                Value::String(s) if !s.is_empty() && s != "-" => {
                    if let Ok(f) = s.parse::<f64>() {
                        return f;
                    }
                }
                _ => {}
            }
        }
    }
    default
}

fn norm_ip(ip: &str) -> &str {
    let s = ip.trim();
    if s.len() >= 7 && s[..7].eq_ignore_ascii_case("::ffff:") {
        &s[7..]
    } else {
        s
    }
}

fn norm_match_path(path: &str) -> String {
    let raw = path.split_once('?').map(|(a, _)| a).unwrap_or(path);
    let raw = if raw.is_empty() { "/" } else { raw };
    let mut p = crate::normalizer::percent_decode(raw);
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    if p.is_empty() { "/".into() } else { p }
}

pub fn parse_envoy_record(obj: &Map<String, Value>) -> RequestEvent {
    let ts = parse_ts_value(obj.get("start_time").or_else(|| obj.get("_time")).or_else(|| obj.get("ts")));

    let raw_ip = first_non_empty(obj, &["client.address", "x_forwarded_for", "client_ip"])
        .unwrap_or_else(|| "0.0.0.0".into());
    let client_ip = raw_ip.rsplit(',').next().unwrap_or(&raw_ip).trim().to_string();

    let method = first_non_empty(obj, &["http.request.method", "method"])
        .unwrap_or_else(|| "GET".into())
        .to_ascii_uppercase();

    let raw_host = first_non_empty(obj, &["server.address", "host", "tls.client.server_name", "tls_sni"])
        .unwrap_or_default();
    let host = raw_host
        .split_once(':')
        .map(|(h, _)| h)
        .unwrap_or(&raw_host)
        .to_ascii_lowercase();

    let mut raw_target = first_non_empty(obj, &["url.full", "path", "url.path"]).unwrap_or_else(|| "/".into());
    if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
        if let Some((_, after)) = raw_target.split_once("://") {
            raw_target = match after.find('/') {
                Some(idx) => after[idx..].to_string(),
                None => "/".into(),
            };
        }
    }
    let (p_slice, q_slice) = split_path_query(&raw_target);
    let (path, query) = (p_slice.to_string(), q_slice.to_string());
    let (route_template, extracted_resource_id) = normalize_route(&path);

    let status = int_field(obj, &["http.response.status_code", "status"], 200) as i32;
    let bytes_sent = int_field(obj, &["bytes_sent"], 0);
    let bytes_received = int_field(obj, &["bytes_received"], 0);
    let duration_ms = float_field(obj, &["duration_ms"], 0.0);
    let user_agent = first_non_empty(obj, &["user_agent.original", "user_agent"]).unwrap_or_default();
    let tls_ja4 = first_non_empty(obj, &["tls.client.ja4", "tls_ja4"]).unwrap_or_default();
    let tls_version = first_non_empty(obj, &["tls.protocol.version", "tls_version"]).unwrap_or_default();
    let actor_id = first_non_empty(
        obj,
        &[
            "user.email",
            "actor_id",
            "user_email",
            "enduser.id",
            "x_auth_request_email",
            "x_forwarded_user",
        ],
    );

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut has_cookie = false;
    if let Some(Value::Object(hm)) = obj.get("headers") {
        for (k, v) in hm {
            if !v.is_null() {
                let s = match v {
                    Value::String(sv) => sv.clone(),
                    other => other.to_string(),
                };
                if k.eq_ignore_ascii_case("cookie") {
                    has_cookie = true;
                }
                headers.push((k.clone(), s));
            }
        }
    }
    if !has_cookie {
        if let Some(cv) = first_non_empty(obj, &["cookie", "http.request.header.cookie"]) {
            headers.push(("Cookie".into(), cv));
        }
    }

    let raw_sid = first_non_empty(obj, &["session_id"]);
    let session_id = if path.contains(';') || !headers.is_empty() || raw_sid.is_some() {
        extract_hashed_session_id(&host, &path, &headers, raw_sid.as_deref())
    } else {
        None
    };
    let bearer_principal = extract_bearer_principal(&headers, &query);
    let request_id = first_non_empty(obj, &["request_id"]).unwrap_or_default();
    let body = first_non_empty(obj, &["body"]).unwrap_or_default();
    let client_kind = first_non_empty(obj, &["client_kind"])
        .map(|s| ClientKind::from_str_lossy(&s))
        .unwrap_or(ClientKind::Other);

    let mut coraza = CorazaSignal::default();
    if let Some(Value::Object(cd)) = obj.get("coraza") {
        coraza.total_score = cd.get("total_score").and_then(Value::as_i64).unwrap_or(0) as i32;
        coraza.blocked = cd.get("blocked").and_then(Value::as_bool).unwrap_or(false);
        coraza.listed_block = cd.get("listed_block").and_then(Value::as_bool).unwrap_or(false);
        if let Some(Value::Array(arr)) = cd.get("matched_rules") {
            for item in arr {
                if let Some(pair) = item.as_array() {
                    if pair.len() >= 2 {
                        let rid = pair[0].as_i64().unwrap_or(0);
                        let msg = match &pair[1] {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        coraza.matched_rules.push((rid, msg));
                    }
                }
            }
        }
        if let Some(Value::Array(arr)) = cd.get("tags") {
            coraza.tags = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
        if let Some(Value::Array(arr)) = cd.get("paranoia_levels") {
            coraza.paranoia_levels = arr.iter().filter_map(Value::as_i64).map(|n| n as i32).collect();
        }
        if let Some(Value::Array(arr)) = cd.get("matched_vars") {
            coraza.matched_vars = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
        if let Some(Value::Array(arr)) = cd.get("matched_data") {
            coraza.matched_data = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
        if let Some(Value::Array(arr)) = cd.get("body_errors") {
            coraza.body_errors = arr.iter().filter_map(Value::as_str).map(String::from).collect();
        }
    }

    RequestEvent {
        ts,
        client_ip,
        method,
        host,
        path,
        query,
        status,
        bytes_sent,
        bytes_received,
        duration_ms,
        user_agent,
        tls_ja4,
        tls_version,
        actor_id,
        session_id,
        bearer_principal,
        request_id,
        headers,
        body,
        coraza,
        client_kind,
        route_template,
        extracted_resource_id,
        ..RequestEvent::default()
    }
}

#[derive(Default)]
struct CorazaRec {
    ts: f64,
    has_ts: bool,
    client: String,
    uri: String,
    unique_id: String,
    host: String,
    rules: Vec<(i64, String)>,
    tags: Vec<String>,
    paranoia_levels: Vec<i32>,
    matched_vars: Vec<String>,
    matched_data: Vec<String>,
    body_errors: Vec<String>,
    listed: bool,
    blocked: bool,
    score: i32,
    has_score: bool,
}

fn attach_coraza_logs(events: &mut [RequestEvent], coraza_path: &Path) -> Result<(), String> {
    if !coraza_path.is_file() {
        return Ok(());
    }
    let f = File::open(coraza_path).map_err(|e| format!("open coraza log {}: {e}", coraza_path.display()))?;
    let reader = BufReader::new(f);
    let mut by_id: AHashMap<(String, String), CorazaRec> = AHashMap::new();

    for line_r in reader.lines() {
        let line = line_r.map_err(|e| format!("read coraza log: {e}"))?;
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        let (ts, source, msg) = if s.starts_with('{') {
            let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(s) else {
                continue;
            };
            let ts = parse_ts_value(obj.get("_time").or_else(|| obj.get("ts")));
            let pod = obj.get("pod").and_then(Value::as_str).unwrap_or("coraza").to_string();
            let msg = obj
                .get("_msg")
                .or_else(|| obj.get("msg"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            (ts, pod, msg)
        } else {
            (0.0, "coraza".to_string(), s.to_string())
        };
        if !msg.contains("Coraza:") {
            continue;
        }
        let mut fields: AHashMap<String, String> = AHashMap::new();
        let mut tags: Vec<String> = Vec::new();
        for caps in CORAZA_FIELD_RE.captures_iter(&msg) {
            let k = &caps[1];
            let v = caps[2].replace("\\\"", "\"");
            if k == "tag" {
                tags.push(v);
            } else {
                fields.insert(k.to_string(), v);
            }
        }
        let (Some(rid_s), Some(uid)) = (fields.get("id"), fields.get("unique_id")) else {
            continue;
        };
        let Ok(rid) = rid_s.parse::<i64>() else {
            continue;
        };
        let rec = by_id.entry((source, uid.clone())).or_default();
        if !rec.has_ts {
            rec.ts = ts;
            rec.has_ts = true;
        }
        if rec.client.is_empty() {
            if let Some(c) = fields.get("client") {
                rec.client = c.rsplit(',').next().unwrap_or(c).trim().to_string();
            }
        }
        if rec.uri.is_empty() {
            rec.uri = fields.get("uri").cloned().unwrap_or_else(|| "/".into());
        }
        if rec.unique_id.is_empty() {
            rec.unique_id = uid.clone();
        }
        let rule_msg = fields.get("msg").cloned().unwrap_or_default();
        let data_val = fields.get("data").cloned().unwrap_or_default();

        for tag in tags {
            if !rec.tags.contains(&tag) {
                rec.tags.push(tag.clone());
            }
            if let Some(caps) = CORAZA_PL_TAG_RE.captures(&tag) {
                if let Ok(pl) = caps[1].parse::<i32>() {
                    if !rec.paranoia_levels.contains(&pl) {
                        rec.paranoia_levels.push(pl);
                    }
                }
            }
        }

        let m_score = CORAZA_SCORE_RE
            .captures(&rule_msg)
            .or_else(|| CORAZA_SCORE_RE.captures(&msg));
        if rid == 10100 || (10110..10200).contains(&rid) || rid == 949110 {
            if let Some(sc_c) = m_score {
                if let Ok(sc) = sc_c[1].parse::<i32>() {
                    rec.score = rec.score.max(sc);
                    rec.has_score = true;
                }
            }
            if rec.host.is_empty() && (data_val.contains(':') || data_val.contains('.')) {
                rec.host = data_val
                    .split_once(':')
                    .map(|(h, _)| h)
                    .unwrap_or(&data_val)
                    .to_ascii_lowercase();
            }
            if (10110..10200).contains(&rid) {
                rec.blocked = true;
            }
        } else if (10001..10100).contains(&rid) {
            rec.listed = true;
            rec.blocked = true;
            rec.rules.push((rid, rule_msg));
        } else if (10210..10220).contains(&rid) {
            rec.body_errors.push(rule_msg);
            if rec.host.is_empty() && !data_val.is_empty() {
                rec.host = data_val
                    .split_once(':')
                    .map(|(h, _)| h)
                    .unwrap_or(&data_val)
                    .to_ascii_lowercase();
            }
        } else if (CRS_MIN_ID..=CRS_MAX_ID).contains(&rid) && rid < CRS_SUMMARY_MIN {
            rec.rules.push((rid, rule_msg));
            if !data_val.is_empty() {
                rec.matched_data.push(data_val.clone());
            }
            if let Some(vd) = CORAZA_VAR_DATA_RE.captures(&msg) {
                if data_val.is_empty() {
                    rec.matched_data.push(vd[1].to_string());
                }
                rec.matched_vars.push(vd[2].to_string());
            }
        }
        if rec.host.is_empty() {
            if let Some(hn) = fields.get("hostname") {
                if !hn.is_empty() && !matches!(hn.as_str(), "127.0.0.1" | "localhost" | "::1") {
                    rec.host = hn
                        .split_once(':')
                        .map(|(h, _)| h)
                        .unwrap_or(hn)
                        .to_ascii_lowercase();
                }
            }
        }
    }

    let mut recs: Vec<CorazaRec> = by_id.into_values().collect();
    if recs.is_empty() {
        return Ok(());
    }
    for r in &mut recs {
        if !r.has_score && !r.rules.is_empty() {
            r.score = (r.rules.len() * 5) as i32;
        }
    }
    let mut by_uid: AHashMap<String, usize> = AHashMap::new();
    let mut by_key: AHashMap<(String, String), Vec<usize>> = AHashMap::new();
    let mut ips_set: AHashSet<String> = AHashSet::new();
    for (idx, r) in recs.iter().enumerate() {
        if !r.unique_id.is_empty() {
            by_uid.insert(r.unique_id.clone(), idx);
        }
        let client = norm_ip(&r.client).to_string();
        if !client.is_empty() {
            ips_set.insert(client.clone());
        }
        let (up, _) = split_path_query(if r.uri.is_empty() { "/" } else { &r.uri });
        by_key.entry((client, norm_match_path(up))).or_default().push(idx);
    }

    let to_sig = |r: &CorazaRec| CorazaSignal {
        total_score: r.score,
        blocked: r.blocked,
        listed_block: r.listed,
        matched_rules: r.rules.clone(),
        tags: r.tags.clone(),
        paranoia_levels: r.paranoia_levels.clone(),
        matched_vars: r.matched_vars.clone(),
        matched_data: r.matched_data.clone(),
        body_errors: r.body_errors.clone(),
        pl1_score: 0,
        evaluated: false,
    };

    let mut used: Vec<bool> = vec![false; recs.len()];
    let time_win = 15.0_f64;
    for ev in events.iter_mut() {
        if !ev.request_id.is_empty() {
            if let Some(&idx) = by_uid.get(&ev.request_id) {
                if !used[idx] {
                    ev.coraza = to_sig(&recs[idx]);
                    used[idx] = true;
                    continue;
                }
            }
        }
        if !ips_set.contains(&ev.client_ip) && !ev.client_ip.contains(',') && !ev.client_ip.contains(':') {
            continue;
        }
        let norm_p = norm_match_path(&ev.path);
        let ev_host = ev.host.to_ascii_lowercase();
        let mut best: Option<(usize, f64)> = None;
        for part in ev.client_ip.split(',') {
            let ip = norm_ip(part);
            if ip.is_empty() {
                continue;
            }
            let Some(cands) = by_key.get(&(ip.to_string(), norm_p.clone())) else {
                continue;
            };
            for &idx in cands {
                if used[idx] {
                    continue;
                }
                let r = &recs[idx];
                if !r.host.is_empty()
                    && !matches!(r.host.as_str(), "127.0.0.1" | "localhost" | "::1")
                    && !ev_host.is_empty()
                    && r.host != ev_host
                {
                    continue;
                }
                let dt = (r.ts - ev.ts).abs();
                if dt <= time_win && best.map_or(true, |(_, bdt)| dt < bdt) {
                    best = Some((idx, dt));
                }
            }
        }
        if let Some((idx, _)) = best {
            ev.coraza = to_sig(&recs[idx]);
            used[idx] = true;
        }
    }
    Ok(())
}

pub fn load_jsonl_events(
    access_path: &Path,
    coraza_path: Option<&Path>,
) -> Result<Vec<RequestEvent>, String> {
    let f = File::open(access_path).map_err(|e| format!("open {}: {e}", access_path.display()))?;
    let reader = BufReader::with_capacity(64 * 1024, f);
    let mut events = Vec::new();
    for line_r in reader.lines() {
        let line = line_r.map_err(|e| format!("read {}: {e}", access_path.display()))?;
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(s)
            .map_err(|e| format!("parse JSON line in {}: {e}", access_path.display()))?;
        if let Some(obj) = val.as_object() {
            events.push(parse_envoy_record(obj));
        }
    }
    if let Some(cp) = coraza_path {
        attach_coraza_logs(&mut events, cp)?;
    }
    events.sort_by(|a, b| a.ts.total_cmp(&b.ts));
    Ok(events)
}

fn parse_request_line(req_line: &str) -> (String, String, String) {
    let mut it = req_line.split_whitespace();
    let Some(first) = it.next() else {
        return ("GET".into(), "/".into(), String::new());
    };
    if let Some(second) = it.next() {
        let (p, q) = split_path_query(second);
        (first.to_ascii_uppercase(), p.to_string(), q.to_string())
    } else {
        let (p, q) = split_path_query(first);
        ("GET".into(), p.to_string(), q.to_string())
    }
}

pub fn parse_nginx_line(line: &str, default_host: &str) -> Option<RequestEvent> {
    let s = line.trim();
    if s.is_empty() {
        return None;
    }
    let (ts, src, host, method, path, query, status, bytes_sent, bytes_received, duration_ms, ua, actor, req_id, ja4) =
        if s.contains("=\"") {
            let mut fields: AHashMap<&str, &str> = AHashMap::new();
            for caps in LOGFMT_PAIR_RE.captures_iter(s) {
                fields.insert(caps.get(1)?.as_str(), caps.get(2)?.as_str());
            }
            if fields.is_empty() {
                return None;
            }
            let ts = parse_nginx_time(fields.get("time").copied().unwrap_or(""));
            let src_raw = fields
                .get("src")
                .or_else(|| fields.get("client_ip"))
                .or_else(|| fields.get("remote_addr"))
                .copied()
                .unwrap_or("0.0.0.0");
            let src = src_raw.rsplit(',').next().unwrap_or(src_raw).trim().to_string();
            let host = fields.get("host").copied().unwrap_or(default_host).to_ascii_lowercase();
            let (method, path, query) = parse_request_line(fields.get("request").copied().unwrap_or(""));
            let status = fields
                .get("status")
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(200);
            let bytes_sent = fields
                .get("bytes_out")
                .or_else(|| fields.get("body_out"))
                .or_else(|| fields.get("bytes_sent"))
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let bytes_received = fields
                .get("bytes_in")
                .or_else(|| fields.get("bytes_received"))
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let dur_ms = fields
                .get("request_time")
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0)
                * 1000.0;
            let ua = fields
                .get("agent")
                .or_else(|| fields.get("user_agent"))
                .copied()
                .unwrap_or("")
                .to_string();
            let actor = fields
                .get("user")
                .or_else(|| fields.get("actor_id"))
                .copied()
                .filter(|v| !v.is_empty() && *v != "-")
                .map(String::from);
            let req_id = fields.get("request_id").copied().unwrap_or("").to_string();
            let ja4 = fields.get("tls_ja4").copied().unwrap_or("").to_string();
            (ts, src, host, method, path, query, status, bytes_sent, bytes_received, dur_ms, ua, actor, req_id, ja4)
        } else {
            let caps = NGINX_COMBINED_RE.captures(s)?;
            let ts = parse_nginx_time(&caps["time"]);
            let src = caps["ip"].to_string();
            let host = default_host.to_ascii_lowercase();
            let (method, path, query) = parse_request_line(&caps["req"]);
            let status = caps["status"].parse::<i32>().unwrap_or(200);
            let bytes_sent = caps["bytes"].parse::<i64>().unwrap_or(0);
            let ua = caps.name("ua").map(|m| m.as_str().to_string()).unwrap_or_default();
            let actor = match caps.name("user").map(|m| m.as_str()) {
                Some(u) if !u.is_empty() && u != "-" => Some(u.to_string()),
                _ => None,
            };
            (ts, src, host, method, path, query, status, bytes_sent, 0, 0.0, ua, actor, String::new(), String::new())
        };

    let (route_template, extracted_resource_id) = normalize_route(&path);
    Some(RequestEvent {
        ts,
        client_ip: src,
        method,
        host,
        path,
        query,
        status,
        bytes_sent,
        bytes_received,
        duration_ms,
        user_agent: ua,
        tls_ja4: ja4,
        actor_id: actor,
        request_id: req_id,
        route_template,
        extracted_resource_id,
        client_kind: ClientKind::Other,
        ..RequestEvent::default()
    })
}

fn expand_log_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut seen: AHashSet<PathBuf> = AHashSet::new();
    for p in paths {
        if p.is_dir() {
            let mut children: Vec<PathBuf> = fs::read_dir(p)
                .map_err(|e| format!("read_dir {}: {e}", p.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|c| c.is_file())
                .collect();
            children.sort();
            for c in children {
                if seen.insert(c.clone()) {
                    out.push(c);
                }
            }
        } else if p.is_file() && seen.insert(p.clone()) {
            out.push(p.clone());
        }
    }
    if out.is_empty() {
        return Err("No Nginx access log files matched the provided path(s)".into());
    }
    Ok(out)
}

pub fn load_nginx_events(
    paths: &[PathBuf],
    host: Option<&str>,
    internal_cidrs: &[String],
    limit: usize,
    verbose: bool,
) -> Result<Vec<RequestEvent>, String> {
    let files = expand_log_paths(paths)?;
    let host_low = host.map(|h| h.to_ascii_lowercase());
    let host_needle = host_low.as_ref().map(|h| format!("host=\"{h}\""));
    let internal_nets: Vec<IpNet> = internal_cidrs
        .iter()
        .filter_map(|c| c.parse::<IpNet>().ok().or_else(|| c.parse::<IpAddr>().ok().map(IpNet::from)))
        .collect();

    let mut events = Vec::new();
    for fp in files {
        if verbose {
            if let Some(name) = fp.file_name().and_then(|n| n.to_str()) {
                eprintln!("[mtawaf] Reading Nginx log {name}...");
            }
        }
        let file = File::open(&fp).map_err(|e| format!("open {}: {e}", fp.display()))?;
        let is_gz = fp.extension().and_then(|e| e.to_str()).map_or(false, |e| e.eq_ignore_ascii_case("gz"));
        let reader: Box<dyn BufRead> = if is_gz {
            Box::new(BufReader::with_capacity(64 * 1024, MultiGzDecoder::new(file)))
        } else {
            Box::new(BufReader::with_capacity(64 * 1024, file))
        };
        for line_r in reader.lines() {
            let line = match line_r {
                Ok(l) => l,
                Err(_) => continue,
            };
            if let Some(ref needle) = host_needle {
                if line.contains("=\"") && !line.contains(needle) {
                    continue;
                }
            }
            let Some(ev) = parse_nginx_line(&line, host_low.as_deref().unwrap_or("")) else {
                continue;
            };
            if let Some(ref h) = host_low {
                if &ev.host != h {
                    continue;
                }
            }
            events.push(ev);
            if limit > 0 && events.len() >= limit {
                break;
            }
        }
        if limit > 0 && events.len() >= limit {
            break;
        }
    }

    let mut ip_cache: AHashMap<String, bool> = AHashMap::new();
    for ev in &mut events {
        let is_int = *ip_cache.entry(ev.client_ip.clone()).or_insert_with(|| {
            ev.client_ip
                .parse::<IpAddr>()
                .map_or(false, |addr| internal_nets.iter().any(|n| n.contains(&addr)))
        });
        ev.client_kind = if is_int { ClientKind::Internal } else { ClientKind::Other };
    }
    events.sort_by(|a, b| a.ts.total_cmp(&b.ts));
    Ok(events)
}

pub fn evaluate_replay(
    mut events: Vec<RequestEvent>,
    cfg: PolicyConfig,
    warmup_frac: f64,
    dump_findings_path: Option<&Path>,
    verbose: bool,
) -> Result<Value, String> {
    let geo_enabled = cfg
        .geo
        .as_ref()
        .and_then(|v| v.as_mapping())
        .map_or(false, |m| {
            m.get(serde_yaml::Value::String("city_mmdb".into()))
                .and_then(|v| v.as_str())
                .map_or(false, |s| !s.is_empty())
                || m.get(serde_yaml::Value::String("asn_mmdb".into()))
                    .and_then(|v| v.as_str())
                    .map_or(false, |s| !s.is_empty())
        });
    let pipe = MtawafPipeline::new(cfg)?;

    let split_idx = if events.len() >= 20 {
        (events.len() as f64 * warmup_frac.clamp(0.0, 0.8)) as usize
    } else {
        0
    };
    let mut eval_evs = events.split_off(split_idx);
    let mut warmup_evs = events;
    let total_events = warmup_evs.len() + eval_evs.len();
    let warmup_len = warmup_evs.len();

    if !warmup_evs.is_empty() {
        let mut w_2xx: AHashMap<(String, String), usize> = AHashMap::new();
        let mut w_404: AHashMap<(String, String), usize> = AHashMap::new();
        let mut w_bad: AHashMap<(String, String), usize> = AHashMap::new();
        for ev in &warmup_evs {
            let k = (ev.client_ip.clone(), ev.host.to_ascii_lowercase());
            if (200..300).contains(&ev.status) {
                *w_2xx.entry(k.clone()).or_insert(0) += 1;
            } else if ev.status == 404 {
                *w_404.entry(k.clone()).or_insert(0) += 1;
            }
            if matches!(ev.status, 401 | 422) || ev.coraza.blocked || ev.coraza.listed_block {
                *w_bad.entry(k).or_insert(0) += 1;
            }
        }
        let reg_set: AHashSet<(String, String)> = w_2xx
            .into_iter()
            .filter(|(k, n_ok)| *n_ok >= 5 && *w_404.get(k).unwrap_or(&0) <= *n_ok && *w_bad.get(k).unwrap_or(&0) < 3)
            .map(|(k, _)| k)
            .collect();
        for ev in warmup_evs.iter_mut().chain(eval_evs.iter_mut()) {
            if ev.client_kind != ClientKind::Internal {
                ev.client_kind = if reg_set.contains(&(ev.client_ip.clone(), ev.host.to_ascii_lowercase())) {
                    ClientKind::Regular
                } else {
                    ClientKind::Other
                };
            }
        }
        let mut clean_warmup: Vec<RequestEvent> = warmup_evs
            .into_iter()
            .filter(|ev| ev.client_kind.is_trusted() && ev.status < 400 && !(ev.coraza.blocked || ev.coraza.listed_block))
            .collect();
        if verbose {
            eprintln!(
                "[mtawaf-rs] Warming up baselines on {}/{} clean regular/internal events...",
                clean_warmup.len(),
                warmup_len
            );
        }
        pipe.calibrate_benign(&mut clean_warmup);
    }

    let mut dump_fh = if let Some(dp) = dump_findings_path {
        if let Some(par) = dp.parent() {
            let _ = fs::create_dir_all(par);
        }
        Some(BufWriter::new(
            File::create(dp).map_err(|e| format!("create findings dump {}: {e}", dp.display()))?,
        ))
    } else {
        None
    };

    let mut tier_by_kind: [BTreeMap<&'static str, usize>; 3] = Default::default();
    let mut reason_counts: AHashMap<String, usize> = AHashMap::new();
    let mut regular_patterns: AHashMap<(String, String, Vec<String>), usize> = AHashMap::new();
    let mut grouped_other: AHashMap<(String, String, String, Vec<String>), (usize, Vec<String>)> = AHashMap::new();
    let mut country_counts: AHashMap<String, usize> = AHashMap::new();
    let mut vpn_dc_events = 0usize;
    let mut unique_actors: AHashSet<String> = AHashSet::new();
    let mut unique_sessions: AHashSet<String> = AHashSet::new();
    let mut ueba_findings: Vec<Value> = Vec::new();
    let mut new_findings_count = 0usize;
    let mut regular_fp_count = 0usize;

    let eval_total = eval_evs.len();
    if verbose {
        eprintln!("[mtawaf-rs] Scoring {eval_total} held-out events...");
    }

    for (idx, ev) in eval_evs.iter_mut().enumerate() {
        let dec = pipe.process_event(ev);
        let kind_idx = match ev.client_kind {
            ClientKind::Internal => 0,
            ClientKind::Regular => 1,
            ClientKind::Other => 2,
        };
        *tier_by_kind[kind_idx].entry(dec.intended_tier.as_str()).or_insert(0) += 1;
        for r in &dec.reasons {
            *reason_counts.entry(r.code.as_ref().to_string()).or_insert(0) += 1;
        }
        if let Some(ref a) = ev.actor_id {
            if !a.is_empty() {
                unique_actors.insert(a.clone());
            }
        }
        if let Some(ref s) = ev.session_id {
            if !s.is_empty() {
                unique_sessions.insert(s.clone());
            }
        }
        if let Some(ref g) = ev.geo {
            if !g.country.is_empty() {
                *country_counts.entry(g.country.clone()).or_insert(0) += 1;
            }
            if g.is_vpn_or_dc {
                vpn_dc_events += 1;
            }
        }

        if dec.intended_tier >= crate::schema::DecisionTier::Alert {
            let mut codes: Vec<String> = dec.reasons.iter().map(|r| r.code.as_ref().to_string()).collect();
            codes.sort();
            codes.dedup();
            if let Some(ref mut fh) = dump_fh {
                let mut rec = dec.to_dict();
                if let Some(m) = rec.as_object_mut() {
                    m.insert("client_kind".into(), Value::String(ev.client_kind.as_str().into()));
                    m.insert("status".into(), Value::from(ev.status));
                    m.insert("bytes_sent".into(), Value::from(ev.bytes_sent));
                    let p_end = ev.path.char_indices().nth(512).map(|(i, _)| i).unwrap_or(ev.path.len());
                    m.insert("path".into(), Value::String(ev.path[..p_end].to_string()));
                    m.insert("tls_ja4".into(), Value::String(ev.tls_ja4.clone()));
                    m.insert("session_id".into(), ev.session_id.clone().map(Value::String).unwrap_or(Value::Null));
                    if let Some(ref g) = ev.geo {
                        m.insert(
                            "geo".into(),
                            json!({
                                "country": g.country,
                                "city": g.city,
                                "asn": g.asn,
                                "org": g.org,
                                "is_vpn_or_dc": g.is_vpn_or_dc,
                            }),
                        );
                    }
                }
                let _ = writeln!(fh, "{}", serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into()));
            }
            if ueba_findings.len() < 10 {
                if let Some(ur) = dec.reasons.iter().find(|r| r.engine.as_ref() == "ueba") {
                    ueba_findings.push(json!({
                        "tier": dec.intended_tier.as_str(),
                        "client_ip": ev.client_ip,
                        "entity_key": ev.entity_key(),
                        "host": ev.host,
                        "route": dec.route_template,
                        "country": ev.geo.as_ref().map_or("", |g| g.country.as_str()),
                        "code": ur.code.as_ref(),
                        "detail": ur.detail,
                    }));
                }
            }
            if ev.client_kind.is_trusted() {
                regular_fp_count += 1;
                *regular_patterns
                    .entry((ev.host.clone(), dec.route_template.clone(), codes))
                    .or_insert(0) += 1;
            } else if !(ev.coraza.blocked || ev.coraza.listed_block) {
                new_findings_count += 1;
                let entry = grouped_other
                    .entry((dec.intended_tier.as_str().to_string(), ev.client_ip.clone(), ev.host.clone(), codes))
                    .or_insert_with(|| (0, Vec::new()));
                entry.0 += 1;
                if entry.1.len() < 3 && !entry.1.contains(&ev.path) {
                    entry.1.push(ev.path.clone());
                }
            }
        }
        if verbose && (idx + 1) % 10_000 == 0 {
            eprintln!("[mtawaf-rs]   scored {}/{eval_total} events...", idx + 1);
        }
    }
    if let Some(mut fh) = dump_fh {
        let _ = fh.flush();
    }

    let mut top_reasons: Vec<(String, usize)> = reason_counts.into_iter().collect();
    top_reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_reasons.truncate(10);

    let mut top_reg: Vec<_> = regular_patterns.into_iter().collect();
    top_reg.sort_by(|a, b| b.1.cmp(&a.1));
    top_reg.truncate(10);

    let mut top_new: Vec<_> = grouped_other.into_iter().collect();
    top_new.sort_by(|a, b| b.1.0.cmp(&a.1.0));
    top_new.truncate(10);

    let mut top_countries: Vec<(String, usize)> = country_counts.into_iter().collect();
    let unique_countries = top_countries.len();
    top_countries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_countries.truncate(8);

    let pe = pipe.payload_engine.load();
    let (onnx_infs, onnx_hits) = pe.model.as_ref().map_or((0, 0), |m| {
        (
            m.inferences.load(std::sync::atomic::Ordering::Relaxed),
            m.cache_hits.load(std::sync::atomic::Ordering::Relaxed),
        )
    });

    Ok(json!({
        "engine": "rust",
        "total_events": total_events,
        "warmup_events": warmup_len,
        "evaluated_events": eval_total,
        "tier_by_client_kind": {
            "internal": tier_by_kind[0],
            "regular": tier_by_kind[1],
            "other": tier_by_kind[2],
        },
        "top_reason_codes": top_reasons,
        "new_detections_beyond_coraza_pl1": new_findings_count,
        "regular_or_internal_flagged": regular_fp_count,
        "top_regular_flagged": top_reg.into_iter().map(|((h, rt, cs), cnt)| json!({
            "host": h, "route": rt, "reasons": cs, "count": cnt,
        })).collect::<Vec<_>>(),
        "top_new_findings_grouped": top_new.into_iter().map(|((tier, ip, h, cs), (cnt, paths))| json!({
            "tier": tier, "client_ip": ip, "host": h, "reasons": cs, "count": cnt, "sample_paths": paths,
        })).collect::<Vec<_>>(),
        "payload_ml_stats": {
            "events_inspected": pe.events_inspected.load(std::sync::atomic::Ordering::Relaxed),
            "leaves_scored": 0,
            "onnx_inferences": onnx_infs,
            "cache_hits": onnx_hits,
        },
        "cohort_backtest_stats": {
            "campaigns_detected": pipe.cohort_engine.campaigns_detected_total.load(std::sync::atomic::Ordering::Relaxed),
            "mitigations_activated": pipe.active_defense.cohort_mitigations_activated_total.load(std::sync::atomic::Ordering::Relaxed),
            "mitigations_hits": pipe.active_defense.cohort_mitigations_hits_total.load(std::sync::atomic::Ordering::Relaxed),
            "backtest_evals": pipe.backtest_gate.evals_total.load(std::sync::atomic::Ordering::Relaxed),
            "backtest_narrowed": pipe.backtest_gate.narrowed_total.load(std::sync::atomic::Ordering::Relaxed),
            "backtest_rejected": pipe.backtest_gate.rejected_total.load(std::sync::atomic::Ordering::Relaxed),
            "briefs_emitted": pipe.summarizer.briefs_total.load(std::sync::atomic::Ordering::Relaxed),
        },
        "ueba_geo_summary": {
            "geo_enabled": geo_enabled,
            "unique_countries": unique_countries,
            "top_countries": top_countries,
            "vpn_dc_events": vpn_dc_events,
            "unique_actors": unique_actors.len(),
            "unique_sessions": unique_sessions.len(),
            "ueba_findings": ueba_findings,
        },
        "suppressed_by_exception": {},
        "dump_findings_path": dump_findings_path.map(|p| p.to_string_lossy().into_owned()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_nginx_and_envoy_records() {
        let line = r#"time="2026-01-02T03:04:05Z" src="203.0.113.5" host="app.example.org" request="GET /api/v1/users/42?q=hello HTTP/1.1" status="200" bytes_out="512" agent="Mozilla/5.0""#;
        let ev = parse_nginx_line(line, "").expect("parse nginx logfmt");
        assert_eq!(ev.client_ip, "203.0.113.5");
        assert_eq!(ev.host, "app.example.org");
        assert_eq!(ev.route_template, "/api/v1/users/{id}");
        assert_eq!(ev.query, "q=hello");
        assert_eq!(ev.status, 200);
        assert_eq!(ev.bytes_sent, 512);

        let comb = r#"198.51.100.7 - alice [02/Jan/2026:03:04:05 +0000] "POST /login HTTP/1.1" 401 128 "-" "curl/8.0""#;
        let ev2 = parse_nginx_line(comb, "auth.example.org").expect("parse nginx combined");
        assert_eq!(ev2.client_ip, "198.51.100.7");
        assert_eq!(ev2.actor_id.as_deref(), Some("alice"));
        assert_eq!(ev2.host, "auth.example.org");
        assert_eq!(ev2.status, 401);

        let j: Value = json!({
            "_time": "2026-01-02T03:04:05Z",
            "client.address": "198.51.100.9",
            "http.request.method": "get",
            "server.address": "api.example.org:443",
            "url.full": "https://api.example.org/items/99?a=1",
            "http.response.status_code": 200,
        });
        let ev3 = parse_envoy_record(j.as_object().unwrap());
        assert_eq!(ev3.method, "GET");
        assert_eq!(ev3.host, "api.example.org");
        assert_eq!(ev3.path, "/items/99");
        assert_eq!(ev3.query, "a=1");
        assert_eq!(ev3.route_template, "/items/{id}");
    }
}
