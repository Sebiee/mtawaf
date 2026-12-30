use crate::backtest::dry_run_policy_change;
use crate::coraza::strip_large_binary_multipart;
use crate::http_server::run_http_server;
use crate::normalizer::{decode_http_body, is_static_asset};
use crate::pipeline::{current_unix_ts, MtawafPipeline};
use crate::policy::{
    compute_bundle_sha256, list_override_files, load_merged_config_dict, resolve_overrides_dir, PolicyConfig,
};
use crate::proto::{
    decode_processing_request, encode_empty_response, encode_headers_response, encode_health_check_response,
    encode_immediate_response, grpc_frame, ProcessingRequest, ProcessingRequestKind,
};
use crate::schema::{ClientKind, CorazaSignal, Decision, DecisionTier, RequestEvent};
use arc_swap::ArcSwap;
use bytes::{Buf, Bytes, BytesMut};
use crossbeam_channel::{bounded, Sender};
use h2::server;
use http::{HeaderValue, Request, Response, StatusCode};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const FINDINGS_QUEUE_CAP: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ReloadDryRunMode {
    Off,
    #[default]
    Log,
    Enforce,
}

impl ReloadDryRunMode {
    #[inline]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "log" => Some(Self::Log),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Log => "log",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Ocsf,
    Json,
}

impl OutputFormat {
    #[inline]
    pub fn from_str_lossy(s: &str) -> Self {
        if s.trim().eq_ignore_ascii_case("json") {
            Self::Json
        } else {
            Self::Ocsf
        }
    }
}

enum FindingMsg {
    Emit { line: String, to_stdout: bool },
    Flush(Sender<()>),
    Shutdown,
}

const MAX_GRPC_MSG_LEN: usize = 16 * 1024 * 1024;
const CORAZA_INTERNAL_HEADERS: &[&str] = &[
    "x-coraza-score",
    "x-coraza-rules",
    "x-coraza-tags",
    "x-coraza-pl",
    "x-coraza-blocked",
    "x-coraza-matched-data",
];

#[derive(Clone, Debug)]
pub struct ExtProcConfig {
    pub grpc_host: String,
    pub grpc_port: u16,
    pub metrics_host: String,
    pub metrics_port: u16,
    pub max_body_bytes: usize,
    pub inspect_response_body: bool,
    pub max_response_body_bytes: usize,
    pub trust_coraza_headers: bool,
    pub strip_coraza_headers: bool,
    pub inject_risk_headers: bool,
    pub step_up_redirect_url: Option<String>,
    pub min_emit_tier: String,
    pub min_emit_tier_parsed: DecisionTier,
    pub output_format: String,
    pub output_format_parsed: OutputFormat,
    pub findings_file: Option<String>,
    pub emit_stdout: bool,
    pub wal_checkpoint_every: u64,
    pub upstream_block_statuses: Vec<i32>,
    pub body_block_statuses: Vec<i32>,
    pub config_reload_interval_sec: f64,
    pub reload_dry_run_mode: String,
    pub reload_dry_run_mode_parsed: ReloadDryRunMode,
    pub reload_max_benign_escalations: usize,
    pub block_status_code: i32,
    pub verbose: bool,
}

impl Default for ExtProcConfig {
    fn default() -> Self {
        Self {
            grpc_host: "0.0.0.0".into(),
            grpc_port: 9090,
            metrics_host: "127.0.0.1".into(),
            metrics_port: 8085,
            max_body_bytes: 16_384,
            inspect_response_body: false,
            max_response_body_bytes: 16_384,
            trust_coraza_headers: true,
            strip_coraza_headers: true,
            inject_risk_headers: true,
            step_up_redirect_url: None,
            min_emit_tier: "alert".into(),
            min_emit_tier_parsed: DecisionTier::Alert,
            output_format: "ocsf".into(),
            output_format_parsed: OutputFormat::Ocsf,
            findings_file: None,
            emit_stdout: true,
            wal_checkpoint_every: 5000,
            upstream_block_statuses: vec![400, 403, 405, 406, 413, 415],
            body_block_statuses: vec![406, 413],
            config_reload_interval_sec: 5.0,
            reload_dry_run_mode: "log".into(),
            reload_dry_run_mode_parsed: ReloadDryRunMode::Log,
            reload_max_benign_escalations: 0,
            block_status_code: 403,
            verbose: true,
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct ExtProcConfigSerde {
    grpc_host: String,
    grpc_port: u16,
    metrics_host: String,
    metrics_port: u16,
    max_body_bytes: usize,
    inspect_response_body: bool,
    max_response_body_bytes: usize,
    trust_coraza_headers: bool,
    strip_coraza_headers: bool,
    inject_risk_headers: bool,
    step_up_redirect_url: Option<String>,
    min_emit_tier: String,
    output_format: String,
    findings_file: Option<String>,
    emit_stdout: bool,
    wal_checkpoint_every: u64,
    upstream_block_statuses: Vec<i32>,
    body_block_statuses: Vec<i32>,
    config_reload_interval_sec: f64,
    reload_dry_run_mode: String,
    reload_max_benign_escalations: usize,
    block_status_code: i32,
    verbose: bool,
}

impl Default for ExtProcConfigSerde {
    fn default() -> Self {
        let d = ExtProcConfig::default();
        Self {
            grpc_host: d.grpc_host,
            grpc_port: d.grpc_port,
            metrics_host: d.metrics_host,
            metrics_port: d.metrics_port,
            max_body_bytes: d.max_body_bytes,
            inspect_response_body: d.inspect_response_body,
            max_response_body_bytes: d.max_response_body_bytes,
            trust_coraza_headers: d.trust_coraza_headers,
            strip_coraza_headers: d.strip_coraza_headers,
            inject_risk_headers: d.inject_risk_headers,
            step_up_redirect_url: d.step_up_redirect_url,
            min_emit_tier: d.min_emit_tier,
            output_format: d.output_format,
            findings_file: d.findings_file,
            emit_stdout: d.emit_stdout,
            wal_checkpoint_every: d.wal_checkpoint_every,
            upstream_block_statuses: d.upstream_block_statuses,
            body_block_statuses: d.body_block_statuses,
            config_reload_interval_sec: d.config_reload_interval_sec,
            reload_dry_run_mode: d.reload_dry_run_mode,
            reload_max_benign_escalations: d.reload_max_benign_escalations,
            block_status_code: d.block_status_code,
            verbose: d.verbose,
        }
    }
}

impl ExtProcConfig {
    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        let s: ExtProcConfigSerde = crate::policy::parse_yaml_section(val);
        let min_emit_tier = s.min_emit_tier.to_ascii_lowercase();
        let min_emit_tier_parsed = DecisionTier::from_str_name(&min_emit_tier).unwrap_or(DecisionTier::Alert);
        let output_format = s.output_format.to_ascii_lowercase();
        let output_format_parsed = OutputFormat::from_str_lossy(&output_format);
        let reload_dry_run_mode = s.reload_dry_run_mode.trim().to_ascii_lowercase();
        let reload_dry_run_mode_parsed =
            ReloadDryRunMode::from_str_strict(&reload_dry_run_mode).unwrap_or(ReloadDryRunMode::Log);
        Self {
            grpc_host: s.grpc_host,
            grpc_port: s.grpc_port,
            metrics_host: s.metrics_host,
            metrics_port: s.metrics_port,
            max_body_bytes: s.max_body_bytes,
            inspect_response_body: s.inspect_response_body,
            max_response_body_bytes: s.max_response_body_bytes,
            trust_coraza_headers: s.trust_coraza_headers,
            strip_coraza_headers: s.strip_coraza_headers,
            inject_risk_headers: s.inject_risk_headers,
            step_up_redirect_url: s.step_up_redirect_url.filter(|v| !v.is_empty()),
            min_emit_tier,
            min_emit_tier_parsed,
            output_format,
            output_format_parsed,
            findings_file: s.findings_file.filter(|v| !v.is_empty()),
            emit_stdout: s.emit_stdout,
            wal_checkpoint_every: s.wal_checkpoint_every,
            upstream_block_statuses: s.upstream_block_statuses,
            body_block_statuses: s.body_block_statuses,
            config_reload_interval_sec: s.config_reload_interval_sec,
            reload_dry_run_mode,
            reload_dry_run_mode_parsed,
            reload_max_benign_escalations: s.reload_max_benign_escalations,
            block_status_code: s.block_status_code,
            verbose: s.verbose,
        }
    }

    pub fn sync_parsed_fields(&mut self) {
        self.min_emit_tier = self.min_emit_tier.to_ascii_lowercase();
        self.min_emit_tier_parsed =
            DecisionTier::from_str_name(&self.min_emit_tier).unwrap_or(DecisionTier::Alert);
        self.output_format = self.output_format.to_ascii_lowercase();
        self.output_format_parsed = OutputFormat::from_str_lossy(&self.output_format);
        self.reload_dry_run_mode = self.reload_dry_run_mode.trim().to_ascii_lowercase();
        self.reload_dry_run_mode_parsed =
            ReloadDryRunMode::from_str_strict(&self.reload_dry_run_mode).unwrap_or(ReloadDryRunMode::Log);
    }
}

#[inline]
fn tier_order(s: &str) -> Option<u8> {
    match s {
        "allow" => Some(0),
        "watch" => Some(1),
        "alert" => Some(2),
        "step_up" => Some(3),
        "throttle" => Some(4),
        "block" => Some(5),
        _ => None,
    }
}

fn ep_log(verbose: bool, level: &str, msg: &str) {
    if verbose {
        let rec = serde_json::json!({"level": level, "component": "mtawaf-ext-proc", "msg": msg});
        let _ = writeln!(io::stderr(), "{rec}");
    }
}

fn extract_trace_id(headers: &[(String, String)]) -> String {
    if let Some((_, tp)) = headers.iter().find(|(k, _)| k == "traceparent") {
        let parts: Vec<&str> = tp.trim().split('-').collect();
        if parts.len() >= 4 {
            let tid = parts[1].to_ascii_lowercase();
            if tid.len() == 32 && tid.bytes().all(|b| b.is_ascii_hexdigit()) && tid != "00000000000000000000000000000000" {
                return tid;
            }
        }
    }
    if let Some((_, b3)) = headers.iter().find(|(k, _)| k == "x-b3-traceid") {
        let tid = b3.trim().to_ascii_lowercase();
        if tid.len() == 32 && tid.bytes().all(|b| b.is_ascii_hexdigit()) && tid != "00000000000000000000000000000000" {
            return tid;
        }
    }
    String::new()
}

fn parse_int_csv(val: &str) -> Vec<i32> {
    val.split(',')
        .filter_map(|p| p.trim().parse::<i32>().ok())
        .collect()
}

fn parse_coraza_from_ext_proc(
    headers: &[(String, String)],
    filter_metadata: &HashMap<String, Map<String, Value>>,
    trust_headers: bool,
) -> CorazaSignal {
    let hdr = |k: &str| headers.iter().find(|(hk, _)| hk == k).map(|(_, v)| v.as_str()).unwrap_or("");
    let mut sig = CorazaSignal::default();
    if trust_headers {
        if let Ok(sc) = hdr("x-coraza-score").trim().parse::<i32>() {
            sig.total_score = sig.total_score.max(sc);
        }
        let blk = hdr("x-coraza-blocked").trim().to_ascii_lowercase();
        if matches!(blk.as_str(), "1" | "true" | "yes") {
            sig.blocked = true;
        }
        let raw_rules = hdr("x-coraza-rules").trim();
        if !raw_rules.is_empty() {
            for rid in parse_int_csv(raw_rules) {
                if (900000..910000).contains(&rid) || rid >= 949000 || rid == 10100 {
                    continue;
                }
                sig.matched_rules.push((rid as i64, format!("crs-{rid}")));
                if (10001..10100).contains(&rid) {
                    sig.listed_block = true;
                    sig.blocked = true;
                } else if (10110..10200).contains(&rid) {
                    sig.blocked = true;
                }
            }
        }
        let raw_pl = hdr("x-coraza-pl").trim();
        if !raw_pl.is_empty() {
            sig.paranoia_levels.extend(parse_int_csv(raw_pl));
        }
        let raw_tags = hdr("x-coraza-tags").trim();
        if !raw_tags.is_empty() {
            sig.tags.extend(raw_tags.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
        }
        let raw_data = hdr("x-coraza-matched-data").trim();
        if !raw_data.is_empty() {
            sig.matched_data.push(raw_data.to_string());
        }
    }
    for ns in ["io.builtonenvoy.waf", "coraza", "mtawaf.coraza"] {
        let Some(md) = filter_metadata.get(ns) else {
            continue;
        };
        if let Some(sc) = md.get("score").and_then(Value::as_f64) {
            sig.total_score = sig.total_score.max(sc as i32);
        }
        if md.get("blocked").and_then(Value::as_bool).unwrap_or(false)
            || md.get("block_phase").map_or(false, |v| !v.is_null() && v.as_bool() != Some(false))
        {
            sig.blocked = true;
        }
        if let Some(br) = md.get("block_rule") {
            let rid = br
                .as_i64()
                .or_else(|| br.as_str().and_then(|s| s.parse::<i64>().ok()));
            if let Some(r) = rid {
                let ri = r;
                if !sig.matched_rules.iter().any(|&(x, _)| x == ri) {
                    sig.matched_rules.push((ri, format!("crs-{ri}")));
                }
            }
        }
        if let Some(arr) = md.get("rules").and_then(Value::as_array) {
            for item in arr {
                let rid = item
                    .as_i64()
                    .or_else(|| item.as_str().and_then(|s| s.parse::<i64>().ok()));
                if let Some(r) = rid {
                    let ri = r;
                    if !sig.matched_rules.iter().any(|&(x, _)| x == ri) {
                        sig.matched_rules.push((ri, format!("crs-{ri}")));
                    }
                }
            }
        }
    }
    sig.evaluated = (trust_headers && headers.iter().any(|(k, _)| k == "x-coraza-score"))
        || sig.total_score > 0
        || !sig.matched_rules.is_empty()
        || sig.blocked
        || sig.listed_block;
    sig
}

fn strip_port_ipv4(ip: &str) -> &str {
    if ip.contains('.') {
        if let Some((host, port)) = ip.rsplit_once(':') {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return host;
            }
        }
    }
    ip
}

fn event_from_headers(headers: Vec<(String, String)>, src_ip_raw: &str, coraza: CorazaSignal) -> RequestEvent {
    let hdr = |k: &str| {
        headers
            .iter()
            .find(|(hk, _)| hk == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let last_ip = src_ip_raw.rsplit(',').next().unwrap_or(src_ip_raw).trim();
    let src_ip = strip_port_ipv4(last_ip).to_string();
    let method = hdr(":method");
    let method = if method.is_empty() { "GET" } else { method }.to_ascii_uppercase();
    let raw_host = {
        let a = hdr(":authority");
        if !a.is_empty() { a } else { hdr("host") }
    };
    let host = if raw_host.starts_with('[') {
        raw_host
    } else {
        raw_host.split_once(':').map(|(h, _)| h).unwrap_or(raw_host)
    }
    .to_ascii_lowercase();
    let raw_path_in = {
        let p = hdr(":path");
        if !p.is_empty() { p } else { "/" }
    };
    let normalized_target = if raw_path_in.starts_with("http://") || raw_path_in.starts_with("https://") {
        let after = raw_path_in.split_once("://").map(|(_, r)| r).unwrap_or("");
        match after.find('/') {
            Some(idx) => &after[idx..],
            None => "/",
        }
    } else {
        raw_path_in
    };
    let (p_slice, q_slice) = crate::normalizer::split_path_query(normalized_target);
    let (path, query) = (p_slice.to_string(), q_slice.to_string());
    let actor = {
        let e = hdr("x-auth-request-email");
        if !e.is_empty() { e } else { hdr("x-forwarded-user") }
    };
    let actor_id = if actor.is_empty() { None } else { Some(actor.to_string()) };
    let trace_id = extract_trace_id(&headers);
    let ua = hdr("user-agent").to_string();
    let ja4 = hdr("x-tls-ja4").to_string();
    let req_id = hdr("x-request-id").to_string();
    RequestEvent {
        ts: current_unix_ts(),
        client_ip: src_ip,
        method,
        host,
        path,
        query,
        user_agent: ua,
        tls_ja4: ja4,
        actor_id,
        request_id: req_id,
        trace_id,
        headers,
        coraza,
        status: 200,
        client_kind: ClientKind::Other,
        ..RequestEvent::default()
    }
}

pub struct ExtProcService {
    pub pipeline: Arc<MtawafPipeline>,
    cfg: ArcSwap<ExtProcConfig>,
    findings_tx: Sender<FindingMsg>,
    findings_worker: Mutex<Option<JoinHandle<()>>>,
    ready: AtomicBool,
    streams_total: AtomicU64,
    requests_total: AtomicU64,
    responses_total: AtomicU64,
    blocked_total: AtomicU64,
    throttled_total: AtomicU64,
    step_up_total: AtomicU64,
    coraza_inline_total: AtomicU64,
    findings_emitted_total: AtomicU64,
    findings_dropped_total: AtomicU64,
    errors_total: AtomicU64,
    response_only_total: AtomicU64,
    config_reloads_total: AtomicU64,
    config_reload_errors_total: AtomicU64,
    config_reload_dry_run_rejected_total: AtomicU64,
    config_last_reload_ts: AtomicU64,
}

impl ExtProcService {
    pub fn new(pipeline: Arc<MtawafPipeline>, mut cfg: ExtProcConfig) -> Result<Self, String> {
        if tier_order(&cfg.min_emit_tier).is_none() {
            return Err(format!("Unsupported min_emit_tier={:?}", cfg.min_emit_tier));
        }
        cfg.sync_parsed_fields();
        let fh = if let Some(ref p) = cfg.findings_file {
            if let Some(par) = Path::new(p).parent() {
                let _ = std::fs::create_dir_all(par);
            }
            Some(BufWriter::new(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .map_err(|e| format!("open findings_file {p:?}: {e}"))?,
            ))
        } else {
            None
        };
        let (findings_tx, rx) = bounded::<FindingMsg>(FINDINGS_QUEUE_CAP);
        let worker = thread::Builder::new()
            .name("mtawaf-findings-writer".into())
            .spawn(move || {
                let mut file_w: Option<BufWriter<File>> = fh;
                let mut wrote_stdout = false;
                let mut wrote_file = false;
                let flush_both = |fw: &mut Option<BufWriter<File>>, ws: &mut bool, wf: &mut bool| {
                    if *ws {
                        let _ = io::stdout().flush();
                        *ws = false;
                    }
                    if *wf {
                        if let Some(ref mut f) = fw {
                            let _ = f.flush();
                        }
                        *wf = false;
                    }
                };
                let handle_msg = |msg: FindingMsg, fw: &mut Option<BufWriter<File>>, ws: &mut bool, wf: &mut bool| -> bool {
                    match msg {
                        FindingMsg::Emit { line, to_stdout } => {
                            if to_stdout {
                                let mut out = io::stdout().lock();
                                let _ = out.write_all(line.as_bytes());
                                *ws = true;
                            }
                            if let Some(ref mut f) = fw {
                                let _ = f.write_all(line.as_bytes());
                                *wf = true;
                            }
                            true
                        }
                        FindingMsg::Flush(ack) => {
                            flush_both(fw, ws, wf);
                            let _ = ack.send(());
                            true
                        }
                        FindingMsg::Shutdown => {
                            flush_both(fw, ws, wf);
                            false
                        }
                    }
                };
                while let Ok(msg) = rx.recv() {
                    if !handle_msg(msg, &mut file_w, &mut wrote_stdout, &mut wrote_file) {
                        return;
                    }
                    while let Ok(next) = rx.try_recv() {
                        if !handle_msg(next, &mut file_w, &mut wrote_stdout, &mut wrote_file) {
                            return;
                        }
                    }
                    flush_both(&mut file_w, &mut wrote_stdout, &mut wrote_file);
                }
                flush_both(&mut file_w, &mut wrote_stdout, &mut wrote_file);
            })
            .map_err(|e| format!("spawn findings writer thread: {e}"))?;

        Ok(Self {
            pipeline,
            cfg: ArcSwap::from_pointee(cfg),
            findings_tx,
            findings_worker: Mutex::new(Some(worker)),
            ready: AtomicBool::new(true),
            streams_total: AtomicU64::new(0),
            requests_total: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            throttled_total: AtomicU64::new(0),
            step_up_total: AtomicU64::new(0),
            coraza_inline_total: AtomicU64::new(0),
            findings_emitted_total: AtomicU64::new(0),
            findings_dropped_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            response_only_total: AtomicU64::new(0),
            config_reloads_total: AtomicU64::new(0),
            config_reload_errors_total: AtomicU64::new(0),
            config_reload_dry_run_rejected_total: AtomicU64::new(0),
            config_last_reload_ts: AtomicU64::new(0.0_f64.to_bits()),
        })
    }

    pub fn readiness(&self) -> (bool, &'static str) {
        if self.ready.load(Ordering::Relaxed) {
            (true, "ok")
        } else {
            (false, "shutting down")
        }
    }

    pub fn prometheus_metrics(&self) -> String {
        let last_ts = f64::from_bits(self.config_last_reload_ts.load(Ordering::Relaxed));
        format!(
            "# HELP mtawaf_ext_proc_streams_total Total Envoy ext_proc gRPC streams opened\n\
# TYPE mtawaf_ext_proc_streams_total counter\n\
mtawaf_ext_proc_streams_total {}\n\
# HELP mtawaf_ext_proc_requests_total Request phases evaluated by ext_proc\n\
# TYPE mtawaf_ext_proc_requests_total counter\n\
mtawaf_ext_proc_requests_total {}\n\
# HELP mtawaf_ext_proc_responses_total Response phases observed by ext_proc\n\
# TYPE mtawaf_ext_proc_responses_total counter\n\
mtawaf_ext_proc_responses_total {}\n\
# HELP mtawaf_ext_proc_blocked_total Immediate 403 block responses returned to Envoy\n\
# TYPE mtawaf_ext_proc_blocked_total counter\n\
mtawaf_ext_proc_blocked_total {}\n\
# HELP mtawaf_ext_proc_throttled_total Immediate 429 throttle responses returned to Envoy\n\
# TYPE mtawaf_ext_proc_throttled_total counter\n\
mtawaf_ext_proc_throttled_total {}\n\
# HELP mtawaf_ext_proc_step_up_total Requests marked with X-Risk-Action: step_up_mfa\n\
# TYPE mtawaf_ext_proc_step_up_total counter\n\
mtawaf_ext_proc_step_up_total {}\n\
# HELP mtawaf_ext_proc_coraza_inline_total Requests carrying inline Coraza signals\n\
# TYPE mtawaf_ext_proc_coraza_inline_total counter\n\
mtawaf_ext_proc_coraza_inline_total {}\n\
# HELP mtawaf_ext_proc_findings_emitted_total Findings emitted above min_emit_tier\n\
# TYPE mtawaf_ext_proc_findings_emitted_total counter\n\
mtawaf_ext_proc_findings_emitted_total {}\n\
# HELP mtawaf_ext_proc_findings_dropped_total Findings dropped because writer channel was full\n\
# TYPE mtawaf_ext_proc_findings_dropped_total counter\n\
mtawaf_ext_proc_findings_dropped_total {}\n\
# HELP mtawaf_ext_proc_response_only_total Streams that started at response headers (answered before ext_proc)\n\
# TYPE mtawaf_ext_proc_response_only_total counter\n\
mtawaf_ext_proc_response_only_total {}\n\
# HELP mtawaf_ext_proc_upstream_blocked_total Requests the WAF before ext_proc blocked, recorded against their client\n\
# TYPE mtawaf_ext_proc_upstream_blocked_total counter\n\
mtawaf_ext_proc_upstream_blocked_total {}\n\
# HELP mtawaf_ext_proc_errors_total Unhandled errors in ext_proc stream processing\n\
# TYPE mtawaf_ext_proc_errors_total counter\n\
mtawaf_ext_proc_errors_total {}\n\
# HELP mtawaf_config_reloads_total Successful dynamic configuration reloads\n\
# TYPE mtawaf_config_reloads_total counter\n\
mtawaf_config_reloads_total {}\n\
# HELP mtawaf_config_reload_errors_total Failed dynamic configuration reload attempts\n\
# TYPE mtawaf_config_reload_errors_total counter\n\
mtawaf_config_reload_errors_total {}\n\
# HELP mtawaf_config_reload_dry_run_rejected_total Config reloads rejected by pre-apply dry-run gate\n\
# TYPE mtawaf_config_reload_dry_run_rejected_total counter\n\
mtawaf_config_reload_dry_run_rejected_total {}\n\
# HELP mtawaf_config_last_reload_timestamp_seconds Unix timestamp of last successful config reload\n\
# TYPE mtawaf_config_last_reload_timestamp_seconds gauge\n\
mtawaf_config_last_reload_timestamp_seconds {last_ts:.3}\n",
            self.streams_total.load(Ordering::Relaxed),
            self.requests_total.load(Ordering::Relaxed),
            self.responses_total.load(Ordering::Relaxed),
            self.blocked_total.load(Ordering::Relaxed),
            self.throttled_total.load(Ordering::Relaxed),
            self.step_up_total.load(Ordering::Relaxed),
            self.coraza_inline_total.load(Ordering::Relaxed),
            self.findings_emitted_total.load(Ordering::Relaxed),
            self.findings_dropped_total.load(Ordering::Relaxed),
            self.response_only_total.load(Ordering::Relaxed),
            self.pipeline.upstream_blocked_total.load(Ordering::Relaxed),
            self.errors_total.load(Ordering::Relaxed),
            self.config_reloads_total.load(Ordering::Relaxed),
            self.config_reload_errors_total.load(Ordering::Relaxed),
            self.config_reload_dry_run_rejected_total.load(Ordering::Relaxed),
        )
    }

    fn emit_finding(&self, dec: &Decision) {
        let cfg = self.cfg.load();
        if dec.intended_tier < cfg.min_emit_tier_parsed {
            return;
        }
        let line = match cfg.output_format_parsed {
            OutputFormat::Ocsf => {
                let mut s = dec.to_ocsf_json();
                s.push('\n');
                s
            }
            OutputFormat::Json => {
                let mut s = serde_json::to_string(&dec.to_dict()).unwrap_or_else(|_| "{}".into());
                s.push('\n');
                s
            }
        };
        let to_stdout = cfg.emit_stdout;
        drop(cfg);
        match self.findings_tx.try_send(FindingMsg::Emit { line, to_stdout }) {
            Ok(()) => {
                self.findings_emitted_total.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.findings_dropped_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn reload_from_file(&self, config_path: &Path, overrides_dir: Option<&Path>) -> bool {
        let cur_cfg = self.cfg.load_full();
        let verbose = cur_cfg.verbose;
        let res: Result<(), String> = (|| {
            let (merged, sha, ov_files) = load_merged_config_dict(config_path, overrides_dir, true)?;
            let new_pol = PolicyConfig::from_yaml_value(&merged, sha.clone(), ov_files.len(), true)?;
            let new_ep = ExtProcConfig::from_yaml(new_pol.ext_proc.as_ref());
            if tier_order(&new_ep.min_emit_tier).is_none() {
                return Err(format!("Unsupported min_emit_tier={:?}", new_ep.min_emit_tier));
            }
            if ReloadDryRunMode::from_str_strict(&new_ep.reload_dry_run_mode).is_none() {
                return Err(format!("Unsupported reload_dry_run_mode={:?}", new_ep.reload_dry_run_mode));
            }
            let dr_mode = cur_cfg.reload_dry_run_mode_parsed;
            let max_esc = cur_cfg.reload_max_benign_escalations;
            let cur_pol = self.pipeline.current_cfg();
            let history_snaps = if dr_mode != ReloadDryRunMode::Off {
                self.pipeline.backtest_gate.decision_history.snapshot()
            } else {
                Vec::new()
            };
            if dr_mode != ReloadDryRunMode::Off && !history_snaps.is_empty() {
                let rep = dry_run_policy_change(&cur_pol, &new_pol, &history_snaps);
                if !rep.tier_transitions.is_empty() {
                    ep_log(
                        verbose,
                        if rep.benign_escalations > max_esc { "warning" } else { "info" },
                        &format!(
                            "Reload dry-run diff for {:?}: benign_escalations={}/{} attack_relaxations={}",
                            config_path, rep.benign_escalations, rep.benign_checked, rep.attack_relaxations
                        ),
                    );
                }
                if dr_mode == ReloadDryRunMode::Enforce && rep.benign_escalations > max_esc {
                    self.config_reload_dry_run_rejected_total.fetch_add(1, Ordering::Relaxed);
                    ep_log(
                        verbose,
                        "error",
                        &format!(
                            "Reload rejected by dry-run gate: {} benign escalation(s) > {max_esc}",
                            rep.benign_escalations
                        ),
                    );
                    return Err("rejected by dry-run gate".into());
                }
            }
            self.pipeline.reload_config(new_pol)?;
            let mut next_cfg = (*cur_cfg).clone();
            next_cfg.max_body_bytes = new_ep.max_body_bytes;
            next_cfg.inspect_response_body = new_ep.inspect_response_body;
            next_cfg.max_response_body_bytes = new_ep.max_response_body_bytes;
            next_cfg.min_emit_tier = new_ep.min_emit_tier;
            next_cfg.output_format = new_ep.output_format;
            next_cfg.trust_coraza_headers = new_ep.trust_coraza_headers;
            next_cfg.strip_coraza_headers = new_ep.strip_coraza_headers;
            next_cfg.inject_risk_headers = new_ep.inject_risk_headers;
            next_cfg.config_reload_interval_sec = new_ep.config_reload_interval_sec;
            next_cfg.reload_dry_run_mode = new_ep.reload_dry_run_mode;
            next_cfg.reload_max_benign_escalations = new_ep.reload_max_benign_escalations;
            next_cfg.block_status_code = new_ep.block_status_code;
            next_cfg.sync_parsed_fields();
            self.cfg.store(Arc::new(next_cfg));
            self.config_reloads_total.fetch_add(1, Ordering::Relaxed);
            self.config_last_reload_ts
                .store(current_unix_ts().to_bits(), Ordering::Relaxed);
            ep_log(
                verbose,
                "info",
                &format!(
                    "Reloaded config from {:?} (sha={}, overrides={})",
                    config_path,
                    &sha[..sha.len().min(12)],
                    ov_files.len()
                ),
            );
            Ok(())
        })();
        match res {
            Ok(()) => true,
            Err(e) => {
                if e != "rejected by dry-run gate" {
                    self.config_reload_errors_total.fetch_add(1, Ordering::Relaxed);
                    ep_log(verbose, "error", &format!("Config reload failed: {e}"));
                }
                false
            }
        }
    }

    fn remove_headers_list(&self) -> Vec<&'static str> {
        let strip = self.cfg.load().strip_coraza_headers;
        let mut rem = vec!["x-risk-action", "x-tls-ja4"];
        if strip {
            rem.extend_from_slice(CORAZA_INTERNAL_HEADERS);
        }
        rem
    }

    fn build_request_action(
        &self,
        dec: &Decision,
        event: Option<&RequestEvent>,
        is_body_phase: bool,
        obs: bool,
    ) -> (Vec<u8>, bool) {
        let field_num = if is_body_phase { 3 } else { 1 };
        if obs {
            return (encode_empty_response(field_num), false);
        }
        let cfg = self.cfg.load();
        let (block_code, inject_risk, redirect_url) = (
            cfg.block_status_code,
            cfg.inject_risk_headers,
            cfg.step_up_redirect_url.as_deref(),
        );
        let risk_s = format!("{:.3}", dec.risk_score);
        if dec.tier == DecisionTier::Block {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
            let has_code = |c: &str| dec.reasons.iter().any(|r| r.code.as_ref() == c);
            let (status_code, msg) = if has_code("PROTOCOL_BODY_LIMIT_EXCEEDED") {
                (413, "Payload Too Large")
            } else if has_code("PROTOCOL_MALFORMED_BODY") {
                (400, "Malformed Request Body")
            } else if has_code("STATIC_DISALLOWED_METHOD") {
                (405, "Method Not Allowed")
            } else if has_code("STATIC_UNSUPPORTED_ENCODING") {
                (415, "Unsupported Media Type")
            } else if event.map_or(false, |e| e.coraza.listed_block) {
                (406, "Not Acceptable")
            } else if block_code == 406 {
                (406, "Not Acceptable")
            } else {
                (block_code, "Forbidden by mtawaf")
            };
            return (
                encode_immediate_response(
                    status_code,
                    msg.as_bytes(),
                    &[("x-mtawaf-tier", "block"), ("x-mtawaf-risk", &risk_s)],
                ),
                true,
            );
        }
        if dec.tier == DecisionTier::Throttle {
            self.throttled_total.fetch_add(1, Ordering::Relaxed);
            return (
                encode_immediate_response(
                    429,
                    b"Too Many Requests",
                    &[("x-mtawaf-tier", "throttle"), ("x-mtawaf-risk", &risk_s)],
                ),
                true,
            );
        }
        if dec.tier == DecisionTier::StepUp {
            if let Some(ev) = event {
                let ad = &self.pipeline.active_defense;
                let ad_set = ad.settings();
                if ad_set.pow_enabled && (ad.is_browser_request(ev) || ad_set.pow_challenge_api) {
                    self.step_up_total.fetch_add(1, Ordering::Relaxed);
                    let (chal, diff) = ad.issue_pow_challenge(ev, dec.risk_score);
                    let (body_s, ctype) = if ad.is_browser_request(ev) {
                        let ret = if ev.query.is_empty() {
                            ev.path.clone()
                        } else {
                            format!("{}?{}", ev.path, ev.query)
                        };
                        (ad.render_pow_html(&chal, diff, &ret), "text/html; charset=utf-8")
                    } else {
                        (ad.render_pow_json(&chal, diff), "application/json")
                    };
                    return (
                        encode_immediate_response(
                            ad_set.pow_status_code,
                            body_s.as_bytes(),
                            &[
                                ("content-type", ctype),
                                ("cache-control", "no-store"),
                                ("x-mtawaf-tier", "step_up"),
                                ("x-mtawaf-challenge", &chal),
                            ],
                        ),
                        true,
                    );
                }
            }
            if let Some(url) = redirect_url {
                self.step_up_total.fetch_add(1, Ordering::Relaxed);
                return (
                    encode_immediate_response(
                        302,
                        b"Step-up authentication required",
                        &[
                            ("location", url),
                            ("x-risk-action", "step_up_mfa"),
                            ("x-mtawaf-tier", "step_up"),
                            ("x-mtawaf-risk", &risk_s),
                        ],
                    ),
                    true,
                );
            }
        }
        let mut set_hdrs: Vec<(&str, &str)> = Vec::with_capacity(4);
        if inject_risk {
            set_hdrs.push(("x-mtawaf-tier", dec.tier.as_str()));
            set_hdrs.push(("x-mtawaf-intended-tier", dec.intended_tier.as_str()));
            set_hdrs.push(("x-mtawaf-risk", &risk_s));
        }
        if dec.tier == DecisionTier::StepUp {
            set_hdrs.push(("x-risk-action", "step_up_mfa"));
            self.step_up_total.fetch_add(1, Ordering::Relaxed);
        }
        let rem_hdrs = if is_body_phase {
            Vec::new()
        } else {
            self.remove_headers_list()
        };
        let static_override = !is_body_phase
            && event.map_or(false, |e| is_static_asset(&e.method, &e.path, &e.query));
        (
            encode_headers_response(
                field_num,
                &set_hdrs,
                &rem_hdrs,
                Some((dec.tier.as_str(), dec.intended_tier.as_str(), dec.risk_score)),
                static_override,
            ),
            false,
        )
    }

    pub fn close(&self) {
        self.ready.store(false, Ordering::Relaxed);
        self.pipeline.checkpoint(None);
        let (ack_tx, ack_rx) = bounded::<()>(1);
        if self.findings_tx.send_timeout(FindingMsg::Flush(ack_tx), Duration::from_secs(2)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(2));
        }
        let _ = self.findings_tx.send_timeout(FindingMsg::Shutdown, Duration::from_secs(1));
        if let Some(h) = self.findings_worker.lock().take() {
            let _ = h.join();
        }
    }
}

impl Drop for ExtProcService {
    fn drop(&mut self) {
        if self.findings_worker.get_mut().is_some() {
            let _ = self.findings_tx.try_send(FindingMsg::Shutdown);
            if let Some(h) = self.findings_worker.get_mut().take() {
                let _ = h.join();
            }
        }
    }
}

struct StreamState {
    event: Option<RequestEvent>,
    last_intended_tier: DecisionTier,
    req_evaluated: bool,
    stream_obs: bool,
    body_chunks: Vec<u8>,
    total_raw_body_len: usize,
    resp_body_chunks: Vec<u8>,
    resp_body_evaluated: bool,
    last_resp_ct: String,
    last_resp_ce: String,
}

impl StreamState {
    fn new() -> Self {
        Self {
            event: None,
            last_intended_tier: DecisionTier::Allow,
            req_evaluated: false,
            stream_obs: false,
            body_chunks: Vec::new(),
            total_raw_body_len: 0,
            resp_body_chunks: Vec::new(),
            resp_body_evaluated: false,
            last_resp_ct: String::new(),
            last_resp_ce: String::new(),
        }
    }
}

fn handle_stream_msg(service: &ExtProcService, st: &mut StreamState, req: ProcessingRequest) -> (Vec<u8>, bool) {
    st.stream_obs = st.stream_obs || req.observability_mode;
    let obs = st.stream_obs;

    match req.kind {
        ProcessingRequestKind::RequestHeaders(hh) => {
            let envoy_attrs = hh
                .attributes
                .get("envoy.filters.http.ext_proc")
                .or_else(|| req.attributes.get("envoy.filters.http.ext_proc"));
            let src_ip = envoy_attrs
                .and_then(|m| m.get("source.address").and_then(Value::as_str))
                .or_else(|| {
                    hh.headers
                        .iter()
                        .find(|(k, _)| k == "x-envoy-external-address")
                        .map(|(_, v)| v.as_str())
                })
                .or_else(|| {
                    hh.headers
                        .iter()
                        .find(|(k, _)| k == "x-forwarded-for")
                        .map(|(_, v)| v.as_str())
                })
                .unwrap_or("0.0.0.0")
                .to_string();
            let trust = service.cfg.load().trust_coraza_headers;
            let coraza = parse_coraza_from_ext_proc(&hh.headers, &req.filter_metadata, trust);
            if coraza.total_score > 0 || !coraza.matched_rules.is_empty() || coraza.blocked {
                service.coraza_inline_total.fetch_add(1, Ordering::Relaxed);
            }
            let mut ev = event_from_headers(hh.headers, &src_ip, coraza);
            let has_body = !hh.end_of_stream && matches!(ev.method.as_str(), "POST" | "PUT" | "PATCH");
            if !has_body {
                let t0 = Instant::now();
                service.pipeline.enrich_event(&mut ev);
                let pre = service.pipeline.precompute_request_signals(&mut ev, None);
                let pre_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let dec = service.pipeline.evaluate_request(&mut ev, Some(pre), pre_ms);
                st.last_intended_tier = dec.intended_tier;
                service.requests_total.fetch_add(1, Ordering::Relaxed);
                service.emit_finding(&dec);
                st.req_evaluated = true;
                let out = service.build_request_action(&dec, Some(&ev), false, obs);
                st.event = Some(ev);
                out
            } else {
                st.event = Some(ev);
                if obs {
                    (encode_empty_response(1), false)
                } else {
                    let rem = service.remove_headers_list();
                    (encode_headers_response(1, &[], &rem, None, false), false)
                }
            }
        }
        ProcessingRequestKind::RequestBody(rb) => {
            if let Some(ref mut ev) = st.event {
                if !st.req_evaluated {
                    let max_body = service.cfg.load().max_body_bytes;
                    let emb_opt = service.pipeline.embedded_coraza.load_full();
                    let (emb_on, buf_cap) = match emb_opt.as_deref() {
                        Some(emb) if emb.is_enabled() => (true, emb.stream_buffer_limit_bytes(ev, max_body)),
                        _ => (false, max_body),
                    };
                    if !rb.body.is_empty() {
                        st.total_raw_body_len += rb.body.len();
                        if st.body_chunks.len() < buf_cap {
                            let take = rb.body.len().min(buf_cap - st.body_chunks.len());
                            st.body_chunks.extend_from_slice(&rb.body[..take]);
                        }
                    }
                    let ready = rb.end_of_stream || (!emb_on && st.body_chunks.len() >= max_body);
                    if ready {
                        let raw_all = std::mem::take(&mut st.body_chunks);
                        let ct_hdr = ev.header_ci("content-type").unwrap_or("").to_string();
                        let decode_src = if raw_all.len() > max_body
                            && ct_hdr.to_ascii_lowercase().contains("multipart/form-data")
                        {
                            let (stripped, _) = strip_large_binary_multipart(&raw_all, &ct_hdr, max_body);
                            stripped
                        } else {
                            raw_all.clone()
                        };
                        ev.raw_body = raw_all;
                        let take = decode_src.len().min(max_body);
                        ev.body = decode_http_body(&decode_src[..take], &ct_hdr);

                        let ad = &service.pipeline.active_defense;
                        let ad_set = ad.settings();
                        if !obs && ad_set.pow_enabled && ev.method == "POST" && ev.path == ad_set.verify_path {
                            let body_s = ev.body.trim();
                            let (mut chal, mut nonce, mut ret_to) = (String::new(), String::new(), "/".to_string());
                            if body_s.starts_with('{') {
                                if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(body_s) {
                                    chal = m.get("challenge").and_then(Value::as_str).unwrap_or("").to_string();
                                    nonce = m.get("nonce").and_then(Value::as_str).unwrap_or("").to_string();
                                    ret_to = m.get("return_to").and_then(Value::as_str).unwrap_or("/").to_string();
                                }
                            } else {
                                for (k, v) in form_urlencoded::parse(body_s.as_bytes()) {
                                    match k.as_ref() {
                                        "challenge" => chal = v.into_owned(),
                                        "nonce" => nonce = v.into_owned(),
                                        "return_to" => ret_to = v.into_owned(),
                                        _ => {}
                                    }
                                }
                            }
                            let (ok, why) = ad.verify_pow_solution(&chal, &nonce, ev);
                            if ok {
                                let loc = crate::active_defense::ActiveDefenseEngine::sanitize_return_to(&ret_to);
                                let cookie = ad.mint_clearance_cookie(ev);
                                return (
                                    encode_immediate_response(
                                        303,
                                        b"Verified",
                                        &[
                                            ("location", &loc),
                                            ("set-cookie", &cookie),
                                            ("cache-control", "no-store"),
                                        ],
                                    ),
                                    true,
                                );
                            }
                            let bcode = service.cfg.load().block_status_code;
                            let msg = format!("Challenge failed: {why}");
                            return (encode_immediate_response(bcode, msg.as_bytes(), &[]), true);
                        }

                        let t0 = Instant::now();
                        service.pipeline.enrich_event(ev);
                        let pre = service
                            .pipeline
                            .precompute_request_signals(ev, Some(st.total_raw_body_len));
                        let pre_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        let dec = service.pipeline.evaluate_request(ev, Some(pre), pre_ms);
                        st.last_intended_tier = dec.intended_tier;
                        service.requests_total.fetch_add(1, Ordering::Relaxed);
                        service.emit_finding(&dec);
                        st.req_evaluated = true;
                        return service.build_request_action(&dec, Some(ev), true, obs);
                    }
                }
            }
            (encode_empty_response(3), false)
        }
        ProcessingRequestKind::ResponseHeaders(rh) => {
            let hdr_val = |k: &str| {
                rh.headers
                    .iter()
                    .find(|(hk, _)| hk == k)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("")
            };
            let status_code = hdr_val(":status").parse::<i32>().unwrap_or(200);
            if st.event.is_none() {
                service.response_only_total.fetch_add(1, Ordering::Relaxed);
                let is_up = service.cfg.load().upstream_block_statuses.contains(&status_code);
                if is_up {
                    let envoy_attrs = rh
                        .attributes
                        .get("envoy.filters.http.ext_proc")
                        .or_else(|| req.attributes.get("envoy.filters.http.ext_proc"));
                    if let Some(attrs) = envoy_attrs {
                        if let Some(src_ip) = attrs.get("source.address").and_then(Value::as_str) {
                            if !src_ip.is_empty() {
                                let hdrs = vec![
                                    (":method".into(), attrs.get("request.method").and_then(Value::as_str).unwrap_or("GET").into()),
                                    (":authority".into(), attrs.get("request.host").and_then(Value::as_str).unwrap_or("").into()),
                                    (":path".into(), attrs.get("request.path").and_then(Value::as_str).unwrap_or("/").into()),
                                    ("user-agent".into(), attrs.get("request.useragent").and_then(Value::as_str).unwrap_or("").into()),
                                    ("x-request-id".into(), attrs.get("request.id").and_then(Value::as_str).unwrap_or("").into()),
                                ];
                                let mut blocked_ev = event_from_headers(
                                    hdrs,
                                    src_ip,
                                    CorazaSignal {
                                        blocked: true,
                                        ..CorazaSignal::default()
                                    },
                                );
                                service.pipeline.observe_upstream_block(&mut blocked_ev, status_code);
                            }
                        }
                    }
                }
                return (encode_empty_response(2), false);
            }
            if let Some(ref mut ev) = st.event {
                if !st.req_evaluated && service.cfg.load().body_block_statuses.contains(&status_code) {
                    service.pipeline.observe_upstream_block(ev, status_code);
                    service.responses_total.fetch_add(1, Ordering::Relaxed);
                    st.req_evaluated = true;
                    return (encode_empty_response(2), false);
                }
                if !st.req_evaluated {
                    service.pipeline.enrich_event(ev);
                    let tot = if st.total_raw_body_len > 0 {
                        Some(st.total_raw_body_len)
                    } else {
                        None
                    };
                    let pre = service.pipeline.precompute_request_signals(ev, tot);
                    let dec_req = service.pipeline.evaluate_request(ev, Some(pre), 0.0);
                    st.last_intended_tier = dec_req.intended_tier;
                    service.requests_total.fetch_add(1, Ordering::Relaxed);
                    service.emit_finding(&dec_req);
                    st.req_evaluated = true;
                }
                st.last_resp_ct = hdr_val("content-type").to_string();
                st.last_resp_ce = hdr_val("content-encoding").to_string();
                let envoy_attrs = rh
                    .attributes
                    .get("envoy.filters.http.ext_proc")
                    .or_else(|| req.attributes.get("envoy.filters.http.ext_proc"));
                let bytes_sent = envoy_attrs
                    .and_then(|m| m.get("response.total_size"))
                    .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                    .or_else(|| hdr_val("content-length").parse::<u64>().ok())
                    .unwrap_or(0);
                let dec_resp = service
                    .pipeline
                    .observe_response(ev, status_code, bytes_sent as i64, Some(&rh.headers));
                let r_tot = service.responses_total.fetch_add(1, Ordering::Relaxed) + 1;
                service.emit_finding(&dec_resp);
                let ckpt_every = service.cfg.load().wal_checkpoint_every;
                if ckpt_every > 0 && (r_tot % ckpt_every) == 0 {
                    service.pipeline.checkpoint(None);
                }

                let ad = &service.pipeline.active_defense;
                let ad_set = ad.settings();
                let eff_shadow = service.pipeline.current_cfg().effective_for(ev).shadow_mode;
                if !obs
                    && ad_set.canary_enabled
                    && (!eff_shadow || ad_set.canary_inject_in_shadow)
                    && matches!(st.last_intended_tier, DecisionTier::Watch | DecisionTier::StepUp)
                    && !ad.has_canary_cookie(ev)
                {
                    let cookie = ad.build_canary_set_cookie(ev);
                    let mut set_hdrs = vec![("set-cookie", cookie.as_str())];
                    let link_val;
                    if ad_set.canary_link_header {
                        let tok = ad.mint_canary_token(&ev.host);
                        link_val = ad.build_canary_link_header(&tok);
                        set_hdrs.push(("link", link_val.as_str()));
                    }
                    return (encode_headers_response(2, &set_hdrs, &[], None, false), false);
                }
            }
            (encode_empty_response(2), false)
        }
        ProcessingRequestKind::ResponseBody(rb) => {
            let (inspect, max_resp) = {
                let c = service.cfg.load();
                (c.inspect_response_body, c.max_response_body_bytes)
            };
            if inspect && !st.resp_body_evaluated {
                if let Some(ref mut ev) = st.event {
                    if !rb.body.is_empty() && st.resp_body_chunks.len() < max_resp {
                        let take = rb.body.len().min(max_resp - st.resp_body_chunks.len());
                        st.resp_body_chunks.extend_from_slice(&rb.body[..take]);
                    }
                    if rb.end_of_stream || st.resp_body_chunks.len() >= max_resp {
                        let raw_resp = std::mem::take(&mut st.resp_body_chunks);
                        let dec_rb = service.pipeline.observe_response_body(
                            ev,
                            &raw_resp,
                            &st.last_resp_ct,
                            &st.last_resp_ce,
                        );
                        service.emit_finding(&dec_rb);
                        st.resp_body_evaluated = true;
                        if !obs && dec_rb.tier == DecisionTier::Block {
                            service.blocked_total.fetch_add(1, Ordering::Relaxed);
                            let risk_s = format!("{:.3}", dec_rb.risk_score);
                            return (
                                encode_immediate_response(
                                    500,
                                    b"Response blocked by mtawaf",
                                    &[("x-mtawaf-tier", "block"), ("x-mtawaf-risk", &risk_s)],
                                ),
                                true,
                            );
                        }
                    }
                }
            }
            (encode_empty_response(4), false)
        }
        ProcessingRequestKind::RequestTrailers => (encode_empty_response(5), false),
        ProcessingRequestKind::ResponseTrailers => (encode_empty_response(6), false),
        ProcessingRequestKind::Unknown => (Vec::new(), false),
    }
}

async fn handle_grpc_stream(
    service: Arc<ExtProcService>,
    req: Request<h2::RecvStream>,
    mut respond: server::SendResponse<Bytes>,
) {
    let path = req.uri().path().to_string();
    let mut recv = req.into_body();
    let mut resp_hdrs = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    resp_hdrs.headers_mut().insert("te", HeaderValue::from_static("trailers"));

    let mut send = match respond.send_response(resp_hdrs, false) {
        Ok(s) => s,
        Err(_) => return,
    };

    if path == "/grpc.health.v1.Health/Check" {
        let mut buf = BytesMut::new();
        while let Some(Ok(chunk)) = recv.data().await {
            let _ = recv.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);
            if buf.len() >= 5 {
                let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                if buf.len() >= 5 + len {
                    break;
                }
            }
        }
        let (ok, _) = service.readiness();
        let payload = encode_health_check_response(ok);
        let _ = send.send_data(Bytes::from(grpc_frame(&payload)), false);
        let mut tr = http::HeaderMap::new();
        tr.insert("grpc-status", HeaderValue::from_static("0"));
        let _ = send.send_trailers(tr);
        return;
    }

    if path != "/envoy.service.ext_proc.v3.ExternalProcessor/Process" {
        let mut tr = http::HeaderMap::new();
        tr.insert("grpc-status", HeaderValue::from_static("12")); // UNIMPLEMENTED
        tr.insert("grpc-message", HeaderValue::from_static("unknown service/method"));
        let _ = send.send_trailers(tr);
        return;
    }

    service.streams_total.fetch_add(1, Ordering::Relaxed);
    let mut buf = BytesMut::with_capacity(8192);
    let mut st = StreamState::new();
    let mut early_return = false;
    let mut grpc_err: Option<String> = None;

    while let Some(item) = recv.data().await {
        let chunk = match item {
            Ok(c) => c,
            Err(_) => break,
        };
        let _ = recv.flow_control().release_capacity(chunk.len());
        buf.extend_from_slice(&chunk);

        loop {
            if buf.len() < 5 {
                break;
            }
            let compressed = buf[0];
            let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            if compressed != 0 || msg_len > MAX_GRPC_MSG_LEN {
                grpc_err = Some(format!("invalid gRPC frame (compressed={compressed}, len={msg_len})"));
                break;
            }
            if buf.len() < 5 + msg_len {
                break;
            }
            buf.advance(5);
            let msg_bytes = buf.split_to(msg_len);
            match decode_processing_request(&msg_bytes) {
                Ok(preq) => {
                    let (resp_pb, stop) = handle_stream_msg(&service, &mut st, preq);
                    let framed = grpc_frame(&resp_pb);
                    if send.send_data(Bytes::from(framed), false).is_err() {
                        early_return = true;
                        break;
                    }
                    if stop {
                        early_return = true;
                        break;
                    }
                }
                Err(e) => {
                    service.errors_total.fetch_add(1, Ordering::Relaxed);
                    grpc_err = Some(e);
                    break;
                }
            }
        }
        if early_return || grpc_err.is_some() {
            break;
        }
    }

    let mut tr = http::HeaderMap::new();
    if let Some(msg) = grpc_err {
        tr.insert("grpc-status", HeaderValue::from_static("3")); // INVALID_ARGUMENT
        if let Ok(hv) = HeaderValue::from_str(&msg) {
            tr.insert("grpc-message", hv);
        }
    } else {
        tr.insert("grpc-status", HeaderValue::from_static("0"));
    }
    let _ = send.send_trailers(tr);
}

fn read_data_symlink(dir: Option<&Path>) -> String {
    let Some(d) = dir else {
        return String::new();
    };
    let link = d.join("..data");
    std::fs::read_link(link)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn config_watch_token(cfg_path: &Path, overrides_dir: Option<&Path>) -> (String, String, String) {
    let cfg_link = read_data_symlink(cfg_path.parent());
    let od: Option<PathBuf> = match overrides_dir {
        Some(p) => Some(p.to_path_buf()),
        None => {
            if let Ok(txt) = std::fs::read_to_string(cfg_path) {
                let raw: Option<serde_yaml::Value> = serde_yaml::from_str(&txt).ok();
                resolve_overrides_dir(cfg_path, raw.as_ref().and_then(|v| v.as_mapping()), None)
            } else {
                cfg_path
                    .parent()
                    .map(|p| p.join("overrides.d"))
                    .filter(|p| p.is_dir())
            }
        }
    };
    let ov_link = read_data_symlink(od.as_deref());
    let ov_files = list_override_files(od.as_deref());
    let sha = compute_bundle_sha256(cfg_path, &ov_files).unwrap_or_default();
    (cfg_link, ov_link, sha)
}

pub async fn run_ext_proc_server(
    pipeline: Arc<MtawafPipeline>,
    cfg: ExtProcConfig,
    config_path: Option<PathBuf>,
    overrides_dir: Option<PathBuf>,
) -> Result<i32, String> {
    let service = Arc::new(ExtProcService::new(Arc::clone(&pipeline), cfg.clone())?);
    let grpc_addr: SocketAddr = format!("{}:{}", cfg.grpc_host, cfg.grpc_port)
        .parse()
        .map_err(|e| format!("bad grpc addr: {e}"))?;
    let listener = TcpListener::bind(grpc_addr)
        .await
        .map_err(|e| format!("grpc bind {grpc_addr}: {e}"))?;
    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(cfg.grpc_port);
    ep_log(
        cfg.verbose,
        "info",
        &format!("gRPC ExternalProcessor listening on {}:{bound_port}", cfg.grpc_host),
    );

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // Optional HTTP /metrics + /healthz + /readyz server
    let metrics_handle = if cfg.metrics_port > 0 {
        let maddr: SocketAddr = format!("{}:{}", cfg.metrics_host, cfg.metrics_port)
            .parse()
            .map_err(|e| format!("bad metrics addr: {e}"))?;
        let s_r = Arc::clone(&service);
        let s_m = Arc::clone(&service);
        let p_m = Arc::clone(&pipeline);
        let rx_m = shutdown_rx.clone();
        ep_log(
            cfg.verbose,
            "info",
            &format!("Metrics/health listening on http://{}:{}", cfg.metrics_host, cfg.metrics_port),
        );
        Some(tokio::spawn(async move {
            let _ = run_http_server(
                maddr,
                p_m,
                false,
                Some(Arc::new(move || s_r.readiness())),
                Some(Arc::new(move || s_m.prometheus_metrics())),
                rx_m,
            )
            .await;
        }))
    } else {
        None
    };

    // Signal handling + SIGHUP reload channel
    let (hup_tx, mut hup_rx) = mpsc::channel::<()>(4);
    let stx_sig = shutdown_tx.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM");
            let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT");
            let mut sighup = signal(SignalKind::hangup()).expect("SIGHUP");
            loop {
                tokio::select! {
                    _ = sigterm.recv() => { let _ = stx_sig.send(true); break; }
                    _ = sigint.recv() => { let _ = stx_sig.send(true); break; }
                    _ = sighup.recv() => { let _ = hup_tx.try_send(()); }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            let _ = stx_sig.send(true);
            let _ = hup_tx;
        }
    });

    // Config hot-reload watcher
    let reload_handle = if let Some(cp) = config_path {
        if cp.is_file() {
            let svc_r = Arc::clone(&service);
            let mut rx_r = shutdown_rx.clone();
            let od = overrides_dir.clone();
            Some(tokio::spawn(async move {
                let mut last_tok = config_watch_token(&cp, od.as_deref());
                loop {
                    let interval = svc_r.cfg.load().config_reload_interval_sec.max(0.25);
                    tokio::select! {
                        _ = hup_rx.recv() => {
                            let cur_tok = config_watch_token(&cp, od.as_deref());
                            if svc_r.reload_from_file(&cp, od.as_deref()) {
                                last_tok = cur_tok;
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs_f64(interval)) => {
                            let cur_tok = config_watch_token(&cp, od.as_deref());
                            if cur_tok != last_tok {
                                last_tok = cur_tok;
                                svc_r.reload_from_file(&cp, od.as_deref());
                            }
                        }
                        _ = rx_r.changed() => { break; }
                    }
                }
            }))
        } else {
            None
        }
    } else {
        None
    };

    loop {
        tokio::select! {
            res = listener.accept() => {
                let (socket, _) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let _ = socket.set_nodelay(true);
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    let mut builder = server::Builder::new();
                    builder
                        .initial_window_size(MAX_GRPC_MSG_LEN as u32)
                        .initial_connection_window_size(MAX_GRPC_MSG_LEN as u32)
                        .max_frame_size(16_384 * 4);
                    let Ok(mut conn) = builder.handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        let svc_s = Arc::clone(&svc);
                        tokio::spawn(async move {
                            handle_grpc_stream(svc_s, req, respond).await;
                        });
                    }
                });
            }
            _ = shutdown_rx.changed() => {
                break;
            }
        }
    }

    let _ = shutdown_tx.send(true);
    if let Some(h) = reload_handle {
        let _ = h.await;
    }
    if let Some(h) = metrics_handle {
        let _ = h.await;
    }
    service.close();
    Ok(0)
}
