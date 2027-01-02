use clap::{Parser, Subcommand};
use mtawaf_rs::grpc::{run_ext_proc_server, ExtProcConfig};
use mtawaf_rs::http_server::run_http_server;
use mtawaf_rs::pipeline::{current_unix_ts, MtawafPipeline};
use mtawaf_rs::policy::{PolicyConfig, TierMask};
use mtawaf_rs::replay::{evaluate_replay, load_jsonl_events, load_nginx_events};
use mtawaf_rs::schema::{ClientKind, DecisionTier, RequestEvent};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "mtawaf-rs", about = "mtawaf native Rust hot data plane")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run Envoy External Processor (ext_proc v3) gRPC server + metrics HTTP server
    ExtProc {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overrides_dir: Option<PathBuf>,
        #[arg(long)]
        grpc_host: Option<String>,
        #[arg(long)]
        grpc_port: Option<u16>,
        #[arg(long)]
        metrics_host: Option<String>,
        #[arg(long)]
        metrics_port: Option<u16>,
        #[arg(long)]
        payload_model: Option<String>,
        #[arg(long)]
        geo_city: Option<String>,
        #[arg(long)]
        geo_asn: Option<String>,
        #[arg(long)]
        state_db: Option<String>,
        #[arg(long = "internal-cidr")]
        internal_cidrs: Vec<String>,
        #[arg(long = "enforce-tier")]
        enforce_tiers: Vec<String>,
        #[arg(long)]
        step_up_redirect_url: Option<String>,
        #[arg(long)]
        min_tier: Option<String>,
        #[arg(long)]
        output_format: Option<String>,
        #[arg(long)]
        findings_file: Option<String>,
        #[arg(long)]
        no_stdout: bool,
        #[arg(long)]
        quiet: bool,
    },
    /// Run HTTP scoring & Envoy ext_authz sidecar
    Serve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "0.0.0.0")]
        host: String,
        #[arg(long, default_value_t = 8085)]
        port: u16,
    },
    /// Run microbenchmark of the Rust pipeline scoring path
    Bench {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 50000)]
        iters: usize,
        #[arg(long)]
        payload_model: Option<String>,
    },
    /// Replay Envoy/VictoriaLogs JSONL access logs natively in Rust
    ReplayJsonl {
        #[arg(long)]
        access_log: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 0.25)]
        warmup_frac: f64,
        #[arg(long = "internal-cidr")]
        internal_cidrs: Vec<String>,
        #[arg(long)]
        payload_model: Option<String>,
        #[arg(long)]
        geo_city: Option<String>,
        #[arg(long)]
        geo_asn: Option<String>,
        #[arg(long)]
        dump_findings: Option<PathBuf>,
        #[arg(long)]
        quiet: bool,
    },
    /// Replay Nginx access logs (logfmt/combined, plain/.gz) natively in Rust
    ReplayNginx {
        #[arg(required = true)]
        logs: Vec<PathBuf>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 0.25)]
        warmup_frac: f64,
        #[arg(long, default_value_t = 0)]
        limit: usize,
        #[arg(long = "internal-cidr")]
        internal_cidrs: Vec<String>,
        #[arg(long)]
        payload_model: Option<String>,
        #[arg(long)]
        geo_city: Option<String>,
        #[arg(long)]
        geo_asn: Option<String>,
        #[arg(long)]
        dump_findings: Option<PathBuf>,
        #[arg(long)]
        quiet: bool,
    },
}

fn read_rss_mb() -> f64 {
    if let Ok(txt) = std::fs::read_to_string("/proc/self/status") {
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: f64 = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                return kb / 1024.0;
            }
        }
    }
    0.0
}

fn set_yaml_str(slot: &mut Option<serde_yaml::Value>, key: &str, val: &str) {
    let mut map = match slot.take() {
        Some(serde_yaml::Value::Mapping(m)) => m,
        _ => serde_yaml::Mapping::new(),
    };
    map.insert(
        serde_yaml::Value::String(key.into()),
        serde_yaml::Value::String(val.into()),
    );
    *slot = Some(serde_yaml::Value::Mapping(map));
}

fn load_cfg(path: Option<&PathBuf>, overrides_dir: Option<&PathBuf>) -> Result<PolicyConfig, String> {
    match path {
        Some(p) => PolicyConfig::from_yaml_file(p, overrides_dir.map(|d| d.as_path()), false),
        None => Ok(PolicyConfig::default()),
    }
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;

    match cli.cmd {
        Commands::ExtProc {
            config,
            overrides_dir,
            grpc_host,
            grpc_port,
            metrics_host,
            metrics_port,
            payload_model,
            geo_city,
            geo_asn,
            state_db,
            internal_cidrs,
            enforce_tiers,
            step_up_redirect_url,
            min_tier,
            output_format,
            findings_file,
            no_stdout,
            quiet,
        } => {
            let mut pcfg = load_cfg(config.as_ref(), overrides_dir.as_ref())?;
            if let Some(m) = payload_model {
                set_yaml_str(&mut pcfg.payload_ml, "onnx_model_path", &m);
            }
            if let Some(g) = geo_city {
                set_yaml_str(&mut pcfg.geo, "city_mmdb", &g);
            }
            if let Some(g) = geo_asn {
                set_yaml_str(&mut pcfg.geo, "asn_mmdb", &g);
            }
            if let Some(db) = state_db {
                pcfg.state_db_path = db;
            }
            if !internal_cidrs.is_empty() {
                pcfg.internal_cidrs.extend(internal_cidrs);
            }
            if !enforce_tiers.is_empty() {
                let mut mask = TierMask::default();
                for s in enforce_tiers {
                    let dt = DecisionTier::from_str_name(&s)
                        .ok_or_else(|| format!("Invalid --enforce-tier value {s:?}"))?;
                    mask.insert(dt);
                }
                pcfg.enforce_tiers = Some(mask);
            }

            let mut ep_cfg = ExtProcConfig::from_yaml(pcfg.ext_proc.as_ref());
            // A page that cannot be read leaves the built-in page; it never stops the WAF.
            if let Err(e) = ep_cfg.load_pages() {
                eprintln!("[mtawaf-ext-proc] warning: refusal page not loaded, using the built-in one: {e}");
            }
            if let Some(h) = grpc_host {
                ep_cfg.grpc_host = h;
            }
            if let Some(p) = grpc_port {
                ep_cfg.grpc_port = p;
            }
            if let Some(h) = metrics_host {
                ep_cfg.metrics_host = h;
            }
            if let Some(p) = metrics_port {
                ep_cfg.metrics_port = p;
            }
            if let Some(u) = step_up_redirect_url {
                ep_cfg.step_up_redirect_url = Some(u);
            }
            if let Some(t) = min_tier {
                ep_cfg.min_emit_tier = t.to_ascii_lowercase();
            }
            if let Some(f) = output_format {
                ep_cfg.output_format = f.to_ascii_lowercase();
            }
            if let Some(f) = findings_file {
                ep_cfg.findings_file = Some(f);
            }
            if no_stdout {
                ep_cfg.emit_stdout = false;
            }
            if quiet {
                ep_cfg.verbose = false;
            }

            let pipe = Arc::new(MtawafPipeline::new(pcfg)?);
            let _ = rt.block_on(run_ext_proc_server(pipe, ep_cfg, config, overrides_dir))?;
            Ok(())
        }
        Commands::Serve { config, host, port } => {
            let pcfg = load_cfg(config.as_ref(), None)?;
            let pipe = Arc::new(MtawafPipeline::new(pcfg)?);
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .map_err(|e| format!("bad bind addr: {e}"))?;
            let (stx, srx) = tokio::sync::watch::channel(false);
            let stx_sig = stx.clone();
            rt.spawn(async move {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{signal, SignalKind};
                    let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM");
                    let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT");
                    tokio::select! {
                        _ = sigterm.recv() => {},
                        _ = sigint.recv() => {},
                    }
                }
                let _ = stx_sig.send(true);
            });
            let sweep_handle = {
                let pipe_s = Arc::clone(&pipe);
                let mut rx_s = srx.clone();
                rt.spawn(async move {
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {
                                pipe_s.sweep_expired(current_unix_ts());
                            }
                            _ = rx_s.changed() => { break; }
                        }
                    }
                })
            };
            eprintln!("mtawaf-rs HTTP sidecar listening on http://{addr}");
            rt.block_on(run_http_server(addr, Arc::clone(&pipe), true, None, None, srx))?;
            let _ = rt.block_on(sweep_handle);
            pipe.checkpoint(Some(current_unix_ts()));
            Ok(())
        }
        Commands::Bench {
            config,
            iters,
            payload_model,
        } => {
            let mut pcfg = load_cfg(config.as_ref(), None)?;
            if let Some(m) = payload_model {
                set_yaml_str(&mut pcfg.payload_ml, "onnx_model_path", &m);
            }
            let pipe = MtawafPipeline::new(pcfg)?;
            let mut latencies_us = Vec::with_capacity(iters);
            let base_ts = current_unix_ts();

            // Warmup
            for i in 0..500 {
                let mut ev = RequestEvent {
                    ts: base_ts + i as f64 * 0.01,
                    client_ip: "203.0.113.10".into(),
                    method: "GET".into(),
                    host: "app.example.com".into(),
                    path: "/api/v1/items/42".into(),
                    query: "page=1&sort=asc".into(),
                    user_agent: "Mozilla/5.0".into(),
                    headers: vec![
                        ("host".into(), "app.example.com".into()),
                        ("user-agent".into(), "Mozilla/5.0".into()),
                        ("accept".into(), "application/json".into()),
                    ],
                    status: 200,
                    bytes_sent: 1024,
                    client_kind: ClientKind::Other,
                    ..RequestEvent::default()
                };
                let _ = pipe.evaluate_request(&mut ev, None, 0.0);
            }

            let t_all = Instant::now();
            for i in 0..iters {
                let mut ev = RequestEvent {
                    ts: base_ts + 100.0 + i as f64 * 0.001,
                    client_ip: format!("198.51.100.{}", (i % 200) + 1),
                    method: "GET".into(),
                    host: "app.example.com".into(),
                    path: format!("/api/v1/items/{}", (i % 50) + 1),
                    query: "page=1&sort=asc".into(),
                    user_agent: "Mozilla/5.0".into(),
                    headers: vec![
                        ("host".into(), "app.example.com".into()),
                        ("user-agent".into(), "Mozilla/5.0".into()),
                        ("accept".into(), "application/json".into()),
                    ],
                    status: 200,
                    bytes_sent: 1024,
                    client_kind: ClientKind::Other,
                    ..RequestEvent::default()
                };
                let t0 = Instant::now();
                let _ = pipe.evaluate_request(&mut ev, None, 0.0);
                latencies_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            let elapsed_s = t_all.elapsed().as_secs_f64();
            latencies_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let p50 = latencies_us[latencies_us.len() / 2];
            let p95 = latencies_us[(latencies_us.len() - 1).min((latencies_us.len() as f64 * 0.95) as usize)];
            let p99 = latencies_us[(latencies_us.len() - 1).min((latencies_us.len() as f64 * 0.99) as usize)];
            let rps = iters as f64 / elapsed_s;
            let rss_mb = read_rss_mb();
            println!(
                "{}",
                serde_json::json!({
                    "engine": "rust",
                    "iters": iters,
                    "elapsed_s": elapsed_s,
                    "rps": rps,
                    "p50_us": p50,
                    "p95_us": p95,
                    "p99_us": p99,
                    "rss_mb": rss_mb,
                })
            );
            Ok(())
        }
        Commands::ReplayJsonl {
            access_log,
            config,
            warmup_frac,
            internal_cidrs,
            payload_model,
            geo_city,
            geo_asn,
            dump_findings,
            quiet,
        } => {
            let mut pcfg = match config {
                Some(ref p) => PolicyConfig::from_yaml_file(p, None, false)?,
                None => {
                    let mut d = PolicyConfig::default();
                    d.shadow_mode = true;
                    d
                }
            };
            if !internal_cidrs.is_empty() {
                pcfg.internal_cidrs.extend(internal_cidrs);
            }
            if let Some(m) = payload_model {
                set_yaml_str(&mut pcfg.payload_ml, "onnx_model_path", &m);
            }
            if let Some(g) = geo_city {
                set_yaml_str(&mut pcfg.geo, "city_mmdb", &g);
            }
            if let Some(g) = geo_asn {
                set_yaml_str(&mut pcfg.geo, "asn_mmdb", &g);
            }
            let events = load_jsonl_events(&access_log)?;
            let summary = evaluate_replay(
                events,
                pcfg,
                warmup_frac,
                dump_findings.as_deref(),
                !quiet,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".into()));
            Ok(())
        }
        Commands::ReplayNginx {
            logs,
            host,
            config,
            warmup_frac,
            limit,
            internal_cidrs,
            payload_model,
            geo_city,
            geo_asn,
            dump_findings,
            quiet,
        } => {
            let mut pcfg = match config {
                Some(ref p) => PolicyConfig::from_yaml_file(p, None, false)?,
                None => {
                    let mut d = PolicyConfig::default();
                    d.shadow_mode = true;
                    d
                }
            };
            if !internal_cidrs.is_empty() {
                pcfg.internal_cidrs.extend(internal_cidrs);
            }
            if let Some(m) = payload_model {
                set_yaml_str(&mut pcfg.payload_ml, "onnx_model_path", &m);
            }
            if let Some(g) = geo_city {
                set_yaml_str(&mut pcfg.geo, "city_mmdb", &g);
            }
            if let Some(g) = geo_asn {
                set_yaml_str(&mut pcfg.geo, "asn_mmdb", &g);
            }
            let events = load_nginx_events(&logs, host.as_deref(), &pcfg.internal_cidrs, limit, !quiet)?;
            let summary = evaluate_replay(
                events,
                pcfg,
                warmup_frac,
                dump_findings.as_deref(),
                !quiet,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".into()));
            Ok(())
        }
    }
}
