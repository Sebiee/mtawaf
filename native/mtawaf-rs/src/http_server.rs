use crate::pipeline::{event_from_json_value, MtawafPipeline};
use crate::schema::DecisionTier;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub type ExtraMetricsFn = Arc<dyn Fn() -> String + Send + Sync>;
pub type ReadyFn = Arc<dyn Fn() -> (bool, &'static str) + Send + Sync>;

fn json_resp(code: StatusCode, body: Value, extra_headers: &[(&str, String)]) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut b = Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .header("content-length", bytes.len().to_string());
    for (k, v) in extra_headers {
        b = b.header(*k, v.as_str());
    }
    b.body(Full::new(Bytes::from(bytes))).unwrap()
}

pub async fn run_http_server(
    addr: SocketAddr,
    pipeline: Arc<MtawafPipeline>,
    enable_scoring_endpoints: bool,
    ready_fn: Option<ReadyFn>,
    extra_metrics_fn: Option<ExtraMetricsFn>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("http bind {addr}: {e}"))?;
    loop {
        tokio::select! {
            res = listener.accept() => {
                let (stream, _) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let pipe = Arc::clone(&pipeline);
                let rfn = ready_fn.clone();
                let mfn = extra_metrics_fn.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let pipe = Arc::clone(&pipe);
                        let rfn = rfn.clone();
                        let mfn = mfn.clone();
                        async move {
                            Ok::<_, Infallible>(
                                handle_http(req, pipe, enable_scoring_endpoints, rfn, mfn).await
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
            _ = shutdown.changed() => {
                break;
            }
        }
    }
    Ok(())
}

async fn handle_http(
    req: Request<Incoming>,
    pipeline: Arc<MtawafPipeline>,
    enable_scoring: bool,
    ready_fn: Option<ReadyFn>,
    extra_metrics_fn: Option<ExtraMetricsFn>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    match (req.method(), path.as_str()) {
        (&Method::GET, "/healthz") => {
            let cfg = pipeline.current_cfg();
            json_resp(
                StatusCode::OK,
                json!({
                    "status": "ok",
                    "shadow_mode": cfg.shadow_mode,
                    "events": pipeline.total_events.load(std::sync::atomic::Ordering::Relaxed),
                    "config_sha256": cfg.config_sha256,
                    "overrides_count": cfg.overrides_count,
                }),
                &[],
            )
        }
        (&Method::GET, "/readyz") => {
            let (ready, detail) = match ready_fn {
                Some(f) => f(),
                None => (true, "ok"),
            };
            let code = if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
            json_resp(code, json!({ "ready": ready, "detail": detail }), &[])
        }
        (&Method::GET, "/metrics") => {
            let mut txt = pipeline.prometheus_metrics();
            if let Some(f) = extra_metrics_fn {
                let extra = f();
                if !extra.is_empty() {
                    txt.push_str(&extra);
                }
            }
            let bytes = Bytes::from(txt);
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                .header("content-length", bytes.len().to_string())
                .body(Full::new(bytes))
                .unwrap()
        }
        (&Method::POST, p) if enable_scoring && p.starts_with("/v1/score") => {
            let body_bytes = match req.into_body().collect().await {
                Ok(b) => b.to_bytes(),
                Err(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"error": "bad body"}), &[]),
            };
            let obj: Value = if body_bytes.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"error": "invalid json"}), &[]),
                }
            };
            let fmt = obj.get("format").and_then(Value::as_str).unwrap_or("json").to_string();
            let mut ev = event_from_json_value(&obj);
            let dec = pipeline.process_event(&mut ev);
            let out = if fmt == "ocsf" {
                dec.to_ocsf_json()
            } else {
                serde_json::to_string(&dec.to_dict()).unwrap_or_else(|_| "{}".into())
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .header("content-length", out.len().to_string())
                .body(Full::new(Bytes::from(out)))
                .unwrap()
        }
        (&Method::POST, p) if enable_scoring && p.starts_with("/v1/ext_authz") => {
            let hdr_s = |k: &str, d: &str| {
                req.headers()
                    .get(k)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(d)
                    .to_string()
            };
            let method = hdr_s("x-original-method", "GET");
            let uri = hdr_s("x-original-uri", "/");
            let host = hdr_s("host", "");
            let client_ip = hdr_s("x-forwarded-for", "0.0.0.0");
            let ua = hdr_s("user-agent", "");
            let ja4 = hdr_s("x-tls-ja4", "");
            let actor = hdr_s("x-auth-request-email", "");
            let body_bytes = req
                .into_body()
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            let take = body_bytes.len().min(4096);
            let obj = json!({
                "method": method,
                "path": uri,
                "host": host,
                "client_ip": client_ip,
                "user_agent": ua,
                "tls_ja4": ja4,
                "user_email": actor,
                "body": String::from_utf8_lossy(&body_bytes[..take]),
            });
            let mut ev = event_from_json_value(&obj);
            let dec = pipeline.process_event(&mut ev);
            let code = match dec.tier {
                DecisionTier::Block => StatusCode::FORBIDDEN,
                DecisionTier::Throttle => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::OK,
            };
            let mut hdrs = vec![
                ("x-mtawaf-tier", dec.tier.as_str().to_string()),
                ("x-mtawaf-intended-tier", dec.intended_tier.as_str().to_string()),
                ("x-mtawaf-risk", format!("{:.3}", dec.risk_score)),
            ];
            if dec.intended_tier == DecisionTier::StepUp {
                hdrs.push(("x-risk-action", "step_up_mfa".to_string()));
            }
            json_resp(code, dec.to_dict(), &hdrs)
        }
        _ => json_resp(StatusCode::NOT_FOUND, json!({"error": "not found"}), &[]),
    }
}
