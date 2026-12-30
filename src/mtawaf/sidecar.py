"""Lightweight HTTP sidecar exposing /healthz, /metrics, /v1/score, and /v1/ext_authz."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from mtawaf.adapters.envoy_jsonl import parse_envoy_record
from mtawaf.pipeline import MtawafPipeline
from mtawaf.schema import DecisionTier


def create_server(
    pipeline: MtawafPipeline,
    host: str = "0.0.0.0",
    port: int = 8085,
    *,
    ready_fn: Callable[[], tuple[bool, str]] | None = None,
    extra_metrics_fn: Callable[[], str] | None = None,
    enable_scoring_endpoints: bool = True,
    lock: threading.RLock | None = None,
) -> ThreadingHTTPServer:
    srv_lock = lock or threading.RLock()

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "shadow_mode": pipeline.cfg.shadow_mode,
                        "events": pipeline.total_events,
                        "config_sha256": pipeline.cfg.config_sha256,
                        "overrides_count": pipeline.cfg.overrides_count,
                    },
                )
                return
            if self.path == "/readyz":
                if ready_fn is None:
                    ready, detail = True, "ok"
                else:
                    ready, detail = ready_fn()
                self._send_json(200 if ready else 503, {"ready": ready, "detail": detail})
                return
            if self.path == "/metrics":
                with srv_lock:
                    txt = pipeline.prometheus_metrics()
                    if extra_metrics_fn is not None:
                        extra = extra_metrics_fn()
                        if extra:
                            txt = txt + extra
                body = txt.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if not enable_scoring_endpoints:
                self._send_json(404, {"error": "scoring endpoints disabled"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            if self.path.startswith("/v1/score"):
                obj = json.loads(raw.decode("utf-8")) if raw else {}
                obj.setdefault("ts", time.time())
                ev = parse_envoy_record(obj, geo=pipeline.geo)
                with srv_lock:
                    dec = pipeline.process_event(ev)
                if obj.get("format") == "ocsf":
                    self._send_json(200, dec.to_ocsf_finding())
                else:
                    self._send_json(200, dec.to_dict())
                return

            if self.path.startswith("/v1/ext_authz"):
                obj = {
                    "ts": time.time(),
                    "method": self.headers.get("X-Original-Method", "GET"),
                    "path": self.headers.get("X-Original-Uri", "/"),
                    "host": self.headers.get("Host", ""),
                    "client_ip": self.headers.get("X-Forwarded-For", "0.0.0.0"),
                    "user_agent": self.headers.get("User-Agent", ""),
                    "tls_ja4": self.headers.get("X-Tls-Ja4", ""),
                    "user_email": self.headers.get("X-Auth-Request-Email", ""),
                    "body": raw.decode("utf-8", errors="replace")[:4096],
                }
                ev = parse_envoy_record(obj, geo=pipeline.geo)
                with srv_lock:
                    dec = pipeline.process_event(ev)
                code = 403 if dec.tier == DecisionTier.BLOCK else (429 if dec.tier == DecisionTier.THROTTLE else 200)
                hdrs = {
                    "X-Mtawaf-Tier": dec.tier.value,
                    "X-Mtawaf-Intended-Tier": dec.intended_tier.value,
                    "X-Mtawaf-Risk": f"{dec.risk_score:.3f}",
                }
                if dec.intended_tier == DecisionTier.STEP_UP:
                    hdrs["X-Risk-Action"] = "step_up_mfa"
                self._send_json(code, dec.to_dict(), extra_headers=hdrs)
                return

            self._send_json(404, {"error": "not found"})

    return ThreadingHTTPServer((host, port), Handler)
