"""Continuous read-only VictoriaLogs shadow poller with OCSF/JSON emission & Prometheus metrics."""

from __future__ import annotations

import ipaddress
import json
import signal
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from mtawaf.adapters.victorialogs import (
    VictoriaLogsClient,
    fetch_regular_clients,
    fetch_victorialogs_window,
)
from mtawaf.pipeline import MtawafPipeline
from mtawaf.schema import Decision, RequestEvent
from mtawaf.sidecar import create_server

TIER_ORDER: dict[str, int] = {
    "allow": 0,
    "watch": 1,
    "alert": 2,
    "step_up": 3,
    "throttle": 4,
    "block": 5,
}


def _shadow_log(msg: str, verbose: bool = True) -> None:
    if verbose:
        print(f"[mtawaf-shadow] {msg}", file=sys.stderr, flush=True)


@dataclass
class ShadowConfig:
    """Configuration for continuous read-only VictoriaLogs shadow mode."""

    # Polling intervals & windows
    poll_interval_sec: float = 10.0
    lag_sec: float = 5.0
    overlap_sec: float = 5.0
    max_window_sec: float = 300.0
    warmup_minutes: int = 30
    warmup_limit: int = 100_000
    regular_refresh_sec: float = 900.0
    coraza_pad_sec: float = 3.0

    # Output
    min_emit_tier: str = "alert"
    output_format: str = "ocsf"  # "ocsf" | "json"
    findings_file: str | None = None
    emit_stdout: bool = True

    # Observability
    metrics_host: str = "127.0.0.1"
    metrics_port: int = 8085
    max_consecutive_errors_ready: int = 3
    heartbeat_polls: int = 6

    # Durability
    checkpoint_file: str | None = None
    wal_checkpoint_polls: int = 30

    # Execution
    max_polls: int = 0
    verbose: bool = True

    # VictoriaLogs query/filter parameters
    access_tenants: tuple[int, ...] = (0, 1)
    coraza_tenant: int = 0
    public_only: bool = False
    host: str | None = None
    limit: int = 0
    regular_min_ok: int = 5
    ingress_query: str = "gateway.ingress:=true"
    public_pod_filter: str = "gateway.pod:public*"
    coraza_query: str = 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"'
    coraza_public_pod_filter: str = "k8s.pod.name:public*"


class ShadowPoller:
    """Continuous incremental VictoriaLogs poller for out-of-band shadow scoring."""

    def __init__(
        self,
        pipeline: MtawafPipeline,
        client: VictoriaLogsClient,
        cfg: ShadowConfig | None = None,
        *,
        out_stream: TextIO | None = None,
    ) -> None:
        self.pipeline = pipeline
        self.pipeline.cfg.shadow_mode = True
        self.client = client
        self.cfg = cfg or ShadowConfig()
        self._out_stream = out_stream if out_stream is not None else sys.stdout

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._seen_events: OrderedDict[tuple[str, float, str, str, str], float] = OrderedDict()
        self._max_seen = 200_000
        self._ip_internal_cache: dict[str, bool] = {}
        self._internal_nets = [ipaddress.ip_network(c, strict=False) for c in self.pipeline.cfg.internal_cidrs]

        self.regular_set: set[tuple[str, str]] = set()
        self._last_regular_refresh: float = 0.0
        self.watermark_ts: float = 0.0
        self._ready: bool = False
        self._ready_detail: str = "warming up"

        # Metrics
        self.polls_total: int = 0
        self.poll_errors_total: int = 0
        self.consecutive_errors: int = 0
        self.last_poll_duration_sec: float = 0.0
        self.findings_emitted_total: int = 0
        self.coraza_attached_total: int = 0
        self.coraza_unmatched_total: int = 0

        self._findings_fh: TextIO | None = None
        if self.cfg.findings_file:
            fp = Path(self.cfg.findings_file)
            fp.parent.mkdir(parents=True, exist_ok=True)
            self._findings_fh = fp.open("a", encoding="utf-8")

        tier_key = self.cfg.min_emit_tier.lower()
        if tier_key not in TIER_ORDER:
            raise ValueError(f"Unsupported min_emit_tier={self.cfg.min_emit_tier!r}")
        self._min_tier_rank = TIER_ORDER[tier_key]

    def _event_dedup_key(self, ev: RequestEvent) -> tuple[str, float, str, str, str]:
        return (ev.request_id or ev.client_ip, round(ev.ts, 3), ev.host, ev.method, ev.path[:128])

    def _remember_event(self, ev: RequestEvent) -> bool:
        """Return True if event is new and recorded; False if already seen."""
        k = self._event_dedup_key(ev)
        if k in self._seen_events:
            self._seen_events.move_to_end(k)
            return False
        if len(self._seen_events) >= self._max_seen:
            self._seen_events.popitem(last=False)
        self._seen_events[k] = ev.ts
        return True

    def _prune_seen(self, cutoff_ts: float) -> None:
        while self._seen_events:
            _, ts_val = next(iter(self._seen_events.items()))
            if ts_val >= cutoff_ts:
                break
            self._seen_events.popitem(last=False)

    def _load_watermark(self) -> float:
        if self.cfg.checkpoint_file:
            p = Path(self.cfg.checkpoint_file)
            if p.exists():
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    return float(data.get("watermark_ts", 0.0))
                except Exception:
                    return 0.0
        val = self.pipeline.ueba_engine.store.get_kv("shadow_watermark_ts")
        if val is not None:
            try:
                return float(val)
            except ValueError:
                return 0.0
        return 0.0

    def _save_watermark(self, wm_ts: float) -> None:
        if self.cfg.checkpoint_file:
            p = Path(self.cfg.checkpoint_file)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(p.suffix + ".tmp")
            tmp.write_text(json.dumps({"watermark_ts": wm_ts}) + "\n", encoding="utf-8")
            tmp.replace(p)
        else:
            self.pipeline.ueba_engine.store.set_kv("shadow_watermark_ts", f"{wm_ts:.6f}", commit=True)

    def refresh_regular_clients(self, window_minutes: int | None = None, now_ts: float | None = None) -> int:
        mins = window_minutes if window_minutes is not None else max(60, int(self.cfg.warmup_minutes))
        host_filter = f' server.address:="{self.cfg.host.lower()}"' if self.cfg.host else ""
        pod_filter = f" {self.cfg.public_pod_filter}" if self.cfg.public_only and self.cfg.public_pod_filter else ""
        reg_set, _ = fetch_regular_clients(
            self.client,
            window=f"_time:{mins}m",
            access_tenants=self.cfg.access_tenants,
            ingress_query=self.cfg.ingress_query,
            pod_filter=pod_filter,
            host_filter=host_filter,
            regular_min_ok=self.cfg.regular_min_ok,
            verbose=self.cfg.verbose,
        )
        with self._lock:
            self.regular_set = reg_set
            self._last_regular_refresh = now_ts if now_ts is not None else time.time()
        return len(reg_set)

    def warmup(self, now_ts: float | None = None) -> dict[str, int]:
        now = now_ts if now_ts is not None else time.time()
        self.client.ensure_connected()
        n_reg = self.refresh_regular_clients(window_minutes=max(60, int(self.cfg.warmup_minutes)), now_ts=now)
        end_ts = now - self.cfg.lag_sec
        saved_wm = self._load_watermark()

        warm_total = 0
        warm_clean = 0
        if self.cfg.warmup_minutes > 0:
            start_ts = max(0.0, end_ts - float(self.cfg.warmup_minutes) * 60.0)
            events, _ = fetch_victorialogs_window(
                self.client,
                start_ts=start_ts,
                end_ts=end_ts,
                regular_set=self.regular_set,
                internal_nets=self._internal_nets,
                ip_internal_cache=self._ip_internal_cache,
                limit=self.cfg.warmup_limit,
                public_only=self.cfg.public_only,
                access_tenants=self.cfg.access_tenants,
                coraza_tenant=self.cfg.coraza_tenant,
                host=self.cfg.host,
                ingress_query=self.cfg.ingress_query,
                public_pod_filter=self.cfg.public_pod_filter,
                coraza_query=self.cfg.coraza_query,
                coraza_public_pod_filter=self.cfg.coraza_public_pod_filter,
                coraza_pad_sec=self.cfg.coraza_pad_sec,
                geo=self.pipeline.geo,
                verbose=False,
            )
            warm_total = len(events)
            clean_events = [
                ev
                for ev in events
                if ev.client_kind in ("regular", "internal")
                and not ev.coraza.blocked
                and not ev.coraza.listed_block
                and ev.coraza.total_score < 5
            ]
            warm_clean = len(clean_events)
            with self._lock:
                self.pipeline.calibrate_benign(clean_events)
                overlap_cut = end_ts - max(self.cfg.overlap_sec, 1.0)
                for ev in events:
                    if ev.ts >= overlap_cut:
                        self._remember_event(ev)
            _shadow_log(
                f"Warmup complete: {warm_clean}/{warm_total} clean baseline events, {n_reg} regular (client, host) pairs",
                self.cfg.verbose,
            )

        with self._lock:
            if saved_wm > 0.0 and (end_ts - saved_wm) <= max(self.cfg.max_window_sec * 4.0, 1200.0):
                self.watermark_ts = saved_wm
            else:
                self.watermark_ts = end_ts
                self._save_watermark(self.watermark_ts)
            self._ready = True
            self._ready_detail = "ok"

        return {"regular_clients": n_reg, "warmup_events": warm_total, "warmup_clean": warm_clean}

    def _emit_finding(self, dec: Decision) -> None:
        if TIER_ORDER.get(dec.intended_tier.value, 0) < self._min_tier_rank:
            return
        payload = dec.to_ocsf_finding() if self.cfg.output_format == "ocsf" else dec.to_dict()
        line = json.dumps(payload, separators=(",", ":")) + "\n"
        if self.cfg.emit_stdout:
            self._out_stream.write(line)
            self._out_stream.flush()
        if self._findings_fh is not None:
            self._findings_fh.write(line)
            self._findings_fh.flush()
        self.findings_emitted_total += 1

    def poll_once(self, now_ts: float | None = None) -> dict[str, Any]:
        t0 = time.perf_counter()
        now = now_ts if now_ts is not None else time.time()
        target_end = now - self.cfg.lag_sec

        if self.watermark_ts <= 0.0:
            self.watermark_ts = max(0.0, target_end - self.cfg.poll_interval_sec)

        if target_end <= self.watermark_ts:
            return {"skipped": True, "events_fetched": 0, "events_scored": 0, "findings_emitted": 0}

        end_ts = min(target_end, self.watermark_ts + self.cfg.max_window_sec)
        start_ts = max(0.0, self.watermark_ts - self.cfg.overlap_sec)

        self.client.ensure_connected()
        events, corr_stats = fetch_victorialogs_window(
            self.client,
            start_ts=start_ts,
            end_ts=end_ts,
            regular_set=self.regular_set,
            internal_nets=self._internal_nets,
            ip_internal_cache=self._ip_internal_cache,
            limit=self.cfg.limit,
            public_only=self.cfg.public_only,
            access_tenants=self.cfg.access_tenants,
            coraza_tenant=self.cfg.coraza_tenant,
            host=self.cfg.host,
            ingress_query=self.cfg.ingress_query,
            public_pod_filter=self.cfg.public_pod_filter,
            coraza_query=self.cfg.coraza_query,
            coraza_public_pod_filter=self.cfg.coraza_public_pod_filter,
            coraza_pad_sec=self.cfg.coraza_pad_sec,
            geo=self.pipeline.geo,
            verbose=False,
        )

        scored = 0
        emitted_before = self.findings_emitted_total
        with self._lock:
            for ev in events:
                if not self._remember_event(ev):
                    continue
                dec = self.pipeline.process_event(ev)
                scored += 1
                self._emit_finding(dec)

            self.watermark_ts = end_ts
            self._prune_seen(self.watermark_ts - max(300.0, self.cfg.overlap_sec * 4.0))
            self._save_watermark(self.watermark_ts)

            attached = int(corr_stats.get("attached", 0))
            total_coraza = int(corr_stats.get("total_coraza", 0))
            self.coraza_attached_total += attached
            self.coraza_unmatched_total += max(0, total_coraza - attached)

            self.polls_total += 1
            self.consecutive_errors = 0
            self._ready = True
            self._ready_detail = "ok"
            self.last_poll_duration_sec = time.perf_counter() - t0

            if self.cfg.wal_checkpoint_polls > 0 and (self.polls_total % self.cfg.wal_checkpoint_polls) == 0:
                self.pipeline.checkpoint()

        if self.cfg.regular_refresh_sec > 0 and (now - self._last_regular_refresh) >= self.cfg.regular_refresh_sec:
            self.refresh_regular_clients(now_ts=now)

        emitted_delta = self.findings_emitted_total - emitted_before
        if self.cfg.heartbeat_polls > 0 and (self.polls_total % self.cfg.heartbeat_polls) == 0:
            _shadow_log(
                f"poll={self.polls_total} scored={scored} findings={emitted_delta} "
                f"total_events={self.pipeline.total_events} dur={self.last_poll_duration_sec:.2f}s",
                self.cfg.verbose,
            )

        return {
            "skipped": False,
            "events_fetched": len(events),
            "events_scored": scored,
            "findings_emitted": emitted_delta,
            "coraza_attached": int(corr_stats.get("attached", 0)),
            "watermark_ts": self.watermark_ts,
        }

    def readiness(self) -> tuple[bool, str]:
        with self._lock:
            if not self._ready:
                return False, self._ready_detail
            if self.consecutive_errors >= self.cfg.max_consecutive_errors_ready:
                return False, f"consecutive_poll_errors={self.consecutive_errors}"
            return True, self._ready_detail

    def prometheus_metrics(self) -> str:
        ready_ok, _ = self.readiness()
        lag = max(0.0, time.time() - self.watermark_ts) if self.watermark_ts > 0 else 0.0
        lines = [
            "# HELP mtawaf_shadow_polls_total Total VictoriaLogs shadow polls completed",
            "# TYPE mtawaf_shadow_polls_total counter",
            f"mtawaf_shadow_polls_total {self.polls_total}",
            "# HELP mtawaf_shadow_poll_errors_total Total VictoriaLogs shadow poll errors",
            "# TYPE mtawaf_shadow_poll_errors_total counter",
            f"mtawaf_shadow_poll_errors_total {self.poll_errors_total}",
            "# HELP mtawaf_shadow_poll_duration_seconds Duration of the last shadow poll",
            "# TYPE mtawaf_shadow_poll_duration_seconds gauge",
            f"mtawaf_shadow_poll_duration_seconds {self.last_poll_duration_sec:.4f}",
            "# HELP mtawaf_shadow_watermark_timestamp_seconds Current processed log watermark epoch",
            "# TYPE mtawaf_shadow_watermark_timestamp_seconds gauge",
            f"mtawaf_shadow_watermark_timestamp_seconds {self.watermark_ts:.3f}",
            "# HELP mtawaf_shadow_lag_seconds Seconds between wall clock and current watermark",
            "# TYPE mtawaf_shadow_lag_seconds gauge",
            f"mtawaf_shadow_lag_seconds {lag:.3f}",
            "# HELP mtawaf_shadow_findings_emitted_total Total findings emitted above min_emit_tier",
            "# TYPE mtawaf_shadow_findings_emitted_total counter",
            f"mtawaf_shadow_findings_emitted_total {self.findings_emitted_total}",
            "# HELP mtawaf_shadow_coraza_attached_total Coraza records correlated onto Envoy events",
            "# TYPE mtawaf_shadow_coraza_attached_total counter",
            f"mtawaf_shadow_coraza_attached_total {self.coraza_attached_total}",
            "# HELP mtawaf_shadow_coraza_unmatched_total Coraza records not matched in poll windows",
            "# TYPE mtawaf_shadow_coraza_unmatched_total counter",
            f"mtawaf_shadow_coraza_unmatched_total {self.coraza_unmatched_total}",
            "# HELP mtawaf_shadow_regular_clients Current count of known regular (client, host) pairs",
            "# TYPE mtawaf_shadow_regular_clients gauge",
            f"mtawaf_shadow_regular_clients {len(self.regular_set)}",
            "# HELP mtawaf_shadow_ready Whether the shadow poller is warmed up and healthy (1=ready, 0=not ready)",
            "# TYPE mtawaf_shadow_ready gauge",
            f"mtawaf_shadow_ready {1 if ready_ok else 0}",
        ]
        return "\n".join(lines) + "\n"

    def stop(self) -> None:
        self._stop_event.set()

    def close(self) -> None:
        with self._lock:
            self.pipeline.checkpoint()
            if self._findings_fh is not None:
                self._findings_fh.flush()
                self._findings_fh.close()
                self._findings_fh = None
        self.client.close()

    def run(self) -> int:
        srv = None
        srv_thread = None
        if self.cfg.metrics_port > 0:
            srv = create_server(
                self.pipeline,
                host=self.cfg.metrics_host,
                port=self.cfg.metrics_port,
                ready_fn=self.readiness,
                extra_metrics_fn=self.prometheus_metrics,
                enable_scoring_endpoints=False,
                lock=self._lock,
            )
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True, name="mtawaf-shadow-metrics")
            srv_thread.start()
            _shadow_log(
                f"Metrics/health server listening on http://{self.cfg.metrics_host}:{self.cfg.metrics_port} "
                f"(/healthz, /readyz, /metrics)",
                self.cfg.verbose,
            )

        prev_int = None
        prev_term = None
        in_main = threading.current_thread() is threading.main_thread()
        if in_main:
            def _handle_sig(_signum: int, _frame: object) -> None:
                self.stop()

            prev_int = signal.getsignal(signal.SIGINT)
            prev_term = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGINT, _handle_sig)
            signal.signal(signal.SIGTERM, _handle_sig)

        try:
            self.warmup()
            while not self._stop_event.is_set():
                if self.cfg.max_polls > 0 and self.polls_total >= self.cfg.max_polls:
                    break
                try:
                    self.poll_once()
                    sleep_sec = self.cfg.poll_interval_sec
                except Exception as exc:
                    with self._lock:
                        self.poll_errors_total += 1
                        self.consecutive_errors += 1
                        err_n = self.consecutive_errors
                    sleep_sec = min(60.0, self.cfg.poll_interval_sec * (2 ** min(err_n - 1, 4)))
                    _shadow_log(f"Poll error (#{err_n}): {exc}; backing off {sleep_sec:.1f}s", self.cfg.verbose)

                if self.cfg.max_polls > 0 and self.polls_total >= self.cfg.max_polls:
                    break
                self._stop_event.wait(timeout=max(0.05, sleep_sec))
            return 0
        finally:
            if in_main:
                if prev_int is not None:
                    signal.signal(signal.SIGINT, prev_int)
                if prev_term is not None:
                    signal.signal(signal.SIGTERM, prev_term)
            if srv is not None:
                srv.shutdown()
                srv.server_close()
            if srv_thread is not None:
                srv_thread.join(timeout=2.0)
            self.close()
