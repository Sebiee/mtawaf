"""Envoy External Processor (ext_proc v3) gRPC server for active & two-phase mtawaf integration."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, Iterator, TextIO

import grpc
import yaml

from mtawaf.adapters.coraza import parse_coraza_line
from mtawaf.adapters.envoy_jsonl import parse_envoy_record
from mtawaf.adapters.victorialogs import VictoriaLogsClient, format_vl_ts
from mtawaf.backtest import dry_run_policy_change
from mtawaf.engines.active_defense import ActiveDefenseEngine
from mtawaf.engines.crs_abuse import CORAZA_HIT_SCORE, prepare_crs_model_reload
from mtawaf.engines.embedded_coraza import _strip_large_binary_multipart
from mtawaf.engines.payload_ml import prepare_payload_model_reload
from mtawaf.ext_proc_proto import (
    extract_headers_map,
    extract_struct_attrs,
    get_ext_proc_types,
    make_header_mutation,
    struct_to_dict,
)
from mtawaf.normalizer import decode_http_body, is_static_asset, normalize_route
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig, compute_bundle_sha256, list_override_files, load_merged_config_dict, resolve_overrides_dir
from mtawaf.schema import CorazaSignal, Decision, DecisionTier, RequestEvent
from mtawaf.shadow import TIER_ORDER
from mtawaf.sidecar import create_server

VALID_RELOAD_DRY_RUN_MODES: frozenset[str] = frozenset({"off", "log", "enforce"})

CORAZA_INTERNAL_HEADERS: tuple[str, ...] = (
    "x-coraza-score",
    "x-coraza-rules",
    "x-coraza-tags",
    "x-coraza-pl",
    "x-coraza-blocked",
    "x-coraza-matched-data",
)


def _ep_log(msg: str, verbose: bool = True, level: str = "info") -> None:
    if verbose:
        rec = {"level": level, "component": "mtawaf-ext-proc", "msg": msg}
        print(json.dumps(rec, separators=(",", ":")), file=sys.stderr, flush=True)


def _extract_trace_id(headers: dict[str, str]) -> str:
    """Extract 32-hex lowercase trace_id from W3C traceparent or B3 x-b3-traceid."""
    tp = headers.get("traceparent", "").strip()
    if tp:
        parts = tp.split("-")
        if len(parts) >= 4:
            tid = parts[1].lower()
            if len(tid) == 32 and all(c in "0123456789abcdef" for c in tid) and tid != "0" * 32:
                return tid
    b3 = headers.get("x-b3-traceid", "").strip().lower()
    if len(b3) == 32 and all(c in "0123456789abcdef" for c in b3) and b3 != "0" * 32:
        return b3
    return ""


def _parse_int_csv(val: str) -> list[int]:
    out: list[int] = []
    for part in val.split(","):
        p = part.strip()
        if p.isdigit():
            out.append(int(p))
    return out


def parse_coraza_from_ext_proc(
    headers: dict[str, str],
    metadata_context: Any = None,
    *,
    trust_headers: bool = True,
) -> CorazaSignal:
    """Extract Coraza rule IDs, score, tags, and PL from inline headers or Envoy dynamic metadata."""
    total_score = 0
    blocked = False
    listed_block = False
    matched_rules: list[tuple[int, str]] = []
    tags: list[str] = []
    paranoia_levels: list[int] = []
    matched_data: list[str] = []

    if trust_headers:
        raw_score = headers.get("x-coraza-score", "").strip()
        if raw_score.isdigit():
            total_score = max(total_score, int(raw_score))

        raw_blocked = headers.get("x-coraza-blocked", "").strip().lower()
        if raw_blocked in {"1", "true", "yes"}:
            blocked = True

        raw_rules = headers.get("x-coraza-rules", "").strip()
        if raw_rules:
            for rid in _parse_int_csv(raw_rules):
                if (900000 <= rid < 910000) or rid >= 949000 or rid == 10100:
                    continue
                matched_rules.append((rid, f"crs-{rid}"))
                if 10001 <= rid < 10100:
                    listed_block = True
                    blocked = True
                elif 10110 <= rid < 10200:
                    blocked = True

        raw_pl = headers.get("x-coraza-pl", "").strip()
        if raw_pl:
            paranoia_levels.extend(_parse_int_csv(raw_pl))

        raw_tags = headers.get("x-coraza-tags", "").strip()
        if raw_tags:
            tags.extend(t.strip() for t in raw_tags.split(",") if t.strip())

        raw_data = headers.get("x-coraza-matched-data", "").strip()
        if raw_data:
            matched_data.append(raw_data)

    # Also read Envoy dynamic metadata namespaces if populated by WAF filter
    filter_meta = getattr(metadata_context, "filter_metadata", None) if metadata_context is not None else None
    if filter_meta:
        for ns in ("io.builtonenvoy.waf", "coraza", "mtawaf.coraza"):
            st = filter_meta.get(ns)
            if st is None:
                continue
            md = struct_to_dict(st)
            if "score" in md and isinstance(md["score"], (int, float)):
                total_score = max(total_score, int(md["score"]))
            if md.get("blocked") or md.get("block_phase"):
                blocked = True
            br = md.get("block_rule")
            if isinstance(br, (int, float)) or (isinstance(br, str) and br.isdigit()):
                rid = int(br)
                if all(r != rid for r, _ in matched_rules):
                    matched_rules.append((rid, f"crs-{rid}"))
            if isinstance(md.get("rules"), list):
                for item in md["rules"]:
                    if isinstance(item, (int, float)) or (isinstance(item, str) and str(item).isdigit()):
                        rid = int(item)
                        if all(r != rid for r, _ in matched_rules):
                            matched_rules.append((rid, f"crs-{rid}"))

    evaluated = bool(trust_headers and "x-coraza-score" in headers) or bool(
        total_score > 0 or matched_rules or blocked or listed_block
    )
    return CorazaSignal(
        total_score=total_score,
        blocked=blocked,
        listed_block=listed_block,
        matched_rules=matched_rules,
        tags=tags,
        paranoia_levels=paranoia_levels,
        matched_data=matched_data,
        evaluated=evaluated,
    )


@dataclass
class ExtProcConfig:
    """Configuration for Envoy External Processor gRPC sidecar."""

    grpc_host: str = "0.0.0.0"
    grpc_port: int = 9090
    max_workers: int = 16
    metrics_host: str = "127.0.0.1"
    metrics_port: int = 8085
    max_body_bytes: int = 16_384
    inspect_response_body: bool = False
    max_response_body_bytes: int = 16_384
    trust_coraza_headers: bool = True
    strip_coraza_headers: bool = True
    inject_risk_headers: bool = True
    step_up_redirect_url: str | None = None
    min_emit_tier: str = "alert"
    output_format: str = "ocsf"  # "ocsf" | "json"
    findings_file: str | None = None
    emit_stdout: bool = True
    wal_checkpoint_every: int = 5000

    # Optional Coraza-only VictoriaLogs background feeder (Option B)
    coraza_vl_url: str | None = None
    coraza_vl_tenant: int = 0
    coraza_vl_poll_sec: float = 5.0
    coraza_vl_query: str = 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"'
    coraza_vl_public_only: bool = False
    coraza_vl_public_pod_filter: str = "k8s.pod.name:public*"

    # A stream that starts at response_headers was answered by a filter before ext_proc
    # (the Coraza WASM filter): its request never reached mtawaf. With these statuses
    # (Coraza's deny statuses) it is recorded as a request the WAF blocked, rebuilt from
    # the request.* response attributes Envoy sends with it.
    upstream_block_statuses: tuple[int, ...] = (400, 403, 405, 406, 413, 415)
    # When Coraza denies during the request-body phase, ext_proc already saw request_headers
    # (so event is not None, req_evaluated is False). Only Coraza's body-deny statuses count
    # here so normal upstream app 400/403 responses are never miscounted as WAF blocks.
    body_block_statuses: tuple[int, ...] = (406, 413)
    config_reload_interval_sec: float = 5.0
    reload_dry_run_mode: str = "log"  # "off" | "log" | "enforce"
    reload_max_benign_escalations: int = 0
    block_status_code: int = 403

    verbose: bool = True

    @classmethod
    def from_mapping(cls, raw: dict[str, Any] | None, *, warn: TextIO | None = None) -> ExtProcConfig:
        """Build from the config file's ``ext_proc:`` section: every field is settable there.

        Values are coerced to the field's default type; unknown keys are reported, never
        silently dropped, so a typo cannot leave a feature quietly off.
        """
        out = cls()
        known = {f.name: f for f in fields(cls)}
        for key, val in (raw or {}).items():
            f = known.get(key)
            if f is None:
                print(f"[mtawaf-ext-proc] ignoring unknown ext_proc key {key!r}", file=warn or sys.stderr, flush=True)
                continue
            setattr(out, key, _coerce_like(getattr(out, key), val, key))
        return out


def _coerce_like(default: Any, val: Any, key: str) -> Any:
    """Coerce a YAML value to the type of a dataclass default (bool, int, float, str, tuple, or None->str)."""
    if val is None:
        return None
    if isinstance(default, bool):
        if isinstance(val, bool):
            return val
        s = str(val).strip().lower()
        if s in {"1", "true", "yes", "on"}:
            return True
        if s in {"0", "false", "no", "off"}:
            return False
        raise ValueError(f"ext_proc.{key}: expected a boolean, got {val!r}")
    if isinstance(default, int):
        return int(val)
    if isinstance(default, float):
        return float(val)
    if isinstance(default, tuple):
        items = val if isinstance(val, (list, tuple)) else [val]
        conv = type(default[0]) if default else str
        return tuple(conv(x) for x in items)
    return str(val)


class MtawafExtProcService:
    """Bidirectional streaming Envoy ext_proc v3 + gRPC Health handler."""

    def __init__(
        self,
        pipeline: MtawafPipeline,
        cfg: ExtProcConfig | None = None,
        *,
        out_stream: TextIO | None = None,
    ) -> None:
        self.pipeline = pipeline
        self.cfg = cfg or ExtProcConfig()
        self._out_stream = out_stream if out_stream is not None else sys.stdout
        self._lock = threading.RLock()
        self._t = get_ext_proc_types()

        tier_key = self.cfg.min_emit_tier.lower()
        if tier_key not in TIER_ORDER:
            raise ValueError(f"Unsupported min_emit_tier={self.cfg.min_emit_tier!r}")
        self._min_tier_rank = TIER_ORDER[tier_key]

        self._findings_fh: TextIO | None = None
        if self.cfg.findings_file:
            fp = Path(self.cfg.findings_file)
            fp.parent.mkdir(parents=True, exist_ok=True)
            self._findings_fh = fp.open("a", encoding="utf-8")

        # Metrics
        self.streams_total: int = 0
        self.requests_total: int = 0
        self.responses_total: int = 0
        self.blocked_total: int = 0
        self.throttled_total: int = 0
        self.step_up_total: int = 0
        self.coraza_inline_total: int = 0
        self.findings_emitted_total: int = 0
        self.errors_total: int = 0
        self.response_only_total: int = 0
        self.config_reloads_total: int = 0
        self.config_reload_errors_total: int = 0
        self.config_reload_dry_run_rejected_total: int = 0
        self.config_last_reload_ts: float = 0.0
        self.config_sha256: str = pipeline.cfg.config_sha256
        self.config_overrides_count: int = pipeline.cfg.overrides_count
        self._ready: bool = True

    def readiness(self) -> tuple[bool, str]:
        return (True, "ok") if self._ready else (False, "shutting down")

    def prometheus_metrics(self) -> str:
        lines = [
            "# HELP mtawaf_ext_proc_streams_total Total Envoy ext_proc gRPC streams opened",
            "# TYPE mtawaf_ext_proc_streams_total counter",
            f"mtawaf_ext_proc_streams_total {self.streams_total}",
            "# HELP mtawaf_ext_proc_requests_total Request phases evaluated by ext_proc",
            "# TYPE mtawaf_ext_proc_requests_total counter",
            f"mtawaf_ext_proc_requests_total {self.requests_total}",
            "# HELP mtawaf_ext_proc_responses_total Response phases observed by ext_proc",
            "# TYPE mtawaf_ext_proc_responses_total counter",
            f"mtawaf_ext_proc_responses_total {self.responses_total}",
            "# HELP mtawaf_ext_proc_blocked_total Immediate 403 block responses returned to Envoy",
            "# TYPE mtawaf_ext_proc_blocked_total counter",
            f"mtawaf_ext_proc_blocked_total {self.blocked_total}",
            "# HELP mtawaf_ext_proc_throttled_total Immediate 429 throttle responses returned to Envoy",
            "# TYPE mtawaf_ext_proc_throttled_total counter",
            f"mtawaf_ext_proc_throttled_total {self.throttled_total}",
            "# HELP mtawaf_ext_proc_step_up_total Requests marked with X-Risk-Action: step_up_mfa",
            "# TYPE mtawaf_ext_proc_step_up_total counter",
            f"mtawaf_ext_proc_step_up_total {self.step_up_total}",
            "# HELP mtawaf_ext_proc_coraza_inline_total Requests carrying inline Coraza signals",
            "# TYPE mtawaf_ext_proc_coraza_inline_total counter",
            f"mtawaf_ext_proc_coraza_inline_total {self.coraza_inline_total}",
            "# HELP mtawaf_ext_proc_findings_emitted_total Findings emitted above min_emit_tier",
            "# TYPE mtawaf_ext_proc_findings_emitted_total counter",
            f"mtawaf_ext_proc_findings_emitted_total {self.findings_emitted_total}",
            "# HELP mtawaf_ext_proc_response_only_total Streams that started at response headers (answered before ext_proc)",
            "# TYPE mtawaf_ext_proc_response_only_total counter",
            f"mtawaf_ext_proc_response_only_total {self.response_only_total}",
            "# HELP mtawaf_ext_proc_upstream_blocked_total Requests the WAF before ext_proc blocked, recorded against their client",
            "# TYPE mtawaf_ext_proc_upstream_blocked_total counter",
            f"mtawaf_ext_proc_upstream_blocked_total {self.pipeline.upstream_blocked_total}",
            "# HELP mtawaf_ext_proc_errors_total Unhandled errors in ext_proc stream processing",
            "# TYPE mtawaf_ext_proc_errors_total counter",
            f"mtawaf_ext_proc_errors_total {self.errors_total}",
            "# HELP mtawaf_config_reloads_total Successful dynamic configuration reloads",
            "# TYPE mtawaf_config_reloads_total counter",
            f"mtawaf_config_reloads_total {self.config_reloads_total}",
            "# HELP mtawaf_config_reload_errors_total Failed dynamic configuration reload attempts",
            "# TYPE mtawaf_config_reload_errors_total counter",
            f"mtawaf_config_reload_errors_total {self.config_reload_errors_total}",
            "# HELP mtawaf_config_reload_dry_run_rejected_total Config reloads rejected by pre-apply dry-run gate",
            "# TYPE mtawaf_config_reload_dry_run_rejected_total counter",
            f"mtawaf_config_reload_dry_run_rejected_total {self.config_reload_dry_run_rejected_total}",
            "# HELP mtawaf_config_last_reload_timestamp_seconds Unix timestamp of last successful config reload",
            "# TYPE mtawaf_config_last_reload_timestamp_seconds gauge",
            f"mtawaf_config_last_reload_timestamp_seconds {self.config_last_reload_ts:.3f}",
        ]
        return "\n".join(lines) + "\n"

    def reload_from_file(
        self,
        config_path: str | Path,
        *,
        overrides_dir: str | Path | None = None,
    ) -> bool:
        """Atomically reload policy, overrides.d, profiles, active_defense, and optional ML models."""
        p = Path(config_path)
        try:
            merged_raw, bundle_sha, ov_files = load_merged_config_dict(
                p, overrides_dir=overrides_dir, strict=True
            )
            new_pol = PolicyConfig.from_dict(
                merged_raw,
                config_sha256=bundle_sha,
                overrides_count=len(ov_files),
                strict=True,
            )
            new_ep = ExtProcConfig.from_mapping(merged_raw.get("ext_proc") or {})
            new_rank = TIER_ORDER.get(new_ep.min_emit_tier.lower())
            if new_rank is None:
                raise ValueError(f"Unsupported min_emit_tier={new_ep.min_emit_tier!r}")
            new_dr_mode = new_ep.reload_dry_run_mode.strip().lower()
            if new_dr_mode not in VALID_RELOAD_DRY_RUN_MODES:
                raise ValueError(
                    f"Unsupported reload_dry_run_mode={new_ep.reload_dry_run_mode!r}; "
                    f"expected one of {sorted(VALID_RELOAD_DRY_RUN_MODES)}"
                )
            new_ep.reload_dry_run_mode = new_dr_mode

            # Validate active_defense config and prepare optional model reloads outside self._lock
            ActiveDefenseEngine.validate_config(new_pol.active_defense, kv=self.pipeline.ueba_engine.store)
            with self._lock:
                cur_pol = self.pipeline.cfg
                cur_payload_eng = self.pipeline.payload_engine
                cur_crs_dir = self.pipeline._crs_model_dir
                live_baselines = self.pipeline.route_baselines
                dr_mode = self.cfg.reload_dry_run_mode.strip().lower()
                max_esc = int(self.cfg.reload_max_benign_escalations)
                history_snaps = self.pipeline.decision_history.snapshot() if dr_mode != "off" else []

            if dr_mode != "off" and history_snaps:
                dr_rep = dry_run_policy_change(cur_pol, new_pol, history_snaps)
                if dr_rep.tier_transitions:
                    _ep_log(
                        f"Reload dry-run diff for {p}: transitions={dr_rep.tier_transitions} "
                        f"benign_escalations={dr_rep.benign_escalations}/{dr_rep.benign_checked} "
                        f"attack_relaxations={dr_rep.attack_relaxations}",
                        self.cfg.verbose,
                        level="warning" if dr_rep.benign_escalations > max_esc else "info",
                    )
                if dr_mode == "enforce" and dr_rep.benign_escalations > max_esc:
                    with self._lock:
                        self.config_reload_dry_run_rejected_total += 1
                    _ep_log(
                        f"Reload rejected by dry-run gate: {dr_rep.benign_escalations} benign escalation(s) > {max_esc}",
                        self.cfg.verbose,
                        level="error",
                    )
                    return False

            _, prep_payload_model, prep_p_path, prep_p_sig = prepare_payload_model_reload(
                cur_payload_eng, new_pol.payload_ml
            )
            crs_changed, prep_crs_dis, prep_crs_dir = prepare_crs_model_reload(
                cur_crs_dir, new_pol.crs_abuse, live_baselines
            )

            with self._lock:
                self.pipeline.reload_config(
                    new_pol,
                    prepared_payload_model=prep_payload_model,
                    prepared_payload_meta=(prep_p_path, prep_p_sig),
                    prepared_crs_disambiguator=prep_crs_dis if crs_changed else None,
                    prepared_crs_dir=prep_crs_dir if crs_changed else None,
                )
                self.cfg.max_body_bytes = new_ep.max_body_bytes
                self.cfg.inspect_response_body = new_ep.inspect_response_body
                self.cfg.max_response_body_bytes = new_ep.max_response_body_bytes
                self.cfg.min_emit_tier = new_ep.min_emit_tier
                self.cfg.output_format = new_ep.output_format
                self.cfg.trust_coraza_headers = new_ep.trust_coraza_headers
                self.cfg.strip_coraza_headers = new_ep.strip_coraza_headers
                self.cfg.inject_risk_headers = new_ep.inject_risk_headers
                self.cfg.config_reload_interval_sec = new_ep.config_reload_interval_sec
                self.cfg.reload_dry_run_mode = new_ep.reload_dry_run_mode
                self.cfg.reload_max_benign_escalations = new_ep.reload_max_benign_escalations
                self.cfg.block_status_code = new_ep.block_status_code
                self._min_tier_rank = new_rank
                self.config_sha256 = bundle_sha
                self.config_overrides_count = len(ov_files)
                self.config_reloads_total += 1
                self.config_last_reload_ts = time.time()
            _ep_log(
                f"Reloaded config from {p} (sha={bundle_sha[:12]}, overrides={len(ov_files)}, "
                f"profiles={len(new_pol.profiles)}, shadow={new_pol.shadow_mode}, preset={new_pol.preset}, "
                f"enforce={sorted(new_pol.enforce_tiers or [])})",
                self.cfg.verbose,
            )
            return True
        except Exception as exc:
            with self._lock:
                self.config_reload_errors_total += 1
            _ep_log(f"Config reload failed ({type(exc).__name__}): {exc}", self.cfg.verbose, level="error")
            return False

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

    def _build_event(self, req: Any, http_headers: Any) -> RequestEvent:
        headers = extract_headers_map(http_headers.headers)
        attrs = extract_struct_attrs(req, http_headers)
        envoy_attrs = attrs.get("envoy.filters.http.ext_proc", {})
        src_ip = str(
            envoy_attrs.get("source.address")
            or headers.get("x-envoy-external-address")
            or headers.get("x-forwarded-for", "0.0.0.0")
        )
        coraza = parse_coraza_from_ext_proc(
            headers,
            getattr(req, "metadata_context", None),
            trust_headers=self.cfg.trust_coraza_headers,
        )
        if coraza.total_score > 0 or coraza.matched_rules or coraza.blocked:
            self.coraza_inline_total += 1
        return self._event_from_headers(headers, src_ip, coraza)

    def _build_event_from_response_attrs(self, req: Any, http_headers: Any) -> RequestEvent | None:
        """Rebuild the request of a response-only stream from Envoy's request.* response attributes.

        Needs the gateway to send request.method, request.host, request.path,
        request.useragent, request.id and source.address with the response headers;
        without source.address there is no client to record, so None.
        """
        a = extract_struct_attrs(req, http_headers).get("envoy.filters.http.ext_proc", {})
        src_ip = str(a.get("source.address") or "")
        if not src_ip:
            return None
        headers = {
            ":method": str(a.get("request.method") or "GET"),
            ":authority": str(a.get("request.host") or ""),
            ":path": str(a.get("request.path") or "/"),
            "user-agent": str(a.get("request.useragent") or ""),
            "x-request-id": str(a.get("request.id") or ""),
        }
        return self._event_from_headers(headers, src_ip, CorazaSignal(blocked=True))

    def _event_from_headers(self, headers: dict[str, str], src_ip: str, coraza: CorazaSignal) -> RequestEvent:
        if ":" in src_ip and "." in src_ip and src_ip.rsplit(":", 1)[1].isdigit():
            src_ip = src_ip.rsplit(":", 1)[0]
        ev = parse_envoy_record(
            {
                "ts": time.time(),
                "client_ip": src_ip,
                "method": headers.get(":method", "GET"),
                "host": headers.get(":authority") or headers.get("host", ""),
                "path": headers.get(":path", "/"),
                "user_agent": headers.get("user-agent", ""),
                "tls_ja4": headers.get("x-tls-ja4", ""),
                "actor_id": headers.get("x-auth-request-email") or headers.get("x-forwarded-user") or "",
                "request_id": headers.get("x-request-id", ""),
                "headers": headers,
            },
            geo=self.pipeline.geo,
        )
        ev.coraza = coraza
        ev.trace_id = _extract_trace_id(headers)
        return ev

    def _remove_header_list(self) -> list[str]:
        # x-tls-ja4: set by the gateway for mtawaf alone (the client's TLS fingerprint).
        rem = ["x-risk-action", "x-tls-ja4"]
        if self.cfg.strip_coraza_headers:
            rem.extend(CORAZA_INTERNAL_HEADERS)
        return rem

    def _set_header_dict(self, dec: Decision) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if self.cfg.inject_risk_headers:
            hdrs["x-mtawaf-tier"] = dec.tier.value
            hdrs["x-mtawaf-intended-tier"] = dec.intended_tier.value
            hdrs["x-mtawaf-risk"] = f"{dec.risk_score:.3f}"
        if dec.tier == DecisionTier.STEP_UP:
            hdrs["x-risk-action"] = "step_up_mfa"
            self.step_up_total += 1
        return hdrs

    def _immediate_response(self, status_code: int, body_text: str, extra_headers: dict[str, str] | None = None) -> Any:
        t = self._t
        imm = t["ImmediateResponse"]()
        imm.status.code = int(status_code)
        imm.body = body_text.encode("utf-8")
        imm.details = f"mtawaf:{status_code}"
        if extra_headers:
            imm.headers.CopyFrom(make_header_mutation(set_headers=extra_headers))
        return t["ProcessingResponse"](immediate_response=imm)

    def _build_request_action_response(
        self,
        dec: Decision,
        *,
        event: RequestEvent | None = None,
        is_body_phase: bool,
        observability_mode: bool,
    ) -> Any:
        t = self._t
        if observability_mode:
            if is_body_phase:
                return t["ProcessingResponse"](request_body=t["BodyResponse"]())
            return t["ProcessingResponse"](request_headers=t["HeadersResponse"]())

        if dec.tier == DecisionTier.BLOCK:
            self.blocked_total += 1
            codes = {r.code for r in dec.reasons}
            if "PROTOCOL_BODY_LIMIT_EXCEEDED" in codes:
                status_code, msg = 413, "Payload Too Large"
            elif "PROTOCOL_MALFORMED_BODY" in codes:
                status_code, msg = 400, "Malformed Request Body"
            elif "STATIC_DISALLOWED_METHOD" in codes:
                status_code, msg = 405, "Method Not Allowed"
            elif "STATIC_UNSUPPORTED_ENCODING" in codes:
                status_code, msg = 415, "Unsupported Media Type"
            elif event is not None and event.coraza.listed_block:
                status_code, msg = 406, "Not Acceptable"
            else:
                status_code = int(self.cfg.block_status_code)
                msg = "Not Acceptable" if status_code == 406 else "Forbidden by mtawaf"
            return self._immediate_response(
                status_code,
                msg,
                {"x-mtawaf-tier": "block", "x-mtawaf-risk": f"{dec.risk_score:.3f}"},
            )
        if dec.tier == DecisionTier.THROTTLE:
            self.throttled_total += 1
            return self._immediate_response(
                429,
                "Too Many Requests",
                {"x-mtawaf-tier": "throttle", "x-mtawaf-risk": f"{dec.risk_score:.3f}"},
            )
        ad = self.pipeline.active_defense
        if (
            dec.tier == DecisionTier.STEP_UP
            and event is not None
            and ad.pow_enabled
            and (ad.is_browser_request(event) or ad.pow_challenge_api)
        ):
            self.step_up_total += 1
            chal, diff = ad.issue_pow_challenge(event, dec.risk_score)
            if ad.is_browser_request(event):
                body_str = ad.render_pow_html(
                    chal,
                    diff,
                    event.path + (f"?{event.query}" if event.query else ""),
                )
                ctype = "text/html; charset=utf-8"
            else:
                body_str = ad.render_pow_json(chal, diff)
                ctype = "application/json"
            return self._immediate_response(
                ad.pow_status_code,
                body_str,
                {
                    "content-type": ctype,
                    "cache-control": "no-store",
                    "x-mtawaf-tier": "step_up",
                    "x-mtawaf-challenge": chal,
                },
            )
        if dec.tier == DecisionTier.STEP_UP and self.cfg.step_up_redirect_url:
            self.step_up_total += 1
            return self._immediate_response(
                302,
                "Step-up authentication required",
                {
                    "location": self.cfg.step_up_redirect_url,
                    "x-risk-action": "step_up_mfa",
                    "x-mtawaf-tier": "step_up",
                    "x-mtawaf-risk": f"{dec.risk_score:.3f}",
                },
            )

        set_hdrs = self._set_header_dict(dec)
        rem_hdrs = () if is_body_phase else self._remove_header_list()
        mut = make_header_mutation(set_headers=set_hdrs, remove_headers=rem_hdrs)
        common = t["CommonResponse"](header_mutation=mut)

        meta_struct = t["Struct"]()
        meta_struct.update({
            "mtawaf": {
                "tier": dec.tier.value,
                "intended_tier": dec.intended_tier.value,
                "risk_score": round(float(dec.risk_score), 4),
            }
        })

        if is_body_phase:
            return t["ProcessingResponse"](
                request_body=t["BodyResponse"](response=common),
                dynamic_metadata=meta_struct,
            )
        return t["ProcessingResponse"](
            request_headers=t["HeadersResponse"](response=common),
            dynamic_metadata=meta_struct,
        )

    def Process(self, request_iterator: Iterator[Any], context: Any) -> Iterator[Any]:
        t = self._t
        with self._lock:
            self.streams_total += 1

        event: RequestEvent | None = None
        last_intended_tier = DecisionTier.ALLOW
        req_evaluated = False
        stream_obs = False
        body_chunks: list[bytes] = []
        body_len = 0
        total_raw_body_len = 0
        resp_body_chunks: list[bytes] = []
        resp_body_len = 0
        resp_body_evaluated = False
        last_resp_content_type = ""
        last_resp_content_encoding = ""

        try:
            for req in request_iterator:
                kind = req.WhichOneof("request")
                stream_obs = stream_obs or bool(getattr(req, "observability_mode", False))
                obs = stream_obs

                if kind == "request_headers":
                    hh = req.request_headers
                    event = self._build_event(req, hh)
                    has_body = (not hh.end_of_stream) and event.method in {"POST", "PUT", "PATCH"}

                    if not has_body:
                        t_pre = time.perf_counter()
                        d_b, d_ok, p_sc, p_rs, p_ins, _, e_rs = self.pipeline.precompute_request_signals(event)
                        pre_ms = (time.perf_counter() - t_pre) * 1000.0
                        with self._lock:
                            dec = self.pipeline.evaluate_request(
                                event,
                                precomputed_payload=(d_b, d_ok, p_sc, p_rs, p_ins),
                                embedded_reasons=e_rs,
                                precompute_ms=pre_ms,
                            )
                            last_intended_tier = dec.intended_tier
                            self.requests_total += 1
                            self._emit_finding(dec)
                        req_evaluated = True
                        if obs:
                            yield t["ProcessingResponse"](request_headers=t["HeadersResponse"]())
                        else:
                            resp = self._build_request_action_response(dec, event=event, is_body_phase=False, observability_mode=False)
                            if (
                                resp.WhichOneof("response") != "immediate_response"
                                and is_static_asset(event.method, event.path, event.query)
                            ):
                                resp.mode_override.CopyFrom(
                                    t["ProcessingMode"](
                                        request_header_mode=1,
                                        response_header_mode=2,
                                        request_body_mode=0,
                                        response_body_mode=0,
                                        request_trailer_mode=2,
                                        response_trailer_mode=2,
                                    )
                                )
                            yield resp
                            if resp.WhichOneof("response") == "immediate_response":
                                return
                    else:
                        if obs:
                            yield t["ProcessingResponse"](request_headers=t["HeadersResponse"]())
                        else:
                            mut = make_header_mutation(remove_headers=self._remove_header_list())
                            yield t["ProcessingResponse"](
                                request_headers=t["HeadersResponse"](response=t["CommonResponse"](header_mutation=mut))
                            )

                elif kind == "request_body":
                    rb = req.request_body
                    if event is not None and not req_evaluated:
                        emb_cz = self.pipeline.embedded_coraza
                        emb_on = emb_cz is not None and emb_cz.enabled
                        buf_cap = (
                            emb_cz.stream_buffer_limit_bytes(event, self.cfg.max_body_bytes)
                            if (emb_on and emb_cz is not None)
                            else self.cfg.max_body_bytes
                        )
                        if rb.body:
                            total_raw_body_len += len(rb.body)
                            if body_len < buf_cap:
                                take = rb.body[: buf_cap - body_len]
                                body_chunks.append(take)
                                body_len += len(take)
                        ready_to_eval = rb.end_of_stream or ((not emb_on) and body_len >= self.cfg.max_body_bytes)
                        if ready_to_eval:
                            raw_all = b"".join(body_chunks)
                            event.raw_body = raw_all
                            ct_hdr = event.headers.get("content-type", "")
                            decode_raw = raw_all
                            if len(raw_all) > self.cfg.max_body_bytes and "multipart/form-data" in ct_hdr.lower():
                                decode_raw, _ = _strip_large_binary_multipart(raw_all, ct_hdr)
                            event.body = decode_http_body(decode_raw[: self.cfg.max_body_bytes], ct_hdr)
                            ad = self.pipeline.active_defense
                            if (
                                not obs
                                and ad.pow_enabled
                                and event.method.upper() == "POST"
                                and event.path == ad.verify_path
                            ):
                                body_s = event.body.strip()
                                chal = nonce = ret_to = ""
                                if body_s.startswith("{"):
                                    try:
                                        p = json.loads(body_s)
                                        chal = str(p.get("challenge", ""))
                                        nonce = str(p.get("nonce", ""))
                                        ret_to = str(p.get("return_to", "/"))
                                    except Exception:
                                        pass
                                else:
                                    qs = dict(urllib.parse.parse_qsl(body_s, keep_blank_values=True))
                                    chal = qs.get("challenge", "")
                                    nonce = qs.get("nonce", "")
                                    ret_to = qs.get("return_to", "/")
                                with self._lock:
                                    ok, why = ad.verify_pow_solution(chal, nonce, event)
                                if ok:
                                    yield self._immediate_response(
                                        303,
                                        "Verified",
                                        {
                                            "location": ad.sanitize_return_to(ret_to),
                                            "set-cookie": ad.mint_clearance_cookie(event),
                                            "cache-control": "no-store",
                                        },
                                    )
                                    return
                                yield self._immediate_response(int(self.cfg.block_status_code), f"Challenge failed: {why}")
                                return

                            t_pre = time.perf_counter()
                            d_b, d_ok, p_sc, p_rs, p_ins, _, e_rs = self.pipeline.precompute_request_signals(
                                event,
                                total_raw_body_len=total_raw_body_len,
                            )
                            pre_ms = (time.perf_counter() - t_pre) * 1000.0
                            with self._lock:
                                dec = self.pipeline.evaluate_request(
                                    event,
                                    precomputed_payload=(d_b, d_ok, p_sc, p_rs, p_ins),
                                    embedded_reasons=e_rs,
                                    precompute_ms=pre_ms,
                                )
                                last_intended_tier = dec.intended_tier
                                self.requests_total += 1
                                self._emit_finding(dec)
                            req_evaluated = True
                            if not obs:
                                resp = self._build_request_action_response(dec, event=event, is_body_phase=True, observability_mode=False)
                                yield resp
                                if resp.WhichOneof("response") == "immediate_response":
                                    return
                                continue
                    yield t["ProcessingResponse"](request_body=t["BodyResponse"]())

                elif kind == "response_headers":
                    rh = req.response_headers
                    if event is None:
                        # Answered by a filter before ext_proc (Coraza): the request never
                        # reached mtawaf. Count it against its client so blocked probing
                        # still shapes that client's reputation; Coraza logs the block
                        # itself, so no finding is emitted for it.
                        self.response_only_total += 1
                        raw_status = extract_headers_map(rh.headers).get(":status", "")
                        if raw_status.isdigit() and int(raw_status) in self.cfg.upstream_block_statuses:
                            blocked_ev = self._build_event_from_response_attrs(req, rh)
                            if blocked_ev is not None:
                                with self._lock:
                                    self.pipeline.observe_upstream_block(blocked_ev, int(raw_status))
                    if event is not None:
                        resp_hdrs = extract_headers_map(rh.headers)
                        raw_status = resp_hdrs.get(":status", "200")
                        status_code = int(raw_status) if raw_status.isdigit() else 200
                        if not req_evaluated and status_code in self.cfg.body_block_statuses:
                            with self._lock:
                                self.pipeline.observe_upstream_block(event, status_code)
                                self.responses_total += 1
                            req_evaluated = True
                            yield t["ProcessingResponse"](response_headers=t["HeadersResponse"]())
                            continue
                        if not req_evaluated:
                            d_b, d_ok, p_sc, p_rs, p_ins, _, e_rs = self.pipeline.precompute_request_signals(
                                event,
                                total_raw_body_len=total_raw_body_len if total_raw_body_len > 0 else None,
                            )
                            with self._lock:
                                dec_req = self.pipeline.evaluate_request(
                                    event,
                                    precomputed_payload=(d_b, d_ok, p_sc, p_rs, p_ins),
                                    embedded_reasons=e_rs,
                                )
                                self.requests_total += 1
                                self._emit_finding(dec_req)
                            req_evaluated = True

                        last_resp_content_type = resp_hdrs.get("content-type", "")
                        last_resp_content_encoding = resp_hdrs.get("content-encoding", "")
                        attrs = extract_struct_attrs(req, rh)
                        envoy_attrs = attrs.get("envoy.filters.http.ext_proc", {})
                        raw_bytes = envoy_attrs.get("response.total_size") or resp_hdrs.get("content-length", "0")
                        try:
                            bytes_sent = int(raw_bytes)
                        except (TypeError, ValueError):
                            bytes_sent = 0

                        with self._lock:
                            dec_resp = self.pipeline.observe_response(
                                event,
                                status_code,
                                bytes_sent,
                                response_headers=resp_hdrs,
                            )
                            self.responses_total += 1
                            self._emit_finding(dec_resp)
                            if (
                                self.cfg.wal_checkpoint_every > 0
                                and (self.responses_total % self.cfg.wal_checkpoint_every) == 0
                            ):
                                self.pipeline.checkpoint()
                        ad = self.pipeline.active_defense
                        eff_shadow = self.pipeline.cfg.effective_for(event).shadow_mode
                        if (
                            not obs
                            and ad.canary_enabled
                            and (not eff_shadow or ad.canary_inject_in_shadow)
                            and last_intended_tier in {DecisionTier.WATCH, DecisionTier.STEP_UP}
                            and not ad.has_canary_cookie(event)
                        ):
                            set_hdrs = {"set-cookie": ad.build_canary_set_cookie(event)}
                            if ad.canary_link_header:
                                tok = ad.mint_canary_token(event.host)
                                set_hdrs["link"] = ad.build_canary_link_header(tok)
                            mut = make_header_mutation(set_headers=set_hdrs)
                            yield t["ProcessingResponse"](
                                response_headers=t["HeadersResponse"](response=t["CommonResponse"](header_mutation=mut))
                            )
                            continue
                    yield t["ProcessingResponse"](response_headers=t["HeadersResponse"]())

                elif kind == "response_body":
                    rb = req.response_body
                    if self.cfg.inspect_response_body and event is not None and not resp_body_evaluated:
                        if rb.body and resp_body_len < self.cfg.max_response_body_bytes:
                            take = rb.body[: self.cfg.max_response_body_bytes - resp_body_len]
                            resp_body_chunks.append(take)
                            resp_body_len += len(take)
                        if rb.end_of_stream or resp_body_len >= self.cfg.max_response_body_bytes:
                            raw_resp = b"".join(resp_body_chunks)
                            with self._lock:
                                dec_rb = self.pipeline.observe_response_body(
                                    event,
                                    raw_resp,
                                    content_type=last_resp_content_type,
                                    content_encoding=last_resp_content_encoding,
                                )
                                self._emit_finding(dec_rb)
                            resp_body_evaluated = True
                            if not obs and dec_rb.tier == DecisionTier.BLOCK:
                                self.blocked_total += 1
                                yield self._immediate_response(
                                    500,
                                    "Response blocked by mtawaf",
                                    {"x-mtawaf-tier": "block", "x-mtawaf-risk": f"{dec_rb.risk_score:.3f}"},
                                )
                                return
                    yield t["ProcessingResponse"](response_body=t["BodyResponse"]())
                elif kind == "request_trailers":
                    yield t["ProcessingResponse"](request_trailers=t["TrailersResponse"]())
                elif kind == "response_trailers":
                    yield t["ProcessingResponse"](response_trailers=t["TrailersResponse"]())
                else:
                    yield t["ProcessingResponse"]()
        except grpc.RpcError as exc:
            code = exc.code() if hasattr(exc, "code") else None
            if code == grpc.StatusCode.CANCELLED or not context.is_active():
                return
            with self._lock:
                self.errors_total += 1
            details = exc.details() if hasattr(exc, "details") else str(exc)
            _ep_log(f"Stream gRPC error ({code}): {details}", self.cfg.verbose, level="error")
            raise
        except Exception as exc:
            if not context.is_active():
                return
            with self._lock:
                self.errors_total += 1
            _ep_log(f"Stream error ({type(exc).__name__}): {exc}", self.cfg.verbose, level="error")
            raise

    def HealthCheck(self, request: Any, context: Any) -> Any:
        t = self._t
        ok, _ = self.readiness()
        return t["HealthCheckResponse"](status=1 if ok else 2)

    def close(self) -> None:
        self._ready = False
        with self._lock:
            self.pipeline.checkpoint()
            if self._findings_fh is not None:
                self._findings_fh.flush()
                self._findings_fh.close()
                self._findings_fh = None


class CorazaLogFeeder:
    """Optional background feeder reading ONLY Coraza warning logs from VictoriaLogs (Option B)."""

    def __init__(self, pipeline: MtawafPipeline, cfg: ExtProcConfig, lock: threading.RLock) -> None:
        assert cfg.coraza_vl_url
        self.pipeline = pipeline
        self.cfg = cfg
        self._lock = lock
        self._stop = threading.Event()
        self._client = VictoriaLogsClient(url=cfg.coraza_vl_url, verbose=cfg.verbose)
        self._watermark = time.time() - cfg.coraza_vl_poll_sec
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name="mtawaf-coraza-feeder")
        self._thread.start()

    def _run(self) -> None:
        pod_filter = f" {self.cfg.coraza_vl_public_pod_filter}" if self.cfg.coraza_vl_public_only and self.cfg.coraza_vl_public_pod_filter else ""
        while not self._stop.is_set():
            now = time.time()
            end_ts = now - 2.0
            if end_ts > self._watermark:
                q = (
                    f"_time:[{format_vl_ts(self._watermark - 2.0)}, {format_vl_ts(end_ts)}] "
                    f"{self.cfg.coraza_vl_query}{pod_filter} | fields _time, _msg"
                )
                try:
                    for row in self._client.query_stream(self.cfg.coraza_vl_tenant, q):
                        parsed = parse_coraza_line(row.get("_msg", ""))
                        if not parsed:
                            continue
                        ip = parsed.get("client_ip", "")
                        if not ip:
                            continue
                        route, _ = normalize_route(parsed.get("uri", "/"))
                        rid = int(parsed.get("rule_id", 0))
                        score = CORAZA_HIT_SCORE if rid >= 900000 else 0
                        if score > 0:
                            with self._lock:
                                self.pipeline.burst_tracker.record_coraza_signal(ip, end_ts, route, score)
                    self._watermark = end_ts
                except Exception as exc:
                    _ep_log(f"Coraza feeder error: {exc}", self.cfg.verbose, level="warn")
            self._stop.wait(timeout=max(1.0, self.cfg.coraza_vl_poll_sec))

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._client.close()


def create_ext_proc_grpc_server(
    service: MtawafExtProcService,
    host: str = "0.0.0.0",
    port: int = 9090,
    max_workers: int = 16,
) -> tuple[grpc.Server, int]:
    """Create and bind a gRPC server for envoy.service.ext_proc.v3.ExternalProcessor + Health."""
    from concurrent import futures

    t = get_ext_proc_types()
    # Envoy sends a Buffered request body as one message: up to the route's
    # buffer limit (9 MiB on the platform's routes), over gRPC's 4 MiB default.
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=max_workers),
        options=[("grpc.max_receive_message_length", 16 * 1024 * 1024)],
    )

    ext_handler = grpc.method_handlers_generic_handler(
        "envoy.service.ext_proc.v3.ExternalProcessor",
        {
            "Process": grpc.stream_stream_rpc_method_handler(
                service.Process,
                request_deserializer=t["ProcessingRequest"].FromString,
                response_serializer=t["ProcessingResponse"].SerializeToString,
            )
        },
    )
    health_handler = grpc.method_handlers_generic_handler(
        "grpc.health.v1.Health",
        {
            "Check": grpc.unary_unary_rpc_method_handler(
                service.HealthCheck,
                request_deserializer=t["HealthCheckRequest"].FromString,
                response_serializer=t["HealthCheckResponse"].SerializeToString,
            )
        },
    )
    server.add_generic_rpc_handlers((ext_handler, health_handler))
    bound_port = server.add_insecure_port(f"{host}:{port}")
    return server, bound_port


def _read_data_symlink(directory: Path | None) -> str:
    if directory is None:
        return ""
    link = directory / "..data"
    try:
        if link.is_symlink():
            return os.readlink(link)
    except OSError:
        return ""
    return ""


def _config_watch_token(cfg_path: Path, overrides_dir: Path | None = None) -> tuple[str, str, str]:
    """Track Kubernetes ConfigMap ..data symlink flips and canonical bundle SHA-256."""
    cfg_link = _read_data_symlink(cfg_path.parent)
    od = overrides_dir
    if od is None:
        try:
            raw_base = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
            od = resolve_overrides_dir(cfg_path, raw_base if isinstance(raw_base, dict) else {})
        except Exception:
            od = cfg_path.parent / "overrides.d" if (cfg_path.parent / "overrides.d").is_dir() else None
    ov_link = _read_data_symlink(od)
    sha = ""
    try:
        ov_files = list_override_files(od)
        sha = compute_bundle_sha256(cfg_path, ov_files)
    except OSError:
        sha = ""
    return (cfg_link, ov_link, sha)


def run_ext_proc_server(
    pipeline: MtawafPipeline,
    cfg: ExtProcConfig | None = None,
    *,
    config_path: str | Path | None = None,
) -> int:
    """Run Envoy ext_proc gRPC server + optional HTTP metrics/health server until SIGINT/SIGTERM."""
    cfg = cfg or ExtProcConfig()
    service = MtawafExtProcService(pipeline, cfg)
    grpc_srv, bound_port = create_ext_proc_grpc_server(
        service,
        host=cfg.grpc_host,
        port=cfg.grpc_port,
        max_workers=cfg.max_workers,
    )
    grpc_srv.start()
    _ep_log(f"gRPC ExternalProcessor listening on {cfg.grpc_host}:{bound_port}", cfg.verbose)

    http_srv = None
    http_thread = None
    if cfg.metrics_port > 0:
        http_srv = create_server(
            pipeline,
            host=cfg.metrics_host,
            port=cfg.metrics_port,
            ready_fn=service.readiness,
            extra_metrics_fn=service.prometheus_metrics,
            enable_scoring_endpoints=False,
            lock=service._lock,
        )
        http_thread = threading.Thread(target=http_srv.serve_forever, daemon=True, name="mtawaf-ext-proc-metrics")
        http_thread.start()
        _ep_log(f"Metrics/health listening on http://{cfg.metrics_host}:{cfg.metrics_port}", cfg.verbose)

    feeder = None
    if cfg.coraza_vl_url:
        feeder = CorazaLogFeeder(pipeline, cfg, service._lock)
        feeder.start()
        _ep_log(f"Coraza log feeder active against {cfg.coraza_vl_url}", cfg.verbose)

    cfg_p = Path(config_path) if config_path else None
    last_watch_tok: tuple[str, str, str] = ("", "", "")
    if cfg_p is not None and cfg_p.is_file():
        last_watch_tok = _config_watch_token(cfg_p)

    stop_ev = threading.Event()
    reload_ev = threading.Event()
    in_main = threading.current_thread() is threading.main_thread()
    prev_int = prev_term = prev_hup = None
    if in_main:
        def _sig(_s: int, _f: object) -> None:
            stop_ev.set()

        def _hup(_s: int, _f: object) -> None:
            reload_ev.set()

        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
        if hasattr(signal, "SIGHUP"):
            prev_hup = signal.getsignal(signal.SIGHUP)
            signal.signal(signal.SIGHUP, _hup)

    last_poll = time.monotonic()
    try:
        while not stop_ev.is_set():
            if cfg_p is not None:
                if reload_ev.is_set():
                    reload_ev.clear()
                    cur_tok = _config_watch_token(cfg_p)
                    if service.reload_from_file(cfg_p):
                        last_watch_tok = cur_tok
                elif cfg.config_reload_interval_sec > 0 and (time.monotonic() - last_poll) >= cfg.config_reload_interval_sec:
                    last_poll = time.monotonic()
                    cur_tok = _config_watch_token(cfg_p)
                    if cur_tok != last_watch_tok:
                        last_watch_tok = cur_tok
                        service.reload_from_file(cfg_p)
            stop_ev.wait(timeout=0.5)
        return 0
    finally:
        if in_main:
            if prev_int is not None:
                signal.signal(signal.SIGINT, prev_int)
            if prev_term is not None:
                signal.signal(signal.SIGTERM, prev_term)
            if prev_hup is not None and hasattr(signal, "SIGHUP"):
                signal.signal(signal.SIGHUP, prev_hup)
        if feeder is not None:
            feeder.stop()
        grpc_srv.stop(grace=2.0).wait()
        if http_srv is not None:
            http_srv.shutdown()
            http_srv.server_close()
        if http_thread is not None:
            http_thread.join(timeout=2.0)
        service.close()
