"""Canonical telemetry, Coraza signal, and decision schemas for mtawaf."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from mtawaf._version import __version__


class DecisionTier(str, Enum):
    ALLOW = "allow"
    WATCH = "watch"
    ALERT = "alert"
    STEP_UP = "step_up"
    THROTTLE = "throttle"
    BLOCK = "block"


@dataclass(slots=True)
class CorazaSignal:
    """Structured WAF telemetry extracted from Coraza/ModSecurity logs."""

    total_score: int = 0
    blocked: bool = False
    listed_block: bool = False
    matched_rules: list[tuple[int, str]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    paranoia_levels: list[int] = field(default_factory=list)
    matched_vars: list[str] = field(default_factory=list)
    matched_data: list[str] = field(default_factory=list)
    body_errors: list[str] = field(default_factory=list)
    pl1_score: int = 0
    evaluated: bool = False

    @property
    def max_paranoia(self) -> int:
        return max(self.paranoia_levels) if self.paranoia_levels else 0


EMPTY_CORAZA = CorazaSignal()


@dataclass(slots=True)
class GeoInfo:
    """Geolocation and network metadata for a client IP."""

    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    asn: int | None = None
    org: str = ""
    is_vpn_or_dc: bool = False


@dataclass(slots=True)
class RequestEvent:
    """Canonical L7 + WAF + Identity request event."""

    ts: float
    client_ip: str
    method: str
    host: str
    path: str
    query: str = ""
    status: int = 200
    bytes_sent: int = 0
    bytes_received: int = 0
    duration_ms: float = 0.0
    user_agent: str = ""
    tls_ja4: str = ""
    tls_version: str = ""
    actor_id: str | None = None
    session_id: str | None = None
    bearer_principal: str | None = None  # hashed, unverified claim (see normalizer)
    request_id: str = ""
    trace_id: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    raw_body: bytes = b""
    response_body: str = ""
    coraza: CorazaSignal = field(default_factory=lambda: EMPTY_CORAZA)
    geo: GeoInfo | None = None
    client_kind: str = "other"  # "internal" | "regular" | "other"
    route_template: str = ""
    extracted_resource_id: str = ""
    label: str | None = None
    attack_type: str | None = None

    @property
    def entity_key(self) -> str:
        """Hierarchical entity key: verified actor_id, else hashed session_id, else ip+ja4."""
        if self.actor_id:
            return f"actor:{self.actor_id}"
        if self.session_id:
            return f"session:{self.session_id}"
        ja4 = self.tls_ja4 or "noja4"
        return f"client:{self.client_ip}:{ja4}"


@dataclass(slots=True)
class Reason:
    """Human-readable, auditable detection reason."""

    engine: str
    code: str
    score: float
    detail: str
    sample: str = ""
    # What this reason saw, as data: the bytes, counts, routes, rules and
    # thresholds that made it fire. Every reason carries it (a test checks
    # every Reason(...) in the source), so a finding never needs guessing.
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "engine": self.engine,
            "code": self.code,
            "score": round(float(self.score), 4),
            "detail": self.detail,
        }
        if self.sample:
            d["sample"] = self.sample
        if self.evidence:
            d["evidence"] = self.evidence
        return d


@dataclass(slots=True)
class Decision:
    """Final tiered decision combining Coraza, behavioral, payload ML, and UEBA."""

    tier: DecisionTier
    intended_tier: DecisionTier
    risk_score: float
    crs_score: float
    burst_score: float
    ueba_score: float
    payload_score: float
    entity_key: str
    host: str
    route_template: str
    reasons: list[Reason] = field(default_factory=list)
    shadow_mode: bool = False
    latency_ms: float = 0.0
    event_ts: float = 0.0
    client_ip: str = ""
    actor_id: str | None = None
    request_id: str = ""
    protocol_score: float = 0.0
    geo: GeoInfo | None = None
    method: str = ""
    user_agent: str = ""
    client_kind: str = ""
    capability_score: float = 0.0
    active_defense_score: float = 0.0
    trace_id: str = ""
    raw_path: str = ""
    raw_query: str = ""
    coraza_rules: list[int] = field(default_factory=list)
    coraza_matched_data: str = ""
    # How the tier was chosen: the policy rule that fired, the score that
    # drove it and its threshold, every engine's score, any cap, exception
    # or override applied after (policy.combine_decision).
    explain: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from mtawaf.normalizer import safe_log_snippet

        d: dict[str, Any] = {
            "tier": self.tier.value,
            "intended_tier": self.intended_tier.value,
            "shadow_mode": self.shadow_mode,
            "risk_score": round(float(self.risk_score), 4),
            "scores": {
                "crs_disambiguator": round(float(self.crs_score), 4),
                "burst_abuse": round(float(self.burst_score), 4),
                "ueba": round(float(self.ueba_score), 4),
                "payload_ml": round(float(self.payload_score), 4),
                "protocol": round(float(self.protocol_score), 4),
                "capability": round(float(self.capability_score), 4),
                "active_defense": round(float(self.active_defense_score), 4),
            },
            "entity_key": self.entity_key,
            "host": self.host,
            "route_template": self.route_template,
            "client_ip": self.client_ip,
            "actor_id": self.actor_id,
            "request_id": self.request_id,
            "latency_ms": round(float(self.latency_ms), 3),
            "reasons": [r.to_dict() for r in self.reasons],
        }
        if self.trace_id:
            d["trace_id"] = self.trace_id
        if self.raw_path:
            d["raw_path"] = safe_log_snippet(self.raw_path, 240)
        if self.raw_query:
            d["raw_query"] = safe_log_snippet(self.raw_query, 240)
        if self.explain:
            d["explain"] = self.explain
        return d

    def to_ocsf_finding(self) -> dict[str, Any]:
        """Export as OCSF v1.3.0 Detection Finding (class_uid=2004) with cluster-native level/msg/trace_id."""
        from mtawaf.normalizer import safe_log_snippet

        sev_map = {
            DecisionTier.ALLOW: (1, "Informational"),
            DecisionTier.WATCH: (2, "Low"),
            DecisionTier.ALERT: (3, "Medium"),
            DecisionTier.STEP_UP: (3, "Medium"),
            DecisionTier.THROTTLE: (4, "High"),
            DecisionTier.BLOCK: (5, "Critical"),
        }
        sev_id, sev_name = sev_map.get(self.intended_tier, (1, "Informational"))
        log_level = "info" if self.intended_tier in {DecisionTier.ALLOW, DecisionTier.WATCH} else "warn"
        act_id = 2 if self.tier == DecisionTier.BLOCK else (1 if self.tier == DecisionTier.ALLOW else 99)

        redacted_path = safe_log_snippet(self.raw_path or self.route_template, 240)
        redacted_query = safe_log_snippet(self.raw_query, 240)
        full_url = f"{redacted_path}?{redacted_query}" if redacted_query else redacted_path

        driver_engine = str(self.explain.get("driver", ""))
        ordered_reasons = sorted(
            self.reasons,
            key=lambda r: (float(r.score), 1 if driver_engine and r.engine == driver_engine else 0),
            reverse=True,
        )
        top_reason = ordered_reasons[0] if ordered_reasons else None

        matched_sample = next((r.sample for r in ordered_reasons if r.sample), "")
        if not matched_sample and self.coraza_matched_data:
            matched_sample = safe_log_snippet(self.coraza_matched_data, 180)

        prefix = f"[shadow:{self.intended_tier.value}]" if self.shadow_mode else f"[{self.tier.value}]"
        geo_tag = f" ({self.geo.country})" if self.geo and self.geo.country else ""
        top_summary = f" | {top_reason.code}: {top_reason.detail[:240]}" if top_reason is not None else ""
        why = ""
        if self.explain.get("rule"):
            ex = self.explain
            thr = f">={ex['threshold']}" if ex.get("threshold") is not None else ""
            why = f" | why={ex['rule']}({ex.get('driver', '')} {ex.get('value')}{thr})"
            if ex.get("cap"):
                why += f" {ex['cap']}"
        msg = f"{prefix} {self.client_ip}{geo_tag} {self.method or 'HTTP'} {self.host}{full_url} risk={self.risk_score:.2f}{why}{top_summary}"

        src_ep: dict[str, Any] = {"ip": self.client_ip}
        if self.geo is not None:
            if self.geo.country or self.geo.city:
                src_ep["location"] = {"country": self.geo.country, "city": self.geo.city}
            if self.geo.asn is not None or self.geo.org:
                src_ep["autonomous_system"] = {"number": self.geo.asn or 0, "name": self.geo.org}

        # Keep "level" FIRST so OTel's non-greedy regex matches "level" before OCSF "severity".
        out: dict[str, Any] = {
            "level": log_level,
            "msg": msg,
        }
        if len(self.trace_id) == 32 and all(c in "0123456789abcdef" for c in self.trace_id):
            out["trace_id"] = self.trace_id

        out.update({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "type_uid": 200401,
            "time": int(self.event_ts * 1000.0),
            "severity_id": sev_id,
            "severity": sev_name,
            "action_id": act_id,
            "action": self.tier.value,
            "metadata": {
                "version": "1.3.0",
                "product": {"name": "mtawaf", "vendor_name": "mtawaf", "version": __version__},
            },
            "finding_info": {
                "uid": self.request_id or f"{self.entity_key}:{int(self.event_ts * 1000)}",
                "title": f"mtawaf {self.intended_tier.value} on {self.host}{self.route_template}",
                "analytic": {"name": "mtawaf", "type": "Hybrid WAF & UEBA Engine"},
            },
            "actor": {"user": {"uid": self.actor_id or self.entity_key}},
            "src_endpoint": src_ep,
            "http_request": {
                "http_method": self.method,
                "url": {
                    "path": redacted_path,
                    "query_string": redacted_query,
                },
            },
            "resources": [{"uid": f"{self.host}{self.route_template}", "type": "http_route"}],
            "evidences": [r.to_dict() for r in self.reasons],
            "unmapped": {
                "request_id": self.request_id,
                "explain": self.explain,
                "risk_score": round(float(self.risk_score), 4),
                "shadow_mode": self.shadow_mode,
                "latency_ms": round(float(self.latency_ms), 3),
                "intended_tier": self.intended_tier.value,
                "host": self.host,
                "route": self.route_template,
                "url": full_url,
                "method": self.method,
                "client_kind": self.client_kind,
                "is_vpn_or_dc": bool(self.geo.is_vpn_or_dc) if self.geo else False,
                "reason_codes": ",".join(sorted({r.code for r in self.reasons})),
                "top_reason": top_reason.code if top_reason is not None else "",
                "top_detail": top_reason.detail[:360] if top_reason is not None else "",
                "matched_sample": matched_sample,
                "coraza_rules": ",".join(str(r) for r in self.coraza_rules),
                "coraza_data": safe_log_snippet(self.coraza_matched_data, 200),
                "user_agent": self.user_agent[:120],
            },
        })
        return out
