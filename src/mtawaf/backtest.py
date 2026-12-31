"""Reusable Historical Backtest Engine & Stratified Benign Ring Buffer.

Supports both:
- Inline gating of synthesized non-IP cohort mitigation predicates against a rolling
  per-host ring buffer before activating temporary block/step-up rules.
- Offline evaluation of any candidate TrafficPredicate (custom WAF rule, header/path
  rule, or enforcement change) against historical benign & attack samples.
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
from collections import OrderedDict, deque
from dataclasses import dataclass, replace
from typing import Any, Iterable, Iterator

from mtawaf.normalizer import normalize_route
from mtawaf.policy import PolicyConfig, apply_exceptions, combine_decision, reason_capability_key
from mtawaf.schema import DecisionTier, Reason, RequestEvent


def extract_path_prefix(path: str) -> str:
    """Return canonical first path segment (e.g. /api/v1/orders -> /api, / -> /)."""
    p = (path or "/").split("?", 1)[0].split(";", 1)[0].strip()
    if not p or p == "/":
        return "/"
    if not p.startswith("/"):
        p = "/" + p
    parts = [seg for seg in p.split("/") if seg]
    return f"/{parts[0].lower()}" if parts else "/"


@functools.lru_cache(maxsize=16384)
def ip_prefix_token(ip: str) -> str:
    """Canonical /24 (IPv4) or /48 (IPv6) prefix token for ASN-less cohort fallback."""
    s = (ip or "").strip()
    if not s:
        return ""
    if ":" not in s:
        parts = s.split(".")
        if len(parts) == 4:
            try:
                octs = (int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]))
                if all(0 <= o <= 255 for o in octs):
                    return f"{octs[0]}.{octs[1]}.{octs[2]}.0/24"
            except ValueError:
                pass
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    return str(ipaddress.ip_network(f"{addr}/48", strict=False))


def ua_family_token(user_agent: str) -> str:
    """Compact normalized UA family token without storing raw sensitive strings."""
    ua = (user_agent or "").strip()
    if not ua:
        return ""
    head = ua.split(" ", 1)[0].split("(", 1)[0].strip().lower()[:32]
    digest = hashlib.sha256(ua.lower().encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"{head}:{digest}"


@dataclass(frozen=True, slots=True)
class TrafficSummary:
    """Compact, zero-PII representation of one HTTP request for fast backtesting."""

    ts: float
    host: str
    method: str
    route_template: str
    path_prefix: str
    tls_ja4: str
    asn: int | None
    country: str
    is_vpn_or_dc: bool
    ua_family: str
    client_kind: str
    status: int
    header_names: tuple[str, ...] = ()
    ip_prefix: str = ""
    is_benign: bool = True

    @classmethod
    def from_event(cls, event: RequestEvent, *, is_benign: bool = True) -> "TrafficSummary":
        route = event.route_template or normalize_route(event.path)[0]
        geo = event.geo
        hdrs = tuple(sorted({k.lower() for k in event.headers})) if event.headers else ()
        return cls(
            ts=float(event.ts),
            host=event.host.lower(),
            method=event.method.upper(),
            route_template=route,
            path_prefix=extract_path_prefix(event.path),
            tls_ja4=event.tls_ja4 or "",
            asn=geo.asn if geo is not None else None,
            country=(geo.country or "").upper() if geo is not None else "",
            is_vpn_or_dc=bool(geo.is_vpn_or_dc) if geo is not None else False,
            ua_family=ua_family_token(event.user_agent),
            client_kind=event.client_kind or "other",
            status=int(event.status),
            header_names=hdrs,
            ip_prefix=ip_prefix_token(event.client_ip),
            is_benign=bool(is_benign),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "host": self.host,
            "method": self.method,
            "route_template": self.route_template,
            "path_prefix": self.path_prefix,
            "tls_ja4": self.tls_ja4,
            "asn": self.asn,
            "country": self.country,
            "is_vpn_or_dc": self.is_vpn_or_dc,
            "ua_family": self.ua_family,
            "client_kind": self.client_kind,
            "status": self.status,
            "header_names": list(self.header_names),
            "ip_prefix": self.ip_prefix,
            "is_benign": self.is_benign,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TrafficSummary":
        asn_raw = d.get("asn")
        return cls(
            ts=float(d.get("ts", 0.0)),
            host=str(d.get("host", "")).lower(),
            method=str(d.get("method", "GET")).upper(),
            route_template=str(d.get("route_template", "/")),
            path_prefix=str(d.get("path_prefix", "/")),
            tls_ja4=str(d.get("tls_ja4", "")),
            asn=int(asn_raw) if asn_raw is not None else None,
            country=str(d.get("country", "")).upper(),
            is_vpn_or_dc=bool(d.get("is_vpn_or_dc", False)),
            ua_family=str(d.get("ua_family", "")),
            client_kind=str(d.get("client_kind", "other")),
            status=int(d.get("status", 200)),
            header_names=tuple(str(x).lower() for x in (d.get("header_names") or ())),
            ip_prefix=str(d.get("ip_prefix", "")),
            is_benign=bool(d.get("is_benign", True)),
        )


@dataclass(frozen=True, slots=True)
class TrafficPredicate:
    """Reusable declarative predicate matching TrafficSummary or live RequestEvent."""

    host: str | None = None
    tls_ja4: str | None = None
    asn: int | None = None
    country: str | None = None
    is_vpn_or_dc: bool | None = None
    method: str | None = None
    path_prefix: str | None = None
    route_template: str | None = None
    ua_family: str | None = None
    header_name: str | None = None
    ip_prefix: str | None = None
    exclude_internal: bool = True

    def matches_summary(self, rec: TrafficSummary) -> bool:
        if self.exclude_internal and rec.client_kind == "internal":
            return False
        if self.host is not None and rec.host != self.host.lower():
            return False
        if self.tls_ja4 is not None and rec.tls_ja4 != self.tls_ja4:
            return False
        if self.asn is not None and rec.asn != self.asn:
            return False
        if self.country is not None and rec.country != self.country.upper():
            return False
        if self.is_vpn_or_dc is not None and rec.is_vpn_or_dc != self.is_vpn_or_dc:
            return False
        if self.method is not None and rec.method != self.method.upper():
            return False
        if self.path_prefix is not None:
            pref = self.path_prefix.lower()
            if rec.path_prefix != pref and not rec.route_template.lower().startswith(pref):
                return False
        if self.route_template is not None and rec.route_template != self.route_template:
            return False
        if self.ua_family is not None and rec.ua_family != self.ua_family:
            return False
        if self.header_name is not None and self.header_name.lower() not in rec.header_names:
            return False
        if self.ip_prefix is not None and rec.ip_prefix != self.ip_prefix:
            return False
        return True

    def matches_event(self, event: RequestEvent) -> bool:
        if self.exclude_internal and event.client_kind == "internal":
            return False
        if self.host is not None and event.host.lower() != self.host.lower():
            return False
        if self.tls_ja4 is not None and (event.tls_ja4 or "") != self.tls_ja4:
            return False
        if self.asn is not None:
            if event.geo is None or event.geo.asn != self.asn:
                return False
        if self.country is not None:
            if event.geo is None or (event.geo.country or "").upper() != self.country.upper():
                return False
        if self.is_vpn_or_dc is not None:
            if event.geo is None or bool(event.geo.is_vpn_or_dc) != self.is_vpn_or_dc:
                return False
        if self.method is not None and event.method.upper() != self.method.upper():
            return False
        if self.path_prefix is not None:
            pref = self.path_prefix.lower()
            ev_pref = extract_path_prefix(event.path)
            if ev_pref != pref and not (event.path or "").lower().startswith(pref):
                return False
        if self.route_template is not None:
            rt = event.route_template or normalize_route(event.path)[0]
            if rt != self.route_template:
                return False
        if self.ua_family is not None and ua_family_token(event.user_agent) != self.ua_family:
            return False
        if self.header_name is not None:
            hl = self.header_name.lower()
            if not any(k.lower() == hl for k in event.headers):
                return False
        if self.ip_prefix is not None and ip_prefix_token(event.client_ip) != self.ip_prefix:
            return False
        return True

    def has_attacker_anchor(self) -> bool:
        """True when predicate constrains at least one client/exploit attribute beyond bare URL path/method."""
        return any(
            x is not None
            for x in (
                self.tls_ja4,
                self.asn,
                self.country,
                self.is_vpn_or_dc,
                self.ua_family,
                self.header_name,
                self.ip_prefix,
            )
        )

    def targets_public_get_entrypoint(self) -> bool:
        """True when predicate would block/challenge unanchored public landing, icon, or static doc GET pages."""
        if self.header_name is not None:
            return False
        if self.method is not None and self.method.upper() not in ("GET", "HEAD"):
            return False
        if self.route_template is None and self.path_prefix == "/":
            return True
        if self.route_template is not None:
            rl = self.route_template.lower()
            if rl in {"/", "/index.html", "/index.htm", "/favicon", "/favicon.ico", "/robots.txt", "/sitemap.xml"}:
                return True
            if rl.startswith(("/docs/", "/doc/", "/manual/")) and rl.endswith((".html", ".htm", ".md", ".pdf", ".txt")):
                return True
        return False

    def specificity(self) -> int:
        vals = (
            self.host,
            self.tls_ja4,
            self.asn,
            self.country,
            self.is_vpn_or_dc,
            self.method,
            self.path_prefix,
            self.route_template,
            self.ua_family,
            self.header_name,
            self.ip_prefix,
        )
        return sum(1 for v in vals if v is not None)

    def key(self) -> str:
        parts = []
        for name, val in (
            ("host", self.host.lower() if self.host is not None else None),
            ("ja4", self.tls_ja4),
            ("asn", self.asn),
            ("cc", self.country.upper() if self.country is not None else None),
            ("dc", int(self.is_vpn_or_dc) if self.is_vpn_or_dc is not None else None),
            ("m", self.method.upper() if self.method is not None else None),
            ("pfx", self.path_prefix.lower() if self.path_prefix is not None else None),
            ("rt", self.route_template),
            ("ua", self.ua_family),
            ("hdr", self.header_name.lower() if self.header_name is not None else None),
            ("ippfx", self.ip_prefix),
        ):
            if val is not None:
                parts.append(f"{name}={val}")
        if not self.exclude_internal:
            parts.append("inc_int=1")
        return "|".join(parts) or "*"

    def narrowed_variants(self, ref: RequestEvent | TrafficSummary) -> list["TrafficPredicate"]:
        """Produce strictly narrower candidate predicates ordered from broadest to tightest."""
        if isinstance(ref, TrafficSummary):
            ja4 = ref.tls_ja4 or None
            asn = ref.asn
            ip_pfx = ref.ip_prefix or None
            ua_fam = ref.ua_family or None
            pfx = ref.path_prefix if (ref.path_prefix and ref.path_prefix != "/") else None
            method = ref.method or None
            route = ref.route_template or None
        else:
            ja4 = ref.tls_ja4 or None
            asn = ref.geo.asn if ref.geo is not None else None
            ip_pfx = ip_prefix_token(ref.client_ip) or None
            ua_fam = ua_family_token(ref.user_agent) or None
            raw_pfx = extract_path_prefix(ref.path)
            pfx = raw_pfx if (raw_pfx and raw_pfx != "/") else None
            method = ref.method.upper() if ref.method else None
            route = ref.route_template or normalize_route(ref.path)[0]

        additions: list[dict[str, Any]] = []
        if ja4 and self.tls_ja4 is None:
            additions.append({"tls_ja4": ja4})
        if asn is not None and self.asn is None:
            additions.append({"asn": asn})
        if ua_fam and self.ua_family is None:
            additions.append({"ua_family": ua_fam})
        if pfx and self.path_prefix is None:
            additions.append({"path_prefix": pfx})
        if method and self.method is None:
            additions.append({"method": method})
        if ja4 and asn is not None and self.tls_ja4 is None and self.asn is None:
            additions.append({"tls_ja4": ja4, "asn": asn})
        if ja4 and ua_fam and self.tls_ja4 is None and self.ua_family is None:
            additions.append({"tls_ja4": ja4, "ua_family": ua_fam})
        if ja4 and pfx and self.tls_ja4 is None and self.path_prefix is None:
            additions.append({"tls_ja4": ja4, "path_prefix": pfx})
        if asn is not None and pfx and self.asn is None and self.path_prefix is None:
            additions.append({"asn": asn, "path_prefix": pfx})
        if ua_fam and pfx and self.ua_family is None and self.path_prefix is None:
            additions.append({"ua_family": ua_fam, "path_prefix": pfx})
        if pfx and method and self.path_prefix is None and self.method is None:
            additions.append({"path_prefix": pfx, "method": method})
        if ja4 and pfx and method and self.tls_ja4 is None and self.path_prefix is None and self.method is None:
            additions.append({"tls_ja4": ja4, "path_prefix": pfx, "method": method})
        if route and self.route_template is None:
            additions.append({"route_template": route})
        if ja4 and route and self.tls_ja4 is None and self.route_template is None:
            additions.append({"tls_ja4": ja4, "route_template": route})
        if asn is not None and route and self.asn is None and self.route_template is None:
            additions.append({"asn": asn, "route_template": route})
        if ua_fam and route and self.ua_family is None and self.route_template is None:
            additions.append({"ua_family": ua_fam, "route_template": route})
        if route and method and self.route_template is None and self.method is None:
            additions.append({"route_template": route, "method": method})
        if ja4 and asn is not None and route and (self.tls_ja4 is None or self.asn is None or self.route_template is None):
            additions.append({"tls_ja4": ja4, "asn": asn, "route_template": route})
        if ja4 and ua_fam and route:
            additions.append({"tls_ja4": ja4, "ua_family": ua_fam, "route_template": route})
        if ja4 and asn is not None and pfx and method:
            additions.append({"tls_ja4": ja4, "asn": asn, "path_prefix": pfx, "method": method})

        out: list[TrafficPredicate] = []
        seen: set[str] = {self.key()}
        for patch in additions:
            cand = replace(self, **patch)
            if cand.targets_public_get_entrypoint():
                continue
            ck = cand.key()
            if ck not in seen:
                seen.add(ck)
                out.append(cand)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "tls_ja4": self.tls_ja4,
            "asn": self.asn,
            "country": self.country,
            "is_vpn_or_dc": self.is_vpn_or_dc,
            "method": self.method,
            "path_prefix": self.path_prefix,
            "route_template": self.route_template,
            "ua_family": self.ua_family,
            "header_name": self.header_name,
            "ip_prefix": self.ip_prefix,
            "exclude_internal": self.exclude_internal,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TrafficPredicate":
        asn_raw = d.get("asn")
        return cls(
            host=d.get("host"),
            tls_ja4=d.get("tls_ja4"),
            asn=int(asn_raw) if asn_raw is not None else None,
            country=d.get("country"),
            is_vpn_or_dc=d.get("is_vpn_or_dc"),
            method=d.get("method"),
            path_prefix=d.get("path_prefix"),
            route_template=d.get("route_template"),
            ua_family=d.get("ua_family"),
            header_name=d.get("header_name"),
            ip_prefix=d.get("ip_prefix"),
            exclude_internal=bool(d.get("exclude_internal", True)),
        )


class _HostRingBuffers:
    __slots__ = ("regular", "other")

    def __init__(self, max_regular: int, max_other: int) -> None:
        self.regular: deque[TrafficSummary] = deque(maxlen=max_regular)
        self.other: deque[TrafficSummary] = deque(maxlen=max_other)


class BacktestRingBuffer:
    """Stratified per-host ring buffer preserving regular/internal traffic from bot eviction."""

    def __init__(
        self,
        max_regular_per_host: int = 1024,
        max_other_per_host: int = 1024,
        max_hosts: int = 512,
    ) -> None:
        self.max_regular_per_host = max(16, int(max_regular_per_host))
        self.max_other_per_host = max(16, int(max_other_per_host))
        self.max_hosts = max(8, int(max_hosts))
        self._hosts: OrderedDict[str, _HostRingBuffers] = OrderedDict()

    def record(self, summary: TrafficSummary) -> None:
        h = summary.host.lower()
        slot = self._hosts.get(h)
        if slot is None:
            if len(self._hosts) >= self.max_hosts:
                self._hosts.popitem(last=False)
            slot = _HostRingBuffers(self.max_regular_per_host, self.max_other_per_host)
            self._hosts[h] = slot
        else:
            self._hosts.move_to_end(h)
        if summary.client_kind in ("internal", "regular"):
            slot.regular.append(summary)
        else:
            slot.other.append(summary)

    def record_event(self, event: RequestEvent, *, is_benign: bool = True) -> None:
        self.record(TrafficSummary.from_event(event, is_benign=is_benign))

    def iter_host(self, host: str | None = None) -> Iterator[TrafficSummary]:
        if host is not None:
            slot = self._hosts.get(host.lower())
            if slot is None:
                return
            yield from slot.regular
            yield from slot.other
            return
        for slot in self._hosts.values():
            yield from slot.regular
            yield from slot.other

    def host_count(self, host: str) -> int:
        slot = self._hosts.get(host.lower())
        return (len(slot.regular) + len(slot.other)) if slot is not None else 0

    def snapshot_dict(self, max_per_host: int = 256) -> dict[str, Any]:
        half = max(8, max_per_host // 2)
        out: dict[str, Any] = {}
        for h, slot in self._hosts.items():
            out[h] = {
                "regular": [s.to_dict() for s in list(slot.regular)[-half:]],
                "other": [s.to_dict() for s in list(slot.other)[-half:]],
            }
        return out

    def load_snapshot(self, data: dict[str, Any]) -> int:
        loaded = 0
        for h, buckets in (data or {}).items():
            if not isinstance(buckets, dict):
                continue
            for bucket_name in ("regular", "other"):
                for raw in buckets.get(bucket_name) or ():
                    try:
                        self.record(TrafficSummary.from_dict(raw))
                        loaded += 1
                    except Exception:
                        continue
        return loaded


@dataclass(frozen=True, slots=True)
class BacktestReport:
    predicate: TrafficPredicate
    total_benign_checked: int
    benign_matches: int
    regular_internal_matches: int
    other_benign_matches: int
    attack_matches: int
    total_attacks_checked: int
    benign_fpr: float
    recommended_action: str  # "block" | "step_up" | "alert_only" | "reject"
    narrowed: bool
    reason: str


class HistoricalBacktestGate:
    """Evaluates candidate predicates (inline cohort rules or offline WAF rules) against history."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        c = cfg or {}
        self.enabled: bool = bool(c.get("enabled", True))
        self.min_history_for_block: int = int(c.get("min_history_for_block", 30))
        self.max_step_up_fpr: float = float(c.get("max_step_up_fpr", 0.005))
        self.buffer = BacktestRingBuffer(
            max_regular_per_host=int(c.get("max_regular_per_host", 1024)),
            max_other_per_host=int(c.get("max_other_per_host", 1024)),
            max_hosts=int(c.get("max_hosts", 512)),
        )
        self.decision_history = DecisionHistoryBuffer(maxlen=int(c.get("max_decision_history", 4096)))
        self.evals_total: int = 0
        self.narrowed_total: int = 0
        self.rejected_total: int = 0
        self.approved_block_total: int = 0
        self.approved_step_up_total: int = 0

    def reconfigure(self, cfg: dict[str, Any] | None) -> None:
        """Update backtest gate thresholds without clearing the ring buffer or decision history."""
        c = cfg or {}
        self.enabled = bool(c.get("enabled", True))
        self.min_history_for_block = int(c.get("min_history_for_block", 30))
        self.max_step_up_fpr = float(c.get("max_step_up_fpr", 0.005))

    def record_benign(self, event: RequestEvent) -> None:
        if self.enabled:
            self.buffer.record_event(event, is_benign=True)

    def _score_predicate(
        self,
        predicate: TrafficPredicate,
        samples: list[TrafficSummary],
        *,
        desired_action: str,
        narrowed: bool,
    ) -> BacktestReport:
        total_ben = 0
        ben_match = 0
        reg_match = 0
        oth_match = 0
        total_atk = 0
        atk_match = 0

        for rec in samples:
            hit = predicate.matches_summary(rec)
            if rec.is_benign:
                total_ben += 1
                if hit:
                    ben_match += 1
                    if rec.client_kind in ("internal", "regular"):
                        reg_match += 1
                    else:
                        oth_match += 1
            else:
                total_atk += 1
                if hit:
                    atk_match += 1

        fpr = (ben_match / float(total_ben)) if total_ben > 0 else 0.0
        if reg_match > 0:
            action = "reject"
            reason = f"matched {reg_match} regular/internal benign requests"
        elif ben_match == 0:
            if total_ben < self.min_history_for_block and desired_action == "block":
                action = "step_up"
                reason = f"0/{total_ben} benign matches; capped at step_up (<{self.min_history_for_block} history)"
            else:
                action = desired_action if desired_action in ("block", "step_up") else "alert_only"
                reason = f"0/{total_ben} benign matches" + (" (auto-narrowed)" if narrowed else "")
        elif fpr <= self.max_step_up_fpr:
            action = "step_up"
            reason = f"{oth_match}/{total_ben} other benign matches (FPR={fpr:.4f} <= {self.max_step_up_fpr})"
        else:
            action = "alert_only"
            reason = f"{oth_match}/{total_ben} other benign matches (FPR={fpr:.4f} > {self.max_step_up_fpr})"

        return BacktestReport(
            predicate=predicate,
            total_benign_checked=total_ben,
            benign_matches=ben_match,
            regular_internal_matches=reg_match,
            other_benign_matches=oth_match,
            attack_matches=atk_match,
            total_attacks_checked=total_atk,
            benign_fpr=fpr,
            recommended_action=action,
            narrowed=narrowed,
            reason=reason,
        )

    def evaluate(
        self,
        predicate: TrafficPredicate,
        *,
        host: str | None = None,
        samples: Iterable[TrafficSummary] | None = None,
        desired_action: str = "block",
    ) -> BacktestReport:
        """Evaluate any candidate predicate against external samples or the rolling host buffer."""
        self.evals_total += 1
        data = list(samples) if samples is not None else list(self.buffer.iter_host(host or predicate.host))
        return self._score_predicate(predicate, data, desired_action=desired_action, narrowed=False)

    def gate_mitigation(
        self,
        candidate: TrafficPredicate,
        *,
        ref_event: RequestEvent | TrafficSummary,
        desired_action: str = "block",
    ) -> BacktestReport:
        """Backtest a candidate cohort rule, auto-narrowing on benign collisions before activation."""
        self.evals_total += 1
        samples = list(self.buffer.iter_host(candidate.host or ref_event.host))
        best = self._score_predicate(candidate, samples, desired_action=desired_action, narrowed=False)

        if not candidate.has_attacker_anchor():
            found_anchored = False
            for variant in candidate.narrowed_variants(ref_event):
                if not variant.has_attacker_anchor() or variant.targets_public_get_entrypoint():
                    continue
                rep = self._score_predicate(variant, samples, desired_action=desired_action, narrowed=True)
                if rep.benign_matches == 0 and rep.recommended_action in ("block", "step_up"):
                    best = rep
                    self.narrowed_total += 1
                    found_anchored = True
                    break
            if not found_anchored:
                best = replace(
                    best,
                    recommended_action="alert_only",
                    reason="unanchored route/path cohort capped at alert_only",
                )
        elif best.benign_matches > 0 or best.predicate.targets_public_get_entrypoint():
            found_safe = False
            for variant in candidate.narrowed_variants(ref_event):
                if not variant.has_attacker_anchor() or variant.targets_public_get_entrypoint():
                    continue
                rep = self._score_predicate(variant, samples, desired_action=desired_action, narrowed=True)
                if rep.benign_matches == 0:
                    best = rep
                    self.narrowed_total += 1
                    found_safe = True
                    break
            if not found_safe and best.predicate.targets_public_get_entrypoint():
                best = replace(
                    best,
                    recommended_action="alert_only",
                    reason="public landing/doc GET entrypoint protected from auto-mitigation",
                )

        if best.recommended_action == "block":
            self.approved_block_total += 1
        elif best.recommended_action == "step_up":
            self.approved_step_up_total += 1
        else:
            self.rejected_total += 1
        return best


_TIER_SEVERITY: dict[DecisionTier, int] = {
    DecisionTier.ALLOW: 0,
    DecisionTier.WATCH: 1,
    DecisionTier.ALERT: 2,
    DecisionTier.STEP_UP: 3,
    DecisionTier.THROTTLE: 4,
    DecisionTier.BLOCK: 5,
}


@dataclass(frozen=True, slots=True)
class DecisionSnapshot:
    """Compact replayable snapshot of engine scores for zero-cost policy dry-runs."""

    ts: float
    host: str
    method: str
    path: str
    route_template: str
    client_ip: str
    client_kind: str
    actor_id: str
    prev_route: str
    burst_score: float
    ueba_score: float
    payload_score: float
    protocol_score: float
    soft_protocol_score: float
    capability_score: float
    active_defense_score: float
    soft_active_defense_score: float
    cohort_score: float
    soft_cohort_score: float
    waf_body_score: float
    reasons: tuple[tuple[str, str, float], ...]  # (engine, code, score)
    is_benign: bool
    enforced_tier: str
    intended_tier: str

    def to_event(self) -> RequestEvent:
        return RequestEvent(
            ts=self.ts,
            client_ip=self.client_ip,
            client_kind=self.client_kind,
            actor_id=self.actor_id,
            host=self.host,
            method=self.method,
            path=self.path,
            route_template=self.route_template,
        )

    def to_reasons(self) -> list[Reason]:
        return [Reason(engine=eng, code=code, score=sc, detail="", evidence={}) for eng, code, sc in self.reasons]


class DecisionHistoryBuffer:
    """Bounded rolling ring buffer of recent DecisionSnapshots."""

    def __init__(self, maxlen: int = 4096) -> None:
        self._buf: deque[DecisionSnapshot] = deque(maxlen=max(16, int(maxlen)))

    def record(self, snap: DecisionSnapshot) -> None:
        self._buf.append(snap)

    def __len__(self) -> int:
        return len(self._buf)

    def __iter__(self) -> Iterator[DecisionSnapshot]:
        return iter(self._buf)

    def snapshot(self) -> list[DecisionSnapshot]:
        return list(self._buf)


@dataclass(frozen=True, slots=True)
class PolicyDryRunReport:
    """Tier-shift summary comparing a current PolicyConfig against a candidate PolicyConfig."""

    total_checked: int
    benign_checked: int
    benign_escalations: int
    benign_relaxations: int
    attack_relaxations: int
    attack_escalations: int
    tier_transitions: dict[str, int]
    sample_changes: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_checked": self.total_checked,
            "benign_checked": self.benign_checked,
            "benign_escalations": self.benign_escalations,
            "benign_relaxations": self.benign_relaxations,
            "attack_relaxations": self.attack_relaxations,
            "attack_escalations": self.attack_escalations,
            "tier_transitions": dict(sorted(self.tier_transitions.items())),
            "sample_changes": list(self.sample_changes),
        }


def _eval_snapshot_with_cfg(cfg: PolicyConfig, snap: DecisionSnapshot, ev: RequestEvent) -> tuple[DecisionTier, DecisionTier]:
    eff = cfg.effective_for(ev)
    rs = snap.to_reasons()
    if eff.capabilities:
        rs = [r for r in rs if eff.capabilities.get(reason_capability_key(r), "enforce") != "off"]
    enf, intended, risk = combine_decision(
        eff,
        ev,
        burst_score=snap.burst_score,
        ueba_score=snap.ueba_score,
        payload_score=snap.payload_score,
        reasons=rs,
        protocol_score=snap.protocol_score,
        soft_protocol_score=snap.soft_protocol_score,
        capability_score=snap.capability_score,
        active_defense_score=snap.active_defense_score,
        soft_active_defense_score=snap.soft_active_defense_score,
        cohort_score=snap.cohort_score,
        soft_cohort_score=snap.soft_cohort_score,
        waf_body_score=snap.waf_body_score,
    )
    if eff.exceptions and intended != DecisionTier.ALLOW:
        enf, intended, _, _, _ = apply_exceptions(
            eff,
            ev,
            prev_route=snap.prev_route,
                burst_score=snap.burst_score,
            ueba_score=snap.ueba_score,
            payload_score=snap.payload_score,
            reasons=rs,
            enforced=enf,
            intended=intended,
            risk_score=risk,
            protocol_score=snap.protocol_score,
            soft_protocol_score=snap.soft_protocol_score,
            capability_score=snap.capability_score,
            active_defense_score=snap.active_defense_score,
            soft_active_defense_score=snap.soft_active_defense_score,
            cohort_score=snap.cohort_score,
            soft_cohort_score=snap.soft_cohort_score,
            waf_body_score=snap.waf_body_score,
        )
    return enf, intended


def dry_run_policy_change(
    old_cfg: PolicyConfig,
    new_cfg: PolicyConfig,
    snapshots: Iterable[DecisionSnapshot],
    *,
    max_samples: int = 20,
) -> PolicyDryRunReport:
    """Re-evaluate recent DecisionSnapshots under old_cfg vs new_cfg without rerunning the engines."""
    total = 0
    benign_total = 0
    benign_esc = 0
    benign_rel = 0
    atk_rel = 0
    atk_esc = 0
    transitions: dict[str, int] = {}
    samples: list[dict[str, str]] = []

    for snap in snapshots:
        total += 1
        ev = snap.to_event()
        old_enf, _ = _eval_snapshot_with_cfg(old_cfg, snap, ev)
        new_enf, _ = _eval_snapshot_with_cfg(new_cfg, snap, ev)
        if snap.is_benign:
            benign_total += 1
        if old_enf != new_enf:
            key = f"{old_enf.value}->{new_enf.value}"
            transitions[key] = transitions.get(key, 0) + 1
            old_sev = _TIER_SEVERITY[old_enf]
            new_sev = _TIER_SEVERITY[new_enf]
            if snap.is_benign:
                if new_sev > old_sev and new_sev >= _TIER_SEVERITY[DecisionTier.STEP_UP]:
                    benign_esc += 1
                elif new_sev < old_sev:
                    benign_rel += 1
            else:
                if new_sev < old_sev:
                    atk_rel += 1
                elif new_sev > old_sev:
                    atk_esc += 1
            if len(samples) < max_samples:
                samples.append({
                    "host": snap.host,
                    "route": snap.route_template,
                    "method": snap.method,
                    "transition": key,
                    "kind": "benign" if snap.is_benign else "flagged",
                    "client_kind": snap.client_kind,
                })

    return PolicyDryRunReport(
        total_checked=total,
        benign_checked=benign_total,
        benign_escalations=benign_esc,
        benign_relaxations=benign_rel,
        attack_relaxations=atk_rel,
        attack_escalations=atk_esc,
        tier_transitions=transitions,
        sample_changes=samples,
    )
