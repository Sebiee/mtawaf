"""Cross-IP / Host-Wide Cohort Campaign Detector (Milestone 4)."""

from __future__ import annotations

import re
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from mtawaf.backtest import TrafficPredicate, TrafficSummary, extract_path_prefix, ip_prefix_token, ua_family_token
from mtawaf.normalizer import is_static_asset, normalize_route
from mtawaf.schema import Reason, RequestEvent

if TYPE_CHECKING:
    from mtawaf.engines.ueba import HostModel

_AUTH_ROUTE_HINTS: tuple[str, ...] = ("/login", "/signin", "/auth", "/token", "/oauth", "/session", "/password", "/reset")
_AUTH_ROUTE_RE = re.compile(r"(?:^|/)(?:login|signin|auth|token|oauth|session|password|reset)(?:/|$|\.)")


@dataclass(frozen=True, slots=True)
class CohortSnapshot:
    """Strictly structural summary of a detected cohort campaign (zero raw payload data)."""

    cohort_label: str
    trigger_reason: str
    distinct_ips: int
    total_events: int
    err_4xx: int
    err_5xx: int
    bad_signals: int
    dominant_path_prefix: str
    dominant_route_template: str
    dominant_method: str
    dominant_ja4: str
    dominant_asn: int | None
    dominant_ip_prefix: str = ""
    dominant_ua_family: str = ""

    def to_ref_summary(self, host: str, ts: float, country: str = "", is_dc: bool = False) -> TrafficSummary:
        return TrafficSummary(
            ts=float(ts),
            host=host.lower(),
            method=self.dominant_method,
            route_template=self.dominant_route_template,
            path_prefix=self.dominant_path_prefix,
            tls_ja4=self.dominant_ja4,
            asn=self.dominant_asn,
            country=country,
            is_vpn_or_dc=is_dc,
            ua_family=self.dominant_ua_family,
            client_kind="other",
            status=404 if self.err_4xx else (500 if self.err_5xx else 200),
            ip_prefix=self.dominant_ip_prefix,
            is_benign=False,
        )


def _dominant(counts: Counter[Any], total: int, fallback: Any) -> Any:
    if not counts or total <= 0:
        return fallback
    val, cnt = counts.most_common(1)[0]
    return val if cnt * 2 >= total else fallback


class CohortCampaignEngine:
    """Aggregates rotating-IP distributed campaigns across non-IP cohorts per host."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        c = cfg or {}
        self.enabled: bool = bool(c.get("enabled", True))
        self.window_sec: float = float(c.get("window_sec", 300.0))
        self.min_distinct_ips: int = int(c.get("min_distinct_ips", 5))
        self.min_events: int = int(c.get("min_events", 15))
        self.min_bad_signal_ips: int = int(c.get("min_bad_signal_ips", 4))
        self.min_bad_signal_events: int = int(c.get("min_bad_signal_events", 8))
        self.min_4xx_ratio: float = float(c.get("min_4xx_ratio", 0.60))
        self.min_distinct_404_paths: int = int(c.get("min_distinct_404_paths", 10))
        self.min_5xx_events: int = int(c.get("min_5xx_events", 8))
        self.min_5xx_ips: int = int(c.get("min_5xx_ips", 4))
        self.min_auth_fail_events: int = int(c.get("min_auth_fail_events", 12))
        self.min_auth_fail_ips: int = int(c.get("min_auth_fail_ips", 4))
        self.min_pay_fail_events: int = int(c.get("min_pay_fail_events", 8))
        self.min_pay_fail_ips: int = int(c.get("min_pay_fail_ips", 3))
        self.min_surprisal_bits: float = float(c.get("min_surprisal_bits", 7.5))
        self.min_surprisal_events: int = int(c.get("min_surprisal_events", 12))
        self.max_cohorts: int = max(64, int(c.get("max_cohorts", 4096)))
        self.cooldown_sec: float = float(c.get("cooldown_sec", 120.0))

        # Key: (kind, host, cohort_value) -> deque of (ts, ip, status, route, path_prefix, bad_sig, auth_fail, surprisal, ja4, asn, method, ip_pfx, ua_fam)
        self._windows: OrderedDict[
            tuple[str, str, str],
            deque[tuple[float, str, int, str, str, bool, bool, float, str, int | None, str, str, str]],
        ] = OrderedDict()
        self._cooldowns: OrderedDict[tuple[str, str, str], float] = OrderedDict()
        self._cooldown_acts: dict[tuple[str, str, str], str] = {}
        self.campaigns_detected_total: int = 0

    def reconfigure(self, cfg: dict[str, Any] | None) -> None:
        """Update cohort detection thresholds without clearing active sliding windows or cooldowns."""
        c = cfg or {}
        self.enabled = bool(c.get("enabled", True))
        self.window_sec = float(c.get("window_sec", 300.0))
        self.min_distinct_ips = int(c.get("min_distinct_ips", 5))
        self.min_events = int(c.get("min_events", 15))
        self.min_bad_signal_ips = int(c.get("min_bad_signal_ips", 4))
        self.min_bad_signal_events = int(c.get("min_bad_signal_events", 8))
        self.min_4xx_ratio = float(c.get("min_4xx_ratio", 0.60))
        self.min_distinct_404_paths = int(c.get("min_distinct_404_paths", 10))
        self.min_5xx_events = int(c.get("min_5xx_events", 8))
        self.min_5xx_ips = int(c.get("min_5xx_ips", 4))
        self.min_auth_fail_events = int(c.get("min_auth_fail_events", 12))
        self.min_auth_fail_ips = int(c.get("min_auth_fail_ips", 4))
        self.min_pay_fail_events = int(c.get("min_pay_fail_events", 8))
        self.min_pay_fail_ips = int(c.get("min_pay_fail_ips", 3))
        self.min_surprisal_bits = float(c.get("min_surprisal_bits", 7.5))
        self.min_surprisal_events = int(c.get("min_surprisal_events", 12))
        self.max_cohorts = max(64, int(c.get("max_cohorts", 4096)))
        self.cooldown_sec = float(c.get("cooldown_sec", 120.0))

    def _cohort_keys(
        self,
        host: str,
        route: str,
        tls_ja4: str,
        asn: int | None,
        ip_pfx: str = "",
    ) -> list[tuple[str, str, str]]:
        keys: list[tuple[str, str, str]] = []
        if tls_ja4 and asn is not None:
            keys.append(("ja4_asn", host, f"{tls_ja4}|{asn}"))
        elif tls_ja4 and ip_pfx:
            keys.append(("ja4_pfx", host, f"{tls_ja4}|{ip_pfx}"))
        if tls_ja4:
            keys.append(("ja4", host, tls_ja4))
        if asn is not None:
            keys.append(("asn", host, str(asn)))
        elif ip_pfx:
            keys.append(("pfx", host, ip_pfx))
        keys.append(("route", host, route))
        return keys

    @staticmethod
    def _build_predicate(kind: str, host: str, val: str) -> TrafficPredicate:
        if kind == "ja4_asn":
            ja4, asn_s = val.split("|", 1)
            return TrafficPredicate(host=host, tls_ja4=ja4, asn=int(asn_s))
        if kind == "ja4_pfx":
            ja4, pfx_s = val.split("|", 1)
            return TrafficPredicate(host=host, tls_ja4=ja4, ip_prefix=pfx_s)
        if kind == "ja4":
            return TrafficPredicate(host=host, tls_ja4=val)
        if kind == "asn":
            return TrafficPredicate(host=host, asn=int(val))
        if kind == "pfx":
            return TrafficPredicate(host=host, ip_prefix=val)
        return TrafficPredicate(host=host, route_template=val)

    def _prune(
        self,
        dq: deque[tuple[float, str, int, str, str, bool, bool, float, str, int | None, str, str, str]],
        cutoff: float,
    ) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def observe_and_score(
        self,
        event: RequestEvent,
        *,
        host_model: "HostModel | None" = None,
        had_bad_signal: bool = False,
    ) -> tuple[float, list[Reason], TrafficPredicate | None, str, CohortSnapshot | None]:
        """Update non-IP cohorts and emit DISTRIBUTED_CAMPAIGN_COHORT on coordinated multi-IP abuse."""
        if not self.enabled or event.client_kind in ("internal", "regular"):
            return 0.0, [], None, "", None
        if is_static_asset(event.method, event.path, event.query):
            return 0.0, [], None, "", None

        host = event.host.lower()
        method = event.method.upper()
        route = event.route_template or normalize_route(event.path)[0]
        pfx = extract_path_prefix(event.path)
        ja4 = event.tls_ja4 or ""
        asn = event.geo.asn if event.geo is not None else None
        ip_pfx = ip_prefix_token(event.client_ip)
        ua_fam = ua_family_token(event.user_agent)
        status = int(event.status)
        route_low = route.lower()
        is_auth_fail = (
            status in (401, 403)
            and bool(_AUTH_ROUTE_RE.search(route_low))
        )
        surprisal = (
            host_model.route_surprisal(event.method, route)
            if (host_model is not None and host_model.is_warm())
            else 0.0
        )

        now = float(event.ts)
        cutoff = now - self.window_sec
        keys = self._cohort_keys(host, route, ja4, asn, ip_pfx=ip_pfx)
        entry = (now, event.client_ip, status, route, pfx, bool(had_bad_signal), is_auth_fail, surprisal, ja4, asn, method, ip_pfx, ua_fam)

        best_hit: tuple[float, str, str, tuple[str, str, str], TrafficPredicate, CohortSnapshot] | None = None
        for ckey in keys:
            dq = self._windows.get(ckey)
            if dq is None:
                if len(self._windows) >= self.max_cohorts:
                    self._windows.popitem(last=False)
                dq = deque(maxlen=256)
                self._windows[ckey] = dq
            else:
                self._windows.move_to_end(ckey)
            self._prune(dq, cutoff)
            dq.append(entry)

            if best_hit is not None:
                continue
            exp_cd = self._cooldowns.get(ckey, 0.0)
            prev_act = self._cooldown_acts.get(ckey, "") if now < exp_cd else ""
            if now < exp_cd and prev_act != "step_up":
                continue

            total = len(dq)
            ips = {it[1] for it in dq}
            n_ips = len(ips)
            if n_ips < min(self.min_distinct_ips, self.min_bad_signal_ips, self.min_5xx_ips, self.min_auth_fail_ips, self.min_pay_fail_ips):
                continue

            n_2xx = 0
            n_4xx = 0
            paths_404: set[str] = set()
            n_bad = 0
            bad_ips: set[str] = set()
            n_5xx = 0
            ips_5xx: set[str] = set()
            n_auth = 0
            auth_ips: set[str] = set()
            n_pay = 0
            pay_ips: set[str] = set()
            sum_surp = 0.0
            distinct_ja4s: set[str] = set()
            distinct_asns: set[int] = set()
            distinct_ip_pfxs: set[str] = set()

            for _, ip, st, rt, it_pfx, bad, af, surp, it_ja4, it_asn, it_m, it_ippfx, it_ua in dq:
                if it_ja4:
                    distinct_ja4s.add(it_ja4)
                if it_asn is not None:
                    distinct_asns.add(it_asn)
                if it_ippfx:
                    distinct_ip_pfxs.add(it_ippfx)
                if 200 <= st < 300:
                    n_2xx += 1
                elif st == 402:
                    n_4xx += 1
                    n_pay += 1
                    pay_ips.add(ip)
                elif 400 <= st < 500:
                    n_4xx += 1
                    if st == 404:
                        paths_404.add(rt)
                elif st == 500:
                    n_5xx += 1
                    ips_5xx.add(ip)
                if bad:
                    n_bad += 1
                    bad_ips.add(ip)
                if af:
                    n_auth += 1
                    auth_ips.add(ip)
                sum_surp += surp

            kind, _, val = ckey
            # Specificity lattice: never escalate a narrow single-JA4/single-source botnet into a broader cohort ban
            n_src_groups = len(distinct_asns) if distinct_asns else len(distinct_ip_pfxs)
            if kind == "ja4" and n_src_groups and n_src_groups < 2:
                continue
            if kind in ("asn", "pfx") and distinct_ja4s and len(distinct_ja4s) < 3:
                continue
            if kind == "route":
                if (distinct_ja4s and len(distinct_ja4s) < 3) or (n_src_groups and n_src_groups < 2):
                    continue
            base_5xx = host_model.baseline_5xx_rate() if host_model is not None else 0.0
            triggered = ""
            score = 0.0
            desired_act = "block"

            if (
                len(bad_ips) >= self.min_bad_signal_ips
                and n_bad >= self.min_bad_signal_events
                and (n_bad * 2 >= total or n_2xx <= n_bad)
            ):
                score = 0.86
                desired_act = "block"
                triggered = f"exploit pressure ({n_bad} events across {len(bad_ips)} IPs)"
            elif (
                n_5xx >= self.min_5xx_events
                and len(ips_5xx) >= self.min_5xx_ips
                and base_5xx < 0.10
                and n_5xx * 2 >= total
            ):
                score = 0.84
                desired_act = "block"
                triggered = f"5xx crash induction ({n_5xx} errors across {len(ips_5xx)} IPs)"
            elif (
                n_pay >= self.min_pay_fail_events
                and len(pay_ips) >= self.min_pay_fail_ips
                and n_2xx == 0
            ):
                score = 0.84
                desired_act = "block"
                triggered = f"payment decline surge ({n_pay} 402s, 0 2xx across {len(pay_ips)} IPs)"
            elif (
                total >= self.min_events
                and n_ips >= self.min_distinct_ips
                and (n_4xx / float(total)) >= self.min_4xx_ratio
                and len(paths_404) >= self.min_distinct_404_paths
            ):
                score = 0.82
                desired_act = "block"
                triggered = f"4xx/404 fuzzing ({n_4xx}/{total} 4xx, {len(paths_404)} 404 routes across {n_ips} IPs)"
            elif n_auth >= self.min_auth_fail_events and len(auth_ips) >= self.min_auth_fail_ips and n_2xx == 0:
                if n_auth >= max(16, self.min_auth_fail_events + 4) and len(auth_ips) >= max(5, self.min_auth_fail_ips + 1):
                    score = 0.85
                    desired_act = "block"
                    triggered = f"sustained auth failure spray ({n_auth} 401/403, 0 2xx across {len(auth_ips)} IPs)"
                else:
                    score = 0.64
                    desired_act = "step_up"
                    triggered = f"auth failure spray ({n_auth} 401/403, 0 2xx across {len(auth_ips)} IPs)"
            elif (
                host_model is not None
                and host_model.is_warm()
                and total >= self.min_surprisal_events
                and n_ips >= self.min_distinct_ips
                and (sum_surp / float(total)) >= self.min_surprisal_bits
                and (n_4xx + n_5xx) / float(total) >= 0.40
            ):
                score = 0.62
                desired_act = "step_up"
                triggered = f"high-surprisal sweep (mean={sum_surp / total:.2f} bits, {n_4xx + n_5xx}/{total} errors across {n_ips} IPs)"

            if triggered:
                if prev_act == "step_up" and desired_act != "block":
                    continue
                pfx_counts: Counter[str] = Counter()
                rt_counts: Counter[str] = Counter()
                m_counts: Counter[str] = Counter()
                ja4_counts: Counter[str] = Counter()
                asn_counts: Counter[int] = Counter()
                ippfx_counts: Counter[str] = Counter()
                ua_counts: Counter[str] = Counter()
                for _, _, _, rt, it_pfx, _, _, _, it_ja4, it_asn, it_m, it_ippfx, it_ua in dq:
                    pfx_counts[it_pfx] += 1
                    rt_counts[rt] += 1
                    m_counts[it_m] += 1
                    if it_ja4:
                        ja4_counts[it_ja4] += 1
                    if it_asn is not None:
                        asn_counts[it_asn] += 1
                    if it_ippfx:
                        ippfx_counts[it_ippfx] += 1
                    if it_ua:
                        ua_counts[it_ua] += 1
                pred = self._build_predicate(kind, host, val)
                snap = CohortSnapshot(
                    cohort_label=f"{kind}:{val}",
                    trigger_reason=triggered,
                    distinct_ips=n_ips,
                    total_events=total,
                    err_4xx=n_4xx,
                    err_5xx=n_5xx,
                    bad_signals=n_bad,
                    dominant_path_prefix=_dominant(pfx_counts, total, pfx),
                    dominant_route_template=_dominant(rt_counts, total, route),
                    dominant_method=_dominant(m_counts, total, method),
                    dominant_ja4=_dominant(ja4_counts, total, ja4),
                    dominant_asn=_dominant(asn_counts, total, asn),
                    dominant_ip_prefix=_dominant(ippfx_counts, total, ip_pfx),
                    dominant_ua_family=_dominant(ua_counts, total, ua_fam),
                )
                best_hit = (score, triggered, desired_act, ckey, pred, snap)

        if best_hit is None:
            return 0.0, [], None, "", None

        score, triggered, desired_act, ckey, pred, snap = best_hit
        if len(self._cooldowns) >= self.max_cohorts:
            old_k, _ = self._cooldowns.popitem(last=False)
            self._cooldown_acts.pop(old_k, None)
        self._cooldowns[ckey] = now + self.cooldown_sec
        self._cooldown_acts[ckey] = desired_act
        self.campaigns_detected_total += 1
        return (
            score,
            [
                Reason(
                    engine="cohort",
                    code="DISTRIBUTED_CAMPAIGN_COHORT",
                    score=score,
                    detail=f"Cohort {snap.cohort_label} on {host}: {triggered}",
                    evidence={"cohort": snap.cohort_label, "host": host, "trigger": snap.trigger_reason,
                              "triggered": triggered, "action": desired_act, "key": ckey,
                              "distinct_ips": snap.distinct_ips, "events": snap.total_events,
                              "err_4xx": snap.err_4xx, "err_5xx": snap.err_5xx, "bad_signals": snap.bad_signals,
                              "dominant": {"path_prefix": snap.dominant_path_prefix, "route": snap.dominant_route_template,
                                           "method": snap.dominant_method, "ja4": snap.dominant_ja4,
                                           "asn": snap.dominant_asn}},
                )
            ],
            pred,
            desired_act,
            snap,
        )
