"""Short-window burst abuse detector and per-route baselines."""

from __future__ import annotations

import json
import math
import re
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from mtawaf.normalizer import extract_payload_leaves, id_entropy_bits, is_static_asset, normalize_route
from mtawaf.schema import Reason, RequestEvent

def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_IDOR_ORDINAL_RE = re.compile(r"^([A-Za-z0-9]{1,12}[-_])?(\d{1,16})$")


def _idor_seq_density(ids: Iterable[str], max_step: int = 5) -> float:
    by_pfx: dict[str, list[int]] = {}
    total = 0
    for oid in ids:
        total += 1
        m = _IDOR_ORDINAL_RE.match(oid)
        if m:
            pfx = (m.group(1) or "").upper()
            by_pfx.setdefault(pfx, []).append(int(m.group(2)))
    if total <= 1:
        return 0.0
    seq_steps = 0
    for vals in by_pfx.values():
        vals.sort()
        for i in range(1, len(vals)):
            d = vals[i] - vals[i - 1]
            if 0 < d <= max_step:
                seq_steps += 1
    return seq_steps / float(total - 1)


def _is_crash_5xx(status: int, attack_score: int) -> bool:
    return status == 500 or (status == 502 and attack_score > 0)


def _is_opaque_high_entropy_id(res_id: str) -> bool:
    """True for UUIDs and long mixed-alphanumeric opaque tokens (SHA-256, MD5, ULID, etc.)."""
    if not res_id:
        return False
    if _UUID_RE.match(res_id):
        return True
    if res_id.isdigit() or len(res_id) < 16:
        return False
    has_digit = any(ch.isdigit() for ch in res_id)
    has_alpha = any(ch.isalpha() for ch in res_id)
    return has_digit and has_alpha and _shannon_entropy(res_id) >= 3.0


@dataclass
class _RouteStats:
    n_events: int = 0
    len_mean: float = 0.0
    len_m2: float = 0.0
    ent_mean: float = 0.0
    max_distinct_ids_per_actor: int = 0

    def update(self, max_leaf_len: float, max_ent: float) -> None:
        self.n_events += 1
        delta = max_leaf_len - self.len_mean
        self.len_mean += delta / self.n_events
        self.len_m2 += delta * (max_leaf_len - self.len_mean)
        self.ent_mean += (max_ent - self.ent_mean) / self.n_events

    def len_zscore(self, val: float) -> float:
        if self.n_events < 5:
            return 0.0
        var = self.len_m2 / max(1, self.n_events - 1)
        std = math.sqrt(max(var, 1.0))
        return max(0.0, (val - self.len_mean) / std)


class RouteBaselineStore:
    """Learns per-(host, route_template) normal payload shapes and per-actor ID cardinality."""

    def __init__(self, max_routes: int = 20_000) -> None:
        self.max_routes = max_routes
        self._routes: OrderedDict[tuple[str, str], _RouteStats] = OrderedDict()
        self._dirty: set[tuple[str, str]] = set()

    def get(self, host: str, route: str) -> _RouteStats | None:
        key = (host.lower(), route)
        st = self._routes.get(key)
        if st is not None:
            self._routes.move_to_end(key)
        return st

    def observe_benign(self, event: RequestEvent) -> None:
        route = event.route_template or normalize_route(event.path)[0]
        key = (event.host.lower(), route)
        st = self._routes.get(key)
        if st is None:
            if len(self._routes) >= self.max_routes:
                self._routes.popitem(last=False)
            st = _RouteStats()
            self._routes[key] = st
        else:
            self._routes.move_to_end(key)

        if st.n_events >= 100:
            st.n_events += 1
            return

        leaves = extract_payload_leaves(event, max_leaves=12)
        max_len = float(max((len(v) for _, v in leaves), default=0))
        max_ent = float(max((_shannon_entropy(v) for _, v in leaves), default=0.0))
        st.update(max_len, max_ent)
        self._dirty.add(key)

    def observe_actor_route_ids(self, host: str, route: str, n_ids: int) -> None:
        key = (host.lower(), route)
        st = self._routes.get(key)
        if st is None:
            if len(self._routes) >= self.max_routes:
                self._routes.popitem(last=False)
            st = _RouteStats()
            self._routes[key] = st
        if n_ids > st.max_distinct_ids_per_actor:
            st.max_distinct_ids_per_actor = n_ids
            self._dirty.add(key)

    def max_expected_ids(self, host: str, route: str) -> int:
        st = self.get(host, route)
        return st.max_distinct_ids_per_actor if st is not None else 0

    @staticmethod
    def _serialize_stats(st: _RouteStats) -> str:
        return json.dumps(
            {
                "n": st.n_events,
                "len_mean": st.len_mean,
                "len_m2": st.len_m2,
                "ent_mean": st.ent_mean,
                "max_distinct_ids_per_actor": st.max_distinct_ids_per_actor,
            }
        )

    @staticmethod
    def _deserialize_stats(payload: str) -> _RouteStats:
        row = json.loads(payload)
        return _RouteStats(
            n_events=int(row.get("n", 0)),
            len_mean=float(row.get("len_mean", 0.0)),
            len_m2=float(row.get("len_m2", 0.0)),
            ent_mean=float(row.get("ent_mean", 0.0)),
            max_distinct_ids_per_actor=int(row.get("max_distinct_ids_per_actor", 0)),
        )

    def pop_dirty_rows(self) -> list[tuple[str, str, str]]:
        if not self._dirty:
            return []
        rows: list[tuple[str, str, str]] = []
        for key in self._dirty:
            st = self._routes.get(key)
            if st is None:
                continue
            rows.append((key[0], key[1], self._serialize_stats(st)))
        self._dirty.clear()
        return rows

    def load_rows(self, rows: Iterable[tuple[str, str, str]], *, merge: bool = True) -> int:
        loaded = 0
        for host, route, payload in rows:
            key = (host.lower(), route)
            try:
                incoming = self._deserialize_stats(payload)
            except Exception:
                continue
            existing = self._routes.get(key)
            if existing is not None and merge:
                if incoming.max_distinct_ids_per_actor > existing.max_distinct_ids_per_actor:
                    existing.max_distinct_ids_per_actor = incoming.max_distinct_ids_per_actor
                if incoming.n_events > existing.n_events:
                    existing.n_events = incoming.n_events
                loaded += 1
                continue
            if existing is None and len(self._routes) >= self.max_routes:
                self._routes.popitem(last=False)
            self._routes[key] = incoming
            loaded += 1
        return loaded

    def to_dict(self) -> dict[str, Any]:
        return {
            f"{h}||{r}": {
                "n": st.n_events,
                "len_mean": st.len_mean,
                "len_m2": st.len_m2,
                "ent_mean": st.ent_mean,
                "max_distinct_ids_per_actor": st.max_distinct_ids_per_actor,
            }
            for (h, r), st in self._routes.items()
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RouteBaselineStore":
        store = cls()
        for key_str, row in data.items():
            h, r = key_str.split("||", 1)
            store._routes[(h, r)] = _RouteStats(
                n_events=int(row["n"]),
                len_mean=float(row["len_mean"]),
                len_m2=float(row["len_m2"]),
                ent_mean=float(row["ent_mean"]),
                max_distinct_ids_per_actor=int(row.get("max_distinct_ids_per_actor", 0)),
            )
        return store


def window_events(w: Any, now: float, pred: Any = None, since: float = 0.0, limit: int = 12) -> list[dict[str, Any]]:
    """The newest events of a client's window that count for a reason (newest first, capped)."""
    out: list[dict[str, Any]] = []
    for e in reversed(w.events):
        if e[0] < since:
            break
        if pred is not None and not pred(e):
            continue
        out.append({"age_s": round(now - e[0], 1), "method": e[6], "status": e[1], "route": e[2],
                    **({"id": e[3]} if e[3] else {}), **({"attack_score": e[4]} if e[4] else {}),
                    **({"host": e[7]} if len(e) > 7 and e[7] else {})})
        if len(out) >= limit:
            break
    return out

@dataclass
class _ActorWindow:
    events: deque[tuple[float, int, str, str, int, bool, str, str]] = field(default_factory=lambda: deque(maxlen=256))
    # (ts, status, route_template, resource_id, attack_score, is_login, method, host)
    n_4xx: int = 0
    n_5xx: int = 0
    n_attack: int = 0
    sum_attack: int = 0
    n_login_fail: int = 0

    def _dec(self, item: tuple[float, int, str, str, int, bool, str, str]) -> None:
        _, status, _, _, attack_score, is_login = item[:6]
        if 400 <= status < 500:
            self.n_4xx -= 1
        elif _is_crash_5xx(status, attack_score):
            self.n_5xx -= 1
        if attack_score > 0:
            self.n_attack -= 1
            self.sum_attack -= attack_score
        if is_login and (status == 401 or status == 403):
            self.n_login_fail -= 1

    def evict_before(self, cutoff: float) -> None:
        evs = self.events
        while evs and evs[0][0] < cutoff:
            self._dec(evs.popleft())

    def append_event(
        self,
        ts: float,
        status: int,
        route: str,
        res_id: str,
        attack_score: int,
        is_login: bool,
        method: str = "GET",
        host: str = "",
    ) -> None:
        evs = self.events
        if evs.maxlen is not None and len(evs) == evs.maxlen:
            self._dec(evs[0])
        evs.append((ts, status, route, res_id, attack_score, is_login, method.upper(), host.lower()))
        if 400 <= status < 500:
            self.n_4xx += 1
        elif _is_crash_5xx(status, attack_score):
            self.n_5xx += 1
        if attack_score > 0:
            self.n_attack += 1
            self.sum_attack += attack_score
        if is_login and (status == 401 or status == 403):
            self.n_login_fail += 1


# The attack score a request counts for in a client's burst window when only the fact of
# a block is known (a request answered by a filter before ext_proc).
ATTACK_HIT_SCORE = 5


class BurstAbuseTracker:
    """Short-window behavioral detector for fuzzing, IDOR, credential stuffing, and repeated probing."""

    def __init__(
        self,
        cfg: dict[str, Any] | None = None,
        route_baselines: RouteBaselineStore | None = None,
        max_actors: int = 100_000,
        max_ja4: int = 10_000,
        is_granted_id: Callable[[RequestEvent, str], bool] | None = None,
        has_family_cap: Callable[[RequestEvent], bool] | None = None,
    ) -> None:
        cfg = cfg or {}
        self.route_baselines = route_baselines
        self.is_granted_id = is_granted_id
        self.has_family_cap = has_family_cap
        self.short_win = float(cfg.get("burst_window_short_sec", 60.0))
        self.long_win = float(cfg.get("burst_window_long_sec", 600.0))
        self.fuzz_404_thr = int(cfg.get("fuzz_404_threshold", 18))
        self.fuzz_404_ratio = float(cfg.get("fuzz_404_ratio", 0.75))
        self.idor_ids_thr = int(cfg.get("idor_distinct_ids_threshold", 15))
        self.stuffing_401_thr = int(cfg.get("stuffing_401_threshold", 10))
        self.stuffing_dist_actors = int(cfg.get("stuffing_distributed_actors", 5))
        self.low_attack_cnt = int(cfg.get("low_attack_accum_count", 4))
        self.low_attack_sum = int(cfg.get("low_attack_accum_sum", 8))
        self.crash_5xx_thr = int(cfg.get("crash_5xx_threshold", 5))
        self.crash_5xx_ratio = float(cfg.get("crash_5xx_ratio", 0.50))
        self.login_patterns = tuple(
            p.lower() for p in cfg.get("login_route_patterns", ["/login", "/wp-login", "/signin", "/auth", "/oauth", "/token", "/session"])
        )
        _lp_alts = "|".join(re.escape(p.strip("/")) for p in self.login_patterns if p.strip("/"))
        self._login_route_re = re.compile(rf"(?:^|/)(?:{_lp_alts})(?:/|$|\.)") if _lp_alts else None
        self.max_actors = max_actors
        self.max_ja4 = max(128, int(max_ja4))
        self.backtest_gate: Any | None = None

        self._by_ip: OrderedDict[str, _ActorWindow] = OrderedDict()
        self._login_by_ja4: OrderedDict[str, deque[tuple[float, str, int]]] = OrderedDict()
        self._login_route_cache: dict[str, bool] = {}

    def _get_ja4_win(self, ja4: str) -> deque[tuple[float, str, int]]:
        jq = self._login_by_ja4.get(ja4)
        if jq is None:
            if len(self._login_by_ja4) >= self.max_ja4:
                self._login_by_ja4.popitem(last=False)
            jq = deque(maxlen=256)
            self._login_by_ja4[ja4] = jq
        else:
            self._login_by_ja4.move_to_end(ja4)
        return jq

    def _get_win(self, ip: str) -> _ActorWindow:
        w = self._by_ip.get(ip)
        if w is None:
            if len(self._by_ip) >= self.max_actors:
                self._by_ip.popitem(last=False)
            w = _ActorWindow()
            self._by_ip[ip] = w
        else:
            self._by_ip.move_to_end(ip)
        return w

    def peek_stats(self, ip: str, now_ts: float) -> tuple[float, int]:
        w = self._by_ip.get(ip)
        if w is None:
            return 0.0, 0
        w.evict_before(now_ts - self.long_win)
        n = len(w.events)
        if n == 0:
            return 0.0, 0
        return w.n_4xx / float(n), w.n_attack

    def distinct_route_ids(self, ip: str, route: str, now_ts: float) -> int:
        w = self._by_ip.get(ip)
        if w is None:
            return 0
        w.evict_before(now_ts - self.long_win)
        return len({e[3] for e in w.events if e[2] == route and e[3]})

    def recent_attack_count(self, ip: str, now_ts: float) -> int:
        """Requests with attack evidence from this client within the long window."""
        w = self._by_ip.get(ip)
        if w is None:
            return 0
        w.evict_before(now_ts - self.long_win)
        return w.n_attack

    def has_route_creation(self, ip: str, route: str, now_ts: float) -> bool:
        w = self._by_ip.get(ip)
        if w is None:
            return False
        w.evict_before(now_ts - self.long_win)
        parent = route[:-5] if route.endswith("/{id}") else ""
        for e in w.events:
            if e[1] == 201 and (e[2] == route or (parent and e[2].rstrip("/") == parent)):
                return True
        return False

    def _is_login_route(self, route: str) -> bool:
        is_login = self._login_route_cache.get(route)
        if is_login is None:
            route_low = route.lower()
            is_login = bool(self._login_route_re.search(route_low)) if self._login_route_re is not None else False
            if len(self._login_route_cache) >= 16384:
                self._login_route_cache.clear()
            self._login_route_cache[route] = is_login
        return is_login

    def _evaluate_window(
        self,
        event: RequestEvent,
        w: _ActorWindow,
        route: str,
        res_id: str,
        is_login: bool,
        *,
        host_5xx_rate: float = 0.0,
    ) -> tuple[float, list[Reason]]:
        ts = event.ts
        cutoff_long = ts - self.long_win
        max_score = 0.0
        reasons: list[Reason] = []

        # 1. Path fuzzing / 404 flood (skip reverse scan unless long-window 4xx >= threshold)
        if w.n_4xx >= self.fuzz_404_thr:
            cutoff_short = ts - self.short_win
            n_short = 0
            n_404 = 0
            for e in reversed(w.events):
                if e[0] < cutoff_short:
                    break
                n_short += 1
                if e[1] == 404:
                    n_404 += 1
            if n_404 >= self.fuzz_404_thr and (n_404 / float(max(1, n_short))) >= self.fuzz_404_ratio:
                uniq_404_routes = len({e[2] for e in w.events if e[0] >= cutoff_short and e[1] == 404})
                if uniq_404_routes >= 8:
                    sc = min(0.95, 0.72 + 0.02 * (n_404 - self.fuzz_404_thr))
                    max_score = max(max_score, sc)
                    reasons.append(
                        Reason(
                            engine="burst_abuse",
                            code="PATH_FUZZING_404_FLOOD",
                            score=sc,
                            detail=f"{n_404} 404s ({uniq_404_routes} distinct paths) in {int(self.short_win)}s",
                            evidence={"n_404": n_404, "n_requests": n_short, "distinct_routes": uniq_404_routes,
                                      "window_s": self.short_win, "threshold": self.fuzz_404_thr, "ratio_threshold": self.fuzz_404_ratio,
                                      "events": window_events(w, ts, lambda e: e[1] == 404, since=cutoff_short)},
                        )
                    )

        # 2. IDOR / BOLA enumeration on parameterized routes
        if res_id:
            created_ids = {e[3] for e in w.events if e[2] == route and e[3] and e[1] == 201}
            route_evs = [e for e in w.events if e[2] == route and e[3] and e[1] != 201 and e[3] not in created_ids]
            if self.is_granted_id is not None and route_evs:
                route_evs = [e for e in route_evs if not self.is_granted_id(event, e[3])]
            ids_on_route = {e[3] for e in route_evs}
            if ids_on_route:
                expected_ids = self.route_baselines.max_expected_ids(event.host, route) if self.route_baselines else 0
                eff_thr = max(self.idor_ids_thr, int(expected_ids * 2.5))
                err_40x = sum(1 for e in route_evs if e[1] in (401, 403, 404)) / float(max(1, len(route_evs)))
                opaque_ratio = sum(1 for oid in ids_on_route if _is_opaque_high_entropy_id(oid)) / float(len(ids_on_route))
                write_ratio = sum(1 for e in route_evs if e[6] in ("POST", "PUT", "PATCH", "DELETE")) / float(max(1, len(route_evs)))

                def idor_ev(kind: str, thr: int) -> dict[str, Any]:
                    return {"kind": kind, "route": route, "distinct_ids": len(ids_on_route), "threshold": thr,
                            "baseline_expected_ids": expected_ids, "err_40x": round(err_40x, 3),
                            "opaque_ratio": round(opaque_ratio, 3), "write_ratio": round(write_ratio, 3),
                            "window_s": self.long_win, "ids": sorted(ids_on_route)[:20],
                            "events": window_events(w, ts, lambda e: e[2] == route and bool(e[3]))}

                if event.client_kind == "regular":
                    reg_thr = max(eff_thr * 2, 40)
                    if len(ids_on_route) >= reg_thr and err_40x >= 0.25:
                        sc = min(0.82, 0.70 + 0.01 * (len(ids_on_route) - eff_thr))
                        max_score = max(max_score, sc)
                        reasons.append(
                            Reason(
                                engine="burst_abuse",
                                code="IDOR_ENUMERATION",
                                score=sc,
                                detail=f"Enumerated {len(ids_on_route)} distinct IDs on {route} within {int(self.long_win)}s (thr={eff_thr})",
                                evidence=idor_ev("regular", reg_thr),
                            )
                        )
                elif opaque_ratio >= 0.75:
                    # High-entropy opaque IDs (UUID / >=16-hex) cannot be blind-guessed with 0% misses.
                    err_authz = sum(1 for e in route_evs if e[1] in (401, 403))
                    all_crypto = all(id_entropy_bits(oid) >= 96.0 for oid in ids_on_route)
                    proven_creator = (
                        bool(created_ids)
                        or self.has_route_creation(event.client_ip, route, ts)
                        or bool(self.has_family_cap is not None and self.has_family_cap(event))
                    )
                    if len(ids_on_route) >= eff_thr and err_40x >= 0.15 and not (all_crypto and err_authz == 0 and proven_creator):
                        sc = min(0.82, 0.70 + 0.01 * (len(ids_on_route) - eff_thr))
                        max_score = max(max_score, sc)
                        reasons.append(
                            Reason(
                                engine="burst_abuse",
                                code="IDOR_ENUMERATION",
                                score=sc,
                                detail=f"Enumerated {len(ids_on_route)} distinct opaque IDs on {route} within {int(self.long_win)}s (err_40x={err_40x:.0%}, thr={eff_thr})",
                                evidence=idor_ev("opaque_ids", eff_thr),
                            )
                        )
                elif len(ids_on_route) >= eff_thr:
                    err_authz = sum(1 for e in route_evs if e[1] in (401, 403))
                    seq_density = _idor_seq_density(ids_on_route)
                    sparse_clean_partner = (
                        err_40x < 0.10
                        and err_authz == 0
                        and w.n_attack == 0
                        and seq_density < 0.40
                    )
                    if not sparse_clean_partner:
                        if err_40x >= 0.15 or write_ratio < 0.50 or len(ids_on_route) >= max(eff_thr * 3, 45):
                            sc = min(0.82, 0.70 + 0.01 * (len(ids_on_route) - eff_thr))
                            max_score = max(max_score, sc)
                            reasons.append(
                                Reason(
                                    engine="burst_abuse",
                                    code="IDOR_ENUMERATION",
                                    score=sc,
                                    detail=f"Enumerated {len(ids_on_route)} distinct IDs on {route} within {int(self.long_win)}s (thr={eff_thr})",
                                    evidence=idor_ev("ids", eff_thr),
                                )
                            )
                        else:
                            sc = 0.56
                            max_score = max(max_score, sc)
                            reasons.append(
                                Reason(
                                    engine="burst_abuse",
                                    code="IDOR_SEQUENTIAL_WRITE_BURST",
                                    score=sc,
                                    detail=(
                                        f"Cold-start client wrote {len(ids_on_route)} sequential/low-entropy IDs "
                                        f"on {route} within {int(self.long_win)}s with low error rate ({err_40x:.0%}, thr={eff_thr})"
                                    ),
                                    evidence=idor_ev("sequential_writes", eff_thr),
                                )
                            )

        # 3. Credential stuffing (O(1) single IP + distributed same-JA4)
        if is_login:
            fails_ip = w.n_login_fail
            if fails_ip >= self.stuffing_401_thr:
                sc = min(0.94, 0.74 + 0.02 * (fails_ip - self.stuffing_401_thr))
                max_score = max(max_score, sc)
                reasons.append(
                    Reason(
                        engine="burst_abuse",
                        code="CREDENTIAL_STUFFING_IP",
                        score=sc,
                        detail=f"{fails_ip} failed auth attempts from {event.client_ip} on {route}",
                        evidence={"failures": fails_ip, "threshold": self.stuffing_401_thr, "window_s": self.long_win,
                                  "events": window_events(w, ts, lambda e: e[5] and e[1] in (401, 403))},
                    )
                )

            if event.tls_ja4:
                jq = self._login_by_ja4.get(event.tls_ja4)
                if jq is not None:
                    while jq and jq[0][0] < cutoff_long:
                        jq.popleft()
                    fail_ips = {ip for _, ip, st in jq if st in (401, 403)}
                    if len(fail_ips) >= self.stuffing_dist_actors:
                        ja4_ok = True
                        if self.backtest_gate is not None:
                            from mtawaf.backtest import TrafficPredicate

                            bt = self.backtest_gate.evaluate(
                                TrafficPredicate(host=event.host.lower(), tls_ja4=event.tls_ja4, route_template=route),
                                desired_action="block",
                            )
                            if bt.benign_matches > 0:
                                ja4_ok = False
                        if ja4_ok:
                            sc = min(0.92, 0.72 + 0.03 * (len(fail_ips) - self.stuffing_dist_actors))
                            max_score = max(max_score, sc)
                            reasons.append(
                                Reason(
                                    engine="burst_abuse",
                                    code="CREDENTIAL_STUFFING_JA4",
                                    score=sc,
                                    detail=f"Distributed auth failures across {len(fail_ips)} IPs sharing JA4 {event.tls_ja4}",
                                    evidence={"ja4": event.tls_ja4, "ips": sorted(fail_ips)[:20], "n_ips": len(fail_ips),
                                              "threshold": self.stuffing_dist_actors, "window_s": self.long_win},
                                )
                            )

        # 4. Repeated low-score probing (global accumulator + set-theoretic cross-host rule)
        if w.n_attack >= self.low_attack_cnt and w.sum_attack >= self.low_attack_sum and event.client_kind != "regular":
            ev_host = event.host.lower()
            attack_hosts = {e[7] for e in w.events if len(e) > 7 and e[4] > 0 and e[7]}
            same_or_multi_host = not attack_hosts or len(attack_hosts) >= 2 or ev_host in attack_hosts
            if same_or_multi_host:
                sc = min(0.85, 0.58 + 0.03 * w.n_attack)
                max_score = max(max_score, sc)
                reasons.append(
                    Reason(
                        engine="burst_abuse",
                        code="REPEATED_PROBING",
                        score=sc,
                        detail=f"{w.n_attack} attack-flagged requests (total score={w.sum_attack}) from {event.client_ip}",
                        # The earlier flagged requests: this reason is about them,
                        # not about the request it is attached to.
                        evidence={"n_attack": w.n_attack, "sum_attack": w.sum_attack, "count_threshold": self.low_attack_cnt,
                                  "sum_threshold": self.low_attack_sum, "window_s": self.long_win,
                                  "attack_hosts": sorted(attack_hosts)[:10],
                                  "events": window_events(w, ts, lambda e: e[4] > 0)},
                    )
                )

        # 5. Upstream 5xx crash burst (only when host itself is not in a global 5xx outage)
        if host_5xx_rate < 0.10 and event.client_kind != "regular" and w.n_5xx >= self.crash_5xx_thr:
            cutoff_short = ts - self.short_win
            n_short = 0
            n_5xx_short = 0
            for e in reversed(w.events):
                if e[0] < cutoff_short:
                    break
                n_short += 1
                if _is_crash_5xx(e[1], e[4]):
                    n_5xx_short += 1
            if n_5xx_short >= self.crash_5xx_thr and (n_5xx_short / float(max(1, n_short))) >= self.crash_5xx_ratio:
                sc = min(0.84, 0.72 + 0.03 * (n_5xx_short - self.crash_5xx_thr))
                max_score = max(max_score, sc)
                reasons.append(
                    Reason(
                        engine="burst_abuse",
                        code="UPSTREAM_CRASH_5XX_BURST",
                        score=sc,
                        detail=f"{n_5xx_short} upstream 5xx responses in {int(self.short_win)}s from {event.client_ip}",
                        evidence={"n_5xx": n_5xx_short, "n_requests": n_short, "threshold": self.crash_5xx_thr,
                                  "ratio_threshold": self.crash_5xx_ratio, "window_s": self.short_win,
                                  "host_5xx_rate": round(float(host_5xx_rate), 3),
                                  "events": window_events(w, ts, lambda e: _is_crash_5xx(e[1], e[4]), since=cutoff_short)},
                    )
                )

        return min(0.84, max_score), reasons

    def peek_burst_score(self, event: RequestEvent, *, host_5xx_rate: float = 0.0) -> tuple[float, list[Reason]]:
        """Read-only burst evaluation for pre-upstream request-phase blocking/throttling."""
        if event.client_kind == "internal" or is_static_asset(event.method, event.path, event.query):
            return 0.0, []
        route = event.route_template or normalize_route(event.path)[0]
        is_login = self._is_login_route(route)
        w = self._by_ip.get(event.client_ip)
        if w is None:
            if is_login and event.tls_ja4:
                jq = self._login_by_ja4.get(event.tls_ja4)
                if jq is not None:
                    cutoff_long = event.ts - self.long_win
                    while jq and jq[0][0] < cutoff_long:
                        jq.popleft()
                    fail_ips = {ip for _, ip, st in jq if st in (401, 403)}
                    if len(fail_ips) >= self.stuffing_dist_actors:
                        if self.backtest_gate is not None:
                            from mtawaf.backtest import TrafficPredicate

                            bt = self.backtest_gate.evaluate(
                                TrafficPredicate(host=event.host.lower(), tls_ja4=event.tls_ja4, route_template=route),
                                desired_action="block",
                            )
                            if bt.benign_matches > 0:
                                return 0.0, []
                        sc = min(0.84, min(0.92, 0.72 + 0.03 * (len(fail_ips) - self.stuffing_dist_actors)))
                        return sc, [
                            Reason(
                                engine="burst_abuse",
                                code="CREDENTIAL_STUFFING_JA4",
                                score=sc,
                                detail=f"Distributed auth failures across {len(fail_ips)} IPs sharing JA4 {event.tls_ja4}",
                                evidence={"ja4": event.tls_ja4, "ips": sorted(fail_ips)[:20], "n_ips": len(fail_ips),
                                          "threshold": self.stuffing_dist_actors, "window_s": self.long_win},
                            )
                        ]
            return 0.0, []
        w.evict_before(event.ts - self.long_win)
        return self._evaluate_window(
            event,
            w,
            route,
            event.extracted_resource_id,
            is_login,
            host_5xx_rate=host_5xx_rate,
        )

    def score_and_update(
        self,
        event: RequestEvent,
        *,
        attack_score: int = 0,
        host_5xx_rate: float = 0.0,
    ) -> tuple[float, list[Reason]]:
        if event.client_kind == "internal":
            return 0.0, []
        if is_static_asset(event.method, event.path, event.query):
            return 0.0, []

        ts = event.ts
        route = event.route_template or normalize_route(event.path)[0]
        is_login = self._is_login_route(route)
        res_id = event.extracted_resource_id
        w = self._get_win(event.client_ip)

        cutoff_long = ts - self.long_win
        w.evict_before(cutoff_long)
        w.append_event(ts, event.status, route, res_id, int(attack_score or 0), is_login, method=event.method.upper(), host=event.host)
        if is_login and event.tls_ja4:
            jq = self._get_ja4_win(event.tls_ja4)
            while jq and jq[0][0] < cutoff_long:
                jq.popleft()
            jq.append((ts, event.client_ip, event.status))

        return self._evaluate_window(event, w, route, res_id, is_login, host_5xx_rate=host_5xx_rate)

