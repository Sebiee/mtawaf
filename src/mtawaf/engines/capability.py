"""Engine 4: Generic L7 Capability Tracking with Online Empirical-Bayes & GBDT BOLA Scorers."""

from __future__ import annotations

import hashlib
import math
import re
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from mtawaf.engines.gbdt import PureNumpyBooster
from mtawaf.normalizer import (
    API_TOKEN_QUERY_KEYS,
    extract_response_tokens,
    has_static_asset_extension,
    id_entropy_bits,
    is_static_asset,
    normalize_route,
    resource_family,
)
from mtawaf.schema import Reason, RequestEvent

_SAFE_OBJ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_PREFIXED_ID_RE = re.compile(r"^[A-Za-z]{1,8}[-_]\d{2,16}$")
_SEG_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SEG_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_SEG_COMPOSITE_NUM_RE = re.compile(r"^\d{1,12}(?:-\d{2,16})+$")
_SEG_NUM_RE = re.compile(r"^\d+$")
_PREFIXED_ORDINAL_RE = re.compile(r"^([A-Za-z]{1,10}[-_])(\d{2,16})$")


def _extract_id_ordinal(oid: str) -> tuple[str, int] | None:
    if oid.isdigit():
        return ("", int(oid))
    m = _PREFIXED_ORDINAL_RE.match(oid)
    if m:
        return (m.group(1).upper(), int(m.group(2)))
    return None
_SEG_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,}$")
_API_VERSION_RE = re.compile(r"^v\d{1,2}(?:\.\d+)*$", re.I)
_TRIVIAL_WORDS = frozenset({"true", "false", "null", "none", "all", "new", "edit", "list", "index", "me", "self"})
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DEFAULT_GBDT_PATH = Path(__file__).resolve().parent / "capability_gbdt_v2.json"
_FALLBACK_GBDT_PATH = Path(__file__).resolve().parent / "capability_gbdt_v1.json"

BOLA_FEATURE_NAMES: tuple[str, ...] = (
    "principal_stability",
    "direct_exclusive_owner",
    "confirmed_flow_exclusive_issuer",
    "unconfirmed_issuer_uniqueness",
    "slot_exclusivity_posterior",
    "slot_shared_rate",
    "slot_value_diversity",
    "slot_leaf_ratio",
    "route_privacy_posterior",
    "value_surprisal_norm",
    "is_target_write",
    "client_prior_victims_or_errors",
)


def _is_dynamic_segment(seg: str) -> bool:
    return bool(
        _SEG_UUID_RE.match(seg)
        or _SEG_HEX_RE.match(seg)
        or _SEG_COMPOSITE_NUM_RE.match(seg)
        or _SEG_NUM_RE.match(seg)
        or _SEG_TOKEN_RE.match(seg)
        or _PREFIXED_ID_RE.match(seg)
    )


def _clean_obj_id(val: Any) -> str | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        if val <= 0 or val > 10**18:
            return None
        return str(val)
    if isinstance(val, str):
        s = val.strip()
        if not s or len(s) > 64 or s.lower() in _TRIVIAL_WORDS:
            return None
        if _API_VERSION_RE.match(s):
            return None
        if len(s) < 20 and s.isalpha() and (s.islower() or s.isupper()):
            return None
        if _SAFE_OBJ_ID_RE.match(s) and (any(c.isdigit() for c in s) or "-" in s or len(s) >= 8):
            return s
    return None


def _is_opaque_subject(subject: str) -> bool:
    return bool(
        subject.startswith("bearer:opq:")
        or (
            subject.startswith("bearer:")
            and not subject.startswith("bearer:jwt:")
            and not subject.startswith("bearer:eph:")
        )
    )


def _ephemeral_subject(host: str, tclient: str) -> str:
    return "bearer:eph:" + hashlib.sha256(f"{host}|{tclient}".encode("utf-8")).hexdigest()[:16]


def _token_info_bits(val: str, freq: int) -> float:
    """Empirical surprisal (bits) blending structural entropy and host-wide token frequency."""
    if not val:
        return 0.0
    if val.isdigit():
        try:
            base_bits = math.log2(max(int(val), 2))
        except ValueError:
            base_bits = len(val) * 3.32
    else:
        ent = id_entropy_bits(val)
        base_bits = max(ent, min(len(val) * 2.8, 128.0))
    penalty = 2.0 * math.log2(1.0 + max(0, freq - 1))
    return max(0.0, base_bits - penalty)


def _extract_slot_pairs_from_url(url_val: str, fallback_family: str) -> list[tuple[str, str]]:
    """Extract prefix-scoped (slot_family, obj_id) pairs from a Location or URL value."""
    s = url_val.strip()
    if not s:
        return []
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    try:
        parsed = urllib.parse.urlsplit(s)
        path = parsed.path or "/"
        query = parsed.query or ""
    except Exception:
        path = s
        query = ""

    raw_path = path.split("?", 1)[0]
    segs = [seg for seg in raw_path.split("/") if seg]
    dyn_flags = [_is_dynamic_segment(seg) for seg in segs]
    for idx, seg in enumerate(segs):
        if not dyn_flags[idx]:
            continue
        cleaned = _clean_obj_id(seg)
        if not cleaned:
            continue
        prefix_static = [segs[i] for i in range(idx) if not dyn_flags[i]]
        fam = "/" + "/".join(prefix_static) if prefix_static else (fallback_family or "/")
        pair = (fam, cleaned)
        if pair not in seen:
            seen.add(pair)
            out.append(pair)

    if query:
        rt, _ = normalize_route(raw_path)
        qfam_base = resource_family(rt) if rt and rt != "/" else fallback_family
        for k, v in urllib.parse.parse_qsl(query, keep_blank_values=False):
            if k.lower() in API_TOKEN_QUERY_KEYS:
                continue
            c = _clean_obj_id(v)
            if not c:
                continue
            fam = f"{qfam_base}?{k.lower()}" if qfam_base else fallback_family
            pair = (fam, c)
            if pair not in seen:
                seen.add(pair)
                out.append(pair)
    return out


@dataclass(slots=True)
class _SlotStats:
    """Online statistical summary for one (host, slot_family) parameter slot."""

    total_reqs: int = 0
    auth_reqs: int = 0
    cache_public: int = 0
    cache_private: int = 0
    vary_auth: int = 0
    leaf_obs: int = 0
    non_leaf_obs: int = 0
    resp_2xx: int = 0
    resp_404: int = 0
    resp_403: int = 0
    n_ids: int = 0
    n_single: int = 0
    n_multi: int = 0
    id_owners_2xx: OrderedDict[str, set[str]] = field(default_factory=OrderedDict)
    raw_2xx_principals: OrderedDict[str, set[str]] = field(default_factory=OrderedDict)


@dataclass(slots=True)
class _SlotExtraction:
    family: str
    obj_id: str
    is_leaf: bool
    is_query: bool = False
    is_terminal: bool = True


class RoutePrivacyModel:
    """Smooth empirical-Bayes route/slot privacy model (no cold-start 1.0 hardcoding)."""

    def __init__(self, min_samples: int = 3, min_exclusivity: float = 0.72) -> None:
        self.min_samples = min_samples
        self.min_exclusivity = min_exclusivity
        self._stats: OrderedDict[tuple[str, str], _SlotStats] = OrderedDict()

    def get_or_create(self, host: str, family: str, max_slots: int = 4096) -> _SlotStats:
        key = (host, family)
        st = self._stats.get(key)
        if st is None:
            if len(self._stats) >= max_slots:
                self._stats.popitem(last=False)
            st = _SlotStats()
            self._stats[key] = st
        else:
            self._stats.move_to_end(key)
        return st

    def observe_request(self, host: str, family: str, has_auth: bool, is_leaf: bool = True) -> None:
        st = self.get_or_create(host, family)
        st.total_reqs += 1
        if has_auth:
            st.auth_reqs += 1
        if is_leaf:
            st.leaf_obs += 1
        else:
            st.non_leaf_obs += 1

    def observe_response_headers(self, host: str, family: str, headers: dict[str, str] | None) -> None:
        if not headers:
            return
        st = self.get_or_create(host, family)
        cc = ""
        vary = ""
        for hk, hv in headers.items():
            hl = hk.lower()
            if hl == "cache-control":
                cc = hv.lower()
            elif hl == "vary":
                vary = hv.lower()
        if cc:
            if "public" in cc:
                st.cache_public += 1
            if "private" in cc or "no-store" in cc:
                st.cache_private += 1
        if vary and ("authorization" in vary or "cookie" in vary):
            st.vary_auth += 1

    def slot_404_prior(self, host: str, family: str) -> float:
        st = self._stats.get((host, family))
        if st is None:
            return 0.10
        return (st.resp_404 + 0.5) / (st.resp_2xx + st.resp_404 + st.resp_403 + 5.0)

    def privacy_posterior(
        self,
        host: str,
        family: str,
        excl_posterior: float,
        *,
        is_static_ext: bool = False,
        has_confirmed_flow: bool = False,
    ) -> float:
        st = self._stats.get((host, family))
        if st is None:
            if is_static_ext:
                return 0.02
            return 0.50 if has_confirmed_flow else 0.35

        resp_signals = st.cache_public + st.cache_private + st.vary_auth
        if st.cache_public > 0 and st.cache_public >= st.cache_private and st.cache_public / max(resp_signals, 1) >= 0.4:
            return 0.0
        if is_static_ext and st.cache_private == 0:
            return 0.02

        # Beta-smoothed auth rate prior (weak positive prior when flow exists)
        a_auth, b_auth = (1.5, 0.5) if has_confirmed_flow else (0.8, 1.2)
        auth_rate = (st.auth_reqs + a_auth) / (st.total_reqs + a_auth + b_auth)
        if st.total_reqs >= 5 and (st.auth_reqs / max(st.total_reqs, 1)) < 0.35 and st.cache_private == 0 and st.vary_auth == 0:
            return min(0.25, auth_rate * 0.5)

        if st.n_ids >= self.min_samples and excl_posterior < (self.min_exclusivity * 0.72):
            if st.cache_private == 0 and st.vary_auth == 0:
                return max(0.0, excl_posterior * 0.65)

        privacy = 0.50 * auth_rate + 0.50 * excl_posterior
        if st.cache_private > 0 or st.vary_auth > 0:
            privacy = max(privacy, 0.88)
        return min(1.0, max(0.0, privacy))

    def classify(
        self,
        host: str,
        family: str,
        exclusivity: float,
        obj_samples: int,
    ) -> tuple[bool, float]:
        """Backwards-compatible (is_private, privacy_score) classification."""
        p = self.privacy_posterior(host, family, exclusivity)
        return p >= 0.50, p


class CapabilityTracker:
    """Tracks response-granted object capabilities with online Empirical-Bayes or GBDT BOLA scoring."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        c = cfg or {}
        self.enabled: bool = bool(c.get("enabled", True))
        self.max_sessions: int = int(c.get("max_sessions", 20_000))
        self.max_ids_per_session: int = int(c.get("max_ids_per_session", 512))
        self.max_routes: int = int(c.get("max_routes", 2_000))
        self.max_ids_per_route: int = int(c.get("max_ids_per_route", 4_096))
        self.min_route_exclusivity: float = float(c.get("min_route_exclusivity", 0.72))
        self.min_route_samples: int = int(c.get("min_route_samples", 3))
        self.unseen_enum_window_sec: float = float(c.get("unseen_enum_window_sec", 300.0))
        self.unseen_enum_threshold: int = int(c.get("unseen_enum_threshold", 4))
        self.enum_posterior_threshold: float = float(c.get("enum_posterior_threshold", 0.55))
        self.sequential_step_max: int = int(c.get("sequential_step_max", 5))
        self.flow_token_ttl_sec: float = float(c.get("flow_token_ttl_sec", 3600.0))
        self.shared_owner_threshold: int = int(c.get("shared_owner_threshold", 3))

        # Pluggable cross-owner scorer: "bayesian" (Model A), "gbdt" (Model B), or "hybrid" (joint geometric mean)
        self.scorer: str = str(c.get("scorer", "bayesian")).lower()
        self.bola_posterior_threshold: float = float(c.get("bola_posterior_threshold", 0.48))
        self.gbdt_threshold: float = float(c.get("gbdt_threshold", 0.50))
        self.gbdt_model_path: str | None = c.get("gbdt_model_path")
        self._gbdt_booster: PureNumpyBooster | None = None
        if self.scorer in ("gbdt", "hybrid"):
            self._load_gbdt_booster()

        # Optional training/audit hook: called with (features, meta_dict) on evaluated candidates
        self._feature_hook: Callable[[tuple[float, ...], dict[str, Any]], None] | None = None

        # (subject, host, slot_family) -> OrderedDict[obj_id, None]
        self._session_caps: OrderedDict[tuple[str, str, str], OrderedDict[str, None]] = OrderedDict()
        # (host, slot_family, obj_id) -> set[subject] (capped at 4; >1 means shared/public)
        self._id_owners: OrderedDict[tuple[str, str, str], set[str]] = OrderedDict()
        # (subject, host) -> OrderedDict[token_val, tuple[producer_route, struct_path, ts]]
        self._recent_response_tokens: OrderedDict[tuple[str, str], OrderedDict[str, tuple[str, str, float]]] = OrderedDict()
        # (host, token_val) -> OrderedDict[tuple[producer_route, struct_path], set[subject]]
        self._token_issuers: OrderedDict[tuple[str, str], OrderedDict[tuple[str, str], set[str]]] = OrderedDict()
        # (host, token_val) -> approximate seen count (bounded LRU)
        self._host_token_freq: OrderedDict[tuple[str, str], int] = OrderedDict()
        # (host, producer_route, struct_path) -> set[slot_family]
        self._flow_edges: OrderedDict[tuple[str, str, str], set[str]] = OrderedDict()
        # (host, producer_route, struct_path, slot_family) -> confirmed transition count
        self._edge_confirmations: OrderedDict[tuple[str, str, str, str], int] = OrderedDict()
        # (host, slot_family) -> has confirmed flow or direct capability grants (bounded LRU)
        self._families_with_flows: OrderedDict[tuple[str, str], None] = OrderedDict()
        # (window_key, host, slot_family) -> deque[tuple[float, str]]
        self._unseen_window: OrderedDict[tuple[str, str, str], deque[tuple[float, str]]] = OrderedDict()
        # (window_key, host, slot_family) -> deque[tuple[float, str, int]]
        self._error_window: OrderedDict[tuple[str, str, str], deque[tuple[float, str, int]]] = OrderedDict()
        # (window_key, host, slot_family) -> deque[tuple[float, str]]
        self._success_window: OrderedDict[tuple[str, str, str], deque[tuple[float, str]]] = OrderedDict()
        # (window_key, host) -> deque[float]
        self._host_success_window: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        # (window_key, host) -> set[tuple[slot_family, obj_id]]
        self._cross_owner_victims: OrderedDict[tuple[str, str], set[tuple[str, str]]] = OrderedDict()

        # Self-calibrating ephemeral/rotating opaque token tracking (2xx-accepted tokens only)
        self._tclient_opaques: OrderedDict[tuple[str, str], OrderedDict[str, None]] = OrderedDict()
        self._opaque_to_tclient: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._host_ephemeral_clients: OrderedDict[str, set[str]] = OrderedDict()
        # Lightweight reverse index for O(touched_keys) migration on 1st->2nd token rotation
        self._opaque_caps_idx: OrderedDict[tuple[str, str], set[str]] = OrderedDict()
        self._opaque_owners_idx: OrderedDict[tuple[str, str], set[tuple[str, str]]] = OrderedDict()
        self._opaque_issuers_idx: OrderedDict[tuple[str, str], set[tuple[str, str, str]]] = OrderedDict()

        self.privacy_model = RoutePrivacyModel(
            min_samples=self.min_route_samples,
            min_exclusivity=self.min_route_exclusivity,
        )
        self.capabilities_granted_total = 0
        self.bola_detections_total = 0
        self.enum_detections_total = 0

    def _load_gbdt_booster(self) -> None:
        if self.gbdt_model_path:
            path = Path(self.gbdt_model_path)
        elif _DEFAULT_GBDT_PATH.exists():
            path = _DEFAULT_GBDT_PATH
        else:
            path = _FALLBACK_GBDT_PATH
        if path.exists():
            self._gbdt_booster = PureNumpyBooster.load(path)
        else:
            self._gbdt_booster = None

    def set_gbdt_booster(self, booster: PureNumpyBooster, threshold: float | None = None) -> None:
        self._gbdt_booster = booster
        self.scorer = "gbdt"
        if threshold is not None:
            self.gbdt_threshold = float(threshold)

    @staticmethod
    def _transport_client(event: RequestEvent) -> str:
        return f"{event.client_ip}|{event.tls_ja4 or 'noja4'}"

    def _resolve_subject(self, event: RequestEvent) -> tuple[str, float]:
        """Return (canonical_subject, principal_stability)."""
        if event.actor_id:
            return f"actor:{event.actor_id}", 1.0
        if event.session_id:
            return f"session:{event.session_id}", 0.95
        bp = event.bearer_principal or ""
        if not bp:
            return "", 0.0
        if bp.startswith("bearer:jwt:"):
            return bp, 0.95
        if bp.startswith("bearer:eph:"):
            return bp, 0.82
        if _is_opaque_subject(bp):
            host = event.host.lower()
            tclient = self._transport_client(event)
            seen_ops = self._tclient_opaques.get((host, tclient))
            eph_clients = self._host_ephemeral_clients.get(host)
            if (seen_ops and len(seen_ops) >= 2) or (eph_clients and len(eph_clients) >= 2):
                return _ephemeral_subject(host, tclient), 0.82
            return bp, 0.85
        return bp, 0.85

    def _capability_subject(self, event: RequestEvent) -> str:
        subj, _ = self._resolve_subject(event)
        return subj

    def _is_same_principal(self, host: str, subject: str, other_subj: str, tclient: str) -> bool:
        if subject == other_subj:
            return True
        if not tclient:
            return False
        if _is_opaque_subject(subject) or subject.startswith("bearer:eph:"):
            if _is_opaque_subject(other_subj):
                return self._opaque_to_tclient.get((host, other_subj)) == tclient
            if other_subj.startswith("bearer:eph:"):
                return other_subj == _ephemeral_subject(host, tclient)
        return False

    @staticmethod
    def _window_key(event: RequestEvent, subject: str) -> str:
        """Per-client counter key (keeps forged/rotated bearer claims pinned to client IP)."""
        if not subject or subject.startswith("bearer:"):
            return f"ip:{event.client_ip}"
        return subject

    @staticmethod
    def _has_auth_signal(event: RequestEvent) -> bool:
        if event.actor_id or event.session_id or event.bearer_principal:
            return True
        if event.headers:
            for hk in event.headers:
                if hk.lower() == "authorization":
                    return True
        return False

    def _record_token_freq(self, host: str, tok: str) -> int:
        key = (host, tok)
        cnt = self._host_token_freq.get(key)
        if cnt is None:
            if len(self._host_token_freq) >= self.max_sessions * 6:
                self._host_token_freq.popitem(last=False)
            self._host_token_freq[key] = 1
            return 1
        self._host_token_freq.move_to_end(key)
        cnt += 1
        self._host_token_freq[key] = cnt
        return cnt

    def _record_slot_owner_2xx(
        self,
        host: str,
        family: str,
        obj_id: str,
        subject: str,
        *,
        verified_ok: bool,
        tclient: str = "",
    ) -> None:
        if not subject:
            return
        st = self.privacy_model.get_or_create(host, family, max_slots=max(4096, self.max_routes * 2))
        raw_subs = st.raw_2xx_principals.get(obj_id)
        if raw_subs is None:
            if len(st.raw_2xx_principals) >= self.max_ids_per_route:
                st.raw_2xx_principals.popitem(last=False)
            raw_subs = set()
            st.raw_2xx_principals[obj_id] = raw_subs
        else:
            st.raw_2xx_principals.move_to_end(obj_id)
        if not any(self._is_same_principal(host, subject, s, tclient) for s in raw_subs):
            if len(raw_subs) < 4:
                raw_subs.add(subject)
                if _is_opaque_subject(subject):
                    oset = self._opaque_owners_idx.setdefault((host, subject), set())
                    if len(oset) < max(self.max_ids_per_session, 256):
                        oset.add((family, obj_id))
                    if len(self._opaque_owners_idx) > self.max_sessions:
                        self._opaque_owners_idx.popitem(last=False)

        # If 3+ distinct principals all receive 2xx OK on this object, treat as empirically shared.
        if len(raw_subs) >= self.shared_owner_threshold:
            ok = (host, family, obj_id)
            owners = self._id_owners.get(ok)
            if owners is None:
                if len(self._id_owners) >= self.max_sessions * 4:
                    self._id_owners.popitem(last=False)
                owners = set()
                self._id_owners[ok] = owners
            for s in raw_subs:
                if len(owners) < 4:
                    owners.add(s)
            verified_ok = True

        if not verified_ok:
            return

        subs = st.id_owners_2xx.get(obj_id)
        if subs is None:
            if len(st.id_owners_2xx) >= self.max_ids_per_route:
                _, evicted = st.id_owners_2xx.popitem(last=False)
                st.n_ids = max(0, st.n_ids - 1)
                if len(evicted) == 1:
                    st.n_single = max(0, st.n_single - 1)
                elif len(evicted) >= 2:
                    st.n_multi = max(0, st.n_multi - 1)
            subs = set()
            st.id_owners_2xx[obj_id] = subs
            st.n_ids += 1
        else:
            st.id_owners_2xx.move_to_end(obj_id)

        old_n = len(subs)
        if not any(self._is_same_principal(host, subject, s, tclient) for s in subs):
            if len(subs) < 4:
                subs.add(subject)
                if _is_opaque_subject(subject):
                    oset = self._opaque_owners_idx.setdefault((host, subject), set())
                    if len(oset) < max(self.max_ids_per_session, 256):
                        oset.add((family, obj_id))
                    if len(self._opaque_owners_idx) > self.max_sessions:
                        self._opaque_owners_idx.popitem(last=False)
        new_n = len(subs)
        if old_n == 0 and new_n == 1:
            st.n_single += 1
        elif old_n == 1 and new_n >= 2:
            st.n_single = max(0, st.n_single - 1)
            st.n_multi += 1

    def _slot_stats_features(self, host: str, family: str, is_leaf: bool) -> tuple[float, float, float, float]:
        """Return (slot_exclusivity_posterior, slot_shared_rate, slot_value_diversity, slot_leaf_ratio)."""
        st = self.privacy_model._stats.get((host, family))
        has_flow = (host, family) in self._families_with_flows
        a0, b0 = (1.6, 0.4) if has_flow else (0.7, 1.3)
        if st is None:
            excl = a0 / (a0 + b0)
            leaf_r = (1.0 / 1.3) * (1.0 if is_leaf else 0.5)
            return excl, 0.0, 0.5 if has_flow else 0.0, leaf_r

        n_ids = st.n_ids
        excl = (st.n_single + a0) / (n_ids + a0 + b0)
        shared_rate = st.n_multi / max(n_ids, 1)
        denom = max(min(st.total_reqs, 32), 1)
        diversity = min(1.0, n_ids / denom)
        leaf_base = (st.leaf_obs + 1.0) / (st.leaf_obs + st.non_leaf_obs + 1.3)
        leaf_r = leaf_base if is_leaf else 0.5 * leaf_base
        return excl, shared_rate, diversity, leaf_r

    def _migrate_opaque_to_ephemeral(self, host: str, old_opq: str, eph_subj: str) -> None:
        if old_opq == eph_subj:
            return
        # 1. Migrate capabilities
        fams = self._opaque_caps_idx.pop((host, old_opq), None)
        if fams:
            for fam in list(fams):
                old_caps = self._session_caps.pop((old_opq, host, fam), None)
                if not old_caps:
                    continue
                ek = (eph_subj, host, fam)
                ecaps = self._session_caps.get(ek)
                if ecaps is None:
                    if len(self._session_caps) >= self.max_sessions:
                        self._session_caps.popitem(last=False)
                    ecaps = OrderedDict()
                    self._session_caps[ek] = ecaps
                for oid in old_caps:
                    if oid not in ecaps and len(ecaps) >= self.max_ids_per_session:
                        ecaps.popitem(last=False)
                    ecaps[oid] = None
                    ecaps.move_to_end(oid)

        # 2. Migrate ownership sets
        okeys = self._opaque_owners_idx.pop((host, old_opq), None)
        if okeys:
            for fam, oid in list(okeys):
                owners = self._id_owners.get((host, fam, oid))
                if owners and old_opq in owners:
                    owners.discard(old_opq)
                    if len(owners) < 4:
                        owners.add(eph_subj)
                st = self.privacy_model._stats.get((host, fam))
                if st:
                    subs = st.id_owners_2xx.get(oid)
                    if subs and old_opq in subs:
                        old_n = len(subs)
                        subs.discard(old_opq)
                        if len(subs) < 4:
                            subs.add(eph_subj)
                        new_n = len(subs)
                        if old_n >= 2 and new_n == 1:
                            st.n_multi = max(0, st.n_multi - 1)
                            st.n_single += 1
                    rsubs = st.raw_2xx_principals.get(oid)
                    if rsubs and old_opq in rsubs:
                        rsubs.discard(old_opq)
                        if len(rsubs) < 4:
                            rsubs.add(eph_subj)

        # 3. Migrate recent response tokens
        old_rmap = self._recent_response_tokens.pop((old_opq, host), None)
        if old_rmap:
            ek_r = (eph_subj, host)
            ermap = self._recent_response_tokens.get(ek_r)
            if ermap is None:
                if len(self._recent_response_tokens) >= self.max_sessions:
                    self._recent_response_tokens.popitem(last=False)
                ermap = OrderedDict()
                self._recent_response_tokens[ek_r] = ermap
            for tok, meta in old_rmap.items():
                if tok not in ermap and len(ermap) >= self.max_ids_per_session:
                    ermap.popitem(last=False)
                ermap[tok] = meta

        # 4. Migrate token issuer sets
        ikeys = self._opaque_issuers_idx.pop((host, old_opq), None)
        if ikeys:
            for tok, p_rt, spath in list(ikeys):
                pmap = self._token_issuers.get((host, tok))
                if pmap:
                    subs = pmap.get((p_rt, spath))
                    if subs and old_opq in subs:
                        subs.discard(old_opq)
                        if len(subs) < 4:
                            subs.add(eph_subj)

    def _record_accepted_opaque(self, host: str, tclient: str, raw_bp: str) -> str:
        """Track 2xx-accepted opaque token on (host, tclient); auto-promote to ephemeral mode on >=2."""
        self._opaque_to_tclient[(host, raw_bp)] = tclient
        if len(self._opaque_to_tclient) > self.max_sessions * 4:
            self._opaque_to_tclient.popitem(last=False)
        else:
            self._opaque_to_tclient.move_to_end((host, raw_bp))

        ck = (host, tclient)
        ops = self._tclient_opaques.get(ck)
        if ops is None:
            if len(self._tclient_opaques) >= self.max_sessions:
                self._tclient_opaques.popitem(last=False)
            ops = OrderedDict()
            self._tclient_opaques[ck] = ops
        else:
            self._tclient_opaques.move_to_end(ck)

        if raw_bp not in ops and len(ops) >= 64:
            ops.popitem(last=False)
        ops[raw_bp] = None
        ops.move_to_end(raw_bp)

        if len(ops) >= 2:
            ec = self._host_ephemeral_clients.get(host)
            if ec is None:
                if len(self._host_ephemeral_clients) >= self.max_routes:
                    self._host_ephemeral_clients.popitem(last=False)
                ec = set()
                self._host_ephemeral_clients[host] = ec
            if len(ec) < 512:
                ec.add(tclient)
            eph_subj = _ephemeral_subject(host, tclient)
            for opq in list(ops.keys()):
                self._migrate_opaque_to_ephemeral(host, opq, eph_subj)
            return eph_subj
        return raw_bp

    def extract_request_object_ids_with_meta(self, event: RequestEvent) -> list[_SlotExtraction]:
        """Extract prefix-scoped (slot_family, obj_id, is_leaf, is_query) slots from path & query."""
        if is_static_asset(event.method, event.path, event.query):
            return []
        rt = event.route_template
        if not rt:
            rt, _ = normalize_route(event.path)
        host = event.host.lower()
        route_fam = resource_family(rt)
        subject = self._capability_subject(event)
        recent = self._recent_response_tokens.get((subject, host)) if subject else None

        out: list[_SlotExtraction] = []
        seen_pairs: set[tuple[str, str]] = set()
        seen_ids: set[str] = set()

        raw_path = event.path.split("?", 1)[0]
        if raw_path and raw_path != "/":
            path_segs = [s for s in raw_path.split("/") if s]
            dyn_flags: list[bool] = []
            for seg in path_segs:
                is_issued = bool(
                    (recent is not None and seg in recent)
                    or (host, seg) in self._token_issuers
                )
                dyn_flags.append(_is_dynamic_segment(seg) or is_issued)

            last_dyn_idx = -1
            for idx, flag in enumerate(dyn_flags):
                if flag:
                    last_dyn_idx = idx

            for idx, seg in enumerate(path_segs):
                if not dyn_flags[idx]:
                    continue
                is_issued = bool(
                    (recent is not None and seg in recent)
                    or (host, seg) in self._token_issuers
                )
                cleaned = seg if is_issued else _clean_obj_id(seg)
                if not cleaned or cleaned in seen_ids:
                    continue
                prefix_static = [path_segs[i] for i in range(idx) if not dyn_flags[i]]
                slot_fam = "/" + "/".join(prefix_static) if prefix_static else "/"
                pair = (slot_fam, cleaned)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    seen_ids.add(cleaned)
                    out.append(
                        _SlotExtraction(
                            family=slot_fam,
                            obj_id=cleaned,
                            is_leaf=(idx == last_dyn_idx),
                            is_terminal=(idx == len(path_segs) - 1),
                        )
                    )

        if event.query:
            for k, v in urllib.parse.parse_qsl(event.query, keep_blank_values=False):
                if k.lower() in API_TOKEN_QUERY_KEYS:
                    continue
                c = _clean_obj_id(v)
                if not c or c in seen_ids:
                    continue
                slot_fam = f"{route_fam}?{k.lower()}"
                is_known = bool(
                    (recent is not None and c in recent)
                    or (host, c) in self._token_issuers
                    or (host, slot_fam, c) in self._id_owners
                )
                is_strong_shape = bool(
                    "-" in c
                    or len(c) >= 8
                    or (c.isdigit() and int(c) >= 100)
                )
                if is_known or is_strong_shape:
                    seen_ids.add(c)
                    seen_pairs.add((slot_fam, c))
                    out.append(_SlotExtraction(family=slot_fam, obj_id=c, is_leaf=True, is_query=True))
        return out

    def extract_request_object_ids(self, event: RequestEvent) -> list[tuple[str, str]]:
        """Extract prefix-scoped (slot_family, obj_id) pairs from request path and query."""
        return [(x.family, x.obj_id) for x in self.extract_request_object_ids_with_meta(event)]

    def _grant_capability(self, subject: str, host: str, family: str, obj_id: str, tclient: str = "") -> None:
        if not subject or not obj_id:
            return
        sk = (subject, host, family)
        caps = self._session_caps.get(sk)
        if caps is None:
            if len(self._session_caps) >= self.max_sessions:
                self._session_caps.popitem(last=False)
            caps = OrderedDict()
            self._session_caps[sk] = caps
        else:
            self._session_caps.move_to_end(sk)

        is_new = obj_id not in caps
        if is_new and len(caps) >= self.max_ids_per_session:
            caps.popitem(last=False)
        caps[obj_id] = None
        caps.move_to_end(obj_id)

        ok = (host, family, obj_id)
        owners = self._id_owners.get(ok)
        if owners is None:
            if len(self._id_owners) >= self.max_sessions * 4:
                self._id_owners.popitem(last=False)
            owners = set()
            self._id_owners[ok] = owners
        else:
            self._id_owners.move_to_end(ok)
        if len(owners) < 4:
            owners.add(subject)

        if _is_opaque_subject(subject):
            cset = self._opaque_caps_idx.setdefault((host, subject), set())
            if len(cset) < 128:
                cset.add(family)
            oset = self._opaque_owners_idx.setdefault((host, subject), set())
            if len(oset) < max(self.max_ids_per_session, 256):
                oset.add((family, obj_id))
            if len(self._opaque_caps_idx) > self.max_sessions:
                self._opaque_caps_idx.popitem(last=False)
            if len(self._opaque_owners_idx) > self.max_sessions:
                self._opaque_owners_idx.popitem(last=False)

        self._record_slot_owner_2xx(host, family, obj_id, subject, verified_ok=True, tclient=tclient)
        if is_new:
            self.capabilities_granted_total += 1
        fk_flow = (host, family)
        self._families_with_flows[fk_flow] = None
        if len(self._families_with_flows) > self.max_routes * 4:
            self._families_with_flows.popitem(last=False)
        else:
            self._families_with_flows.move_to_end(fk_flow)

    def _record_recent_token(
        self,
        subject: str,
        host: str,
        producer_route: str,
        struct_path: str,
        token_val: str,
        ts: float,
    ) -> None:
        self._record_token_freq(host, token_val)
        rk = (subject, host)
        rmap = self._recent_response_tokens.get(rk)
        if rmap is None:
            if len(self._recent_response_tokens) >= self.max_sessions:
                self._recent_response_tokens.popitem(last=False)
            rmap = OrderedDict()
            self._recent_response_tokens[rk] = rmap
        else:
            self._recent_response_tokens.move_to_end(rk)
        if token_val not in rmap and len(rmap) >= self.max_ids_per_session:
            rmap.popitem(last=False)
        rmap[token_val] = (producer_route, struct_path, ts)
        rmap.move_to_end(token_val)

        tk = (host, token_val)
        pmap = self._token_issuers.get(tk)
        if pmap is None:
            if len(self._token_issuers) >= self.max_sessions * 4:
                self._token_issuers.popitem(last=False)
            pmap = OrderedDict()
            self._token_issuers[tk] = pmap
        else:
            self._token_issuers.move_to_end(tk)
        pk = (producer_route, struct_path)
        if pk in pmap or len(pmap) < 16:
            subs = pmap.setdefault(pk, set())
            if len(subs) < 4:
                subs.add(subject)

        if _is_opaque_subject(subject):
            iset = self._opaque_issuers_idx.setdefault((host, subject), set())
            if len(iset) < max(self.max_ids_per_session, 256):
                iset.add((token_val, producer_route, struct_path))
            if len(self._opaque_issuers_idx) > self.max_sessions:
                self._opaque_issuers_idx.popitem(last=False)

    def _bump_edge_confirmation(self, host: str, producer_route: str, struct_path: str, family: str) -> None:
        ek = (host, producer_route, struct_path, family)
        cnt = self._edge_confirmations.get(ek, 0) + 1
        self._edge_confirmations[ek] = cnt
        if len(self._edge_confirmations) > self.max_routes * 8:
            self._edge_confirmations.popitem(last=False)
        else:
            self._edge_confirmations.move_to_end(ek)

    def _discover_value_flow(
        self,
        subject: str,
        host: str,
        family: str,
        obj_id: str,
        now: float,
        tclient: str = "",
    ) -> bool:
        """Promote obj_id if this principal (or same-tclient accepted opaque token) received it."""
        candidate_subjects = [subject]
        if tclient and _is_opaque_subject(subject):
            for opq in self._tclient_opaques.get((host, tclient), ()):
                if opq != subject:
                    candidate_subjects.append(opq)

        existing_owners = self._id_owners.get((host, family, obj_id))
        if existing_owners and not any(self._is_same_principal(host, subject, o, tclient) for o in existing_owners):
            return False

        for cand in candidate_subjects:
            rmap = self._recent_response_tokens.get((cand, host))
            if not rmap:
                continue
            hit = rmap.get(obj_id)
            if hit is None:
                continue
            producer_route, struct_path, issued_ts = hit
            if (now - issued_ts) > self.flow_token_ttl_sec:
                continue

            fk = (host, producer_route, struct_path)
            targets = self._flow_edges.get(fk)
            if targets is None:
                if len(self._flow_edges) >= self.max_routes * 4:
                    self._flow_edges.popitem(last=False)
                targets = set()
                self._flow_edges[fk] = targets
            else:
                self._flow_edges.move_to_end(fk)
            if len(targets) < 64:
                targets.add(family)
            self._bump_edge_confirmation(host, producer_route, struct_path, family)

            self._grant_capability(subject, host, family, obj_id, tclient=tclient)
            for tok, (p_rt, s_path, tok_ts) in list(rmap.items()):
                if tok != obj_id and p_rt == producer_route and s_path == struct_path and (now - tok_ts) <= self.flow_token_ttl_sec:
                    self._grant_capability(subject, host, family, tok, tclient=tclient)
            return True
        return False

    def _issuer_signals(
        self,
        host: str,
        family: str,
        obj_id: str,
        subject: str,
        tclient: str,
        eff_bits: float,
    ) -> tuple[float, float]:
        """Return (confirmed_flow_exclusive_issuer, unconfirmed_issuer_uniqueness)."""
        pmap = self._token_issuers.get((host, obj_id))
        if not pmap:
            return 0.0, 0.0

        all_subs: set[str] = set()
        confirmed_affinity = 0.0
        for (p_rt, s_path), subs in pmap.items():
            all_subs.update(subs)
            if len(all_subs) > 1:
                return 0.0, 0.0
            cnt = self._edge_confirmations.get((host, p_rt, s_path, family), 0)
            if cnt > 0:
                aff = (cnt + 1.0) / (cnt + 2.0)
                if aff > confirmed_affinity:
                    confirmed_affinity = aff
            elif s_path.startswith("header."):
                confirmed_affinity = max(confirmed_affinity, 0.67)

        if len(all_subs) != 1:
            return 0.0, 0.0
        only = next(iter(all_subs))
        if self._is_same_principal(host, subject, only, tclient):
            return 0.0, 0.0

        if confirmed_affinity > 0.0:
            return confirmed_affinity, 0.0

        # Smooth logistic function of empirical token surprisal (no magic cliff on bare ints)
        z = (eff_bits - 32.0) / 6.0
        z = max(-20.0, min(20.0, z))
        uniq = 1.0 / (1.0 + math.exp(-z))
        return 0.0, uniq

    def _has_same_principal_cap(self, subject: str, host: str, family: str, obj_id: str, tclient: str) -> bool:
        caps = self._session_caps.get((subject, host, family))
        if caps is not None and obj_id in caps:
            return True
        if tclient and _is_opaque_subject(subject):
            for opq in self._tclient_opaques.get((host, tclient), ()):
                if opq != subject:
                    ocaps = self._session_caps.get((opq, host, family))
                    if ocaps is not None and obj_id in ocaps:
                        return True
        return False

    def has_any_family_capability(self, event: RequestEvent) -> bool:
        if not self.enabled:
            return False
        subject = self._capability_subject(event)
        if not subject:
            return False
        host = event.host.lower()
        check_fams: list[str] = [resource_family(event.route_template or event.path)]
        for x in self.extract_request_object_ids_with_meta(event):
            if x.family not in check_fams:
                check_fams.append(x.family)
        for family in check_fams:
            if self._session_caps.get((subject, host, family)):
                return True
            prefix = family + "/"
            for (s, h, f), caps in self._session_caps.items():
                if s == subject and h == host and f.startswith(prefix) and caps:
                    return True
        return False

    def _prune_resolved_id(self, wk: str, host: str, family: str, obj_id: str) -> None:
        fams = [family]
        if "/" in family:
            cur = family
            while "/" in cur:
                cur = cur.rsplit("/", 1)[0]
                if cur:
                    fams.append(cur)
        for fam in fams:
            udq = self._unseen_window.get((wk, host, fam))
            if udq:
                kept_u = [item for item in udq if item[1] != obj_id]
                if len(kept_u) != len(udq):
                    udq.clear()
                    udq.extend(kept_u)
            edq = self._error_window.get((wk, host, fam))
            if edq:
                kept_e = [item for item in edq if item[1] != obj_id]
                if len(kept_e) != len(edq):
                    edq.clear()
                    edq.extend(kept_e)

    def has_granted_capability(self, event: RequestEvent, obj_id: str) -> bool:
        """Return True when obj_id was already granted to this principal via capability or value-flow."""
        if not self.enabled or not obj_id:
            return False
        subject = self._capability_subject(event)
        if not subject:
            return False
        host = event.host.lower()
        tclient = self._transport_client(event)
        now = float(event.ts)

        fams: list[str] = [resource_family(event.route_template or event.path)]
        for x in self.extract_request_object_ids_with_meta(event):
            if x.obj_id == obj_id and x.family not in fams:
                fams.insert(0, x.family)
        for fam in fams:
            if self._has_same_principal_cap(subject, host, fam, obj_id, tclient):
                return True
            if self._discover_value_flow(subject, host, fam, obj_id, now, tclient=tclient):
                return True
        return False

    def _compute_bola_score(self, feats: tuple[float, ...]) -> tuple[float, float]:
        """Return (p_bola, threshold) using configured scorer ('bayesian', 'gbdt', or 'hybrid')."""
        if self.scorer == "gbdt" and self._gbdt_booster is not None:
            return self._gbdt_booster.predict_one(feats), self.gbdt_threshold
        f0, f1, f2, f3, f4, f5, f6, f7, f8, _f9, _f10, _f11 = feats
        # Model A: Empirical-Bayes graphical posterior (avoids double-counting slot shared_rate f5
        # when an object has a direct exclusive owner f1 on an explicitly private route f8).
        p_owner = max(f1, 0.96 * f2, 0.90 * f3 * (1.0 - 0.85 * f5))
        if f1 >= 1.0:
            slot_prior = max(f4, 0.65 * f8 * (1.0 - 0.35 * f5))
        else:
            slot_prior = f4 * (1.0 - 0.65 * f5)
        p_private_slot = f8 * slot_prior * (0.50 + 0.50 * max(f6, f2, f1, f7))
        p_bayes = f0 * p_owner * p_private_slot
        if self.scorer == "hybrid" and self._gbdt_booster is not None:
            p_gbdt = self._gbdt_booster.predict_one(feats)
            r_b = max(0.0, p_bayes / max(1e-6, self.bola_posterior_threshold))
            r_g = max(0.0, p_gbdt / max(1e-6, self.gbdt_threshold))
            return min(1.0, 0.50 * math.sqrt(r_b * r_g)), 0.50
        return p_bayes, self.bola_posterior_threshold

    def score_request(self, event: RequestEvent) -> tuple[float, list[Reason]]:
        """Evaluate request for cross-owner BOLA or unseen sequential ID enumeration."""
        if not self.enabled:
            return 0.0, []
        slots = self.extract_request_object_ids_with_meta(event)
        if not slots:
            return 0.0, []

        subject, principal_stability = self._resolve_subject(event)
        host = event.host.lower()
        tclient = self._transport_client(event)
        is_write = event.method.upper() in _WRITE_METHODS
        now = float(event.ts)
        has_auth = self._has_auth_signal(event)
        is_static_ext = has_static_asset_extension(event.path)
        wk = self._window_key(event, subject)
        max_score = 0.0
        reasons: list[Reason] = []
        has_leaf_or_query = any(s.is_leaf or s.is_query for s in slots)
        enum_target_slots = {id(s) for s in slots if (s.is_leaf or s.is_query)} if has_leaf_or_query else {id(s) for s in slots}

        for slot_idx, slot in enumerate(slots):
            family = slot.family
            obj_id = slot.obj_id
            self.privacy_model.observe_request(host, family, has_auth, is_leaf=slot.is_leaf)

            has_cap = False
            if subject:
                has_cap = self._has_same_principal_cap(subject, host, family, obj_id, tclient)
                if not has_cap:
                    has_cap = self._discover_value_flow(subject, host, family, obj_id, now, tclient=tclient)

            has_parent_scope = False
            if subject and slot_idx > 0:
                for pslot in slots[:slot_idx]:
                    if pslot.family != family and family.startswith(pslot.family.rstrip("/") + "/"):
                        if self._has_same_principal_cap(subject, host, pslot.family, pslot.obj_id, tclient):
                            has_parent_scope = True
                            break
                        pst = self.privacy_model._stats.get((host, pslot.family))
                        praw = pst.raw_2xx_principals.get(pslot.obj_id) if pst else None
                        if praw and any(self._is_same_principal(host, subject, s, tclient) for s in praw):
                            has_parent_scope = True
                            break

            is_subcollection_post = (
                event.method.upper() == "POST"
                and not slot.is_terminal
                and not slot.is_query
            )

            excl_post, shared_rate, diversity, leaf_ratio = self._slot_stats_features(host, family, slot.is_leaf)
            has_flow = (host, family) in self._families_with_flows
            privacy_post = self.privacy_model.privacy_posterior(
                host,
                family,
                excl_post,
                is_static_ext=is_static_ext,
                has_confirmed_flow=has_flow,
            )

            st = self.privacy_model._stats.get((host, family))
            raw_2xx = st.raw_2xx_principals.get(obj_id) if st else None
            eff_shared_thr = (
                max(2, self.shared_owner_threshold - 1)
                if (is_subcollection_post and has_parent_scope)
                else self.shared_owner_threshold
            )
            obj_shared = bool(raw_2xx and len(raw_2xx) >= eff_shared_thr)

            owners = self._id_owners.get((host, family, obj_id))
            other_owners = [o for o in (owners or set()) if not self._is_same_principal(host, subject, o, tclient)]
            direct_excl = 1.0 if (subject and not has_cap and not obj_shared and owners and len(owners) == 1 and len(other_owners) == 1) else 0.0

            freq = self._host_token_freq.get((host, obj_id), 1)
            eff_bits = _token_info_bits(obj_id, freq)

            confirmed_issuer = 0.0
            unconfirmed_uniq = 0.0
            if subject and not has_cap and not obj_shared and direct_excl == 0.0:
                confirmed_issuer, unconfirmed_uniq = self._issuer_signals(
                    host, family, obj_id, subject, tclient, eff_bits
                )

            has_owner_candidate = bool(
                principal_stability > 0.0
                and not has_cap
                and not obj_shared
                and (direct_excl > 0.0 or confirmed_issuer > 0.0 or unconfirmed_uniq >= 0.05)
            )

            p_bola = 0.0
            thr = self.gbdt_threshold if self.scorer == "gbdt" else self.bola_posterior_threshold
            existing_victims = 0
            prior_err_pre = 0
            if has_owner_candidate:
                existing_victims = len(self._cross_owner_victims.get((wk, host), ()))
                err_dq_pre = self._error_window.get((wk, host, family))
                cutoff_pre = now - self.unseen_enum_window_sec
                prior_err_pre = sum(1 for ts_e, _, _ in (err_dq_pre or ()) if ts_e >= cutoff_pre)
                if not is_write:
                    target_write = 0.0
                elif is_subcollection_post:
                    target_write = 0.15 if has_parent_scope else (0.55 if slot.is_leaf else 0.25)
                else:
                    target_write = 1.0 if slot.is_leaf else 0.25
                feats: tuple[float, ...] = (
                    principal_stability,
                    direct_excl,
                    confirmed_issuer,
                    unconfirmed_uniq,
                    excl_post,
                    shared_rate,
                    diversity,
                    leaf_ratio,
                    privacy_post,
                    min(1.0, eff_bits / 64.0),
                    target_write,
                    min(1.0, 0.55 * existing_victims + 0.20 * prior_err_pre),
                )
                if self._feature_hook is not None:
                    self._feature_hook(feats, {"host": host, "family": family, "object_id": obj_id, "event": event})
                p_bola, thr = self._compute_bola_score(feats)

            is_cross_owner = bool(has_owner_candidate and p_bola >= thr)

            if is_cross_owner:
                collab_subpost = is_subcollection_post and has_parent_scope and prior_err_pre == 0
                if collab_subpost and existing_victims == 0:
                    self._record_slot_owner_2xx(host, family, obj_id, subject, verified_ok=False, tclient=tclient)
                    continue
                vk = (wk, host)
                victims = self._cross_owner_victims.get(vk)
                if victims is None:
                    if len(self._cross_owner_victims) >= self.max_sessions:
                        self._cross_owner_victims.popitem(last=False)
                    victims = set()
                    self._cross_owner_victims[vk] = victims
                else:
                    self._cross_owner_victims.move_to_end(vk)
                if len(victims) < 64:
                    victims.add((family, obj_id))
                v_cnt = len(victims)

                self.bola_detections_total += 1
                direct_write_block = (
                    is_write
                    and not (is_subcollection_post and prior_err_pre == 0)
                    and (
                        (slot.is_leaf and slot.is_terminal)
                        or event.method.upper() in {"PUT", "PATCH", "DELETE"}
                        or p_bola >= 0.72
                    )
                )
                if direct_write_block or v_cnt >= 2:
                    sc = 0.90 if is_write else 0.88
                    code = "CAPABILITY_CROSS_OWNER_BOLA"
                else:
                    sc = 0.42
                    code = "CAPABILITY_CROSS_OWNER_BOLA_SINGLE"

                max_score = max(max_score, sc)
                reasons.append(
                    Reason(
                        engine="capability",
                        code=code,
                        score=sc,
                        detail=(
                            f"Unauthorized {'write' if is_write else 'access'} to object {obj_id} on "
                            f"{event.route_template or event.path} (p_bola={p_bola:.2f}, scorer={self.scorer}, "
                            f"victims={max(1, v_cnt)}, privacy={privacy_post:.2f}, excl={excl_post:.2f})"
                        ),
                        evidence={
                            "family": family,
                            "object_id": obj_id,
                            "write": is_write,
                            "is_leaf": slot.is_leaf,
                            "is_terminal": slot.is_terminal,
                            "route": event.route_template or event.path[:200],
                            "other_owners": len(other_owners),
                            "victims": max(1, v_cnt),
                            "privacy": round(float(privacy_post), 3),
                            "exclusivity": round(float(excl_post), 3),
                            "shared_rate": round(float(shared_rate), 3),
                            "surprisal_bits": round(float(eff_bits), 2),
                            "p_bola": round(float(p_bola), 4),
                            "scorer": self.scorer,
                            "samples": st.n_ids if st else 0,
                            "subject": subject or "",
                        },
                    )
                )
                continue

            if subject and not is_static_ext and (has_cap or not owners or not other_owners):
                self._record_slot_owner_2xx(host, family, obj_id, subject, verified_ok=True, tclient=tclient)

            is_private_enum = privacy_post >= 0.50 and not is_static_ext
            if not has_cap and is_private_enum and id(slot) in enum_target_slots:
                ek = (wk, host, family)
                dq = self._unseen_window.get(ek)
                if dq is None:
                    if len(self._unseen_window) >= self.max_sessions:
                        self._unseen_window.popitem(last=False)
                    dq = deque(maxlen=64)
                    self._unseen_window[ek] = dq
                else:
                    self._unseen_window.move_to_end(ek)

                cutoff = now - self.unseen_enum_window_sec
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                dq.append((now, obj_id))

                distinct_ids: list[str] = []
                seen_id: set[str] = set()
                for _, oid in dq:
                    if oid not in seen_id:
                        seen_id.add(oid)
                        distinct_ids.append(oid)

                thresh = self.unseen_enum_threshold if subject else self.unseen_enum_threshold + 2
                if len(distinct_ids) >= thresh:
                    by_pfx: dict[str, list[int]] = {}
                    for x in distinct_ids:
                        ord_pair = _extract_id_ordinal(x)
                        if ord_pair is not None:
                            by_pfx.setdefault(ord_pair[0], []).append(ord_pair[1])
                    seq_steps = 0
                    for vals in by_pfx.values():
                        vals.sort()
                        seq_steps += sum(
                            1
                            for i in range(1, len(vals))
                            if 0 < (vals[i] - vals[i - 1]) <= self.sequential_step_max
                        )
                    err_dq = self._error_window.get(ek)
                    prior_errs = 0
                    n_403 = 0
                    if err_dq:
                        while err_dq and err_dq[0][0] < cutoff:
                            err_dq.popleft()
                        prior_errs = len(err_dq)
                        n_403 = sum(1 for _, _, st_code in err_dq if st_code == 403)
                    succ_dq = self._success_window.get(ek)
                    n_2xx_fam = 0
                    if succ_dq:
                        while succ_dq and succ_dq[0][0] < cutoff:
                            succ_dq.popleft()
                        n_2xx_fam = len(succ_dq)
                    h_dq = self._host_success_window.get((wk, host))
                    n_2xx_host = 0
                    if h_dq:
                        while h_dq and h_dq[0] < cutoff:
                            h_dq.popleft()
                        n_2xx_host = len(h_dq)
                    victim_count = len(self._cross_owner_victims.get((wk, host), ())) if subject else 0

                    skip_crypto_probe = (
                        n_403 == 0
                        and victim_count == 0
                        and seq_steps == 0
                        and bool(self._session_caps.get((subject, host, family)) if subject else False)
                        and all(id_entropy_bits(x) >= 96.0 for x in distinct_ids)
                    )
                    p_404_slot = self.privacy_model.slot_404_prior(host, family)
                    n_404 = max(0, prior_errs - n_403)
                    host_prior_2xx = 0.35 * min(n_2xx_host, 12) if (n_403 == 0 and seq_steps == 0 and victim_count == 0) else 0.0
                    n_trials_eff = float(n_2xx_fam + prior_errs) + host_prior_2xx
                    p_miss_client = (prior_errs + 0.25) / (n_trials_eff + 1.25)
                    p_base = p_404_slot * (n_404 / float(max(1, prior_errs))) if prior_errs > 0 else p_404_slot
                    delta_err = max(0.0, (p_miss_client - p_base) / (1.0 - p_base + 1e-6))
                    conf_n = 1.0 - math.exp(-float(prior_errs) / 2.5)
                    seq_density = seq_steps / float(max(1, len(distinct_ids) - 1))
                    has_flow = (host, family) in self._families_with_flows
                    e_seq = seq_density if (seq_steps >= 2 and (has_flow or prior_errs >= 2)) else (0.25 * seq_density)
                    e_authz = min(1.0, 0.45 * n_403 + 0.65 * victim_count)
                    priv_eff = min(1.0, 0.35 + 0.65 * privacy_post)
                    raw_ev = min(
                        1.0,
                        0.62 * (delta_err * conf_n)
                        + 0.48 * e_seq
                        + 0.52 * e_authz
                        + 0.18 * min(1.0, max(0, prior_errs - 3) / 6.0) * delta_err,
                    )
                    p_enum = priv_eff * raw_ev

                    if not skip_crypto_probe and p_enum >= self.enum_posterior_threshold:
                        sc = min(0.92, 0.74 + 0.45 * (p_enum - self.enum_posterior_threshold))
                        max_score = max(max_score, sc)
                        self.enum_detections_total += 1
                        reasons.append(
                            Reason(
                                engine="capability",
                                code="CAPABILITY_UNSEEN_ID_ENUM",
                                score=sc,
                                detail=(
                                    f"Enumerated {len(distinct_ids)} unseen object IDs on "
                                    f"{event.route_template or event.path} (p_enum={p_enum:.2f}, seq_steps={seq_steps}, "
                                    f"errors={prior_errs}, 2xx={n_2xx_fam}, privacy={privacy_post:.2f})"
                                ),
                                evidence={
                                    "family": family,
                                    "route": event.route_template or event.path[:200],
                                    "distinct_ids": len(distinct_ids),
                                    "ids": sorted(map(str, distinct_ids))[:20],
                                    "threshold": thresh,
                                    "seq_steps": seq_steps,
                                    "prior_errors": prior_errs,
                                    "n_403": n_403,
                                    "client_2xx": n_2xx_fam,
                                    "host_2xx": n_2xx_host,
                                    "route_404_prior": round(float(p_404_slot), 4),
                                    "p_enum": round(float(p_enum), 4),
                                    "victims": victim_count,
                                    "privacy": round(float(privacy_post), 3),
                                    "subject": subject or "",
                                },
                            )
                        )

        return max_score, reasons

    def observe_response(
        self,
        event: RequestEvent,
        *,
        response_headers: dict[str, str] | None = None,
        response_body: str | bytes = "",
        content_type: str = "",
        content_encoding: str = "",
    ) -> None:
        """Learn response-granted capabilities via Value-Flow discovery, 2xx principal stability, and 403/404 feedback."""
        if not self.enabled:
            return
        host = event.host.lower()
        status = int(event.status)
        rt = event.route_template
        if not rt:
            rt, _ = normalize_route(event.path)
        route_fam = resource_family(rt)
        slots = self.extract_request_object_ids_with_meta(event)

        if response_headers:
            target_fams = {route_fam} | {s.family for s in slots}
            for tf in target_fams:
                self.privacy_model.observe_response_headers(host, tf, response_headers)

        raw_bp = event.bearer_principal or ""
        subject, _ = self._resolve_subject(event)
        tclient = self._transport_client(event)

        has_leaf_or_query = any(s.is_leaf or s.is_query for s in slots)
        target_slots = [s for s in slots if (s.is_leaf or s.is_query)] if has_leaf_or_query else slots

        if status in (403, 404):
            if target_slots:
                wk = self._window_key(event, subject)
                now = float(event.ts)
                cutoff = now - self.unseen_enum_window_sec
                h_dq = self._host_success_window.get((wk, host))
                host_2xx = 0
                if h_dq:
                    while h_dq and h_dq[0] < cutoff:
                        h_dq.popleft()
                    host_2xx = len(h_dq)
                for slot in target_slots:
                    if not (subject and self._has_same_principal_cap(subject, host, slot.family, slot.obj_id, tclient)):
                        ek = (wk, host, slot.family)
                        edq = self._error_window.get(ek)
                        if edq is None:
                            if len(self._error_window) >= self.max_sessions:
                                self._error_window.popitem(last=False)
                            edq = deque(maxlen=32)
                            self._error_window[ek] = edq
                        else:
                            self._error_window.move_to_end(ek)
                        edq.append((now, slot.obj_id, status))
                        if host_2xx >= 2:
                            st = self.privacy_model.get_or_create(host, slot.family, max_slots=max(4096, self.max_routes * 2))
                            if status == 403:
                                st.resp_403 += 1
                            else:
                                st.resp_404 += 1
            return

        if not (200 <= status < 309):
            return

        now = float(event.ts)
        is_static_ext = has_static_asset_extension(event.path)
        if 200 <= status < 300 and not is_static_ext:
            wk_s = self._window_key(event, subject)
            cutoff_s = now - self.unseen_enum_window_sec
            hk = (wk_s, host)
            hdq = self._host_success_window.get(hk)
            if hdq is None:
                if len(self._host_success_window) >= self.max_sessions:
                    self._host_success_window.popitem(last=False)
                hdq = deque(maxlen=64)
                self._host_success_window[hk] = hdq
            else:
                self._host_success_window.move_to_end(hk)
            while hdq and hdq[0] < cutoff_s:
                hdq.popleft()
            hdq.append(now)
            for slot in target_slots:
                sk = (wk_s, host, slot.family)
                sdq = self._success_window.get(sk)
                if sdq is None:
                    if len(self._success_window) >= self.max_sessions:
                        self._success_window.popitem(last=False)
                    sdq = deque(maxlen=64)
                    self._success_window[sk] = sdq
                else:
                    self._success_window.move_to_end(sk)
                while sdq and sdq[0][0] < cutoff_s:
                    sdq.popleft()
                sdq.append((now, slot.obj_id))
                st = self.privacy_model.get_or_create(host, slot.family, max_slots=max(4096, self.max_routes * 2))
                st.resp_2xx += 1

        # Record 2xx-accepted opaque token on (host, tclient) — auto-calibrates rotating nonces.
        if not event.actor_id and not event.session_id and _is_opaque_subject(raw_bp):
            subject = self._record_accepted_opaque(host, tclient, raw_bp)

        if not subject:
            return

        wk = self._window_key(event, subject)

        # Record raw 2xx principals per slot/object for empirical multi-user self-healing.
        if not is_static_ext:
            for slot_idx, slot in enumerate(slots):
                self._record_slot_owner_2xx(host, slot.family, slot.obj_id, subject, verified_ok=False, tclient=tclient)
                if (
                    200 <= status < 300
                    and event.method.upper() == "POST"
                    and not slot.is_terminal
                    and not slot.is_query
                    and slot_idx > 0
                ):
                    st_cur = self.privacy_model._stats.get((host, slot.family))
                    raw_cur = st_cur.raw_2xx_principals.get(slot.obj_id) if st_cur else None
                    stable_cur = [s for s in (raw_cur or ()) if not _is_opaque_subject(s)]
                    if len(stable_cur) >= 2:
                        has_par = False
                        for pslot in slots[:slot_idx]:
                            if pslot.family != slot.family and slot.family.startswith(pslot.family.rstrip("/") + "/"):
                                pst = self.privacy_model._stats.get((host, pslot.family))
                                praw = pst.raw_2xx_principals.get(pslot.obj_id) if pst else None
                                stable_par = [s for s in (praw or ()) if not _is_opaque_subject(s)]
                                if len(stable_par) >= 2 and any(self._is_same_principal(host, subject, s, tclient) for s in stable_par):
                                    has_par = True
                                    break
                        if has_par:
                            ok = (host, slot.family, slot.obj_id)
                            owners = self._id_owners.get(ok)
                            if owners is None:
                                if len(self._id_owners) >= self.max_sessions * 4:
                                    self._id_owners.popitem(last=False)
                                owners = set()
                                self._id_owners[ok] = owners
                            for s in stable_cur:
                                if len(owners) < 4:
                                    owners.add(s)
                            vset = self._cross_owner_victims.get((wk, host))
                            if vset is not None:
                                vset.discard((slot.family, slot.obj_id))
            for slot in target_slots:
                existing_owners = self._id_owners.get((host, slot.family, slot.obj_id))
                if not existing_owners or any(self._is_same_principal(host, subject, o, tclient) for o in existing_owners):
                    edq = self._error_window.get((wk, host, slot.family))
                    if edq:
                        kept_e = [item for item in edq if item[1] != slot.obj_id]
                        if len(kept_e) != len(edq):
                            edq.clear()
                            edq.extend(kept_e)

        # Positive creation/upsert ownership ONLY on the leaf path {id} (never parent containers).
        if not is_static_ext and (status == 201 or (event.method.upper() in ("POST", "PUT") and status in (200, 204))):
            for slot in slots:
                if not slot.is_leaf:
                    continue
                if status == 201 or id_entropy_bits(slot.obj_id) >= 96.0:
                    existing_owners = self._id_owners.get((host, slot.family, slot.obj_id))
                    allow_grant = (not existing_owners) if not slot.is_terminal else (
                        not existing_owners or any(self._is_same_principal(host, subject, o, tclient) for o in existing_owners)
                    )
                    if allow_grant:
                        self._grant_capability(subject, host, slot.family, slot.obj_id, tclient=tclient)
                        self._prune_resolved_id(wk, host, slot.family, slot.obj_id)

        tokens: list[tuple[str, str, str | None]] = []

        if response_headers:
            for hk in ("location", "content-location"):
                loc = response_headers.get(hk) or response_headers.get(hk.title()) or ""
                if loc:
                    for lfam, cid in _extract_slot_pairs_from_url(loc, route_fam):
                        tokens.append((f"header.{hk}", cid, lfam))
            if not content_type:
                content_type = response_headers.get("content-type") or response_headers.get("Content-Type") or ""
            if not content_encoding:
                content_encoding = response_headers.get("content-encoding") or response_headers.get("Content-Encoding") or ""

        body = response_body if response_body else event.response_body
        if body and not is_static_ext:
            for spath, tok in extract_response_tokens(
                body,
                content_type=content_type,
                content_encoding=content_encoding,
            ):
                tokens.append((spath, tok, None))

        for spath, tok, explicit_fam in tokens:
            cleaned = _clean_obj_id(tok)
            if not cleaned:
                continue
            self._record_recent_token(subject, host, rt, spath, cleaned, now)
            target_families = self._flow_edges.get((host, rt, spath))
            if target_families:
                for tfam in target_families:
                    self._grant_capability(subject, host, tfam, cleaned, tclient=tclient)
                    self._prune_resolved_id(wk, host, tfam, cleaned)
            elif spath.startswith("header."):
                tfam = explicit_fam or route_fam
                self._grant_capability(subject, host, tfam, cleaned, tclient=tclient)
                self._prune_resolved_id(wk, host, tfam, cleaned)
