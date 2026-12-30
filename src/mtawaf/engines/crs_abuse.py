"""Engine 1: Coraza PL2-4 ML Disambiguator + Short-Window Burst Abuse Detector."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import numpy as np

from mtawaf.normalizer import extract_payload_leaves, id_entropy_bits, is_static_asset, match_any_prefix_or_pattern, normalize_route, safe_log_snippet
from mtawaf.schema import Reason, RequestEvent

_ATTACK_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sqli", ("attack-sqli", "942")),
    ("xss", ("attack-xss", "941")),
    ("rce", ("attack-rce", "932", "933")),
    ("lfi", ("attack-lfi", "attack-rfi", "930", "931")),
    ("ssti", ("attack-injection-php", "java", "944", "934")),
    ("protocol", ("attack-protocol", "920", "921")),
    ("scanner", ("automation", "913", "custom-block", "blocklist", "scanner")),
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _special_char_ratio(text: str) -> float:
    if not text:
        return 0.0
    specials = sum(1 for ch in text if not ch.isalnum() and ch not in " ._/-")
    return specials / float(len(text))


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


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
    crs_hits: int = 0
    max_distinct_ids_per_actor: int = 0
    rule_counts: dict[int, int] = field(default_factory=dict)

    def update(self, max_leaf_len: float, max_ent: float, had_crs: bool, rule_ids: list[int]) -> None:
        self.n_events += 1
        delta = max_leaf_len - self.len_mean
        self.len_mean += delta / self.n_events
        self.len_m2 += delta * (max_leaf_len - self.len_mean)
        self.ent_mean += (max_ent - self.ent_mean) / self.n_events
        if had_crs:
            self.crs_hits += 1
        for rid in rule_ids:
            self.rule_counts[rid] = self.rule_counts.get(rid, 0) + 1

    def len_zscore(self, val: float) -> float:
        if self.n_events < 5:
            return 0.0
        var = self.len_m2 / max(1, self.n_events - 1)
        std = math.sqrt(max(var, 1.0))
        return max(0.0, (val - self.len_mean) / std)

    def known_fp_ratio(self, rule_ids: list[int]) -> float:
        if self.n_events < 5 or not rule_ids:
            return 0.0
        best = 0.0
        for rid in rule_ids:
            best = max(best, self.rule_counts.get(rid, 0) / float(self.n_events))
        return min(1.0, best)

    def max_rule_baseline_hits(self, rule_ids: list[int]) -> int:
        if not rule_ids:
            return 0
        return max((self.rule_counts.get(rid, 0) for rid in rule_ids), default=0)


class RouteBaselineStore:
    """Learns per-(host, route_template) normal payload shapes and noisy CRS priors."""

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

        if st.n_events >= 100 and not event.coraza.matched_rules:
            st.n_events += 1
            return

        leaves = extract_payload_leaves(event, max_leaves=12)
        max_len = float(max((len(v) for _, v in leaves), default=0))
        max_ent = float(max((_shannon_entropy(v) for _, v in leaves), default=0.0))
        rids = [rid for rid, _ in event.coraza.matched_rules]
        st.update(max_len, max_ent, bool(rids), rids)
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
                "crs_hits": st.crs_hits,
                "max_distinct_ids_per_actor": st.max_distinct_ids_per_actor,
                "rule_counts": {str(k): v for k, v in st.rule_counts.items()},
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
            crs_hits=int(row.get("crs_hits", 0)),
            max_distinct_ids_per_actor=int(row.get("max_distinct_ids_per_actor", 0)),
            rule_counts={int(k): int(v) for k, v in row.get("rule_counts", {}).items()},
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
                for rid, cnt in incoming.rule_counts.items():
                    if cnt > existing.rule_counts.get(rid, 0):
                        existing.rule_counts[rid] = cnt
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
                "crs_hits": st.crs_hits,
                "max_distinct_ids_per_actor": st.max_distinct_ids_per_actor,
                "rule_counts": {str(k): v for k, v in st.rule_counts.items()},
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
                crs_hits=int(row["crs_hits"]),
                max_distinct_ids_per_actor=int(row.get("max_distinct_ids_per_actor", 0)),
                rule_counts={int(k): int(v) for k, v in row.get("rule_counts", {}).items()},
            )
        return store


class PureNumpyBooster:
    """Lightweight pure-NumPy gradient-boosted stump/tree ensemble (binary log-loss)."""

    def __init__(
        self,
        n_estimators: int = 80,
        learning_rate: float = 0.15,
        max_depth: int = 1,
        min_leaf: int = 8,
        l2_reg: float = 1.0,
    ) -> None:
        self.n_estimators = n_estimators
        self.learning_rate = learning_rate
        self.max_depth = max(1, int(max_depth))
        self.min_leaf = max(1, int(min_leaf))
        self.l2_reg = float(l2_reg)
        self.base_logit: float = 0.0
        self.stumps: list[tuple[int, float, float, float]] = []  # (feat_idx, thr, left_val, right_val)
        # Flat list of nodes per tree when max_depth > 1:
        # internal node: (feat_idx, thr, left_node_idx, right_node_idx)
        # leaf node: (-1, leaf_val, -1, -1)
        self.trees: list[list[tuple[int, float, int, int]]] = []

    def _fit_tree(
        self,
        x: np.ndarray,
        grad: np.ndarray,
        hess: np.ndarray,
    ) -> list[tuple[int, float, int, int]]:
        nodes: list[tuple[int, float, int, int]] = []
        n_feats = x.shape[1]
        l2 = self.l2_reg
        min_leaf = self.min_leaf

        def _build(idx: np.ndarray, depth: int) -> int:
            g_sum = float(grad[idx].sum())
            h_sum = float(hess[idx].sum())
            leaf_val = g_sum / (h_sum + l2)
            if depth >= self.max_depth or len(idx) < 2 * min_leaf:
                nid = len(nodes)
                nodes.append((-1, leaf_val, -1, -1))
                return nid

            parent_gain = (g_sum * g_sum) / (h_sum + l2)
            best_gain = parent_gain + 1e-6
            best_split: tuple[int, float, np.ndarray, np.ndarray] | None = None
            x_sub = x[idx]
            g_sub = grad[idx]
            h_sub = hess[idx]

            for j in range(n_feats):
                col = x_sub[:, j]
                c_min = float(col.min())
                c_max = float(col.max())
                if c_max - c_min <= 1e-12:
                    continue
                qs = np.unique(np.quantile(col, np.linspace(0.05, 0.95, 13)))
                for thr in qs:
                    left_mask = col <= thr
                    n_left = int(left_mask.sum())
                    n_right = len(idx) - n_left
                    if n_left < min_leaf or n_right < min_leaf:
                        continue
                    gl = float(g_sub[left_mask].sum())
                    hl = float(h_sub[left_mask].sum())
                    gr = g_sum - gl
                    hr = h_sum - hl
                    gain = (gl * gl) / (hl + l2) + (gr * gr) / (hr + l2)
                    if gain > best_gain:
                        best_gain = gain
                        best_split = (j, float(thr), idx[left_mask], idx[~left_mask])

            if best_split is None:
                nid = len(nodes)
                nodes.append((-1, leaf_val, -1, -1))
                return nid

            j, thr, left_idx, right_idx = best_split
            nid = len(nodes)
            nodes.append((j, thr, -1, -1))
            l_id = _build(left_idx, depth + 1)
            r_id = _build(right_idx, depth + 1)
            nodes[nid] = (j, thr, l_id, r_id)
            return nid

        _build(np.arange(x.shape[0]), 0)
        return nodes

    @staticmethod
    def _eval_tree_vec(tree: list[tuple[int, float, int, int]], x: np.ndarray) -> np.ndarray:
        out = np.empty(x.shape[0], dtype=np.float64)
        for i in range(x.shape[0]):
            nid = 0
            row = x[i]
            while True:
                j, thr, l_id, r_id = tree[nid]
                if j < 0:
                    out[i] = thr
                    break
                nid = l_id if row[j] <= thr else r_id
        return out

    def fit(self, x: np.ndarray, y: np.ndarray) -> "PureNumpyBooster":
        x = np.asarray(x, dtype=np.float64)
        y = np.asarray(y, dtype=np.float64)
        pos_rate = float(np.clip(y.mean(), 1e-4, 1.0 - 1e-4))
        self.base_logit = math.log(pos_rate / (1.0 - pos_rate))
        f = np.full(len(y), self.base_logit, dtype=np.float64)
        self.stumps = []
        self.trees = []

        if self.max_depth > 1:
            for _ in range(self.n_estimators):
                p = 1.0 / (1.0 + np.exp(-np.clip(f, -20.0, 20.0)))
                grad = y - p
                hess = np.maximum(p * (1.0 - p), 1e-4)
                tree = self._fit_tree(x, grad, hess)
                if len(tree) == 1 and tree[0][0] < 0 and abs(tree[0][1]) < 1e-8:
                    break
                self.trees.append(tree)
                f += self.learning_rate * self._eval_tree_vec(tree, x)
            return self

        n_feats = x.shape[1]
        for _ in range(self.n_estimators):
            p = 1.0 / (1.0 + np.exp(-np.clip(f, -20.0, 20.0)))
            grad = y - p
            hess = np.maximum(p * (1.0 - p), 1e-4)

            best_gain = -1.0
            best_stump: tuple[int, float, float, float] | None = None

            for j in range(n_feats):
                col = x[:, j]
                qs = np.unique(np.quantile(col, np.linspace(0.05, 0.95, 11)))
                for thr in qs:
                    left = col <= thr
                    right = ~left
                    if not left.any() or not right.any():
                        continue
                    gl = float(grad[left].sum())
                    hl = float(hess[left].sum()) + self.l2_reg
                    gr = float(grad[right].sum())
                    hr = float(hess[right].sum()) + self.l2_reg
                    gain = (gl * gl) / hl + (gr * gr) / hr
                    if gain > best_gain:
                        best_gain = gain
                        best_stump = (j, float(thr), gl / hl, gr / hr)

            if best_stump is None:
                break
            j, thr, lv, rv = best_stump
            self.stumps.append(best_stump)
            step = np.where(x[:, j] <= thr, lv, rv)
            f += self.learning_rate * step
        return self

    def predict_one(self, feats: Any) -> float:
        """Pure-Python single-row probability prediction (zero NumPy allocation, <5 us)."""
        f = self.base_logit
        lr = self.learning_rate
        if self.trees:
            for tree in self.trees:
                nid = 0
                while True:
                    j, thr, l_id, r_id = tree[nid]
                    if j < 0:
                        f += lr * thr
                        break
                    nid = l_id if feats[j] <= thr else r_id
        else:
            for j, thr, lv, rv in self.stumps:
                f += lr * (lv if feats[j] <= thr else rv)
        if f > 20.0:
            f = 20.0
        elif f < -20.0:
            f = -20.0
        return 1.0 / (1.0 + math.exp(-f))

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        x = np.asarray(x, dtype=np.float64)
        if x.ndim == 1:
            x = x.reshape(1, -1)
        f = np.full(x.shape[0], self.base_logit, dtype=np.float64)
        if self.trees:
            for tree in self.trees:
                f += self.learning_rate * self._eval_tree_vec(tree, x)
        else:
            for j, thr, lv, rv in self.stumps:
                f += self.learning_rate * np.where(x[:, j] <= thr, lv, rv)
        return 1.0 / (1.0 + np.exp(-np.clip(f, -20.0, 20.0)))

    def save(self, path: str | Path) -> None:
        payload: dict[str, Any] = {
            "n_estimators": self.n_estimators,
            "learning_rate": self.learning_rate,
            "base_logit": self.base_logit,
            "stumps": self.stumps,
        }
        if self.max_depth > 1 or self.trees:
            payload["max_depth"] = self.max_depth
            payload["min_leaf"] = self.min_leaf
            payload["l2_reg"] = self.l2_reg
            payload["trees"] = self.trees
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "PureNumpyBooster":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        m = cls(
            n_estimators=d["n_estimators"],
            learning_rate=d["learning_rate"],
            max_depth=int(d.get("max_depth", 1)),
            min_leaf=int(d.get("min_leaf", 8)),
            l2_reg=float(d.get("l2_reg", 1.0)),
        )
        m.base_logit = float(d["base_logit"])
        m.stumps = [(int(j), float(t), float(l), float(r)) for j, t, l, r in d.get("stumps", [])]
        m.trees = [
            [(int(j), float(t), int(l), int(r)) for j, t, l, r in tree]
            for tree in d.get("trees", [])
        ]
        return m


_NOISY_ARGS_NAME_RCE_RULES: frozenset[int] = frozenset({932235, 932236, 932237, 932239})
_NOISY_PL2_SYNTAX_RULES: frozenset[int] = frozenset(
    {942120, 942430, 942440, 942450, 942380, 942200, 942260, 932236, 932260}
)
_PROTOCOL_VIOLATION_PL2_RULES: frozenset[int] = frozenset(
    {920271, 920272, 921110, 921120, 921130, 921140, 921150, 921151, 921160}
)
_SAFE_ARG_NAME_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,32}$")
_SYNTHETIC_JSON_KEY_RE = re.compile(r"^json(?:\.[A-Za-z0-9_-]{1,64}|\.\d+)+$")
_DANGEROUS_JSON_SEGMENTS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype", "$where", "$function", "$accumulator"})


def _is_synthetic_coraza_key_artifact(event: RequestEvent) -> bool:
    """True when CRS only matched flattened Coraza JSON key names on valid JSON with safe keys."""
    c = event.coraza
    if not c.matched_vars or not c.matched_rules:
        return False
    for mv in c.matched_vars:
        mvs = str(mv)
        if not mvs.upper().startswith("ARGS_NAMES:"):
            return False
        key_part = mvs.split(":", 1)[1]
        if not _SYNTHETIC_JSON_KEY_RE.match(key_part):
            return False
        segs = {seg.lower() for seg in key_part.split(".")}
        if segs & _DANGEROUS_JSON_SEGMENTS:
            return False
    body = event.body
    if body:
        try:
            json.loads(body)
        except Exception:
            return False
    for rid, _ in c.matched_rules:
        r = int(rid)
        if r < 900000 or (911000 <= r < 932000) or (944000 <= r < 945000) or r in _PL1_HARD_EXPLOIT_RULES:
            return False
    return True
_HTTP_URL_RE = re.compile(r"https?://[^\s<>\"'&]+", re.I)
_MULTI_PART_TLDS: frozenset[str] = frozenset(
    {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz"}
)
_ACTIVE_RFI_EXT_RE = re.compile(
    r"(?i)\.(?:svg|xml|php[34578]?|phtml|jsp[ax]?|asp[x]?|sh|py|pl|jar|war|txt)(?:$|[?#])"
)


def _registrable_domain(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("["):
        return ""
    h = h.split(":", 1)[0]
    if not h or "." not in h:
        return h
    try:
        ipaddress.ip_address(h)
        return ""
    except ValueError:
        pass
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _extract_candidate_urls(event: RequestEvent) -> list[str]:
    sources: list[str] = []
    if event.coraza.matched_data:
        sources.extend(str(md) for md in event.coraza.matched_data)
    if event.query:
        sources.append(urllib.parse.unquote(event.query))
    if event.body and len(event.body) <= 8192:
        sources.append(urllib.parse.unquote(event.body))
    urls: list[str] = []
    for src in sources:
        for m in _HTTP_URL_RE.finditer(urllib.parse.unquote(src) if "%" in src else src):
            urls.append(m.group(0))
    return urls


def _is_noisy_pl2_punct_only(rids: list[int]) -> bool:
    """True when all matched rules are known high-FP PL2 punctuation/short-word rules."""
    return bool(rids) and all(
        (942120 <= r <= 942520) or r in {941320, 932235, 932236, 932237, 932239, 932240, 932260}
        for r in rids
    )


def _is_notorious_pl2_fp(
    event: RequestEvent,
    payload_ml_score: float,
    payload_ml_inspected: bool,
    recent_crs_hits: int,
) -> bool:
    """Suppress universal, zero-signal CRS PL2 false positives when Engine 3 sees clean traffic."""
    c = event.coraza
    if c.blocked or c.listed_block or payload_ml_score >= 0.18 or recent_crs_hits >= 3:
        return False
    rids = [int(r[0]) for r in c.matched_rules]
    if not rids:
        return False
    # (0) Synthetic Coraza JSON key flattening artifact (valid JSON, safe identifier path)
    if _is_synthetic_coraza_key_artifact(event) and payload_ml_score < 0.08:
        return True
    # (d) Multi-rule PL2 punctuation/short-word collision (no PL1/LFI/RFI/protocol/932200) cleared decisively by Engine 3
    if (
        c.max_paranoia >= 2
        and all(pl >= 2 for pl in c.paranoia_levels)
        and _is_noisy_pl2_punct_only(rids)
        and payload_ml_inspected
        and payload_ml_score < 0.04
        and not event.coraza.body_errors
    ):
        from mtawaf.engines.payload_verifiers import verify_leaf

        leaves = extract_payload_leaves(event, max_leaves=16)
        non_hdr = [(z, v) for z, v in leaves if not z.startswith(("REQUEST_HEADERS:", "COOKIES:"))]
        if not any(verify_leaf(z, v).action == "confirm_attack" for z, v in non_hdr):
            return True
    # (e) PL2-only hits cleared decisively by Engine 3 (or formal verifiers / fenced docs)
    if (
        c.max_paranoia >= 2
        and all(pl >= 2 for pl in c.paranoia_levels)
        and payload_ml_inspected
        and payload_ml_score < 0.04
        and not event.coraza.body_errors
        and all((932000 <= r < 949000) or r in {931130, 920230} for r in rids)
    ):
        from mtawaf.engines.payload_verifiers import verify_leaf

        leaves = extract_payload_leaves(event, max_leaves=16)
        non_hdr = [(z, v) for z, v in leaves if not z.startswith(("REQUEST_HEADERS:", "COOKIES:"))]
        content_leaves = non_hdr or [(z, v) for z, v in leaves if z.startswith("COOKIES:")]
        if content_leaves:
            verdicts = [verify_leaf(z, v).action for z, v in content_leaves]
            if "confirm_attack" not in verdicts and (
                payload_ml_score < 0.01
                or all(va in {"suppress_benign", "soften_markup"} for va in verdicts)
                or any("```" in v for _, v in content_leaves)
            ):
                return True
    if c.total_score > 10:
        return False
    # (a) Unix short-word collisions strictly on ARGS_NAMES (e.g. ?id=, ?cat=, ?history=)
    if (
        all(r in _NOISY_ARGS_NAME_RCE_RULES for r in rids)
        and c.matched_vars
        and all(
            str(mv).upper().startswith("ARGS_NAMES:")
            and _SAFE_ARG_NAME_RE.match(str(mv).split(":", 1)[1]) is not None
            for mv in c.matched_vars
        )
    ):
        return True
    # (b) Same-site OAuth/logout redirect URLs matched solely by 931130
    if all(r == 931130 for r in rids):
        ev_reg = _registrable_domain(event.host)
        urls = _extract_candidate_urls(event)
        if ev_reg and urls:
            all_same = True
            for u in urls:
                try:
                    pu = urllib.parse.urlsplit(u)
                except ValueError:
                    all_same = False
                    break
                if "@" in pu.netloc or not pu.hostname:
                    all_same = False
                    break
                u_reg = _registrable_domain(pu.hostname)
                if not u_reg or u_reg != ev_reg:
                    all_same = False
                    break
            if all_same:
                return True
    # (c) Single-rule PL2 syntax/prose noise cleared decisively by Engine 3
    if (
        c.max_paranoia >= 2
        and c.total_score <= 5
        and len(rids) == 1
        and rids[0] in _NOISY_PL2_SYNTAX_RULES
        and payload_ml_inspected
        and payload_ml_score < 0.08
    ):
        return True
    return False


def _is_high_signal_pl2_tp(
    event: RequestEvent,
    fp_prior: float,
    *,
    payload_ml_score: float = 0.0,
    payload_ml_inspected: bool = False,
) -> float:
    """Boost high-signal PL2 protocol and cross-domain exploit RFI/SSRF catches on untrusted traffic."""
    if event.client_kind != "other" or fp_prior >= 0.20 or is_static_asset(event.method, event.path, event.query):
        return 0.0
    rids = [int(r[0]) for r in event.coraza.matched_rules]
    if not rids:
        return 0.0
    if any(r in _PROTOCOL_VIOLATION_PL2_RULES for r in rids):
        return 0.64
    if 931130 in rids or 931131 in rids:
        from mtawaf.engines.payload_verifiers import verify_ssrf_target

        ev_reg = _registrable_domain(event.host)
        ml_cleared = payload_ml_inspected and payload_ml_score < 0.02
        for u in _extract_candidate_urls(event):
            try:
                pu = urllib.parse.urlsplit(u)
            except ValueError:
                continue
            u_reg = _registrable_domain(pu.hostname or "")
            is_ip = False
            try:
                if pu.hostname:
                    ipaddress.ip_address(pu.hostname)
                    is_ip = True
            except ValueError:
                is_ip = False
            is_foreign = is_ip or (bool(u_reg) and bool(ev_reg) and u_reg != ev_reg)
            if not is_foreign:
                continue
            try:
                port = pu.port
            except ValueError:
                return 0.72
            has_nonstd_port = port is not None and port not in (80, 443)
            has_nested_url = "http://" in pu.path.lower() or "https://" in pu.path.lower() or "http://" in pu.query.lower() or "https://" in pu.query.lower()
            if (
                "@" in pu.netloc
                or is_ip
                or ".." in u
                or _ACTIVE_RFI_EXT_RE.search(u) is not None
                or verify_ssrf_target("ARGS_GET:url", u).action == "confirm_attack"
            ):
                return 0.72
            if (has_nonstd_port or has_nested_url) and not ml_cleared:
                return 0.72
    return 0.0


_PL1_PROSE_COLLISION_RULES: frozenset[int] = frozenset({942190, 942100, 932125, 932105, 941160})
_PL1_HARD_EXPLOIT_RULES: frozenset[int] = frozenset({932160, 932170, 932171, 933210, 941360})
_JSON_AST_LFI_TOKENS: tuple[str, ...] = (
    "..", "/etc/", "/proc/", "/.env", "/.git", "/.svn", "/.aws",
    ".htaccess", ".htpasswd", "\\etc\\", "cmd.exe", "win.ini",
)


def _is_coraza_json_dotkey_lfi_mirage(event: RequestEvent) -> bool:
    """True when CRS 930120/930130 is a mirage caused by Coraza flattening nested JSON keys with dots."""
    c = event.coraza
    if not any(int(r[0]) in {930120, 930130} for r in c.matched_rules):
        return False
    mvars = [str(mv).upper() for mv in (c.matched_vars or ())]
    if not any(mv.startswith("ARGS_NAMES:JSON.") for mv in mvars):
        return False
    if any(mv.startswith(("REQUEST_URI", "REQUEST_FILENAME", "FILES")) for mv in mvars):
        return False
    body = event.body
    if not body:
        return False
    try:
        parsed = json.loads(body)
    except Exception:
        return False
    if not isinstance(parsed, (dict, list)):
        return False
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    seen_nodes = 0
    while stack:
        node, depth = stack.pop()
        seen_nodes += 1
        if seen_nodes > 512 or depth > 16:
            return False
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    return False
                kl = k.lower()
                if kl.startswith(".") or any(tok in kl for tok in _JSON_AST_LFI_TOKENS):
                    return False
                stack.append((v, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, str):
            vl = node.lower()
            if vl.startswith(".") or any(tok in vl for tok in _JSON_AST_LFI_TOKENS):
                return False
    return True


def _is_empty_body_920180_fp(event: RequestEvent, recent_crs_hits: int) -> bool:
    """RFC 9113 empty-body invariant for CRS 920180 on verified 0-byte requests without Transfer-Encoding."""
    c = event.coraza
    if not c.matched_rules or c.listed_block or c.body_errors or recent_crs_hits >= 3:
        return False
    if not all(int(r[0]) == 920180 for r in c.matched_rules):
        return False
    if event.body or event.raw_body:
        return False
    if int(getattr(event, "bytes_received", 0) or 0) > 0:
        return False
    if any(k.lower() == "transfer-encoding" for k in (event.headers or {})):
        return False
    if not all(str(d).strip() in ("", "0") for d in (c.matched_data or ())):
        return False
    return True


def _can_arbitrate_pl1_syntax_fp(
    event: RequestEvent,
    payload_ml_score: float,
    payload_ml_inspected: bool,
    recent_crs_hits: int,
) -> bool:
    """Return True when Engine 3 or structural markup verification clears a CRS PL1 syntax FP."""
    c = event.coraza
    if c.listed_block or c.body_errors or recent_crs_hits >= 3 or payload_ml_score >= 0.08 or not c.matched_rules:
        return False
    rids = [int(r[0]) for r in c.matched_rules]
    if c.paranoia_levels and len(c.paranoia_levels) == len(c.matched_rules):
        pl1_rids = [int(r[0]) for r, pl in zip(c.matched_rules, c.paranoia_levels) if int(pl) <= 1]
    elif c.blocked or c.pl1_score > 0:
        pl1_rids = list(rids)
    else:
        pl1_rids = []
    if not pl1_rids:
        return False
    eff_pl1_score = int(c.pl1_score) if c.pl1_score > 0 else (5 * len(pl1_rids))

    if _is_coraza_json_dotkey_lfi_mirage(event):
        n_stripped = sum(1 for r in pl1_rids if r in {930120, 930130})
        rids = [r for r in rids if r not in {930120, 930130}]
        pl1_rids = [r for r in pl1_rids if r not in {930120, 930130}]
        eff_pl1_score = max(0, eff_pl1_score - 5 * n_stripped)
        if not pl1_rids:
            if not (payload_ml_inspected and payload_ml_score < 0.04):
                return False
            from mtawaf.engines.payload_verifiers import verify_leaf

            leaves_chk = extract_payload_leaves(event, max_leaves=16)
            non_hdr_chk = [(z, v) for z, v in leaves_chk if not z.startswith(("REQUEST_HEADERS:", "COOKIES:"))]
            return not any(verify_leaf(z, v).action == "confirm_attack" for z, v in non_hdr_chk)

    if 932130 in rids and not (
        len(pl1_rids) == 1
        and eff_pl1_score <= 5
        and payload_ml_inspected
        and payload_ml_score < 0.004
    ):
        return False

    # Never override static probes, LFI/RFI, critical CMDi/PHP/XSS/Java RCE, or HTTP smuggling rules.
    ct_low = ""
    for hk, hv in (event.headers or {}).items():
        if hk.lower() == "content-type":
            ct_low = hv.split(";", 1)[0].strip().lower()
            break
    pl_by_rid: dict[int, int] = {}
    if c.paranoia_levels and len(c.paranoia_levels) == len(c.matched_rules):
        for r, pl in zip(c.matched_rules, c.paranoia_levels):
            pl_by_rid[int(r[0])] = int(pl)
    from mtawaf.engines.payload_verifiers import verify_graphql_safety, verify_leaf, verify_markup_safety

    leaves = extract_payload_leaves(event, max_leaves=16)
    non_hdr_leaves = [(z, v) for z, v in leaves if not z.startswith(("REQUEST_HEADERS:", "COOKIES:"))]
    content_leaves = non_hdr_leaves or [(z, v) for z, v in leaves if z.startswith("COOKIES:")]
    cookie_only_crs = bool(c.matched_vars) and all(
        str(mv).upper().startswith(("REQUEST_COOKIES:", "REQUEST_COOKIES_NAMES:")) for mv in c.matched_vars
    )

    for r in rids:
        if r < 900000 or (930000 <= r < 932000 and not (r == 931130 and pl_by_rid.get(r, 1) >= 2)) or (944000 <= r < 945000) or r in _PL1_HARD_EXPLOIT_RULES:
            return False
        if 911000 <= r < 930000:
            if r == 920420:
                if ct_low not in {"image/svg+xml", "text/plain"}:
                    return False
            elif r == 920230 and pl_by_rid.get(r, 1) >= 2:
                continue
            elif r == 921150 and non_hdr_leaves and all(verify_graphql_safety(v).action == "suppress_benign" for _, v in non_hdr_leaves):
                continue
            else:
                return False

    if any(verify_leaf(z, v).action == "confirm_attack" for z, v in content_leaves):
        return False

    # (0) Synthetic Coraza JSON key flattening artifact (valid JSON, safe identifier path)
    if _is_synthetic_coraza_key_artifact(event) and payload_ml_score < 0.08:
        return True

    # (a) Verified clean markup (XML/SOAP/HTML/SVG with zero active sinks) or benign GraphQL/PHP scalar
    if (
        event.body
        and event.body.lstrip("\ufeff \t\r\n").startswith("<")
        and verify_markup_safety(event.body).action == "soften_markup"
        and payload_ml_score < 0.08
    ):
        return True
    if non_hdr_leaves:
        leaf_verdicts = [verify_leaf(z, v).action for z, v in non_hdr_leaves]
        if all(va == "suppress_benign" for va in leaf_verdicts) and payload_ml_score < 0.08:
            return True
    markup_leaves = [(z, v) for z, v in non_hdr_leaves if v.lstrip("\ufeff \t\r\n").startswith("<")]
    if markup_leaves and all(verify_markup_safety(v).action == "soften_markup" for _, v in markup_leaves):
        if payload_ml_score < 0.08:
            return True

    # If 920420 or PL1 931130 fired on a non-markup body, keep blocking.
    if 920420 in rids or any(r == 931130 and pl_by_rid.get(r, 1) <= 1 for r in rids):
        return False

    # (b) Fenced Markdown code documentation cleared decisively by Engine 3
    if (
        eff_pl1_score <= 15
        and payload_ml_inspected
        and payload_ml_score < 0.04
        and any("```" in v for _, v in non_hdr_leaves)
    ):
        return True

    # (c0) Multi-rule syntax-only PL1 hits decisively cleared by Engine 3 (and zero confirm_attack verifiers)
    if (
        eff_pl1_score <= (30 if cookie_only_crs else 15)
        and payload_ml_inspected
        and payload_ml_score < 0.004
    ):
        return True

    # (c) Uncorroborated lone PL1 rule cleared decisively by Engine 3 (rule-ID-agnostic)
    if (
        len(pl1_rids) == 1
        and eff_pl1_score <= 5
        and payload_ml_inspected
        and payload_ml_score < 0.015
    ):
        return True

    # (c2) Single-rule PL1 prose keyword collision cleared decisively by Engine 3
    if (
        len(pl1_rids) == 1
        and eff_pl1_score <= 5
        and pl1_rids[0] in _PL1_PROSE_COLLISION_RULES
        and payload_ml_inspected
        and payload_ml_score < 0.03
    ):
        return True

    return False


def _is_syntax_only_crs(rids: list[int]) -> bool:
    """True when all matched rules are payload-syntax rules (932xxx-948xxx), never protocol/LFI/RFI."""
    return bool(rids) and all(932000 <= r < 949000 for r in rids)


class CrsDisambiguator:
    """Scores Coraza PL1-4 signals + route baselines to separate real exploits from FPs."""

    FEATURE_DIM = 26

    def __init__(
        self,
        route_baselines: RouteBaselineStore | None = None,
        booster: PureNumpyBooster | None = None,
        onnx_path: str | Path | None = None,
    ) -> None:
        self.route_baselines = route_baselines or RouteBaselineStore()
        self.booster = booster
        self._ort_sess = None
        if onnx_path and Path(onnx_path).exists():
            try:
                import onnxruntime as ort  # type: ignore

                self._ort_sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
            except Exception:
                self._ort_sess = None

    def save_bundle(self, out_dir: str | Path, manifest: dict[str, Any] | None = None) -> Path:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        if self.booster is not None:
            self.booster.save(out / "crs_booster.json")
        (out / "route_baselines.json").write_text(
            json.dumps(self.route_baselines.to_dict(), indent=2) + "\n",
            encoding="utf-8",
        )
        if manifest is not None:
            (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return out

    @classmethod
    def load_bundle(cls, bundle_dir: str | Path, *, route_baselines: RouteBaselineStore | None = None) -> "CrsDisambiguator":
        bdir = Path(bundle_dir)
        rb_path = bdir / "route_baselines.json"
        if route_baselines is not None:
            rb = route_baselines
        elif rb_path.exists():
            rb = RouteBaselineStore.from_dict(json.loads(rb_path.read_text(encoding="utf-8")))
        else:
            rb = RouteBaselineStore()
        booster_path = bdir / "crs_booster.json"
        booster = PureNumpyBooster.load(booster_path) if booster_path.exists() else None
        onnx_path = bdir / "crs_disambiguator.onnx"
        return cls(route_baselines=rb, booster=booster, onnx_path=onnx_path if onnx_path.exists() else None)

    def extract_features(
        self,
        event: RequestEvent,
        recent_4xx_rate: float = 0.0,
        recent_crs_hits: int = 0,
        payload_ml_score: float = 0.0,
    ) -> np.ndarray:
        c = event.coraza
        feats = np.zeros(self.FEATURE_DIM, dtype=np.float32)

        rids = [rid for rid, _ in c.matched_rules]
        pl_counts = {1: 0, 2: 0, 3: 0, 4: 0}
        for pl in c.paranoia_levels:
            if pl in pl_counts:
                pl_counts[pl] += 1

        feats[0] = min(float(c.total_score), 50.0) / 10.0
        feats[1] = float(len(rids))
        feats[2] = float(pl_counts[1])
        feats[3] = float(pl_counts[2])
        feats[4] = float(pl_counts[3] + pl_counts[4])
        feats[5] = 1.0 if c.blocked else 0.0
        feats[6] = 1.0 if c.listed_block else 0.0
        feats[7] = float(len(c.body_errors))

        # Attack category breadth
        tags_str = " ".join(c.tags).lower()
        rids_str = " ".join(str(r) for r in rids)
        cat_hits = 0
        for _, markers in _ATTACK_CATEGORIES:
            if any(m in tags_str or m in rids_str for m in markers):
                cat_hits += 1
        feats[8] = float(cat_hits)

        # Leaf lexical features
        leaves = extract_payload_leaves(event, max_leaves=12)
        non_ua = [v for z, v in leaves if "User-Agent" not in z]
        inspect_vals = non_ua or [v for _, v in leaves]
        max_len = float(max((len(v) for v in inspect_vals), default=0))
        max_ent = float(max((_shannon_entropy(v) for v in inspect_vals), default=0.0))
        max_spec = float(max((_special_char_ratio(v) for v in inspect_vals), default=0.0))

        feats[9] = min(max_len, 2048.0) / 256.0
        feats[10] = max_ent / 8.0
        feats[11] = max_spec
        feats[12] = 1.0 if (event.query or event.body) else 0.0

        # Route baseline context
        route = event.route_template or normalize_route(event.path)[0]
        rb = self.route_baselines.get(event.host, route)
        feats[13] = rb.len_zscore(max_len) if rb else 0.0
        feats[14] = rb.known_fp_ratio(rids) if rb else 0.0
        feats[15] = 1.0 if event.client_kind == "regular" else 0.0
        feats[16] = 1.0 if event.client_kind == "internal" else 0.0
        feats[17] = float(recent_4xx_rate)
        feats[18] = float(min(recent_crs_hits, 20)) / 5.0
        feats[19] = 1.0 if is_static_asset(event.method, event.path, event.query) else 0.0
        feats[20] = float(payload_ml_score)
        feats[21] = 1.0 if (rids and all(920000 <= r < 930000 for r in rids)) else 0.0
        feats[22] = 1.0 if (200 <= event.status < 300) else 0.0
        feats[23] = 1.0 if event.status >= 400 else 0.0
        feats[24] = 1.0 if (event.geo is not None and event.geo.is_vpn_or_dc) else 0.0
        feats[25] = math.log1p(float(rb.max_rule_baseline_hits(rids) if rb else 0)) / 5.0
        return feats

    def score(
        self,
        event: RequestEvent,
        *,
        recent_4xx_rate: float = 0.0,
        recent_crs_hits: int = 0,
        payload_ml_score: float = 0.0,
        payload_ml_inspected: bool = False,
    ) -> tuple[float, list[Reason]]:
        c = event.coraza
        if not c.matched_rules and c.total_score == 0 and not c.blocked and not c.listed_block and not c.body_errors:
            return 0.0, []

        if c.listed_block:
            sample = safe_log_snippet(c.matched_data[0], 180) if c.matched_data else ""
            suffix = f", matched={sample!r}" if sample else ""
            return 0.98, [
                Reason(
                    engine="crs_disambiguator",
                    code="CORAZA_INLINE_BLOCK",
                    score=0.98,
                    detail=f"Coraza blocked request (score={c.total_score}, rules={[r[0] for r in c.matched_rules[:4]]}{suffix})",
                    sample=sample,
                    evidence=coraza_evidence(c),
                )
            ]

        if c.blocked:
            if _is_empty_body_920180_fp(event, recent_crs_hits):
                return 0.15, []
            if _can_arbitrate_pl1_syntax_fp(event, payload_ml_score, payload_ml_inspected, recent_crs_hits):
                return 0.20, []
            eff_pl1_score = int(c.pl1_score) if c.pl1_score > 0 else max(5, int(c.total_score))
            sample = safe_log_snippet(c.matched_data[0], 180) if c.matched_data else ""
            suffix = f", matched={sample!r}" if sample else ""
            return 0.98, [
                Reason(
                    engine="crs_disambiguator",
                    code="CORAZA_INLINE_BLOCK",
                    score=0.98,
                    detail=f"Coraza blocked request (score={c.total_score}, rules={[r[0] for r in c.matched_rules[:4]]}{suffix})",
                    sample=sample,
                    evidence={**coraza_evidence(c), "pl1_score": eff_pl1_score, "payload_ml_score": round(float(payload_ml_score), 4)},
                )
            ]

        feats = self.extract_features(
            event,
            recent_4xx_rate=recent_4xx_rate,
            recent_crs_hits=recent_crs_hits,
            payload_ml_score=payload_ml_score,
        )

        if self._ort_sess is not None:
            in_name = self._ort_sess.get_inputs()[0].name
            out = self._ort_sess.run(None, {in_name: feats.reshape(1, -1)})
            prob = float(np.asarray(out[-1]).reshape(-1)[-1])
        elif self.booster is not None:
            prob = float(self.booster.predict_proba(feats)[0])
            if event.client_kind in {"regular", "internal"} and c.total_score < 5 and payload_ml_score < 0.25:
                prob = min(prob, 0.35)
        else:
            # Interpretable calibrated fallback heuristic when no GBDT is loaded yet
            fp_prior = float(feats[14])
            regular_bonus = 0.18 if event.client_kind in {"regular", "internal"} else 0.0
            proto_2xx_adj = 0.12 if (feats[21] > 0.5 and feats[22] > 0.5 and feats[24] < 0.5) else 0.0
            dc_adj = 0.10 if feats[24] > 0.5 else 0.0
            raw = (
                0.28 * min(c.total_score, 15) / 10.0
                + 0.22 * min(len(c.matched_rules), 4) / 2.0
                + 0.15 * float(feats[8]) / 2.0
                + 0.20 * float(feats[11])
                + 0.25 * payload_ml_score
                + dc_adj
                - 0.45 * fp_prior
                - regular_bonus
                - proto_2xx_adj
            )
            prob = max(0.0, min(0.99, raw))

        # Combine with selective payload ML if payload ML strongly confirms or denies
        rb = self.route_baselines.get(event.host, event.route_template or normalize_route(event.path)[0])
        rids = [r[0] for r in c.matched_rules]
        baseline_rule_hits = rb.max_rule_baseline_hits(rids) if rb else 0
        if payload_ml_score >= 0.75:
            prob = max(prob, 0.78 + 0.20 * (payload_ml_score - 0.75) / 0.25)
        elif (
            (
                payload_ml_score < 0.25 and c.total_score < 10
                or (
                    payload_ml_inspected
                    and _is_syntax_only_crs(rids)
                    and payload_ml_score < 0.15
                    and c.total_score <= 15
                )
            )
            and (
                feats[14] >= 0.35
                or (event.client_kind in {"regular", "internal"} and baseline_rule_hits >= 3)
                or (event.client_kind in {"regular", "internal"} and feats[19] >= 0.5)
            )
        ):
            # Known-FP route/rule (or static asset on regular/internal traffic) & payload ML sees benign syntax -> suppress FP
            prob = min(prob, 0.20)
        elif (
            payload_ml_inspected
            and payload_ml_score < 0.12
            and c.max_paranoia >= 2
            and _is_syntax_only_crs(rids)
            and c.total_score <= 10
            and recent_4xx_rate < 0.25
            and recent_crs_hits < 3
            and event.client_kind in {"regular", "internal"}
        ):
            # Unseen PL2+ syntax-only hit from a proven regular/internal client where Engine 3 strongly cleared the payload
            prob = min(prob, 0.25)

        if _is_notorious_pl2_fp(event, payload_ml_score, payload_ml_inspected, recent_crs_hits):
            prob = min(prob, 0.22)
        else:
            prob = max(
                prob,
                _is_high_signal_pl2_tp(
                    event,
                    float(feats[14]),
                    payload_ml_score=payload_ml_score,
                    payload_ml_inspected=payload_ml_inspected,
                ),
            )

        reasons: list[Reason] = []
        if prob >= 0.40:
            rids = [r[0] for r in c.matched_rules[:5]]
            sample = safe_log_snippet(c.matched_data[0], 180) if c.matched_data else ""
            suffix = f", matched={sample!r}" if sample else ""
            reasons.append(
                Reason(
                    engine="crs_disambiguator",
                    code="CRS_PL2_EXPLOIT_CONFIRMED" if c.max_paranoia >= 2 else "CRS_ANOMALY_SCORED",
                    score=prob,
                    detail=f"CRS score={c.total_score}, max_PL={c.max_paranoia}, rules={rids}, fp_prior={feats[14]:.2f}{suffix}",
                    sample=sample,
                    evidence={**coraza_evidence(c), "probability": round(float(prob), 4), "fp_prior": round(float(feats[14]), 4),
                              "payload_ml_score": round(float(payload_ml_score), 4), "recent_4xx_rate": round(float(recent_4xx_rate), 3),
                              "recent_crs_hits": int(recent_crs_hits)},
                )
            )
        return float(np.clip(prob, 0.0, 1.0)), reasons



def coraza_evidence(c: Any) -> dict[str, Any]:
    """What Coraza reported for a request: rules with messages, matched variables and data."""
    from mtawaf.normalizer import safe_log_snippet

    return {
        "crs_score": int(c.total_score),
        "blocked": bool(c.blocked),
        "listed_block": bool(c.listed_block),
        "rules": [[int(rid), safe_log_snippet(str(msg), 120)] for rid, msg in c.matched_rules[:12]],
        "matched_vars": [safe_log_snippet(v, 80) for v in c.matched_vars[:8]],
        "matched_data": [safe_log_snippet(v, 240) for v in c.matched_data[:6]],
        "paranoia_levels": sorted(set(int(x) for x in c.paranoia_levels)),
        "body_errors": [safe_log_snippet(v, 160) for v in c.body_errors[:4]],
    }


def window_events(w: Any, now: float, pred: Any = None, since: float = 0.0, limit: int = 12) -> list[dict[str, Any]]:
    """The newest events of a client's window that count for a reason (newest first, capped)."""
    out: list[dict[str, Any]] = []
    for e in reversed(w.events):
        if e[0] < since:
            break
        if pred is not None and not pred(e):
            continue
        out.append({"age_s": round(now - e[0], 1), "method": e[6], "status": e[1], "route": e[2],
                    **({"id": e[3]} if e[3] else {}), **({"crs": e[4]} if e[4] else {}),
                    **({"host": e[7]} if len(e) > 7 and e[7] else {})})
        if len(out) >= limit:
            break
    return out

@dataclass
class _ActorWindow:
    events: deque[tuple[float, int, str, str, int, bool, str, str]] = field(default_factory=lambda: deque(maxlen=256))
    # (ts, status, route_template, resource_id, crs_score, is_login, method, host)
    n_4xx: int = 0
    n_5xx: int = 0
    n_crs: int = 0
    sum_crs: int = 0
    n_login_fail: int = 0

    def _dec(self, item: tuple[float, int, str, str, int, bool, str, str]) -> None:
        _, status, _, _, crs_score, is_login = item[:6]
        if 400 <= status < 500:
            self.n_4xx -= 1
        elif 500 <= status < 600:
            self.n_5xx -= 1
        if crs_score > 0:
            self.n_crs -= 1
            self.sum_crs -= crs_score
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
        crs_score: int,
        is_login: bool,
        method: str = "GET",
        host: str = "",
    ) -> None:
        evs = self.events
        if evs.maxlen is not None and len(evs) == evs.maxlen:
            self._dec(evs[0])
        evs.append((ts, status, route, res_id, crs_score, is_login, method.upper(), host.lower()))
        if 400 <= status < 500:
            self.n_4xx += 1
        elif 500 <= status < 600:
            self.n_5xx += 1
        if crs_score > 0:
            self.n_crs += 1
            self.sum_crs += crs_score
        if is_login and (status == 401 or status == 403):
            self.n_login_fail += 1


# The CRS score one Coraza hit counts for in a client's burst window when only the fact of
# the hit is known (a block answered before ext_proc, a Coraza log line): one critical rule.
CORAZA_HIT_SCORE = 5


class BurstAbuseTracker:
    """Short-window behavioral detector for fuzzing, IDOR, credential stuffing, and CRS probing."""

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
        self.low_crs_cnt = int(cfg.get("low_crs_accum_count", 4))
        self.low_crs_sum = int(cfg.get("low_crs_accum_sum", 8))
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
        return w.n_4xx / float(n), w.n_crs

    def distinct_route_ids(self, ip: str, route: str, now_ts: float) -> int:
        w = self._by_ip.get(ip)
        if w is None:
            return 0
        w.evict_before(now_ts - self.long_win)
        return len({e[3] for e in w.events if e[2] == route and e[3]})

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

        # 4. Repeated low-score CRS probing (global accumulator + set-theoretic cross-host rule)
        if w.n_crs >= self.low_crs_cnt and w.sum_crs >= self.low_crs_sum and event.client_kind != "regular":
            ev_host = event.host.lower()
            crs_hosts = {e[7] for e in w.events if len(e) > 7 and e[4] > 0 and e[7]}
            same_or_multi_host = (
                not crs_hosts
                or len(crs_hosts) >= 2
                or ev_host in crs_hosts
                or event.coraza.total_score > 0
                or event.coraza.blocked
                or event.coraza.listed_block
            )
            if same_or_multi_host:
                sc = min(0.85, 0.58 + 0.03 * w.n_crs)
                max_score = max(max_score, sc)
                reasons.append(
                    Reason(
                        engine="burst_abuse",
                        code="REPEATED_CRS_PROBING",
                        score=sc,
                        detail=f"{w.n_crs} CRS-flagged requests (total score={w.sum_crs}) from {event.client_ip}",
                        # The earlier requests that Coraza scored: this reason is
                        # about them, not about the request it is attached to.
                        evidence={"n_crs": w.n_crs, "sum_crs": w.sum_crs, "count_threshold": self.low_crs_cnt,
                                  "sum_threshold": self.low_crs_sum, "window_s": self.long_win,
                                  "this_request_crs": int(event.coraza.total_score),
                                  "crs_hosts": sorted(crs_hosts)[:10],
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
                if 500 <= e[1] < 600:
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
                                  "events": window_events(w, ts, lambda e: 500 <= e[1] < 600, since=cutoff_short)},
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

    def record_coraza_signal(self, client_ip: str, ts: float, route: str, coraza_score: int, host: str = "") -> None:
        """Record an out-of-band Coraza warning/block signal without duplicating access events."""
        if not client_ip or coraza_score <= 0:
            return
        w = self._get_win(client_ip)
        w.evict_before(ts - self.long_win)
        w.append_event(ts, 200, route, "", int(coraza_score), False, host=host)

    def score_and_update(
        self,
        event: RequestEvent,
        *,
        effective_crs_score: int | None = None,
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
        crs_val = event.coraza.total_score if effective_crs_score is None else int(effective_crs_score)

        cutoff_long = ts - self.long_win
        w.evict_before(cutoff_long)
        w.append_event(ts, event.status, route, res_id, crs_val, is_login, method=event.method.upper(), host=event.host)
        if is_login and event.tls_ja4:
            jq = self._get_ja4_win(event.tls_ja4)
            while jq and jq[0][0] < cutoff_long:
                jq.popleft()
            jq.append((ts, event.client_ip, event.status))

        return self._evaluate_window(event, w, route, res_id, is_login, host_5xx_rate=host_5xx_rate)


def prepare_crs_model_reload(
    current_dir: str,
    new_cfg: dict[str, Any] | None,
    live_baselines: RouteBaselineStore,
) -> tuple[bool, CrsDisambiguator | None, str]:
    """Load an updated Engine 1 GBDT off-lock if model_dir changed, keeping live route baselines."""
    c = new_cfg or {}
    new_dir = str(c.get("model_dir") or c.get("gbdt_model_path") or "").strip()
    if new_dir == current_dir:
        return False, None, current_dir
    if not new_dir:
        return True, CrsDisambiguator(route_baselines=live_baselines), ""
    if not Path(new_dir).exists():
        raise FileNotFoundError(f"crs_abuse model_dir does not exist: {new_dir}")
    dis = CrsDisambiguator.load_bundle(new_dir, route_baselines=live_baselines)
    return True, dis, new_dir
