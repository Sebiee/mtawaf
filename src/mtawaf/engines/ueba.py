"""Engine 2: Account / Session / Client UEBA Profiler (Geo-Velocity + JA4 + Markov Workflow + Volume)."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mtawaf.geo import haversine_km
from mtawaf.normalizer import is_static_asset, match_any_prefix_or_pattern, normalize_route
from mtawaf.schema import Reason, RequestEvent

_SEQ_LEN = 16
_SEQ_FEAT_DIM = 14
_LOG_DT_DENOM = math.log(601.0)
_RECON_HINT_RE = re.compile(
    r"(?i)(?:^|/)(?:admin|actuator|debug|internal|swagger|openapi|api-docs|graphql|graphiql|console|server-status|server-info|phpinfo|metrics|config|backup|dump|export|\.well-known/(?:security|openid)|v1/admin|manage)(?:/|$|\.)"
)
_SESSION_LIFECYCLE_ROUTE_RE = re.compile(
    r"(?i)(?:^|/)(?:timeout|logout|signout|logged[-_]?out|session[-_]?expired)(?:/|$|\.)"
)
_PASSIVE_DOC_DOWNLOAD_RE = re.compile(
    r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|odt|ods|odp|epub|rtf|mp4|webm|mp3|wav|avi|mov|msi|dmg|pkg|deb|rpm|apk|ipa)$"
)
_BULK_DUMP_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:export|dump|backup|admin|users/all|database|db)(?:/|$|-|_|\.)"
)


def _is_passive_document_download(method: str, path: str, route_low: str) -> bool:
    if method.upper() not in {"GET", "HEAD"}:
        return False
    clean_p = path.split("?", 1)[0].split(";", 1)[0]
    if not _PASSIVE_DOC_DOWNLOAD_RE.search(clean_p):
        return False
    return not bool(_BULK_DUMP_PATH_RE.search(route_low))


@dataclass(slots=True)
class ActorProfile:
    entity_key: str
    event_count: int = 0
    last_ts: float = 0.0
    last_ip: str = ""
    last_country: str = ""
    last_lat: float | None = None
    last_lon: float | None = None
    last_asn: int | None = None
    last_ja4: str = ""
    last_route: str = ""
    seen_countries: set[str] = field(default_factory=set)
    seen_asns: set[int] = field(default_factory=set)
    seen_ja4s: set[str] = field(default_factory=set)
    route_counts: dict[str, int] = field(default_factory=dict)
    transitions: dict[str, dict[str, int]] = field(default_factory=dict)
    # Online log2(bytes_sent + 1) Welford stats
    bytes_n: int = 0
    bytes_log_mean: float = 0.0
    bytes_log_m2: float = 0.0
    bytes_max: int = 0
    # Ephemeral cold-start session window:
    # (ts, method, route, status, route_surprisal, path_depth, query_arity, is_recon_hint, was_blocked)
    session_events: deque[tuple[float, str, str, int, float, int, int, bool, bool]] = field(default_factory=lambda: deque(maxlen=16))


@dataclass(slots=True)
class HostModel:
    """Bounded empirical host model for information-theoretic cold-start novelty scoring."""

    n_events: int = 0
    dc_events: int = 0
    method_route_counts: dict[tuple[str, str], int] = field(default_factory=dict)
    asn_counts: dict[int, int] = field(default_factory=dict)
    country_counts: dict[str, int] = field(default_factory=dict)
    route_bytes_n: dict[str, int] = field(default_factory=dict)
    route_bytes_max: dict[str, int] = field(default_factory=dict)
    header_counts: dict[str, int] = field(default_factory=dict)
    header_max_len: dict[str, int] = field(default_factory=dict)
    route_content_types: dict[str, set[str]] = field(default_factory=dict)
    route_encodings: dict[str, set[str]] = field(default_factory=dict)
    route_write_counts: dict[str, int] = field(default_factory=dict)
    n_5xx: int = 0
    n_total_responses: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    seen_clients: set[str] = field(default_factory=set)

    def observe(
        self,
        method: str,
        route: str,
        asn: int | None,
        country: str,
        is_dc: bool,
        bytes_sent: int = 0,
        client_key: str = "",
        ts: float = 0.0,
    ) -> None:
        self.n_events += 1
        if is_dc:
            self.dc_events += 1
        if ts > 0.0:
            self.first_ts = ts if (self.first_ts == 0.0 or ts < self.first_ts) else self.first_ts
            if ts > self.last_ts:
                self.last_ts = ts
        if client_key and (client_key in self.seen_clients or len(self.seen_clients) < 64):
            self.seen_clients.add(client_key)
        mr = (method, route)
        if mr in self.method_route_counts or len(self.method_route_counts) < 4096:
            self.method_route_counts[mr] = self.method_route_counts.get(mr, 0) + 1
        if asn is not None and (asn in self.asn_counts or len(self.asn_counts) < 4096):
            self.asn_counts[asn] = self.asn_counts.get(asn, 0) + 1
        if country and (country in self.country_counts or len(self.country_counts) < 256):
            self.country_counts[country] = self.country_counts.get(country, 0) + 1
        if bytes_sent > 0 and (route in self.route_bytes_n or len(self.route_bytes_n) < 4096):
            self.route_bytes_n[route] = self.route_bytes_n.get(route, 0) + 1
            prev_max = self.route_bytes_max.get(route, 0)
            if bytes_sent > prev_max:
                self.route_bytes_max[route] = bytes_sent

    def observe_status(self, status: int) -> None:
        self.n_total_responses += 1
        if 500 <= status < 600:
            self.n_5xx += 1

    def baseline_5xx_rate(self) -> float:
        if self.n_total_responses < 50:
            return 0.0
        return self.n_5xx / float(self.n_total_responses)

    def observe_envelope(
        self,
        method: str,
        route: str,
        headers: dict[str, str],
        body_len: int = 0,
    ) -> None:
        if not headers:
            return
        is_write = method in {"POST", "PUT", "PATCH"}
        if is_write and (route in self.route_write_counts or len(self.route_write_counts) < 2048):
            self.route_write_counts[route] = self.route_write_counts.get(route, 0) + 1

        saw_encoding = False
        for hk, hv in headers.items():
            hkl = hk.lower()
            if hkl in self.header_counts or len(self.header_counts) < 256:
                self.header_counts[hkl] = self.header_counts.get(hkl, 0) + 1
                vlen = len(hv)
                if vlen > self.header_max_len.get(hkl, 0):
                    self.header_max_len[hkl] = vlen
            if hkl == "content-type" and is_write:
                media = hv.split(";", 1)[0].strip().lower()
                if media:
                    s = self.route_content_types.get(route)
                    if s is None and len(self.route_content_types) < 2048:
                        s = set()
                        self.route_content_types[route] = s
                    if s is not None and len(s) < 8:
                        s.add(media)
            elif hkl == "content-encoding":
                saw_encoding = True
                enc = hv.split(",", 1)[0].strip().lower() or "identity"
                s = self.route_encodings.get(route)
                if s is None and len(self.route_encodings) < 2048:
                    s = set()
                    self.route_encodings[route] = s
                if s is not None and len(s) < 8:
                    s.add(enc)
        if not saw_encoding:
            s = self.route_encodings.get(route)
            if s is None and len(self.route_encodings) < 2048:
                s = set()
                self.route_encodings[route] = s
            if s is not None and len(s) < 8:
                s.add("identity")

    def is_normal_route_size(self, route: str, bytes_sent: int) -> bool:
        if self.route_bytes_n.get(route, 0) < 3:
            return False
        return bytes_sent <= self.route_bytes_max.get(route, 0) * 2.0

    def method_route_count(self, method: str, route: str) -> int:
        return self.method_route_counts.get((method, route), 0)

    def is_established_route(self, method: str, route: str, min_obs: int = 10) -> bool:
        return self.method_route_counts.get((method, route), 0) >= min_obs

    def route_surprisal(self, method: str, route: str) -> float:
        c = self.method_route_counts.get((method, route), 0)
        v = max(len(self.method_route_counts), 8)
        p = (c + 0.5) / (self.n_events + 0.5 * (v + 1))
        return -math.log2(max(p, 1e-9))

    def is_warm(
        self,
        min_events: int = 200,
        min_clients: int = 5,
        min_span_sec: float = 900.0,
    ) -> bool:
        """Return True once the host baseline has enough volume and diversity (or elapsed span)."""
        if self.n_events < min_events:
            return False
        if self.seen_clients or self.first_ts > 0.0:
            has_clients = (min_clients <= 1) or (len(self.seen_clients) >= min_clients)
            has_span = (min_span_sec > 0.0) and (self.first_ts > 0.0) and ((self.last_ts - self.first_ts) >= min_span_sec)
            return has_clients or has_span
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "n_events": self.n_events,
            "dc_events": self.dc_events,
            "method_route_counts": {f"{m}||{r}": c for (m, r), c in self.method_route_counts.items()},
            "asn_counts": {str(a): c for a, c in self.asn_counts.items()},
            "country_counts": self.country_counts,
            "route_bytes_n": self.route_bytes_n,
            "route_bytes_max": self.route_bytes_max,
            "header_counts": self.header_counts,
            "header_max_len": self.header_max_len,
            "route_content_types": {k: sorted(v) for k, v in self.route_content_types.items()},
            "route_encodings": {k: sorted(v) for k, v in self.route_encodings.items()},
            "route_write_counts": self.route_write_counts,
            "n_5xx": self.n_5xx,
            "n_total_responses": self.n_total_responses,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "seen_clients": sorted(self.seen_clients),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HostModel":
        mrc: dict[tuple[str, str], int] = {}
        for k, v in (d.get("method_route_counts") or {}).items():
            if "||" in k:
                m, r = k.split("||", 1)
                mrc[(m, r)] = int(v)
        asn_c: dict[int, int] = {}
        for k, v in (d.get("asn_counts") or {}).items():
            try:
                asn_c[int(k)] = int(v)
            except (TypeError, ValueError):
                continue
        return cls(
            n_events=int(d.get("n_events", 0)),
            dc_events=int(d.get("dc_events", 0)),
            method_route_counts=mrc,
            asn_counts=asn_c,
            country_counts={str(k): int(v) for k, v in (d.get("country_counts") or {}).items()},
            route_bytes_n={str(k): int(v) for k, v in (d.get("route_bytes_n") or {}).items()},
            route_bytes_max={str(k): int(v) for k, v in (d.get("route_bytes_max") or {}).items()},
            header_counts={str(k): int(v) for k, v in (d.get("header_counts") or {}).items()},
            header_max_len={str(k): int(v) for k, v in (d.get("header_max_len") or {}).items()},
            route_content_types={str(k): set(v) for k, v in (d.get("route_content_types") or {}).items()},
            route_encodings={str(k): set(v) for k, v in (d.get("route_encodings") or {}).items()},
            route_write_counts={str(k): int(v) for k, v in (d.get("route_write_counts") or {}).items()},
            n_5xx=int(d.get("n_5xx", 0)),
            n_total_responses=int(d.get("n_total_responses", 0)),
            first_ts=float(d.get("first_ts", 0.0)),
            last_ts=float(d.get("last_ts", 0.0)),
            seen_clients=set(d.get("seen_clients") or ()),
        )

    def is_rare_origin(self, asn: int | None, country: str, is_dc: bool) -> tuple[bool, str]:
        if self.n_events < 200:
            return False, ""
        if is_dc and (self.dc_events / float(self.n_events)) < 0.05:
            return True, f"datacenter ASN ({self.dc_events}/{self.n_events} baseline)"
        if country:
            c_cty = self.country_counts.get(country, 0)
            p_cty = (c_cty + 0.5) / (self.n_events + 0.5 * (max(len(self.country_counts), 4) + 1))
            if -math.log2(max(p_cty, 1e-9)) >= 8.0:
                return True, f"rare country {country}"
        return False, ""


class UebaStore:
    """SQLite-backed (or :memory:) store for persistent actor & peer-group baselines."""

    def __init__(
        self,
        db_path: str = ":memory:",
        flush_every: int = 256,
        max_cached_actors: int = 50_000,
    ) -> None:
        self._is_memory = db_path == ":memory:"
        self._flush_every = max(1, int(flush_every))
        self._max_cached_actors = max(128, int(max_cached_actors))
        self._dirty: set[str] = set()
        self._dirty_hosts: set[str] = set()
        self._dirty_trans: set[tuple[str, str, str]] = set()
        self._route_baselines: Any = None
        self._pending_writes: int = 0
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        if not self._is_memory:
            self.conn.execute("PRAGMA journal_mode = WAL")
            self.conn.execute("PRAGMA synchronous = NORMAL")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS actor_profiles (
                entity_key TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS global_transitions (
                host TEXT NOT NULL,
                prev_route TEXT NOT NULL,
                curr_route TEXT NOT NULL,
                cnt INTEGER NOT NULL,
                PRIMARY KEY (host, prev_route, curr_route)
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS host_models (
                host TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS route_baselines (
                host TEXT NOT NULL,
                route TEXT NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (host, route)
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS state_kv (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        self.conn.commit()
        self._cache: OrderedDict[str, ActorProfile] = OrderedDict()
        self._global_trans: dict[str, dict[str, dict[str, int]]] = {}
        self._host_models: dict[str, HostModel] = {}
        if not self._is_memory:
            self._load_persisted_baselines()

    def _load_persisted_baselines(self) -> None:
        for host, payload in self.conn.execute("SELECT host, payload FROM host_models").fetchall():
            try:
                self._host_models[str(host).lower()] = HostModel.from_dict(json.loads(payload))
            except Exception:
                continue
        for host, prev_r, curr_r, cnt in self.conn.execute(
            "SELECT host, prev_route, curr_route, cnt FROM global_transitions"
        ).fetchall():
            h = str(host).lower()
            h_map = self._global_trans.setdefault(h, {})
            row = h_map.setdefault(str(prev_r), {})
            row[str(curr_r)] = int(cnt)

    def mark_host_dirty(self, host: str) -> None:
        if not self._is_memory and host:
            self._dirty_hosts.add(host.lower())

    def attach_route_baselines(self, rb: Any, *, load: bool = True) -> int:
        self._route_baselines = rb
        if load and not self._is_memory and rb is not None:
            rows = self.conn.execute("SELECT host, route, payload FROM route_baselines").fetchall()
            return int(rb.load_rows(rows, merge=True))
        return 0

    def get_host_model(self, host: str) -> HostModel:
        h = host.lower()
        hm = self._host_models.get(h)
        if hm is None:
            if len(self._host_models) >= 2048:
                self._host_models.pop(next(iter(self._host_models)))
            hm = HostModel()
            self._host_models[h] = hm
        return hm

    def _serialize_actor(self, prof: ActorProfile) -> str:
        return json.dumps(
            {
                "event_count": prof.event_count,
                "last_ts": prof.last_ts,
                "last_ip": prof.last_ip,
                "last_country": prof.last_country,
                "last_lat": prof.last_lat,
                "last_lon": prof.last_lon,
                "last_asn": prof.last_asn,
                "last_ja4": prof.last_ja4,
                "last_route": prof.last_route,
                "seen_countries": sorted(prof.seen_countries),
                "seen_asns": sorted(prof.seen_asns),
                "seen_ja4s": sorted(prof.seen_ja4s),
                "route_counts": prof.route_counts,
                "transitions": prof.transitions,
                "bytes_n": prof.bytes_n,
                "bytes_log_mean": prof.bytes_log_mean,
                "bytes_log_m2": prof.bytes_log_m2,
                "bytes_max": prof.bytes_max,
            }
        )

    def _evict_if_needed(self) -> None:
        while len(self._cache) >= self._max_cached_actors:
            oldest_key, oldest_prof = self._cache.popitem(last=False)
            if oldest_key in self._dirty:
                if not self._is_memory:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO actor_profiles(entity_key, payload) VALUES (?, ?)",
                        (oldest_key, self._serialize_actor(oldest_prof)),
                    )
                self._dirty.discard(oldest_key)

    def get_actor(self, entity_key: str) -> ActorProfile:
        prof = self._cache.get(entity_key)
        if prof is not None:
            self._cache.move_to_end(entity_key)
            return prof
        row = self.conn.execute("SELECT payload FROM actor_profiles WHERE entity_key = ?", (entity_key,)).fetchone()
        if row is None:
            prof = ActorProfile(entity_key=entity_key)
        else:
            d = json.loads(row[0])
            prof = ActorProfile(
                entity_key=entity_key,
                event_count=int(d.get("event_count", 0)),
                last_ts=float(d.get("last_ts", 0.0)),
                last_ip=str(d.get("last_ip", "")),
                last_country=str(d.get("last_country", "")),
                last_lat=d.get("last_lat"),
                last_lon=d.get("last_lon"),
                last_asn=d.get("last_asn"),
                last_ja4=str(d.get("last_ja4", "")),
                last_route=str(d.get("last_route", "")),
                seen_countries=set(d.get("seen_countries", [])),
                seen_asns=set(d.get("seen_asns", [])),
                seen_ja4s=set(d.get("seen_ja4s", [])),
                route_counts=dict(d.get("route_counts", {})),
                transitions={k: dict(v) for k, v in d.get("transitions", {}).items()},
                bytes_n=int(d.get("bytes_n", 0)),
                bytes_log_mean=float(d.get("bytes_log_mean", 0.0)),
                bytes_log_m2=float(d.get("bytes_log_m2", 0.0)),
                bytes_max=int(d.get("bytes_max", 0)),
            )
        self._evict_if_needed()
        self._cache[entity_key] = prof
        return prof

    def save_actor(self, prof: ActorProfile, commit: bool = False) -> None:
        if prof.entity_key in self._cache:
            self._cache[prof.entity_key] = prof
            self._cache.move_to_end(prof.entity_key)
        else:
            self._evict_if_needed()
            self._cache[prof.entity_key] = prof
        if self._is_memory and not commit:
            return
        self._dirty.add(prof.entity_key)
        self._pending_writes += 1
        if commit or self._pending_writes >= self._flush_every:
            self.flush(commit=commit)

    def flush(self, commit: bool = True) -> None:
        dirty_rb = (
            self._route_baselines.pop_dirty_rows()
            if (self._route_baselines is not None and not self._is_memory)
            else []
        )
        if not self._dirty and not self._dirty_hosts and not self._dirty_trans and not dirty_rb:
            if commit and not self._is_memory:
                self.conn.commit()
            return
        rows = []
        for ek in self._dirty:
            prof = self._cache.get(ek)
            if prof is None:
                continue
            rows.append((ek, self._serialize_actor(prof)))
        if rows:
            self.conn.executemany("INSERT OR REPLACE INTO actor_profiles(entity_key, payload) VALUES (?, ?)", rows)
        if self._dirty_hosts and not self._is_memory:
            h_rows = []
            for h in self._dirty_hosts:
                hm = self._host_models.get(h)
                if hm is None:
                    continue
                h_rows.append((h, json.dumps(hm.to_dict())))
            if h_rows:
                self.conn.executemany("INSERT OR REPLACE INTO host_models(host, payload) VALUES (?, ?)", h_rows)
        if self._dirty_trans and not self._is_memory:
            t_rows = []
            for h, prev_r, curr_r in self._dirty_trans:
                cnt = self._global_trans.get(h, {}).get(prev_r, {}).get(curr_r)
                if cnt is not None:
                    t_rows.append((h, prev_r, curr_r, int(cnt)))
            if t_rows:
                self.conn.executemany(
                    "INSERT OR REPLACE INTO global_transitions(host, prev_route, curr_route, cnt) VALUES (?, ?, ?, ?)",
                    t_rows,
                )
        if dirty_rb:
            self.conn.executemany(
                "INSERT OR REPLACE INTO route_baselines(host, route, payload) VALUES (?, ?, ?)",
                dirty_rb,
            )
        self._dirty.clear()
        self._dirty_hosts.clear()
        self._dirty_trans.clear()
        self._pending_writes = 0
        if commit:
            self.conn.commit()

    def get_kv(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM state_kv WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row is not None else None

    def set_kv(self, key: str, value: str, commit: bool = True) -> None:
        self.conn.execute("INSERT OR REPLACE INTO state_kv(key, value) VALUES (?, ?)", (key, str(value)))
        if commit:
            self.conn.commit()

    def checkpoint_wal(self) -> None:
        if not self._is_memory:
            self.flush(commit=True)
            self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")

    def global_transition_prob(self, host: str, prev_route: str, curr_route: str) -> float:
        h_map = self._global_trans.get(host.lower(), {})
        row = h_map.get(prev_route, {})
        tot = sum(row.values())
        if tot == 0:
            return 0.05
        return (row.get(curr_route, 0) + 0.5) / (tot + 0.5 * max(len(row), 4))

    def record_global_transition(self, host: str, prev_route: str, curr_route: str) -> None:
        h = host.lower()
        h_map = self._global_trans.get(h)
        if h_map is None:
            if len(self._global_trans) >= 2048:
                return
            h_map = {}
            self._global_trans[h] = h_map
        row = h_map.get(prev_route)
        if row is None:
            if len(h_map) >= 512:
                return
            row = {}
            h_map[prev_route] = row
        if curr_route in row or len(row) < 64:
            row[curr_route] = row.get(curr_route, 0) + 1
            if not self._is_memory:
                self._dirty_trans.add((h, prev_route, curr_route))

    def commit(self) -> None:
        self.flush(commit=True)

    def close(self) -> None:
        self.flush(commit=True)
        self.conn.close()


class UebaEngine:
    """Detects impossible travel, JA4/device shifts, workflow anomalies, and bulk exfil."""

    def __init__(self, store: UebaStore | None = None, cfg: dict[str, Any] | None = None) -> None:
        self.store = store or UebaStore(":memory:")
        cfg = cfg or {}
        self.max_kmh = float(cfg.get("impossible_travel_kmh", 900.0))
        self.min_km = float(cfg.get("impossible_travel_min_km", 650.0))
        self.max_dt_sec = float(cfg.get("impossible_travel_max_dt_sec", 43200.0))
        self.min_actor_events = int(cfg.get("min_actor_events_for_workflow", 25))
        self.surprisal_thr = float(cfg.get("workflow_surprisal_threshold", 5.0))
        self.exfil_min_bytes = int(cfg.get("exfil_min_bytes", 1_048_576))
        self.exfil_ratio_thr = float(cfg.get("exfil_ratio_threshold", 10.0))
        self.exfil_z_thr = float(cfg.get("exfil_zscore_threshold", 4.5))
        self.min_host_events_for_novelty = int(cfg.get("min_host_events_for_novelty", 200))
        self.min_host_clients_for_novelty = int(cfg.get("min_host_clients_for_novelty", 5))
        self.min_host_span_sec_for_novelty = float(cfg.get("min_host_span_sec_for_novelty", 900.0))
        self.novel_session_window_sec = float(cfg.get("novel_session_window_sec", 600.0))
        self.novel_route_surprisal_bits = float(cfg.get("novel_route_surprisal_bits", 8.5))
        self.novel_session_min_routes = int(cfg.get("novel_session_min_routes", 4))
        self.novel_session_mean_surprisal_bits = float(cfg.get("novel_session_mean_surprisal_bits", 8.0))
        self.sensitive_patterns = tuple(
            p.lower()
            for p in cfg.get(
                "sensitive_route_patterns",
                ["/export", "/dump", "/backup", "/admin", "/api-keys", "/tokens", "/users/all", "/billing", "/audit", "/download"],
            )
        )
        self.sequence_model_path = str(cfg.get("sequence_model_path") or "").strip()
        self._seq_sess: Any = None
        self._seq_in_name = "seq_features"
        self._seq_feat_dim = _SEQ_FEAT_DIM
        self.seq_alert_thr = 0.85
        self.seq_block_thr = 0.96
        if self.sequence_model_path:
            self._load_sequence_model(self.sequence_model_path)

    def _load_sequence_model(self, path_str: str) -> None:
        import onnxruntime as ort  # type: ignore

        p = Path(path_str)
        if not p.exists():
            return
        if p.is_dir():
            man_p = p / "manifest.json"
            if not man_p.exists():
                return
            man = json.loads(man_p.read_text(encoding="utf-8"))
            self._seq_feat_dim = max(_SEQ_FEAT_DIM, int(man.get("feat_dim", _SEQ_FEAT_DIM)))
            raw_alert = float(man.get("alert_threshold", 0.85))
            raw_block = float(man.get("block_threshold", 0.96))
            self.seq_alert_thr = max(0.55, min(0.999, raw_alert))
            self.seq_block_thr = min(0.9995, max(0.85, self.seq_alert_thr + 0.10, raw_block))
            onnx_p = p / str(man.get("default_model", "behavior_seq.onnx"))
        else:
            onnx_p = p
        if not onnx_p.exists():
            return
        so = ort.SessionOptions()
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.intra_op_num_threads = 1
        so.inter_op_num_threads = 1
        so.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        self._seq_sess = ort.InferenceSession(str(onnx_p), sess_options=so, providers=["CPUExecutionProvider"])
        self._seq_in_name = self._seq_sess.get_inputs()[0].name

    def record_blocked_probe(self, event: RequestEvent, status: int) -> None:
        """Persist an immediate self-blocked request into the actor's ephemeral recon window."""
        if is_static_asset(event.method, event.path, event.query) or event.client_kind != "other":
            return
        prof = self.store.get_actor(event.entity_key)
        host_model = self.store.get_host_model(event.host)
        route = event.route_template or normalize_route(event.path)[0]
        host_warm = host_model.is_warm(
            self.min_host_events_for_novelty,
            self.min_host_clients_for_novelty,
            self.min_host_span_sec_for_novelty,
        )
        r_surp = host_model.route_surprisal(event.method, route) if host_warm else 7.0
        cutoff_ses = event.ts - self.novel_session_window_sec
        while prof.session_events and prof.session_events[0][0] < cutoff_ses:
            prof.session_events.popleft()
        p_depth = sum(1 for seg in event.path.split("/") if seg)
        q_arity = sum(1 for part in event.query.split("&") if part) if event.query else 0
        prof.session_events.append((event.ts, event.method, route, int(status), r_surp, p_depth, q_arity, True, True))
        self.store.save_actor(prof)

    def _score_session_sequence(
        self,
        win_events: list[tuple[float, str, str, int, float, int, int, bool, bool]],
        n_distinct: int,
        n_errors: int,
        n_rare_routes: int,
        is_dc: bool,
        host_warm: bool = True,
    ) -> tuple[float, bool] | None:
        if self._seq_sess is None:
            return None
        is_v2 = self._seq_feat_dim >= 16
        min_len = 4 if is_v2 else 5
        min_dist = 3 if is_v2 else 4
        if len(win_events) < min_len or n_distinct < min_dist:
            return None
        n_recon_hints = sum(1 for e in win_events if e[7])
        n_blocked = sum(1 for e in win_events if e[8])
        n_2xx = sum(1 for e in win_events if 200 <= e[3] < 300)
        if len(win_events) >= 8 and (n_2xx / float(len(win_events))) > 0.80 and n_blocked == 0 and n_recon_hints == 0:
            return None
        if is_v2:
            if host_warm:
                if not (n_errors + n_blocked >= 1 or n_recon_hints >= 2 or (n_rare_routes >= 3 and is_dc)):
                    return None
            elif not (n_blocked >= 1 or (n_errors >= 2 and n_recon_hints >= 1) or n_errors >= 3):
                return None
        elif not (n_errors >= 1 or n_recon_hints >= 2 or (n_rare_routes >= 3 and is_dc)):
            return None
        import numpy as np

        tail = win_events[-_SEQ_LEN:]
        feat_dim = self._seq_feat_dim
        arr = np.zeros((1, _SEQ_LEN, feat_dim), dtype=np.float32)
        start = _SEQ_LEN - len(tail)
        seen: set[tuple[str, str]] = set()
        prev_ts = 0.0
        prev_pfx = ""
        for i, (t_ev, m_ev, rt_ev, st_ev, sp_ev, depth_ev, q_arity_ev, hint_ev, blk_ev) in enumerate(tail):
            pos = start + i
            dt = 0.0 if i == 0 else max(0.0, t_ev - prev_ts)
            prev_ts = t_ev
            is_w = m_ev in {"POST", "PUT", "PATCH", "DELETE"}
            rkey = (m_ev, rt_ev)
            novel = rkey not in seen
            seen.add(rkey)
            trimmed = rt_ev.strip("/")
            pfx = trimmed.split("/", 1)[0] if trimmed else ""
            pfx_sw = (i > 0 and pfx != prev_pfx)
            prev_pfx = pfx
            arr[0, pos, 0] = 1.0
            arr[0, pos, 1] = math.log1p(min(dt, 600.0)) / _LOG_DT_DENOM
            arr[0, pos, 2] = 0.0 if is_w else 1.0
            arr[0, pos, 3] = 1.0 if is_w else 0.0
            arr[0, pos, 4] = 1.0 if 200 <= st_ev < 300 else 0.0
            arr[0, pos, 5] = 1.0 if 300 <= st_ev < 400 else 0.0
            arr[0, pos, 6] = 1.0 if st_ev in (401, 403) else 0.0
            arr[0, pos, 7] = 1.0 if st_ev in (404, 405) else 0.0
            arr[0, pos, 8] = 1.0 if 500 <= st_ev < 600 else 0.0
            arr[0, pos, 9] = min(max(sp_ev, 0.0), 14.0) / 14.0
            arr[0, pos, 10] = 1.0 if novel else 0.0
            arr[0, pos, 11] = 1.0 if pfx_sw else 0.0
            arr[0, pos, 12] = min(max(depth_ev, 0), 8) / 8.0
            arr[0, pos, 13] = min(1.0, (0.65 if hint_ev else 0.0) + min(max(q_arity_ev, 0), 8) * 0.05)
            if feat_dim >= 16:
                arr[0, pos, 14] = 1.0 if blk_ev else 0.0
                arr[0, pos, 15] = 1.0 if host_warm else 0.0

        out = self._seq_sess.run(None, {self._seq_in_name: arr})[0]
        logit = float(np.asarray(out).reshape(-1)[0])
        prob = 1.0 / (1.0 + math.exp(-max(-25.0, min(25.0, logit))))
        corroborated = prob >= self.seq_block_thr and (
            (n_blocked >= 1 and (n_errors + n_blocked >= 2 or n_recon_hints >= 2))
            or (n_errors >= 2 and n_recon_hints >= 1)
            or n_errors >= 3
        )
        return prob, corroborated

    def score_and_update(
        self,
        event: RequestEvent,
        persist: bool = True,
        is_baseline: bool = False,
        was_blocked_hint: bool = False,
    ) -> tuple[float, list[Reason]]:
        if is_static_asset(event.method, event.path, event.query):
            return 0.0, []

        # UEBA focuses on authenticated/session actors (or distinct client+ja4)
        prof = self.store.get_actor(event.entity_key)
        host_model = self.store.get_host_model(event.host)
        route = event.route_template or normalize_route(event.path)[0]
        route_low = route.lower()
        is_sensitive = any(p in route_low for p in self.sensitive_patterns)

        reasons: list[Reason] = []
        travel_score = 0.0
        workflow_score = 0.0
        exfil_score = 0.0
        novelty_score = 0.0

        # 1. Impossible Travel + JA4 / ASN fusion (only meaningful when actor_id or session_id is tracked across IPs)
        new_ja4 = bool(event.tls_ja4 and prof.seen_ja4s and event.tls_ja4 not in prof.seen_ja4s)
        has_identity = bool(event.actor_id or event.session_id)
        is_lifecycle_route = bool(_SESSION_LIFECYCLE_ROUTE_RE.search(route_low))
        if (
            has_identity
            and not is_lifecycle_route
            and event.geo is not None
            and event.geo.lat is not None
            and event.geo.lon is not None
            and prof.last_lat is not None
            and prof.last_lon is not None
            and prof.last_ts > 0.0
        ):
            dt_sec = max(1.0, event.ts - prof.last_ts)
            if dt_sec <= self.max_dt_sec and (event.geo.lat != prof.last_lat or event.geo.lon != prof.last_lon):
                dist_km = haversine_km(prof.last_lat, prof.last_lon, event.geo.lat, event.geo.lon)
                speed_kmh = dist_km / (dt_sec / 3600.0)
                if dist_km >= self.min_km and speed_kmh >= self.max_kmh:
                    kind_lbl = "Account" if event.actor_id else "Session hijack"
                    travel_ev = {"from_country": prof.last_country, "to_country": event.geo.country,
                                 "from": [round(prof.last_lat, 2), round(prof.last_lon, 2)],
                                 "to": [round(event.geo.lat, 2), round(event.geo.lon, 2)],
                                 "km": round(dist_km), "minutes": round(dt_sec / 60, 1), "kmh": round(speed_kmh),
                                 "threshold_kmh": self.max_kmh, "new_ja4": bool(new_ja4), "ja4": event.tls_ja4,
                                 "known_ja4s": len(prof.seen_ja4s), "vpn_or_dc": bool(event.geo.is_vpn_or_dc),
                                 "entity": event.entity_key}
                    same_country = bool(
                        prof.last_country
                        and event.geo.country
                        and prof.last_country.upper() == event.geo.country.upper()
                    )
                    if new_ja4:
                        if same_country and dist_km < 1500.0 and not is_sensitive:
                            travel_score = 0.42
                        else:
                            travel_score = 0.72 + (0.08 if is_sensitive else 0.0) + (0.05 if event.geo.is_vpn_or_dc else 0.0)
                            travel_score = min(0.84, travel_score)
                        reasons.append(
                            Reason(
                                engine="ueba",
                                code="IMPOSSIBLE_TRAVEL_NEW_DEVICE",
                                score=travel_score,
                                detail=(
                                    f"{kind_lbl} impossible travel {prof.last_country}->{event.geo.country} "
                                    f"({dist_km:.0f} km in {dt_sec/60:.1f}m, {speed_kmh:.0f} km/h) + new JA4/device"
                                ),
                                evidence=travel_ev,
                            )
                        )
                    elif prof.seen_ja4s:
                        # Same TLS fingerprint -> likely VPN/roaming toggle; alert/watch only, never block
                        travel_score = 0.36
                        reasons.append(
                            Reason(
                                engine="ueba",
                                code="IMPOSSIBLE_TRAVEL_SAME_JA4",
                                score=travel_score,
                                detail=(
                                    f"{kind_lbl} geo jump {prof.last_country}->{event.geo.country} ({dist_km:.0f} km in "
                                    f"{dt_sec/60:.1f}m, {speed_kmh:.0f} km/h) with known JA4 (likely VPN)"
                                ),
                                evidence=travel_ev,
                            )
                        )
                    else:
                        travel_score = 0.36
                        reasons.append(
                            Reason(
                                engine="ueba",
                                code="IMPOSSIBLE_TRAVEL_UNCORROBORATED",
                                score=travel_score,
                                detail=(
                                    f"{kind_lbl} geo jump {prof.last_country}->{event.geo.country} ({dist_km:.0f} km in "
                                    f"{dt_sec/60:.1f}m, {speed_kmh:.0f} km/h) (JA4 unavailable; likely VPN/Private Relay)"
                                ),
                                evidence=travel_ev,
                            )
                        )

        # 2. Markov Workflow Anomaly (per-actor smoothed with global peer-group prior)
        dt_since_last = (event.ts - prof.last_ts) if prof.last_ts > 0.0 else 1.0
        if prof.event_count >= self.min_actor_events and prof.last_route and event.status < 500 and dt_since_last >= 0.5:
            row = prof.transitions.get(prof.last_route, {})
            tot = sum(row.values())
            prior_p = self.store.global_transition_prob(event.host, prof.last_route, route)
            # Dirichlet-smoothed probability: blend actor history with global peer prior
            alpha = 2.0
            p_trans = (row.get(route, 0) + alpha * prior_p) / (tot + alpha)
            surprisal = -math.log2(max(p_trans, 1e-6))
            never_visited = prof.route_counts.get(route, 0) == 0

            if is_sensitive and (never_visited or surprisal >= self.surprisal_thr):
                base_sc = 0.56 + 0.04 * max(0.0, surprisal - 3.0) + (0.08 if never_visited else 0.0)
                # Without verified actor_id, dampen to alert-only (shared NAT IPs) or step-up for session_id
                if event.actor_id:
                    workflow_score = min(0.82, base_sc)
                elif event.session_id:
                    workflow_score = min(0.65, base_sc)
                else:
                    workflow_score = min(0.45, base_sc)
                reasons.append(
                    Reason(
                        engine="ueba",
                        code="WORKFLOW_SENSITIVE_JUMP",
                        score=workflow_score,
                        detail=(
                            f"Unusual transition {prof.last_route} -> {route} "
                            f"(p={p_trans:.4f}, surprisal={surprisal:.2f} bits, first_visit={never_visited})"
                        ),
                        evidence={"from_route": prof.last_route, "to_route": route, "p": round(p_trans, 6),
                                  "actor_transitions_from": tot, "actor_count_to": row.get(route, 0),
                                  "global_prior": round(prior_p, 6), "surprisal_bits": round(surprisal, 2),
                                  "threshold_bits": self.surprisal_thr, "first_visit": never_visited,
                                  "identity": "actor" if event.actor_id else "session" if event.session_id else "ip",
                                  "entity": event.entity_key},
                    )
                )
            elif event.actor_id and surprisal >= self.surprisal_thr + 2.0 and never_visited:
                workflow_score = 0.24
                reasons.append(
                    Reason(
                        engine="ueba",
                        code="RARE_WORKFLOW_TRANSITION",
                        score=workflow_score,
                        detail=f"Rare transition {prof.last_route} -> {route} (surprisal={surprisal:.2f} bits)",
                        evidence={"from_route": prof.last_route, "to_route": route, "p": round(p_trans, 6),
                                  "surprisal_bits": round(surprisal, 2), "threshold_bits": self.surprisal_thr + 2.0,
                                  "entity": event.entity_key},
                    )
                )

        # 3. Response-volume / Bulk Data Exfiltration anomaly (skip 101 WebSocket upgrades, passive doc downloads & known large-payload routes)
        if (
            prof.bytes_n >= self.min_actor_events
            and event.bytes_sent >= self.exfil_min_bytes
            and event.status < 400
            and event.status != 101
            and not _is_passive_document_download(event.method, event.path, route_low)
            and not host_model.is_normal_route_size(route, event.bytes_sent)
        ):
            log_b = math.log2(event.bytes_sent + 1.0)
            var = prof.bytes_log_m2 / max(1, prof.bytes_n - 1)
            std = math.sqrt(max(var, 0.25))
            z = (log_b - prof.bytes_log_mean) / std
            median_est = max(1.0, (2.0 ** prof.bytes_log_mean) - 1.0)
            ratio = event.bytes_sent / median_est
            if ratio >= self.exfil_ratio_thr and z >= self.exfil_z_thr:
                exfil_score = min(0.84, 0.64 + 0.04 * min(z - self.exfil_z_thr, 5.0))
                geo_tag = f" [{event.geo.country}]" if event.geo and event.geo.country else ""
                reasons.append(
                    Reason(
                        engine="ueba",
                        code="BULK_DATA_EXFIL",
                        score=exfil_score,
                        detail=(
                            f"Response size {event.bytes_sent / (1024*1024):.1f} MiB is "
                            f"{ratio:.0f}x actor baseline (z={z:.1f}) on {route} "
                            f"(ip={event.client_ip}{geo_tag})"
                        ),
                        evidence={"bytes_sent": event.bytes_sent, "route": route, "actor_median_bytes": round(median_est),
                                  "ratio": round(ratio, 1), "ratio_threshold": self.exfil_ratio_thr, "z": round(z, 2),
                                  "z_threshold": self.exfil_z_thr, "actor_samples": prof.bytes_n, "entity": event.entity_key},
                    )
                )

        # 3b. Learned Host-Rarity / Cold-Start Session Surprisal (zero hardcoded route names)
        host_warm = host_model.is_warm(
            self.min_host_events_for_novelty,
            self.min_host_clients_for_novelty,
            self.min_host_span_sec_for_novelty,
        )
        if (
            not is_baseline
            and event.client_kind == "other"
            and (host_warm or (self._seq_sess is not None and self._seq_feat_dim >= 16))
        ):
            r_surp = host_model.route_surprisal(event.method, route) if host_warm else 7.0
            cutoff_ses = event.ts - self.novel_session_window_sec
            while prof.session_events and prof.session_events[0][0] < cutoff_ses:
                prof.session_events.popleft()
            p_depth = sum(1 for seg in event.path.split("/") if seg)
            q_arity = sum(1 for part in event.query.split("&") if part) if event.query else 0
            is_recon_hint = is_sensitive or bool(was_blocked_hint) or (_RECON_HINT_RE.search(event.path) is not None)
            cur_entry = (event.ts, event.method, route, event.status, r_surp, p_depth, q_arity, is_recon_hint, bool(was_blocked_hint))
            if persist:
                prof.session_events.append(cur_entry)
                win_events = list(prof.session_events)
            else:
                win_events = list(prof.session_events) + [cur_entry]

            distinct_endpoints: dict[tuple[str, str], float] = {}
            n_errors = 0
            n_blocked = 0
            n_2xx = 0
            for _, m_ev, rt_ev, st_ev, sp_ev, _, _, _, blk_ev in win_events:
                k_mr = (m_ev, rt_ev)
                if k_mr not in distinct_endpoints or sp_ev > distinct_endpoints[k_mr]:
                    distinct_endpoints[k_mr] = sp_ev
                if 200 <= st_ev < 300:
                    n_2xx += 1
                elif st_ev in (401, 403, 404, 422):
                    n_errors += 1
                if blk_ev:
                    n_blocked += 1

            n_distinct = len(distinct_endpoints)
            n_rare_routes = sum(
                1
                for (m_ev, rt_ev), sp in distinct_endpoints.items()
                if sp >= self.novel_route_surprisal_bits and not (host_warm and host_model.is_established_route(m_ev, rt_ev))
            )
            is_dc = bool(event.geo and event.geo.is_vpn_or_dc)
            seq_res = self._score_session_sequence(win_events, n_distinct, n_errors, n_rare_routes, is_dc, host_warm=host_warm)
            if seq_res is not None and seq_res[0] >= self.seq_alert_thr:
                seq_prob, corroborated = seq_res
                if seq_prob >= self.seq_block_thr:
                    denom = max(1e-6, 1.0 - self.seq_block_thr)
                    seq_sc = 0.72 + 0.16 * min(1.0, (seq_prob - self.seq_block_thr) / denom)
                else:
                    denom = max(1e-6, self.seq_block_thr - self.seq_alert_thr)
                    seq_sc = 0.42 + 0.24 * min(1.0, (seq_prob - self.seq_alert_thr) / denom)
                novelty_score = max(novelty_score, seq_sc)
                reasons.append(
                    Reason(
                        engine="ueba",
                        code="AGENTIC_RECON_SEQUENCE_ML",
                        score=seq_sc,
                        detail=(
                            f"Session sequence model flagged agentic recon trajectory "
                            f"(p={seq_prob:.4f}, len={len(win_events)}, distinct={n_distinct}, errors={n_errors}, blocked={n_blocked})"
                        ),
                        evidence={
                            "seq_prob": round(seq_prob, 5),
                            "alert_threshold": self.seq_alert_thr,
                            "block_threshold": self.seq_block_thr,
                            "window_len": len(win_events),
                            "distinct_endpoints": n_distinct,
                            "rare_routes": n_rare_routes,
                            "errors": n_errors,
                            "blocked_steps": n_blocked,
                            "corroborated_recon": corroborated,
                            "host_warm": host_warm,
                            "is_dc": is_dc,
                            "entity": event.entity_key,
                        },
                    )
                )

            if host_warm and prof.event_count < self.min_actor_events and n_distinct >= self.novel_session_min_routes:
                top_k = sorted(distinct_endpoints.values(), reverse=True)[: self.novel_session_min_routes]
                top_k_mean_surp = sum(top_k) / float(len(top_k))
                write_routes = [
                    rt_ev
                    for (m_ev, rt_ev), sp in distinct_endpoints.items()
                    if m_ev in {"POST", "PUT", "PATCH", "DELETE"}
                    and sp >= self.novel_route_surprisal_bits
                    and not host_model.is_established_route(m_ev, rt_ev)
                ]
                n_rare_writes = len(write_routes)
                has_sensitive_write = any(
                    any(p in rt_ev.lower() for p in self.sensitive_patterns)
                    for rt_ev in write_routes
                )
                distinct_write_prefixes = len(
                    {("/" + rt_ev.strip("/").split("/", 1)[0]) if rt_ev.strip("/") else "/" for rt_ev in write_routes}
                )
                asn = event.geo.asn if event.geo else None
                country = event.geo.country if event.geo else ""
                rare_origin, origin_lbl = host_model.is_rare_origin(asn, country, is_dc)
                high_2xx_clean = (
                    len(win_events) >= 6
                    and (n_2xx / float(len(win_events))) > 0.80
                    and n_blocked == 0
                    and not has_sensitive_write
                )

                if (
                    not high_2xx_clean
                    and top_k_mean_surp >= self.novel_session_mean_surprisal_bits
                    and n_rare_routes >= 3
                    and (
                        (n_rare_writes >= 1 and (n_errors >= 2 or (n_errors >= 1 and (is_dc or n_blocked >= 1 or has_sensitive_write))))
                        or (n_rare_writes >= 2 and rare_origin and (n_errors >= 1 or has_sensitive_write or (distinct_write_prefixes >= 2 and is_dc)))
                        or (n_errors >= 3 and rare_origin)
                    )
                ):
                    novelty_score = max(
                        novelty_score,
                        min(
                            0.78,
                            0.48
                            + 0.05 * min(4, n_rare_writes)
                            + 0.04 * min(3, n_errors)
                            + (0.08 if rare_origin else 0.0),
                        ),
                    )
                    origin_note = f", {origin_lbl}" if rare_origin else ""
                    reasons.append(
                        Reason(
                            engine="ueba",
                            code="HOST_NOVEL_SESSION_ANOMALY",
                            score=novelty_score,
                            detail=(
                                f"Cold-start session chained {n_distinct} endpoints "
                                f"(top_k_surprisal={top_k_mean_surp:.2f} bits, rare_writes={n_rare_writes}, "
                                f"errors={n_errors}{origin_note})"
                            ),
                            # The session's requests this finding is about:
                            # [age s, method, route, status, route surprisal bits].
                            evidence={"session": [[round(event.ts - t_ev, 1), m_ev, rt_ev, st_ev, round(sp_ev, 2)]
                                                  for t_ev, m_ev, rt_ev, st_ev, sp_ev, _, _, _, _ in win_events[-16:]],
                                      "distinct_endpoints": n_distinct, "rare_routes": n_rare_routes,
                                      "rare_writes": n_rare_writes, "errors": n_errors,
                                      "top_k_mean_surprisal_bits": round(top_k_mean_surp, 2),
                                      "thresholds": {"min_routes": self.novel_session_min_routes,
                                                     "mean_surprisal_bits": self.novel_session_mean_surprisal_bits,
                                                     "rare_route_bits": self.novel_route_surprisal_bits},
                                      "rare_origin": bool(rare_origin), "origin": origin_lbl,
                                      "window_s": self.novel_session_window_sec, "entity": event.entity_key},
                        )
                    )

        # 4. Compounded Account Takeover (Travel + New Device + Sensitive Jump/Exfil)
        ueba_score = max(travel_score, workflow_score, exfil_score, novelty_score)
        if travel_score >= 0.65 and (workflow_score >= 0.55 or exfil_score >= 0.60):
            ueba_score = min(0.98, 0.88 + 0.05 * ((workflow_score > 0) + (exfil_score > 0)))
            reasons.append(
                Reason(
                    engine="ueba",
                    code="ACCOUNT_TAKEOVER_COMPOUND",
                    score=ueba_score,
                    detail="Compounded anomaly: impossible travel + new JA4 + sensitive workflow/exfil",
                    evidence={"travel_score": round(travel_score, 4), "workflow_score": round(workflow_score, 4),
                              "exfil_score": round(exfil_score, 4), "parts": [r.code for r in reasons]},
                )
            )
        elif workflow_score >= 0.55 and exfil_score >= 0.60:
            ueba_score = min(0.95, 0.86 + 0.05)
            reasons.append(
                Reason(
                    engine="ueba",
                    code="WORKFLOW_EXFIL_COMPOUND",
                    score=ueba_score,
                    detail="Compounded anomaly: unusual sensitive route jump + bulk data download",
                    evidence={"workflow_score": round(workflow_score, 4), "exfil_score": round(exfil_score, 4),
                              "parts": [r.code for r in reasons]},
                )
            )

        # Update state ONLY when not a strong compounded takeover (avoid poisoning baseline!)
        if persist and ueba_score < 0.80:
            prof.event_count += 1
            prof.last_ts = max(prof.last_ts, event.ts)
            prof.last_ip = event.client_ip
            if event.geo is not None:
                if event.geo.country:
                    prof.last_country = event.geo.country
                    if len(prof.seen_countries) < 64:
                        prof.seen_countries.add(event.geo.country)
                if event.geo.lat is not None and event.geo.lon is not None:
                    prof.last_lat = event.geo.lat
                    prof.last_lon = event.geo.lon
                if event.geo.asn is not None:
                    prof.last_asn = event.geo.asn
                    if len(prof.seen_asns) < 64:
                        prof.seen_asns.add(event.geo.asn)
            if event.tls_ja4:
                prof.last_ja4 = event.tls_ja4
                if len(prof.seen_ja4s) < 64:
                    prof.seen_ja4s.add(event.tls_ja4)
            if prof.last_route and event.status < 500 and dt_since_last >= 0.5:
                t_row = prof.transitions.get(prof.last_route)
                if t_row is None and len(prof.transitions) < 256:
                    t_row = {}
                    prof.transitions[prof.last_route] = t_row
                if t_row is not None and (route in t_row or len(t_row) < 64):
                    t_row[route] = t_row.get(route, 0) + 1
                self.store.record_global_transition(event.host, prof.last_route, route)
            if event.status < 500:
                prof.last_route = route
                if route in prof.route_counts or len(prof.route_counts) < 512:
                    prof.route_counts[route] = prof.route_counts.get(route, 0) + 1
            if event.status < 400 and event.status != 101 and event.bytes_sent >= 0:
                lb = math.log2(event.bytes_sent + 1.0)
                prof.bytes_n += 1
                delta = lb - prof.bytes_log_mean
                prof.bytes_log_mean += delta / prof.bytes_n
                prof.bytes_log_m2 += delta * (lb - prof.bytes_log_mean)
                prof.bytes_max = max(prof.bytes_max, event.bytes_sent)
            is_dc_ev = bool(event.geo and event.geo.is_vpn_or_dc)
            no_ses_errors = not any(e[3] in (401, 403, 404, 422) for e in prof.session_events)
            if is_baseline or event.client_kind in ("internal", "regular"):
                host_model.observe_status(event.status)
                self.store.mark_host_dirty(event.host)
            if event.status < 400 and event.status != 101 and (
                is_baseline
                or (event.client_kind in ("internal", "regular") and ueba_score < 0.35)
                or (not is_dc_ev and ueba_score < 0.35 and no_ses_errors)
            ):
                host_model.observe(
                    event.method,
                    route,
                    event.geo.asn if event.geo else None,
                    event.geo.country if event.geo else "",
                    is_dc_ev,
                    bytes_sent=event.bytes_sent,
                    client_key=event.entity_key,
                    ts=event.ts,
                )
                if event.headers:
                    host_model.observe_envelope(event.method, route, event.headers, len(event.body))
                self.store.mark_host_dirty(event.host)
            self.store.save_actor(prof)

        return float(ueba_score), reasons

    def score_response_exfil(
        self,
        event: RequestEvent,
        persist: bool = True,
    ) -> tuple[float, list[Reason]]:
        """Response-phase-only UEBA check for bulk data exfiltration (no travel/workflow re-eval)."""
        if is_static_asset(event.method, event.path, event.query):
            return 0.0, []

        prof = self.store.get_actor(event.entity_key)
        host_model = self.store.get_host_model(event.host)
        route = event.route_template or normalize_route(event.path)[0]
        route_low = route.lower()
        reasons: list[Reason] = []
        exfil_score = 0.0

        if (
            prof.bytes_n >= self.min_actor_events
            and event.bytes_sent >= self.exfil_min_bytes
            and event.status < 400
            and event.status != 101
            and not _is_passive_document_download(event.method, event.path, route_low)
            and not host_model.is_normal_route_size(route, event.bytes_sent)
        ):
            log_b = math.log2(event.bytes_sent + 1.0)
            var = prof.bytes_log_m2 / max(1, prof.bytes_n - 1)
            std = math.sqrt(max(var, 0.25))
            z = (log_b - prof.bytes_log_mean) / std
            median_est = max(1.0, (2.0 ** prof.bytes_log_mean) - 1.0)
            ratio = event.bytes_sent / median_est
            if ratio >= self.exfil_ratio_thr and z >= self.exfil_z_thr:
                exfil_score = min(0.84, 0.64 + 0.04 * min(z - self.exfil_z_thr, 5.0))
                geo_tag = f" [{event.geo.country}]" if event.geo and event.geo.country else ""
                reasons.append(
                    Reason(
                        engine="ueba",
                        code="BULK_DATA_EXFIL",
                        score=exfil_score,
                        detail=(
                            f"Response size {event.bytes_sent / (1024*1024):.1f} MiB is "
                            f"{ratio:.0f}x actor baseline (z={z:.1f}) on {route} "
                            f"(ip={event.client_ip}{geo_tag})"
                        ),
                        evidence={"bytes_sent": event.bytes_sent, "route": route, "actor_median_bytes": round(median_est),
                                  "ratio": round(ratio, 1), "ratio_threshold": self.exfil_ratio_thr, "z": round(z, 2),
                                  "z_threshold": self.exfil_z_thr, "actor_samples": prof.bytes_n, "entity": event.entity_key},
                    )
                )

        if persist and exfil_score < 0.80 and event.status < 400 and event.status != 101 and event.bytes_sent >= 0:
            lb = math.log2(event.bytes_sent + 1.0)
            prof.bytes_n += 1
            delta = lb - prof.bytes_log_mean
            prof.bytes_log_mean += delta / prof.bytes_n
            prof.bytes_log_m2 += delta * (lb - prof.bytes_log_mean)
            prof.bytes_max = max(prof.bytes_max, event.bytes_sent)
            is_dc_ev = bool(event.geo and event.geo.is_vpn_or_dc)
            if event.client_kind in ("internal", "regular") or not is_dc_ev:
                host_model.observe(
                    event.method,
                    route,
                    event.geo.asn if event.geo else None,
                    event.geo.country if event.geo else "",
                    is_dc_ev,
                    bytes_sent=event.bytes_sent,
                    client_key=event.entity_key,
                    ts=event.ts,
                )
                self.store.mark_host_dirty(event.host)
            self.store.save_actor(prof)

        if persist and event.client_kind == "other":
            host_warm = host_model.is_warm(
                self.min_host_events_for_novelty,
                self.min_host_clients_for_novelty,
                self.min_host_span_sec_for_novelty,
            )
            if host_warm or (self._seq_sess is not None and self._seq_feat_dim >= 16):
                r_surp = host_model.route_surprisal(event.method, route) if host_warm else 7.0
                cutoff_ses = event.ts - self.novel_session_window_sec
                while prof.session_events and prof.session_events[0][0] < cutoff_ses:
                    prof.session_events.popleft()
                p_depth = sum(1 for seg in event.path.split("/") if seg)
                q_arity = sum(1 for part in event.query.split("&") if part) if event.query else 0
                is_recon_hint = any(p in route.lower() for p in self.sensitive_patterns) or (
                    _RECON_HINT_RE.search(event.path) is not None
                )
                prof.session_events.append((event.ts, event.method, route, event.status, r_surp, p_depth, q_arity, is_recon_hint, False))
                win_events = list(prof.session_events)
                min_len = 4 if self._seq_feat_dim >= 16 else 5
                if self._seq_sess is not None and len(win_events) >= min_len:
                    distinct_endpoints: dict[tuple[str, str], float] = {}
                    n_errors = 0
                    n_blocked = 0
                    for _, m_ev, rt_ev, st_ev, sp_ev, _, _, _, blk_ev in win_events:
                        k_mr = (m_ev, rt_ev)
                        if k_mr not in distinct_endpoints or sp_ev > distinct_endpoints[k_mr]:
                            distinct_endpoints[k_mr] = sp_ev
                        if st_ev in (401, 403, 404, 422):
                            n_errors += 1
                        if blk_ev:
                            n_blocked += 1
                    n_distinct = len(distinct_endpoints)
                    n_rare_routes = sum(1 for sp in distinct_endpoints.values() if sp >= self.novel_route_surprisal_bits)
                    is_dc = bool(event.geo and event.geo.is_vpn_or_dc)
                    seq_res = self._score_session_sequence(win_events, n_distinct, n_errors, n_rare_routes, is_dc, host_warm=host_warm)
                    if seq_res is not None and seq_res[0] >= self.seq_alert_thr:
                        seq_prob, corroborated = seq_res
                        if seq_prob >= self.seq_block_thr:
                            denom = max(1e-6, 1.0 - self.seq_block_thr)
                            seq_sc = 0.72 + 0.16 * min(1.0, (seq_prob - self.seq_block_thr) / denom)
                        else:
                            denom = max(1e-6, self.seq_block_thr - self.seq_alert_thr)
                            seq_sc = 0.42 + 0.24 * min(1.0, (seq_prob - self.seq_alert_thr) / denom)
                        exfil_score = max(exfil_score, seq_sc)
                        reasons.append(
                            Reason(
                                engine="ueba",
                                code="AGENTIC_RECON_SEQUENCE_ML",
                                score=seq_sc,
                                detail=(
                                    f"Session sequence model flagged agentic recon trajectory "
                                    f"(p={seq_prob:.4f}, len={len(win_events)}, distinct={n_distinct}, errors={n_errors}, blocked={n_blocked})"
                                ),
                                evidence={
                                    "seq_prob": round(seq_prob, 5),
                                    "alert_threshold": self.seq_alert_thr,
                                    "block_threshold": self.seq_block_thr,
                                    "window_len": len(win_events),
                                    "distinct_endpoints": n_distinct,
                                    "rare_routes": n_rare_routes,
                                    "errors": n_errors,
                                    "blocked_steps": n_blocked,
                                    "corroborated_recon": corroborated,
                                    "host_warm": host_warm,
                                    "is_dc": is_dc,
                                    "entity": event.entity_key,
                                },
                            )
                        )

        return float(exfil_score), reasons
