"""Generic Nginx access log adapter (logfmt + combined format + .gz rotation support)."""

from __future__ import annotations

import datetime
import glob
import gzip
import ipaddress
import re
import sys
from pathlib import Path
from typing import Iterable

from mtawaf.adapters.envoy_jsonl import parse_ts, split_path_query
from mtawaf.geo import GeoResolver
from mtawaf.normalizer import normalize_route
from mtawaf.schema import RequestEvent

_LOGFMT_PAIR_RE = re.compile(r'([a-zA-Z0-9_.-]+)="((?:\\.|[^"\\])*)"')
_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def _log(msg: str, verbose: bool) -> None:
    if verbose:
        print(f"[mtawaf] {msg}", file=sys.stderr, flush=True)


def _expand_log_paths(paths: Iterable[str | Path]) -> list[Path]:
    out: list[Path] = []
    seen: set[Path] = set()
    for p in paths:
        s = str(p)
        matched = sorted(glob.glob(s)) if any(ch in s for ch in "*?[") else [s]
        for item in matched:
            path = Path(item)
            if path.is_dir():
                for child in sorted(path.iterdir()):
                    if child.is_file() and child not in seen:
                        seen.add(child)
                        out.append(child)
            elif path.is_file() and path not in seen:
                seen.add(path)
                out.append(path)
    return out


def _parse_nginx_time(raw: str) -> float:
    s = raw.strip()
    if not s:
        return 0.0
    try:
        return float(s)
    except ValueError:
        pass
    if "/" in s and ":" in s:
        try:
            return datetime.datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            pass
    return parse_ts(s)


def _parse_request_line(req_line: str) -> tuple[str, str, str]:
    parts = req_line.strip().split()
    if len(parts) >= 2:
        method = parts[0].upper()
        path, query = split_path_query(parts[1])
        return method, path, query
    if parts:
        path, query = split_path_query(parts[0])
        return "GET", path, query
    return "GET", "/", ""


def parse_nginx_line(
    line: str,
    *,
    default_host: str = "",
    geo: GeoResolver | None = None,
) -> RequestEvent | None:
    """Parse one Nginx access log line (logfmt key=\"val\" or combined format)."""
    s = line.strip()
    if not s:
        return None

    if '="' in s:
        fields = {k: v for k, v in _LOGFMT_PAIR_RE.findall(s)}
        if not fields:
            return None
        ts = _parse_nginx_time(fields.get("time", ""))
        src = (fields.get("src") or fields.get("client_ip") or fields.get("remote_addr") or "0.0.0.0").split(",")[-1].strip()
        host = (fields.get("host") or default_host).lower()
        method, path, query = _parse_request_line(fields.get("request", ""))
        status_raw = fields.get("status", "200")
        status = int(status_raw) if status_raw.isdigit() else 200
        bytes_raw = fields.get("bytes_out") or fields.get("body_out") or fields.get("bytes_sent") or "0"
        bytes_sent = int(bytes_raw) if bytes_raw.isdigit() else 0
        bytes_in_raw = fields.get("bytes_in") or fields.get("bytes_received") or "0"
        bytes_received = int(bytes_in_raw) if bytes_in_raw.isdigit() else 0
        try:
            dur_ms = float(fields.get("request_time", 0.0)) * 1000.0
        except ValueError:
            dur_ms = 0.0
        ua = fields.get("agent") or fields.get("user_agent") or ""
        actor = fields.get("user") or fields.get("actor_id") or ""
        if actor == "-":
            actor = ""
        req_id = fields.get("request_id") or ""
        ja4 = fields.get("tls_ja4") or ""
    else:
        m = _COMBINED_RE.match(s)
        if not m:
            return None
        ts = _parse_nginx_time(m.group("time"))
        src = m.group("ip")
        host = default_host.lower()
        method, path, query = _parse_request_line(m.group("req"))
        status = int(m.group("status"))
        b = m.group("bytes")
        bytes_sent = int(b) if b.isdigit() else 0
        bytes_received = 0
        dur_ms = 0.0
        ua = m.group("ua") or ""
        actor = m.group("user")
        if actor == "-":
            actor = ""
        req_id = ""
        ja4 = ""

    rt, rid = normalize_route(path)
    return RequestEvent(
        ts=ts,
        client_ip=src,
        method=method,
        host=host,
        path=path,
        query=query,
        status=status,
        bytes_sent=bytes_sent,
        bytes_received=bytes_received,
        duration_ms=dur_ms,
        user_agent=ua,
        tls_ja4=ja4,
        actor_id=actor or None,
        request_id=req_id,
        geo=geo.resolve(src) if geo is not None else None,
        route_template=rt,
        extracted_resource_id=rid,
    )


def load_nginx_events(
    paths: Iterable[str | Path],
    *,
    host: str | None = None,
    internal_cidrs: Iterable[str] = (),
    regular_min_ok: int = 5,
    classify_regular: bool = True,
    limit: int = 0,
    geo: GeoResolver | None = None,
    verbose: bool = True,
) -> list[RequestEvent]:
    """Load, chronologically sort, and classify Nginx access logs (plain + .gz)."""
    files = _expand_log_paths(paths)
    if not files:
        raise FileNotFoundError("No Nginx access log files matched the provided path(s)")

    host_low = host.lower() if host else None
    host_needle = f'host="{host_low}"' if host_low else None
    internal_nets = [ipaddress.ip_network(c, strict=False) for c in internal_cidrs]

    events: list[RequestEvent] = []
    regular_2xx: dict[tuple[str, str], int] = {}
    client_404: dict[tuple[str, str], int] = {}

    for fp in files:
        _log(f"Reading Nginx log {fp.name}...", verbose)
        opener = gzip.open if fp.suffix == ".gz" else open
        with opener(fp, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if host_needle and '="' in line and host_needle not in line:
                    continue
                ev = parse_nginx_line(line, default_host=host_low or "", geo=geo)
                if ev is None:
                    continue
                if host_low and ev.host != host_low:
                    continue
                events.append(ev)
                if 200 <= ev.status < 300:
                    k = (ev.client_ip, ev.host)
                    regular_2xx[k] = regular_2xx.get(k, 0) + 1
                elif ev.status == 404:
                    k = (ev.client_ip, ev.host)
                    client_404[k] = client_404.get(k, 0) + 1
                if limit and limit > 0 and len(events) >= limit:
                    break
        if limit and limit > 0 and len(events) >= limit:
            break

    regular_set = (
        {k for k, n_ok in regular_2xx.items() if n_ok >= regular_min_ok and client_404.get(k, 0) <= n_ok}
        if classify_regular
        else set()
    )
    ip_int_cache: dict[str, bool] = {}
    for ev in events:
        is_int = ip_int_cache.get(ev.client_ip)
        if is_int is None:
            try:
                addr = ipaddress.ip_address(ev.client_ip)
                is_int = any(addr in net for net in internal_nets)
            except ValueError:
                is_int = False
            ip_int_cache[ev.client_ip] = is_int
        if is_int:
            ev.client_kind = "internal"
        elif (ev.client_ip, ev.host) in regular_set:
            ev.client_kind = "regular"
        else:
            ev.client_kind = "other"

    events.sort(key=lambda e: e.ts)
    _log(f"Loaded {len(events)} Nginx events ({len(regular_set)} regular (client, host) pairs)", verbose)
    return events
