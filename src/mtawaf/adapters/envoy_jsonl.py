"""Envoy JSON access log parser (raw Envoy JSON + OTel-normalized records)."""

from __future__ import annotations

import json
from pathlib import Path

from mtawaf.adapters.coraza import CorazaCorrelator, group_coraza_lines, parse_ts
from mtawaf.geo import GeoResolver
from mtawaf.normalizer import extract_bearer_principal, extract_hashed_session_id, normalize_route, split_path_query
from mtawaf.schema import EMPTY_CORAZA, CorazaSignal, RequestEvent

try:
    import orjson as _orjson  # type: ignore

    _json_loads = _orjson.loads
except ImportError:
    _json_loads = json.loads


def _first_non_empty(obj: dict, *keys: str, default: str = "") -> str:
    for k in keys:
        v = obj.get(k)
        if v is not None and v not in ("", "-", "null"):
            return str(v)
    return default


def _int_field(obj: dict, *keys: str, default: int = 0) -> int:
    for k in keys:
        v = obj.get(k)
        if v is not None and v not in ("", "-"):
            try:
                return int(float(v))
            except (TypeError, ValueError):
                pass
    return default


def _float_field(obj: dict, *keys: str, default: float = 0.0) -> float:
    for k in keys:
        v = obj.get(k)
        if v is not None and v not in ("", "-"):
            try:
                return float(v)
            except (TypeError, ValueError):
                pass
    return default


def parse_envoy_record(obj: dict, geo: GeoResolver | None = None) -> RequestEvent:
    """Parse either raw Envoy JSON access log or OTel-normalized VictoriaLogs JSON."""
    get = obj.get
    ts = parse_ts(get("start_time") or get("_time") or get("ts"))

    raw_ip = get("client.address")
    if raw_ip is None or raw_ip in ("", "-", "null"):
        raw_ip = _first_non_empty(obj, "x_forwarded_for", "client_ip")
    else:
        raw_ip = str(raw_ip)
    client_ip = raw_ip.rsplit(",", 1)[-1].strip() if "," in raw_ip else (raw_ip.strip() if raw_ip else "0.0.0.0")

    m_raw = get("http.request.method")
    if m_raw is None or m_raw in ("", "-", "null"):
        method = _first_non_empty(obj, "method", default="GET").upper()
    else:
        method = str(m_raw).upper()

    raw_host = get("server.address")
    if raw_host is None or raw_host in ("", "-", "null"):
        raw_host = _first_non_empty(obj, "host", "tls.client.server_name", "tls_sni")
    else:
        raw_host = str(raw_host)
    host = raw_host.split(":", 1)[0].lower()

    raw_target = get("url.full")
    if raw_target is None or raw_target in ("", "-", "null"):
        raw_target = _first_non_empty(obj, "path", "url.path", default="/")
    else:
        raw_target = str(raw_target)
    if raw_target.startswith(("http://", "https://")):
        after = raw_target.split("://", 1)[1]
        raw_target = "/" + after.split("/", 1)[1] if "/" in after else "/"
    path, query = split_path_query(raw_target)
    route_template, extracted_id = normalize_route(path)

    st_raw = get("http.response.status_code")
    if st_raw is not None and st_raw not in ("", "-"):
        status = int(st_raw) if isinstance(st_raw, int) else _int_field(obj, "http.response.status_code", "status", default=200)
    else:
        status = _int_field(obj, "status", default=200)

    bs_raw = get("bytes_sent")
    bytes_sent = int(bs_raw) if isinstance(bs_raw, int) else (int(float(bs_raw)) if bs_raw not in (None, "", "-") else 0)
    br_raw = get("bytes_received")
    bytes_received = int(br_raw) if isinstance(br_raw, int) else (int(float(br_raw)) if br_raw not in (None, "", "-") else 0)
    dm_raw = get("duration_ms")
    duration_ms = float(dm_raw) if isinstance(dm_raw, (int, float)) else (float(dm_raw) if dm_raw not in (None, "", "-") else 0.0)

    ua_raw = get("user_agent.original")
    user_agent = str(ua_raw) if ua_raw not in (None, "", "-", "null") else _first_non_empty(obj, "user_agent")

    ja4_raw = get("tls.client.ja4")
    tls_ja4 = str(ja4_raw) if ja4_raw not in (None, "", "-", "null") else _first_non_empty(obj, "tls_ja4")

    tv_raw = get("tls.protocol.version")
    tls_version = str(tv_raw) if tv_raw not in (None, "", "-", "null") else _first_non_empty(obj, "tls_version")

    act_raw = get("user.email") or get("actor_id") or get("user_email")
    if act_raw not in (None, "", "-", "null"):
        actor_id: str | None = str(act_raw)
    else:
        actor_id = _first_non_empty(obj, "enduser.id", "x_auth_request_email", "x_forwarded_user") or None

    raw_hdrs = get("headers")
    headers: dict[str, str] = {str(k): str(v) for k, v in raw_hdrs.items() if v is not None} if isinstance(raw_hdrs, dict) else {}
    cookie_val = get("cookie") or get("http.request.header.cookie")
    if cookie_val not in (None, "", "-", "null") and "cookie" not in {k.lower() for k in headers}:
        headers["Cookie"] = str(cookie_val)

    raw_sid = get("session_id")
    raw_sid_str = str(raw_sid) if raw_sid not in (None, "", "-", "null") else None
    if ";" in path or headers or raw_sid_str is not None:
        session_id = extract_hashed_session_id(host, path, headers, raw_sid_str)
    else:
        session_id = None

    req_raw = get("request_id")
    request_id = str(req_raw) if req_raw not in (None, "", "-", "null") else ""
    body_raw = get("body")
    body = str(body_raw) if body_raw not in (None, "", "-", "null") else ""

    cd = get("coraza")
    if isinstance(cd, dict):
        coraza = CorazaSignal(
            total_score=int(cd.get("total_score", 0)),
            blocked=bool(cd.get("blocked", False)),
            listed_block=bool(cd.get("listed_block", False)),
            matched_rules=[tuple(r) for r in cd.get("matched_rules", [])],
            tags=list(cd.get("tags", [])),
            paranoia_levels=list(cd.get("paranoia_levels", [])),
            matched_vars=list(cd.get("matched_vars", [])),
            matched_data=list(cd.get("matched_data", [])),
            body_errors=list(cd.get("body_errors", [])),
        )
    else:
        coraza = EMPTY_CORAZA

    geo_info = geo.resolve(client_ip) if geo is not None else None
    return RequestEvent(
        ts=ts,
        client_ip=client_ip,
        method=method,
        host=host,
        path=path,
        query=query,
        status=status,
        bytes_sent=bytes_sent,
        bytes_received=bytes_received,
        duration_ms=duration_ms,
        user_agent=user_agent,
        tls_ja4=tls_ja4,
        tls_version=tls_version,
        actor_id=actor_id,
        session_id=session_id,
        bearer_principal=extract_bearer_principal(headers, query),
        request_id=request_id,
        headers=headers,
        body=body,
        coraza=coraza,
        geo=geo_info,
        route_template=route_template,
        extracted_resource_id=extracted_id,
        label=obj.get("label"),
        attack_type=obj.get("attack_type"),
    )


def load_jsonl_events(
    access_path: str | Path,
    coraza_path: str | Path | None = None,
    geo: GeoResolver | None = None,
) -> list[RequestEvent]:
    """Load Envoy JSONL access logs and optionally correlate Coraza log lines."""
    events: list[RequestEvent] = []
    with open(access_path, "rb") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            obj = _json_loads(s)
            events.append(parse_envoy_record(obj, geo=geo))

    if coraza_path is not None and Path(coraza_path).exists():
        raw_lines: list[tuple[str | float, str, str]] = []
        with open(coraza_path, "rb") as cfh:
            for line in cfh:
                s = line.strip()
                if not s:
                    continue
                if s.startswith(b"{"):
                    obj = _json_loads(s)
                    raw_lines.append((obj.get("_time") or obj.get("ts") or 0.0, obj.get("pod", "coraza"), obj.get("_msg") or obj.get("msg", "")))
                else:
                    raw_lines.append((0.0, "coraza", s.decode("utf-8", errors="replace")))
        grouped = group_coraza_lines(raw_lines)
        CorazaCorrelator(grouped).attach(events)

    events.sort(key=lambda e: e.ts)
    return events
