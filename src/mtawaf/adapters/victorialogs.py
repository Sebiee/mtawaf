"""Read-only VictoriaLogs LogsQL adapter for Envoy Gateway + Coraza WASM logs."""

from __future__ import annotations

import datetime
import gzip
import ipaddress
import json
import re
import select
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from typing import Iterable, Iterator

from mtawaf.adapters.coraza import CorazaCorrelator, group_coraza_lines
from mtawaf.adapters.envoy_jsonl import parse_envoy_record
from mtawaf.geo import GeoResolver
from mtawaf.schema import RequestEvent

try:
    import orjson as _orjson  # type: ignore

    def _json_loads(raw: bytes | str) -> dict:
        return _orjson.loads(raw)

    _FAST_BYTES_JSON = True
except ImportError:

    def _json_loads(raw: bytes | str) -> dict:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        return json.loads(raw)

    _FAST_BYTES_JSON = False

_ACCESS_LOG_FIELDS = (
    "_time, client.address, server.address, http.request.method, url.path, url.full, "
    "http.response.status_code, bytes_sent, bytes_received, duration_ms, user_agent.original, "
    "tls.client.ja4, tls.protocol.version, user.email, user_email, request_id"
)


def _log(msg: str, verbose: bool) -> None:
    if verbose:
        print(f"[mtawaf] {msg}", file=sys.stderr, flush=True)


class VictoriaLogsClient:
    """Read-only client for VictoriaLogs LogsQL via direct URL or kubectl port-forward."""

    def __init__(
        self,
        url: str | None = None,
        kubeconfig: str | None = None,
        namespace: str = "cluster-monitoring",
        service: str = "svc/victorialogs",
        port: int = 9428,
        verbose: bool = True,
        port_forward_timeout: float = 15.0,
    ) -> None:
        self._proc: subprocess.Popen[str] | None = None
        self.verbose = verbose
        self._url = url.rstrip("/") if url else None
        self._kubeconfig = kubeconfig
        self._namespace = namespace
        self._service = service
        self._port = int(port)
        self._port_forward_timeout = float(port_forward_timeout)

        if self._url:
            self.base_url = self._url
            _log(f"Using direct VictoriaLogs URL {self.base_url}", verbose)
        elif self._kubeconfig:
            self.base_url = self._start_port_forward()
        else:
            raise ValueError("Provide either url or kubeconfig for VictoriaLogsClient")

    def _start_port_forward(self) -> str:
        assert self._kubeconfig is not None
        if shutil.which("kubectl") is None:
            raise RuntimeError("kubectl not found in PATH; install kubectl or pass --url directly")
        _log(f"Starting kubectl port-forward to {self._namespace}/{self._service}:{self._port}...", self.verbose)
        self._proc = subprocess.Popen(
            [
                "kubectl",
                "--kubeconfig",
                self._kubeconfig,
                "-n",
                self._namespace,
                "port-forward",
                self._service,
                f":{self._port}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        base = self._wait_for_port_forward(self._port_forward_timeout)
        _log(f"Port-forward ready at {base}", self.verbose)
        return base

    def ensure_connected(self) -> None:
        """Reconnect kubectl port-forward if the subprocess exited."""
        if self._url or not self._kubeconfig:
            return
        if self._proc is None or self._proc.poll() is not None:
            self.close()
            self.base_url = self._start_port_forward()

    def _wait_for_port_forward(self, timeout: float) -> str:
        assert self._proc is not None
        assert self._proc.stdout is not None
        assert self._proc.stderr is not None

        deadline = time.monotonic() + timeout
        streams = [self._proc.stdout, self._proc.stderr]
        stderr_chunks: list[str] = []

        while time.monotonic() < deadline and streams:
            remaining = max(0.1, deadline - time.monotonic())
            ready, _, _ = select.select(streams, [], [], remaining)
            if not ready:
                break
            for s in ready:
                line = s.readline()
                if not line:
                    streams.remove(s)
                    continue
                if s is self._proc.stdout:
                    m = re.search(r"127\.0\.0\.1:(\d+)", line)
                    if m:
                        return f"http://127.0.0.1:{m.group(1)}"
                else:
                    stderr_chunks.append(line.strip())

        err_text = "; ".join(c for c in stderr_chunks if c)[:500]
        self.close()
        raise RuntimeError(
            f"Timed out after {timeout:.0f}s waiting for kubectl port-forward to VictoriaLogs"
            + (f" ({err_text})" if err_text else " (check VPN/kubeconfig connectivity)")
        )

    def query_stream(self, tenant: int, logsql: str, timeout: float = 120.0) -> Iterator[dict]:
        endpoint = f"{self.base_url}/select/logsql/query"
        data = urllib.parse.urlencode({"query": logsql}).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=data,
            headers={"AccountID": str(tenant), "ProjectID": "0", "Accept-Encoding": "gzip"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            stream = resp
            if str(resp.headers.get("Content-Encoding", "")).lower() == "gzip":
                stream = gzip.GzipFile(fileobj=resp)
            if _FAST_BYTES_JSON:
                for raw_line in stream:
                    s = raw_line.strip()
                    if s:
                        yield _json_loads(s)
            else:
                for raw_line in stream:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if line:
                        yield json.loads(line)

    def query(self, tenant: int, logsql: str, timeout: float = 120.0) -> list[dict]:
        return list(self.query_stream(tenant, logsql, timeout=timeout))

    def close(self) -> None:
        if self._proc is not None:
            self._proc.kill()
            self._proc.wait(timeout=3)
            self._proc = None

    def __enter__(self) -> "VictoriaLogsClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _classify_client(ip: str, host: str, internal_nets: list[ipaddress._BaseNetwork], regular_set: set[tuple[str, str]]) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "other"
    if any(addr in net for net in internal_nets):
        return "internal"
    return "regular" if (str(addr), host) in regular_set else "other"


def format_vl_ts(ts: float) -> str:
    """Format Unix epoch seconds as UTC RFC3339 milliseconds for VictoriaLogs _time:[start, end]."""
    dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def fetch_regular_clients(
    client: VictoriaLogsClient,
    *,
    window: str,
    access_tenants: Iterable[int] = (0, 1),
    ingress_query: str = "gateway.ingress:=true",
    pod_filter: str = "",
    host_filter: str = "",
    regular_min_ok: int = 5,
    verbose: bool = True,
) -> tuple[set[tuple[str, str]], int]:
    """Identify regular (client_ip, host) pairs while excluding high-404 scanners."""
    regular_2xx: dict[tuple[str, str], int] = {}
    client_404: dict[tuple[str, str], int] = {}

    for tenant in access_tenants:
        _log(f"Querying regular clients (tenant={tenant}, window={window})...", verbose)
        reg_rows = client.query(
            tenant,
            f"{window} {ingress_query}{pod_filter} http.response.status_code:>=200 http.response.status_code:<300{host_filter} "
            f"| stats by (client.address, server.address) count() n | filter n:>={regular_min_ok}",
        )
        for row in reg_rows:
            ip = str(row.get("client.address", "")).split(",")[-1].strip()
            srv = str(row.get("server.address", "")).lower()
            if ip and srv:
                regular_2xx[(ip, srv)] = regular_2xx.get((ip, srv), 0) + int(row.get("n", 0))

        err_rows = client.query(
            tenant,
            f"{window} {ingress_query}{pod_filter} http.response.status_code:=404{host_filter} "
            f"| stats by (client.address, server.address) count() n | filter n:>={regular_min_ok}",
        )
        for row in err_rows:
            ip = str(row.get("client.address", "")).split(",")[-1].strip()
            srv = str(row.get("server.address", "")).lower()
            if ip and srv:
                client_404[(ip, srv)] = client_404.get((ip, srv), 0) + int(row.get("n", 0))

    regular_set: set[tuple[str, str]] = {
        k for k, n_ok in regular_2xx.items() if n_ok >= regular_min_ok and client_404.get(k, 0) <= n_ok
    }
    excluded = len(regular_2xx) - len(regular_set)
    _log(f"Identified {len(regular_set)} regular (client, host) pairs (excluded {excluded} high-404 scanners)", verbose)
    return regular_set, excluded


def _make_fast_classifier(
    internal_nets: list[ipaddress._BaseNetwork],
    regular_set: set[tuple[str, str]],
    ip_internal_cache: dict[str, bool] | None = None,
):
    cache = ip_internal_cache if ip_internal_cache is not None else {}

    def _fast_classify(ip: str, srv: str) -> str:
        is_int = cache.get(ip)
        if is_int is None:
            try:
                addr = ipaddress.ip_address(ip)
                is_int = any(addr in net for net in internal_nets)
            except ValueError:
                is_int = False
            if len(cache) >= 65536:
                cache.clear()
            cache[ip] = is_int
        if is_int:
            return "internal"
        return "regular" if (ip, srv) in regular_set else "other"

    return _fast_classify


def fetch_victorialogs_window(
    client: VictoriaLogsClient,
    *,
    start_ts: float,
    end_ts: float,
    regular_set: set[tuple[str, str]],
    internal_nets: list[ipaddress._BaseNetwork] | None = None,
    internal_cidrs: Iterable[str] = (),
    ip_internal_cache: dict[str, bool] | None = None,
    limit: int | None = 0,
    public_only: bool = False,
    access_tenants: Iterable[int] = (0, 1),
    coraza_tenant: int = 0,
    host: str | None = None,
    ingress_query: str = "gateway.ingress:=true",
    public_pod_filter: str = "gateway.pod:public*",
    coraza_query: str = 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"',
    coraza_public_pod_filter: str = "k8s.pod.name:public*",
    coraza_pad_sec: float = 3.0,
    geo: GeoResolver | None = None,
    verbose: bool = False,
) -> tuple[list[RequestEvent], dict[str, object]]:
    """Fetch and correlate Envoy + Coraza events for an explicit [start_ts, end_ts] window."""
    nets = internal_nets if internal_nets is not None else [ipaddress.ip_network(c, strict=False) for c in internal_cidrs]
    fast_classify = _make_fast_classifier(nets, regular_set, ip_internal_cache=ip_internal_cache)
    access_win = f"_time:[{format_vl_ts(start_ts)}, {format_vl_ts(end_ts)}]"
    coraza_win = f"_time:[{format_vl_ts(max(0.0, start_ts - coraza_pad_sec))}, {format_vl_ts(end_ts + coraza_pad_sec)}]"
    host_filter = f' server.address:="{host.lower()}"' if host else ""
    pod_filter = f" {public_pod_filter}" if public_only and public_pod_filter else ""
    coraza_pod_filter = f" {coraza_public_pod_filter}" if public_only and coraza_public_pod_filter else ""
    limit_clause = f" | limit {int(limit)}" if limit and limit > 0 else ""

    events: list[RequestEvent] = []
    seen_req_keys: set[tuple[str, float]] = set()

    for tenant in access_tenants:
        access_q = f"{access_win} {ingress_query}{pod_filter}{host_filter} | fields {_ACCESS_LOG_FIELDS}{limit_clause}"
        for row in client.query_stream(tenant, access_q):
            ev = parse_envoy_record(row, geo=geo)
            if ev.request_id:
                dk = (ev.request_id, ev.ts)
                if dk in seen_req_keys:
                    continue
                seen_req_keys.add(dk)
            ev.client_kind = fast_classify(ev.client_ip, ev.host)
            events.append(ev)

    coraza_q = f"{coraza_win} {coraza_query}{coraza_pod_filter} | fields _time, k8s.pod.name, _msg{limit_clause}"
    coraza_lines = [
        (r.get("_time", 0.0), r.get("k8s.pod.name", ""), r.get("_msg", ""))
        for r in client.query_stream(coraza_tenant, coraza_q)
    ]
    grouped = group_coraza_lines(coraza_lines)
    corr_stats = CorazaCorrelator(grouped).attach_with_stats(events)
    if verbose:
        _log(
            f"Window [{format_vl_ts(start_ts)}, {format_vl_ts(end_ts)}]: {len(events)} events, "
            f"{corr_stats['attached']}/{corr_stats['total_coraza']} Coraza attached",
            True,
        )
    events.sort(key=lambda e: e.ts)
    return events, corr_stats


def fetch_victorialogs_events_with_stats(
    client: VictoriaLogsClient,
    *,
    hours: int | None = None,
    days: int | None = None,
    limit: int | None = 50000,
    public_only: bool = False,
    access_tenants: Iterable[int] = (0, 1),
    coraza_tenant: int = 0,
    host: str | None = None,
    internal_cidrs: Iterable[str] = (),
    regular_min_ok: int = 5,
    ingress_query: str = "gateway.ingress:=true",
    public_pod_filter: str = "gateway.pod:public*",
    coraza_query: str = 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"',
    coraza_public_pod_filter: str = "k8s.pod.name:public*",
    geo: GeoResolver | None = None,
    verbose: bool = True,
) -> tuple[list[RequestEvent], dict[str, object]]:
    """Fetch Envoy access logs + Coraza WASM logs from VictoriaLogs and correlate them."""
    window = f"_time:{hours}h" if hours is not None else f"_time:{days or 7}d"
    host_filter = f' server.address:="{host.lower()}"' if host else ""
    pod_filter = f" {public_pod_filter}" if public_only and public_pod_filter else ""
    coraza_pod_filter = f" {coraza_public_pod_filter}" if public_only and coraza_public_pod_filter else ""
    limit_clause = f" | limit {int(limit)}" if limit and limit > 0 else ""
    internal_nets = [ipaddress.ip_network(c, strict=False) for c in internal_cidrs]

    regular_set, _ = fetch_regular_clients(
        client,
        window=window,
        access_tenants=access_tenants,
        ingress_query=ingress_query,
        pod_filter=pod_filter,
        host_filter=host_filter,
        regular_min_ok=regular_min_ok,
        verbose=verbose,
    )
    events: list[RequestEvent] = []
    seen_req_keys: set[tuple[str, float]] = set()
    _fast_classify = _make_fast_classifier(internal_nets, regular_set)

    for tenant in access_tenants:
        _log(f"Streaming Envoy access logs (tenant={tenant}, window={window}, limit={limit or 'none'})...", verbose)
        access_q = (
            f"{window} {ingress_query}{pod_filter}{host_filter} "
            f"| fields {_ACCESS_LOG_FIELDS}{limit_clause}"
        )
        t_cnt = 0
        for row in client.query_stream(tenant, access_q):
            ev = parse_envoy_record(row, geo=geo)
            if ev.request_id:
                dk = (ev.request_id, ev.ts)
                if dk in seen_req_keys:
                    continue
                seen_req_keys.add(dk)
            ev.client_kind = _fast_classify(ev.client_ip, ev.host)
            events.append(ev)
            t_cnt += 1
            if t_cnt % 10000 == 0:
                _log(f"  streamed {t_cnt} Envoy access events from tenant={tenant}...", verbose)
        _log(f"Finished streaming {t_cnt} Envoy access events from tenant={tenant}", verbose)

    _log(f"Querying Coraza WAF logs (tenant={coraza_tenant}, window={window})...", verbose)
    coraza_q = (
        f"{window} {coraza_query}{coraza_pod_filter} "
        f"| fields _time, k8s.pod.name, _msg{limit_clause}"
    )
    coraza_lines = [
        (r.get("_time", 0.0), r.get("k8s.pod.name", ""), r.get("_msg", ""))
        for r in client.query_stream(coraza_tenant, coraza_q)
    ]
    grouped = group_coraza_lines(coraza_lines)
    corr_stats = CorazaCorrelator(grouped).attach_with_stats(events)
    _log(
        f"Correlated {corr_stats['attached']}/{corr_stats['total_coraza']} Coraza records onto {len(events)} Envoy events "
        f"(no_ip={corr_stats['unmatched_no_ip']}, no_path={corr_stats['unmatched_no_path']}, dt_or_host={corr_stats['unmatched_dt_or_host']})",
        verbose,
    )

    events.sort(key=lambda e: e.ts)
    return events, corr_stats


def fetch_victorialogs_events(
    client: VictoriaLogsClient,
    *,
    hours: int | None = None,
    days: int | None = None,
    limit: int | None = 50000,
    public_only: bool = False,
    access_tenants: Iterable[int] = (0, 1),
    coraza_tenant: int = 0,
    host: str | None = None,
    internal_cidrs: Iterable[str] = (),
    regular_min_ok: int = 5,
    ingress_query: str = "gateway.ingress:=true",
    public_pod_filter: str = "gateway.pod:public*",
    coraza_query: str = 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"',
    coraza_public_pod_filter: str = "k8s.pod.name:public*",
    geo: GeoResolver | None = None,
    verbose: bool = True,
) -> list[RequestEvent]:
    events, _ = fetch_victorialogs_events_with_stats(
        client,
        hours=hours,
        days=days,
        limit=limit,
        public_only=public_only,
        access_tenants=access_tenants,
        coraza_tenant=coraza_tenant,
        host=host,
        internal_cidrs=internal_cidrs,
        regular_min_ok=regular_min_ok,
        ingress_query=ingress_query,
        public_pod_filter=public_pod_filter,
        coraza_query=coraza_query,
        coraza_public_pod_filter=coraza_public_pod_filter,
        geo=geo,
        verbose=verbose,
    )
    return events
