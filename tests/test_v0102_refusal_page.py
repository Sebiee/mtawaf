"""v0.10.2: what a refused client sees (mtawaf.refusal, native refusal.rs).

A browser gets the operator's page with the request's reference; an API client gets JSON;
nobody gets the risk score.
"""

from __future__ import annotations

import json

from mtawaf import refusal
from mtawaf.ext_proc import ExtProcConfig
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import RequestEvent
from test_ext_proc import _make_req_headers, _mutation_to_dict, _start_grpc

TPL = "<p>{{status}} ref={{request_id}} at {{time}} on {{host}}</p>"


def _ev(accept: str, rid: str = "r-1", host: str = "app.example.org") -> RequestEvent:
    return RequestEvent(
        ts=1_767_200_000.0, client_ip="198.51.100.7", method="GET", host=host, path="/",
        request_id=rid, headers={"Accept": accept},
    )


def test_browser_gets_template_with_reference_escaped():
    body, ctype = refusal.render(refusal.BLOCK, 406, TPL, _ev("text/html,*/*", "abc-123<script>", "x.org<b>"), 0.0)
    assert ctype == "text/html; charset=utf-8"
    assert body.decode() == "<p>406 ref=abc-123script at 2025-12-31 16:53:20 UTC on x.orgb</p>"


def test_api_client_gets_json_without_reasons():
    body, ctype = refusal.render(refusal.THROTTLE, 429, TPL, _ev("application/json"), 0.0)
    assert ctype == "application/json"
    assert json.loads(body) == {"error": "too_many_requests", "status": 429, "request_id": "r-1"}


def test_builtin_page_when_no_template():
    body, _ = refusal.render(refusal.BLOCK, 406, None, _ev("text/html"), 0.0)
    assert b"Request blocked" in body and b"<code>r-1</code>" in body


def _probe(process_stub, accept: str):
    hdrs = {":method": "GET", ":authority": "app.example.org", ":path": "/server-status", "x-request-id": "rid-42"}
    if accept:
        hdrs["accept"] = accept
    resps = list(process_stub(iter([_make_req_headers(hdrs, src_addr="203.0.113.9")])))
    assert resps[0].WhichOneof("response") == "immediate_response"
    return resps[0].immediate_response


def test_ext_proc_serves_operator_page_to_browsers_and_json_to_others(tmp_path):
    page = tmp_path / "blocked.html"
    page.write_text(TPL, encoding="utf-8")
    cfg = ExtProcConfig(metrics_port=0, verbose=False, block_status_code=406, block_page_file=str(page))
    svc, srv, chan, process_stub, _, _ = _start_grpc(MtawafPipeline(PolicyConfig(shadow_mode=False)), cfg)
    try:
        imm = _probe(process_stub, "text/html,application/xhtml+xml")
        assert imm.status.code == 406
        hdrs, _ = _mutation_to_dict(imm.headers)
        assert hdrs["content-type"].startswith("text/html")
        assert "x-mtawaf-risk" not in hdrs
        assert imm.body.decode().startswith("<p>406 ref=rid-42 at ")

        imm = _probe(process_stub, "")
        hdrs, _ = _mutation_to_dict(imm.headers)
        assert hdrs["content-type"] == "application/json"
        assert "x-mtawaf-risk" not in hdrs
        assert json.loads(imm.body)["request_id"] == "rid-42"
    finally:
        chan.close()
        srv.stop(0)
        svc.close()


def test_unreadable_page_falls_back_to_builtin(tmp_path):
    cfg = ExtProcConfig(metrics_port=0, verbose=False, block_page_file=str(tmp_path / "missing.html"))
    svc, srv, chan, process_stub, _, _ = _start_grpc(MtawafPipeline(PolicyConfig(shadow_mode=False)), cfg)
    try:
        imm = _probe(process_stub, "text/html")
        assert b"Request blocked" in imm.body
    finally:
        chan.close()
        srv.stop(0)
        svc.close()


def test_rust_ext_proc_serves_page_and_reloads_it(tmp_path):
    """The native server: operator page with the reference, JSON for APIs, no score, page hot-reloaded."""
    import subprocess
    import time
    import urllib.error
    import urllib.request

    import grpc
    import pytest
    import yaml

    from mtawaf.ext_proc_proto import get_ext_proc_types
    from mtawaf.native_engine import find_native_binary
    from test_rust_standalone_and_body_limits import _free_port

    rs_bin = find_native_binary()
    if rs_bin is None:
        pytest.skip("mtawaf-rs binary not built")
    grpc_port, metrics_port = _free_port(), _free_port()
    page = tmp_path / "blocked.html"
    page.write_text(TPL, encoding="utf-8")
    cfg_file = tmp_path / "config.yaml"

    def write_cfg(interval: float) -> None:
        cfg_file.write_text(
            yaml.safe_dump({
                "shadow_mode": False,
                "state_db_path": str(tmp_path / "state.sqlite"),
                "ext_proc": {
                    "grpc_host": "127.0.0.1", "grpc_port": grpc_port,
                    "metrics_host": "127.0.0.1", "metrics_port": metrics_port,
                    "emit_stdout": False, "block_status_code": 406,
                    "block_page_file": str(page), "config_reload_interval_sec": interval,
                },
            }),
            encoding="utf-8",
        )

    write_cfg(0.25)
    proc = subprocess.Popen([str(rs_bin), "ext-proc", "--config", str(cfg_file), "--quiet"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t = get_ext_proc_types()

    def probe(accept: str):
        hm = t["HeaderMap"]()
        hdrs = {":method": "GET", ":authority": "app.example.org", ":path": "/server-status",
                "x-request-id": "rid-77", "x-forwarded-for": "203.0.113.71"}
        if accept:
            hdrs["accept"] = accept
        for k, v in hdrs.items():
            hv = hm.headers.add()
            hv.key = k
            hv.raw_value = v.encode("utf-8")
        with grpc.insecure_channel(f"127.0.0.1:{grpc_port}") as ch:
            rpc = ch.stream_stream(
                "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
                request_serializer=t["ProcessingRequest"].SerializeToString,
                response_deserializer=t["ProcessingResponse"].FromString,
            )
            out = list(rpc(iter([t["ProcessingRequest"](request_headers=t["HttpHeaders"](headers=hm, end_of_stream=True))]), timeout=3.0))
        imm = [r.immediate_response for r in out if r.WhichOneof("response") == "immediate_response"]
        assert imm, out
        return imm[0], _mutation_to_dict(imm[0].headers)[0]

    try:
        deadline = time.monotonic() + 10.0
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/readyz", timeout=1.0):
                    break
            except (urllib.error.URLError, ConnectionError):
                assert time.monotonic() < deadline, "mtawaf-rs ext-proc did not become ready"
                time.sleep(0.1)

        imm, hdrs = probe("text/html,*/*")
        assert imm.status.code == 406 and hdrs["content-type"].startswith("text/html")
        assert "x-mtawaf-risk" not in hdrs and hdrs["cache-control"] == "no-store"
        assert imm.body.decode().startswith("<p>406 ref=rid-77 at ")

        imm, hdrs = probe("")
        assert hdrs["content-type"] == "application/json" and "x-mtawaf-risk" not in hdrs
        assert json.loads(imm.body) == {"error": "blocked", "status": 406, "request_id": "rid-77"}

        page.write_text("<p>new {{request_id}}</p>", encoding="utf-8")
        write_cfg(0.3)  # a changed config triggers the reload, which re-reads the pages
        deadline = time.monotonic() + 5.0
        while probe("text/html")[0].body != b"<p>new rid-77</p>":
            assert time.monotonic() < deadline, "page not reloaded"
            time.sleep(0.2)
    finally:
        proc.terminate()
        proc.wait(timeout=5.0)
