"""Standalone runtime: body limits and core guards through the Rust lib, Python <-> Rust parity."""

from __future__ import annotations

import os
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import grpc
import pytest
import yaml

from mtawaf.engines.payload_verifiers import verify_leaf
from mtawaf.ext_proc_proto import get_ext_proc_types
from mtawaf.native_engine import NativeMtawafPipeline, find_native_binary, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import RequestEvent


def _pair(cfg_dict: dict[str, Any] | None = None) -> tuple[MtawafPipeline, NativeMtawafPipeline]:
    if find_native_library() is None:
        pytest.skip("libmtawaf_rs.so not built")
    d = dict(cfg_dict or {})
    d.setdefault("state_db_path", ":memory:")
    return MtawafPipeline(PolicyConfig.from_dict(d)), NativeMtawafPipeline(d)


def _ev(**kw: Any) -> RequestEvent:
    kw.setdefault("ts", 1_760_000_000.0)
    kw.setdefault("client_ip", "198.51.100.42")
    kw.setdefault("method", "GET")
    kw.setdefault("host", "app.example.com")
    kw.setdefault("path", "/api/v1/items")
    kw.setdefault("user_agent", "Mozilla/5.0")
    kw.setdefault("headers", {"host": kw["host"], "user-agent": kw["user_agent"], "accept": "application/json"})
    return RequestEvent(**kw)


def _post(path: str, body: str, ct: str = "application/json", **kw: Any) -> RequestEvent:
    return _ev(method="POST", path=path, headers={"host": "app.example.com", "content-type": ct}, body=body, **kw)


BIG = '{"a":"' + "x" * 2000 + '"}'


def _codes(d: Any) -> set[str]:
    if isinstance(d, dict):
        return {r["code"] for r in d["reasons"]}
    return {r.code for r in d.reasons}


def test_body_limits_only_config_boots_and_enforces_through_rust() -> None:
    # Log mode (the default mode): over-limit body is an alert, an exception path raises the limit
    py, rs = _pair({"shadow_mode": False, "body_limits": {"default_kib": 1, "exceptions_kib": {"/big": 8}}})
    try:
        for d in (py.process_event(_post("/api/x", BIG)), rs.process_event(_post("/api/x", BIG))):
            assert _codes(d) == {"PROTOCOL_BODY_LIMIT_EXCEEDED"}
        dr = rs.process_event(_post("/api/x", BIG))
        assert dr["tier"] == "alert" and dr["risk_score"] == pytest.approx(0.45)
        assert dr["reasons"][0]["engine"] == "protocol"
        assert dr["reasons"][0]["evidence"] == {"body_bytes": len(BIG), "limit_bytes": 1024, "mode": "log"}
        assert rs.process_event(_post("/big;jsessionid=1", BIG))["tier"] == "allow"
        assert rs.process_event(_post("/api/x", '{"a":1}'))["tier"] == "allow"
    finally:
        rs.close()

    # Reject mode blocks in both; shadow mode records it but does not enforce
    for shadow, tier in ((False, "block"), (True, "allow")):
        py, rs = _pair({"shadow_mode": shadow, "body_limits": {"mode": "reject", "default_kib": 1}})
        try:
            dp = py.process_event(_post("/api/x", BIG))
            dr = rs.process_event(_post("/api/x", BIG))
            assert dp.tier.value == dr["tier"] == tier
            assert dp.intended_tier.value == dr["intended_tier"] == "block"
            assert dr["risk_score"] == pytest.approx(0.95)
        finally:
            rs.close()

    # Off mode checks nothing
    py, rs = _pair({"body_limits": {"mode": "off", "default_kib": 1}})
    try:
        assert py.process_event(_post("/api/x", BIG)).tier.value == rs.process_event(_post("/api/x", BIG))["tier"] == "allow"
        assert not _codes(rs.process_event(_post("/api/x", BIG)))
    finally:
        rs.close()


def test_retired_sections_are_ignored() -> None:
    cfg = {
        "state_db_path": ":memory:",
        "shadow_mode": False,
        "embedded_coraza": {"enabled": True, "max_paranoia": 2},
        "crs_abuse": {"model_dir": "/nonexistent"},
        "body_limits": {"mode": "reject", "default_kib": 1},
    }
    py, rs = _pair(cfg)
    try:
        assert py.process_event(_post("/api/x", BIG)).tier.value == rs.process_event(_post("/api/x", BIG))["tier"] == "block"
        assert rs.process_event(_ev(path="/.env"))["tier"] == "block"
        # The strict reload path ignores them too
        assert rs.reload(cfg)
    finally:
        rs.close()


def test_static_rules_off_suppresses_static_probe_and_body_limits() -> None:
    cfg: dict[str, Any] = {
        "policy": {"preset": "permissive", "capabilities": {"static_rules": "off"}},
        "body_limits": {"mode": "reject", "default_kib": 1},
    }
    py, rs = _pair(cfg)
    try:
        for ev in (_ev(path="/.env"), _post("/api/x", BIG)):
            assert py.process_event(ev).tier.value == "allow"
            assert rs.process_event(ev)["tier"] == "allow"
    finally:
        rs.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_rust_ext_proc_answers_413_in_reject_mode() -> None:
    rs_bin = find_native_binary()
    if rs_bin is None:
        pytest.skip("mtawaf-rs binary not built")
    grpc_port, metrics_port = _free_port(), _free_port()
    with tempfile.TemporaryDirectory() as td:
        cfg_file = Path(td) / "config.yaml"
        cfg_file.write_text(
            yaml.safe_dump(
                {
                    "shadow_mode": False,
                    "state_db_path": str(Path(td) / "state.sqlite"),
                    "body_limits": {"mode": "reject", "default_kib": 1},
                    "ext_proc": {
                        "grpc_host": "127.0.0.1",
                        "grpc_port": grpc_port,
                        "metrics_host": "127.0.0.1",
                        "metrics_port": metrics_port,
                        "emit_stdout": False,
                    },
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.Popen([str(rs_bin), "ext-proc", "--config", str(cfg_file), "--quiet"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/readyz", timeout=1.0):
                        break
                except (urllib.error.URLError, ConnectionError):
                    assert time.monotonic() < deadline, "mtawaf-rs ext-proc did not become ready"
                    time.sleep(0.1)
            t = get_ext_proc_types()

            def _send(body: bytes) -> list[Any]:
                hm = t["HeaderMap"]()
                for k, v in {":method": "POST", ":authority": "app.example.com", ":path": "/api/x", "content-type": "application/json", "x-forwarded-for": "203.0.113.70"}.items():
                    hv = hm.headers.add()
                    hv.key = k
                    hv.raw_value = v.encode("utf-8")
                with grpc.insecure_channel(f"127.0.0.1:{grpc_port}") as ch:
                    rpc = ch.stream_stream(
                        "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
                        request_serializer=t["ProcessingRequest"].SerializeToString,
                        response_deserializer=t["ProcessingResponse"].FromString,
                    )
                    return list(
                        rpc(
                            iter([
                                t["ProcessingRequest"](request_headers=t["HttpHeaders"](headers=hm, end_of_stream=False)),
                                t["ProcessingRequest"](request_body=t["HttpBody"](body=body, end_of_stream=True)),
                            ]),
                            timeout=3.0,
                        )
                    )

            small = _send(b'{"a":1}')
            assert all(r.WhichOneof("response") != "immediate_response" for r in small), small
            big = _send(BIG.encode())
            imm = [r for r in big if r.WhichOneof("response") == "immediate_response"]
            assert imm and imm[0].immediate_response.status.code == 413, big
        finally:
            proc.terminate()
            proc.wait(timeout=5.0)


def test_verifiers_shellshock_lfi_and_single_hop_uri() -> None:
    # Shellshock whitespace / Weimer redirection / CVE-2014-6271/7169/6277/6278
    for ss in [
        "( ) { :; }; /bin/sh -c 'id'",
        "() { _; } >_[$($())] { /bin/id; }",
        "() { (a)=>\\' sh -c 'whoami'",
        "() { :; }; echo vulnerable",
    ]:
        v = verify_leaf("REQUEST_HEADERS:User-Agent", ss)
        assert v.action == "confirm_attack" and v.reason == "shellshock_func_def", (ss, v)

    # Normal JS arrow/function definitions must NOT trigger shellshock_func_def
    for ok_js in [
        "const fn = () => { return 1; };",
        "function foo() { return 1; }",
    ]:
        assert verify_leaf("BODY:note", ok_js).reason != "shellshock_func_def", ok_js

    # Single-hop REQUEST_URI traversal blocked; benign ..foo allowed
    assert verify_leaf("REQUEST_URI", "/api/../admin").reason == "directory_traversal"
    assert verify_leaf("REQUEST_URI", "/get/..foo").action != "confirm_attack"
    assert verify_leaf("REQUEST_URI", "/v1..v2/items").action != "confirm_attack"

    # Expanded LFI / servlet / stream wrappers
    for lfi in [
        "../WEB-INF/web.xml",
        "/META-INF/MANIFEST.MF",
        "file:/etc/passwd",
        "php://filter/convert.base64-encode/resource=index.php",
        "expect://id",
        "phar:///tmp/test.jpg",
    ]:
        v = verify_leaf("ARGS_GET:file", lfi)
        assert v.action == "confirm_attack" and v.reason == "lfi_os_path_traversal", (lfi, v)


def test_protocol_and_static_guards_parity() -> None:
    py, rs = _pair()
    try:
        block_cases = [
            # Backup / config / VCS / cloud secret artifacts
            _ev(path="/wp-config.php.bak"),
            _ev(path="/docker-compose.yml"),
            _ev(path="/.aws/credentials"),
            _ev(path="/config.yml.swp"),
            _ev(path="/db.sql"),
            _ev(path="/WEB-INF/web.xml"),
            _ev(path="/.netrc"),
            # PHP-CGI argument injection (CVE-2012-1823 / CVE-2024-4577)
            _ev(path="/index.php", query="-d+allow_url_include=1+-d+auto_prepend_file=php://input"),
            # Encoded header CRLF splitting
            _ev(path="/api/v1/items", headers={"host": "app.example.com", "x-custom": "ok%0d%0aSet-Cookie: a=1"}),
            # Spring Cloud Function header
            _ev(path="/api/v1/items", headers={"host": "app.example.com", "spring.cloud.function.routing-expression": "T(java.lang.Runtime)"}),
            # Loopback IP spoofing from external IP
            _ev(path="/admin", headers={"host": "app.example.com", "x-custom-ip-authorization": "127.0.0.1"}),
            # Host-override header validation
            _ev(path="/api/v1/items", headers={"host": "app.example.com", "x-host": "evil.com/path"}),
        ]
        for ev in block_cases:
            d_py = py.process_event(ev)
            d_rs = rs.process_event(ev)
            assert d_py.tier.value == "block", (ev.path, ev.query, ev.headers, d_py.to_dict())
            assert d_rs["tier"] == "block", (ev.path, ev.query, ev.headers, d_rs)
            py_codes = {r.code for r in d_py.reasons}
            rs_codes = {r["code"] for r in d_rs["reasons"]}
            assert py_codes & rs_codes, (ev.path, py_codes, rs_codes)

        # Clean traffic from a clean client IP must remain allowed
        for ok_ev in [
            _ev(client_ip="198.51.100.99", path="/api/v1/items"),
            _ev(client_ip="198.51.100.99", path="/get/..foo"),
            _ev(client_ip="198.51.100.99", path="/v1..v2/items"),
            _ev(client_ip="198.51.100.99", path="/docs/readme.md"),
        ]:
            assert py.process_event(ok_ev).tier.value == "allow"
            assert rs.process_event(ok_ev)["tier"] == "allow"
    finally:
        rs.close()

    # Optional Brotli request Content-Encoding guard when explicitly opted in
    py_br, rs_br = _pair({"protocol": {"block_br_encoding": True}})
    try:
        ev_br = _ev(method="POST", path="/api/v1/items", headers={"host": "app.example.com", "content-encoding": "br"}, body="abc")
        assert py_br.process_event(ev_br).tier.value == "block"
        assert rs_br.process_event(ev_br)["tier"] == "block"
    finally:
        rs_br.close()


def test_native_recon_probing_accumulator() -> None:
    py, rs = _pair({"shadow_mode": False})
    try:
        paths = ["/admin/users", "/actuator/env", "/swagger/index.html", "/debug/vars", "/api-docs/v1"]
        py_last = None
        rs_last = None
        for i, p in enumerate(paths):
            ev = _ev(ts=1_760_000_100.0 + i, client_ip="203.0.113.77", path=p, status=404)
            py_last = py.process_event(ev)
            rs_last = rs.process_event(ev)
        assert py_last is not None and rs_last is not None
        assert py_last.burst_score > 0.0
        assert rs_last["scores"]["burst_abuse"] > 0.0
        assert any(r.code == "REPEATED_PROBING" for r in py_last.reasons)
        assert any(r["code"] == "REPEATED_PROBING" for r in rs_last["reasons"])
        assert rs_last["tier"] == py_last.tier.value

        # Warm host with legitimate traffic, then verify 8 consecutive 200 OK requests
        # from the same external IP with an unseen SDK header stay allowed (zero FP accumulation).
        for j in range(210):
            warm_ev = _ev(
                ts=1_760_000_200.0 + j,
                client_ip=f"198.51.100.{(j % 6) + 10}",
                path="/api/v1/items",
                status=200,
                headers={"host": "app.example.com", "user-agent": "Mozilla/5.0", "accept": "application/json"},
            )
            py.process_event(warm_ev)
            rs.process_event(warm_ev)
        for k in range(8):
            sdk_ev = _ev(
                ts=1_760_001_500.0 + k,
                client_ip="198.51.100.88",
                path="/api/v1/items",
                status=200,
                headers={
                    "host": "app.example.com",
                    "user-agent": "Mozilla/5.0",
                    "accept": "application/json",
                    "x-app-version": "2.1.0",
                },
            )
            assert py.process_event(sdk_ev).tier.value == "allow"
            assert rs.process_event(sdk_ev)["tier"] == "allow"
    finally:
        rs.close()


def test_consent_cookie_form_allow_and_real_attacks_blocked() -> None:
    if find_native_library() is None:
        pytest.skip("libmtawaf_rs.so not built")
    model_dir = Path(__file__).resolve().parents[1] / "models" / "payload_v13"
    if not model_dir.is_dir():
        pytest.skip("models/payload_v13 not present")
    if not os.environ.get("MTAWAF_ORT_DYLIB_PATH"):
        venv_root = Path(__file__).resolve().parents[1] / ".venv"
        for p in sorted(venv_root.glob("lib/python*/site-packages/onnxruntime/capi/libonnxruntime.so.1*")):
            os.environ["MTAWAF_ORT_DYLIB_PATH"] = str(p)
            break

    cfg_d: dict[str, Any] = {
        "shadow_mode": False,
        "state_db_path": ":memory:",
        "payload_ml": {"enabled": True, "onnx_model_path": str(model_dir)},
        "policy": {"preset": "balanced"},
    }
    cc_json = (
        '{"categories":["necessary","analytics"],"level":["necessary","analytics"],'
        '"revision":0,"data":null,"rfc_cookie":false,"consent_date":"2026-01-15T12:00:00.000Z",'
        '"consent_uuid":"00000000-0000-4000-8000-000000000001"}'
    )
    jsf_val = (
        '{"file":"","parameters":[],"callback":"","storagetype":null,"storageaddlang":false,'
        '"usewaitingimage":true,"forwardmoduleerror":false,'
        '"lastsearchfunction":"search.validateForm()"}'
    )
    jsf_body = urllib.parse.urlencode(
        {
            "appForm:searchForm:searchConfig": jsf_val,
            "javax.faces.ViewState": "-1111111111111111111:2222222222222222222",
        }
    )
    react2shell = (
        '{"then":"$1:__proto__:then","status":"resolved_model","reason":-1,'
        '"value":"{\\"then\\":\\"$B1337\\"}","_response":{"_prefix":"var res=process.mainModule.require(\'child_process\').execSync(\'id\');"}}'
    )
    aspnet_path = "/(X(A))/45cs:%E2%80%9D,1)%E2%80%A8%23If%20P=0%E2%80%A8End%20Sub%E2%80%A8Shared%20Sub%20New%E2%80%A8Dim%20r=HttpContext.Current.Response%E2%80%A8r.Write(%E2%80%9CNEMESIIS-R%E2%80%9D)"

    py = MtawafPipeline(PolicyConfig.from_dict(cfg_d))
    rs = NativeMtawafPipeline(cfg_d)
    try:
        # Benign: consent_prefs raw & URL-encoded + 35 consecutive search form POSTs
        for idx in range(35):
            cookie_val = cc_json if idx % 2 == 0 else urllib.parse.quote(cc_json)
            ev = _ev(
                ts=1_760_002_000.0 + idx,
                client_ip="198.51.100.10",
                method="POST",
                host="app1.example.org",
                path="/form",
                status=200,
                headers={
                    "host": "app1.example.org",
                    "user-agent": "Mozilla/5.0",
                    "content-type": "application/x-www-form-urlencoded",
                    "cookie": f"JSESSIONID=abc123; consent_prefs={cookie_val}",
                },
                body=jsf_body,
            )
            d_py = py.process_event(ev)
            d_rs = rs.process_event(ev)
            assert d_py.tier.value == "allow" and d_py.intended_tier.value == "allow", (idx, d_py.to_dict())
            assert d_rs["tier"] == "allow" and d_rs["intended_tier"] == "allow", (idx, d_rs)
            assert not d_py.reasons and not d_rs["reasons"], (idx, d_py.reasons, d_rs["reasons"])

        # Real attacks: React2Shell, ASP.NET RCE, .env, .git/config
        attacks = [
            _ev(
                ts=1_760_003_001.0,
                client_ip="203.0.113.10",
                method="POST",
                host="app2.example.org",
                path="/",
                headers={"host": "app2.example.org", "content-type": "application/json", "next-action": "x", "user-agent": "Mozilla/5.0"},
                body=react2shell,
            ),
            _ev(
                ts=1_760_003_002.0,
                client_ip="203.0.113.11",
                method="GET",
                host="app3.example.org",
                path=aspnet_path,
                query="\\..\\..\\..\\..\\..?x",
                headers={"host": "app3.example.org", "user-agent": "Mozilla/5.0"},
            ),
            _ev(ts=1_760_003_003.0, client_ip="203.0.113.12", host="app4.example.org", path="/.env"),
            _ev(ts=1_760_003_004.0, client_ip="203.0.113.13", host="app5.example.org", path="/.git/config"),
        ]
        for atk in attacks:
            d_py = py.process_event(atk)
            d_rs = rs.process_event(atk)
            assert d_py.tier.value == "block", (atk.host, atk.path, d_py.to_dict())
            assert d_rs["tier"] == "block", (atk.host, atk.path, d_rs)
    finally:
        rs.close()
