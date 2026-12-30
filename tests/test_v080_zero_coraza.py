"""v0.8.0 Zero-Coraza tests: Python <-> Rust differential parity with embedded_coraza disabled."""

from __future__ import annotations

import os
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from mtawaf.engines.payload_verifiers import verify_leaf
from mtawaf.native_engine import NativeMtawafPipeline, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import RequestEvent


def _pair(cfg_dict: dict[str, Any] | None = None) -> tuple[MtawafPipeline, NativeMtawafPipeline]:
    if find_native_library() is None:
        pytest.skip("libmtawaf_rs.so not built")
    d = dict(cfg_dict or {})
    d.setdefault("state_db_path", ":memory:")
    d.setdefault("embedded_coraza", {"enabled": False})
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


def test_zero_coraza_protocol_and_static_guards_parity() -> None:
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


def test_zero_coraza_native_recon_probing_accumulator() -> None:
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
        assert any(r.code == "REPEATED_CRS_PROBING" for r in py_last.reasons)
        assert any(r["code"] == "REPEATED_CRS_PROBING" for r in rs_last["reasons"])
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


def test_legacy_embedded_coraza_enabled_noop_when_lib_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    if find_native_library() is None:
        pytest.skip("libmtawaf_rs.so not built")
    from mtawaf.engines import embedded_coraza as ec

    lib_installed = ec._find_library(None) is not None
    monkeypatch.delenv("MTAWAF_LIBCORAZA_PATH", raising=False)
    monkeypatch.setattr(ec, "_find_library", lambda _explicit=None: None)
    cfg_d: dict[str, Any] = {
        "state_db_path": ":memory:",
        "embedded_coraza": {"enabled": True, "max_paranoia": 2},
        "policy": {"preset": "permissive"},
    }
    py = MtawafPipeline(PolicyConfig.from_dict(cfg_d))
    assert py.embedded_coraza is not None and py.embedded_coraza.enabled is False
    ev = _ev(path="/.env")
    assert py.process_event(ev).tier.value == "block"
    if not lib_installed:
        rs = NativeMtawafPipeline(cfg_d)
        try:
            assert rs.process_event(ev)["tier"] == "block"
        finally:
            rs.close()

    # Explicitly setting static_rules: off suppresses Engine 0 STATIC_PROBE_BLOCK.
    cfg_off: dict[str, Any] = {
        "state_db_path": ":memory:",
        "embedded_coraza": {"enabled": False},
        "policy": {"preset": "permissive", "capabilities": {"static_rules": "off"}},
    }
    py_off = MtawafPipeline(PolicyConfig.from_dict(cfg_off))
    rs_off = NativeMtawafPipeline(cfg_off)
    try:
        ev = _ev(path="/.env")
        assert py_off.process_event(ev).tier.value == "allow"
        assert rs_off.process_event(ev)["tier"] == "allow"
    finally:
        rs_off.close()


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
        "embedded_coraza": {"enabled": False},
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
