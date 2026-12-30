"""Regression tests for the gaps the live certification on the test cluster found (2026-12-26).

Each drives the real code path: the CLI's config loading, the ext_proc stream handler with
real ext_proc messages, the engines through the pipeline.
"""

from __future__ import annotations

import base64
import io
import json
import time
from typing import Any

import pytest

from mtawaf import cli
from mtawaf.engines.active_defense import SECRET_ENV, ActiveDefenseEngine
from mtawaf.engines.capability import CapabilityTracker
from mtawaf.engines.ueba import UebaStore
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService
from mtawaf.ext_proc_proto import get_ext_proc_types
from mtawaf.normalizer import extract_bearer_principal
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import RequestEvent


class _Ctx:
    def is_active(self) -> bool:
        return True


def _headers(t: dict[str, Any], hdrs: dict[str, str], eos: bool) -> Any:
    hm = t["HeaderMap"]()
    for k, v in hdrs.items():
        hv = hm.headers.add()
        hv.key = k
        hv.raw_value = v.encode()
    return t["HttpHeaders"](headers=hm, end_of_stream=eos)


def _attrs(t: dict[str, Any], req: Any, values: dict[str, str]) -> Any:
    st = t["Struct"]()
    st.update(values)
    req.attributes["envoy.filters.http.ext_proc"].CopyFrom(st)
    return req


def _req_headers(t, hdrs, src, eos=True):
    return _attrs(t, t["ProcessingRequest"](request_headers=_headers(t, hdrs, eos)), {"source.address": src})


def _resp_headers(t, hdrs, attrs=None):
    req = t["ProcessingRequest"](response_headers=_headers(t, hdrs, False))
    return _attrs(t, req, attrs) if attrs else req


def _resp_body(t, body: bytes, eos=True):
    return t["ProcessingRequest"](response_body=t["HttpBody"](body=body, end_of_stream=eos))


def _run(svc: MtawafExtProcService, msgs: list[Any]) -> list[Any]:
    return list(svc.Process(iter(msgs), _Ctx()))


def _jwt(claims: dict[str, Any]) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.c2ln"


# --- 1. Every ext_proc key in the config file reaches the server --------------------------


def test_cli_ext_proc_reads_every_config_key(tmp_path, monkeypatch):
    conf = tmp_path / "config.yaml"
    conf.write_text(
        "shadow_mode: true\n"
        "ext_proc:\n"
        "  inspect_response_body: true\n"
        "  max_response_body_bytes: 4096\n"
        "  upstream_block_statuses: [406, 413]\n"
        "  metrics_port: 8085\n"
        "  inspect_response_bdy: true\n",
        encoding="utf-8",
    )
    seen: dict[str, Any] = {}
    monkeypatch.setattr(cli, "run_ext_proc_server", lambda pipeline, cfg, **_kw: seen.update(cfg=cfg) or 0)
    err = io.StringIO()
    monkeypatch.setattr("sys.stderr", err)

    assert cli.main(["ext-proc", "--config", str(conf), "--metrics-port", "0", "--state-db", ":memory:"]) == 0
    cfg: ExtProcConfig = seen["cfg"]
    assert cfg.inspect_response_body is True
    assert cfg.max_response_body_bytes == 4096
    assert cfg.upstream_block_statuses == (406, 413)
    assert cfg.metrics_port == 0  # the flag wins over the file
    assert "inspect_response_bdy" in err.getvalue()  # a typo is reported, not swallowed


def test_ext_proc_config_rejects_bad_boolean():
    with pytest.raises(ValueError):
        ExtProcConfig.from_mapping({"inspect_response_body": "maybe"})


def test_response_body_from_config_file_grants_capability():
    """Config file -> ext_proc stream -> response body -> value-flow capability."""
    t = get_ext_proc_types()
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    svc = MtawafExtProcService(pipe, ExtProcConfig.from_mapping({"inspect_response_body": True}), out_stream=io.StringIO())
    cookie = {"cookie": "JSESSIONID=sessAAAAAAAAAA01"}
    _run(svc, [
        _req_headers(t, {":method": "GET", ":authority": "app.example", ":path": "/api/keys", **cookie}, "203.0.113.7"),
        _resp_headers(t, {":status": "200", "content-type": "application/json"}),
        _resp_body(t, b'{"keys":[{"kid":"zalw3HONQVHdef9_d8wpU6zdL"}]}'),
    ])
    _run(svc, [_req_headers(t, {":method": "GET", ":authority": "app.example",
                               ":path": "/api/keys?kid=zalw3HONQVHdef9_d8wpU6zdL", **cookie}, "203.0.113.7")])
    assert pipe.capability_tracker.capabilities_granted_total >= 1


# --- 2. Requests Coraza answers before ext_proc still count against their client ---------


def test_response_only_streams_record_upstream_blocks():
    t = get_ext_proc_types()
    out = io.StringIO()
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    svc = MtawafExtProcService(pipe, ExtProcConfig(), out_stream=out)
    probes = ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/server-status"]
    for p in probes:
        resps = _run(svc, [_resp_headers(t, {":status": "406"}, {
            "source.address": "203.0.113.9:40000", "request.method": "GET", "request.host": "api.example",
            "request.path": p, "request.useragent": "scanner", "request.id": f"rid-{p}",
        })])
        assert resps[0].WhichOneof("response") == "response_headers"  # passes through untouched
    # Envoy's own redirects and responses without a client are not WAF blocks.
    _run(svc, [_resp_headers(t, {":status": "307"}, {"source.address": "203.0.113.9", "request.path": "/x"})])
    _run(svc, [_resp_headers(t, {":status": "406"})])

    assert svc.response_only_total == 7
    assert pipe.upstream_blocked_total == len(probes)
    assert out.getvalue() == ""  # Coraza logs the blocks; no duplicate findings
    assert "mtawaf_ext_proc_upstream_blocked_total 5" in svc.prometheus_metrics()

    # The same client's next request that Coraza lets through carries its blocked history.
    dec = pipe.evaluate_request(RequestEvent(ts=time.time(), client_ip="203.0.113.9", method="GET",
                                             host="api.example", path="/api/units", query="id=1"))
    assert "REPEATED_CRS_PROBING" in {r.code for r in dec.reasons}
    other = pipe.evaluate_request(RequestEvent(ts=time.time(), client_ip="203.0.113.10", method="GET",
                                               host="api.example", path="/api/units", query="id=1"))
    assert "REPEATED_CRS_PROBING" not in {r.code for r in other.reasons}


# --- 4. The client's JA4 (x-tls-ja4 from the gateway) keys anonymous clients -------------


def test_ja4_header_reaches_entity_key():
    t = get_ext_proc_types()
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    svc = MtawafExtProcService(pipe, ExtProcConfig(min_emit_tier="allow"), out_stream=(out := io.StringIO()))
    resps = _run(svc, [_req_headers(t, {":method": "GET", ":authority": "a.example", ":path": "/",
                               "x-tls-ja4": "t13d3113h2_e8f1e7e78f70_ce5650b735ce",
                               "traceparent": "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"},
                               "203.0.113.11")])
    assert "client:203.0.113.11:t13d3113h2_e8f1e7e78f70_ce5650b735ce" in out.getvalue()
    assert "0123456789abcdef0123456789abcdef" in out.getvalue()  # trace id still carried
    removed = resps[0].request_headers.response.header_mutation.remove_headers
    assert "x-tls-ja4" in removed  # the gateway's header for mtawaf does not reach the app


# --- 5. Bearer-token APIs give the capability engine a subject ---------------------------


def test_bearer_principal_is_stable_across_refresh_and_hashed():
    iss = "https://iam.example/realms/demo"
    a1 = extract_bearer_principal({"Authorization": "Bearer " + _jwt({"iss": iss, "sub": "u-1", "exp": 1})})
    a2 = extract_bearer_principal({"authorization": "bearer " + _jwt({"iss": iss, "sub": "u-1", "exp": 2})})
    b = extract_bearer_principal({"Authorization": "Bearer " + _jwt({"iss": iss, "sub": "u-2"})})
    opaque = extract_bearer_principal({"Authorization": "Bearer abcdefghijklmnop"})
    assert a1 == a2 and a1 != b and a1.startswith("bearer:") and "u-1" not in a1
    assert opaque and opaque.startswith("bearer:")
    assert extract_bearer_principal({"Authorization": "Basic dTpw"}) is None


def test_bearer_cross_owner_bola_and_claim_rotation_cannot_reset_counters():
    ct = CapabilityTracker()
    iss = "https://iam.example/realms/demo"
    alice = extract_bearer_principal({"Authorization": "Bearer " + _jwt({"iss": iss, "sub": "alice"})})
    mallory = extract_bearer_principal({"Authorization": "Bearer " + _jwt({"iss": iss, "sub": "mallory"})})
    now = time.time()

    def ev(principal, path, ip="198.51.100.20", status=200, dt=0.0):
        return RequestEvent(ts=now + dt, client_ip=ip, method="GET", host="api.example", path=path,
                            status=status, bearer_principal=principal, headers={"Authorization": "Bearer x"})

    listing = ev(alice, "/api/records")
    ct.observe_response(listing, response_body='{"items":[{"id":"REC-77001"},{"id":"REC-77002"}]}',
                        content_type="application/json")
    ct.score_request(ev(alice, "/api/records/REC-77001", dt=1))  # alice's own: value-flow grant
    assert ct.capabilities_granted_total >= 1

    _, rs = ct.score_request(ev(mallory, "/api/records/REC-77002", ip="203.0.113.30", dt=2))
    assert any(r.code.startswith("CAPABILITY_CROSS_OWNER_BOLA") for r in rs)

    # A new forged claim per request is a new subject, but the counters stay on the client IP:
    # sequential IDs answered 404 still add up to an enumeration finding.
    codes: set[str] = set()
    for i in range(8):
        forged = f"bearer:{i:016x}"
        _, rs = ct.score_request(ev(forged, f"/api/records/{9100 + i}", ip="203.0.113.31", status=404, dt=3 + i))
        codes.update(r.code for r in rs)
        ct.observe_response(ev(forged, f"/api/records/{9100 + i}", ip="203.0.113.31", status=404, dt=3 + i))
    assert "CAPABILITY_UNSEEN_ID_ENUM" in codes


# --- 6. Active-defense tokens survive a restart; quarantine spares a shared NAT ------------


def test_active_defense_secret_survives_restart_via_state_store(tmp_path, monkeypatch):
    monkeypatch.delenv(SECRET_ENV, raising=False)
    db = str(tmp_path / "state.sqlite")
    first = ActiveDefenseEngine({}, kv=UebaStore(db))
    ev = RequestEvent(ts=time.time(), client_ip="198.51.100.5", method="GET", host="app.example", path="/")
    cookie = first.build_canary_set_cookie(ev).split(";", 1)[0]

    restarted = ActiveDefenseEngine({}, kv=UebaStore(db))
    assert first.secret_source == restarted.secret_source == "state"
    held = RequestEvent(ts=time.time(), client_ip="198.51.100.5", method="GET", host="app.example", path="/",
                        headers={"Cookie": cookie})
    assert restarted.check_canary_request(held) == (0.0, [])


def test_active_defense_secret_precedence(tmp_path, monkeypatch):
    f = tmp_path / "secret"
    f.write_text("from-file\n", encoding="utf-8")
    monkeypatch.setenv(SECRET_ENV, "from-env")
    assert ActiveDefenseEngine({"secret_key": "from-config", "secret_key_file": str(f)}).secret_source == "config"
    assert ActiveDefenseEngine({"secret_key_file": str(f)}).secret_source == "file"
    assert ActiveDefenseEngine({}).secret_source == "env"
    monkeypatch.delenv(SECRET_ENV)
    assert ActiveDefenseEngine({}).secret_source == "ephemeral"
    with pytest.raises(ValueError):
        ActiveDefenseEngine({"quarantine_scope": "everyone"})
