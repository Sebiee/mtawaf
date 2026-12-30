"""Unit, integration, and gRPC ext_proc tests for Milestone 3 (Capability + Active Defense)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import pathlib
import re
import time
import urllib.parse
from typing import Any

import grpc

from mtawaf.engines.active_defense import ActiveDefenseEngine, _leading_zero_bits
from mtawaf.engines.capability import CapabilityTracker
from mtawaf.eval.bola_bench import run_bola_benchmark
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService, create_ext_proc_grpc_server
from mtawaf.ext_proc_proto import get_ext_proc_types
from mtawaf.geo import GeoInfo, StaticGeoResolver
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, RequestEvent


def _solve(challenge: str, diff: int) -> str:
    i = 0
    while True:
        cand = str(i)
        if _leading_zero_bits(hashlib.sha256(f"{challenge}:{cand}".encode("utf-8")).digest()) >= diff:
            return cand
        i += 1


def _make_req_headers(headers: dict[str, str], *, end_of_stream: bool = True, src_addr: str = "198.51.100.10") -> Any:
    t = get_ext_proc_types()
    hm = t["HeaderMap"]()
    for k, v in headers.items():
        hv = hm.headers.add()
        hv.key = k
        hv.raw_value = v.encode("utf-8")
    hh = t["HttpHeaders"](headers=hm, end_of_stream=end_of_stream)
    req = t["ProcessingRequest"](request_headers=hh)
    st = t["Struct"]()
    st.update({"source.address": src_addr})
    req.attributes["envoy.filters.http.ext_proc"].CopyFrom(st)
    return req


def _make_req_body(body: bytes, *, end_of_stream: bool = True) -> Any:
    t = get_ext_proc_types()
    return t["ProcessingRequest"](request_body=t["HttpBody"](body=body, end_of_stream=end_of_stream))


def _make_resp_headers(status: int, extra: dict[str, str] | None = None) -> Any:
    t = get_ext_proc_types()
    hm = t["HeaderMap"]()
    for k, v in [(":status", str(status)), ("content-length", "128"), *((extra or {}).items())]:
        hv = hm.headers.add()
        hv.key = k
        hv.raw_value = v.encode("utf-8")
    return t["ProcessingRequest"](response_headers=t["HttpHeaders"](headers=hm, end_of_stream=True))


def _make_resp_body(body: bytes, *, end_of_stream: bool = True) -> Any:
    t = get_ext_proc_types()
    return t["ProcessingRequest"](response_body=t["HttpBody"](body=body, end_of_stream=end_of_stream))


def test_capability_tracker_json_html_location_and_bola():
    ct = CapabilityTracker()
    now = time.time()

    # HTML link extraction grants 3011
    ev_html = RequestEvent(ts=now, client_ip="1.2.3.4", method="GET", host="app.org", path="/home", actor_id="bob", status=200)
    ct.observe_response(ev_html, response_body='<html><body><a href="/records/3011">View</a></body></html>')

    # JSON extraction grants 3012
    ev_json = RequestEvent(ts=now + 1, client_ip="1.2.3.4", method="GET", host="app.org", path="/api/list", actor_id="bob", status=200)
    ct.observe_response(ev_json, response_body='{"items": [{"record_id": 3012}]}')

    # Location header grants 3013
    ev_loc = RequestEvent(ts=now + 2, client_ip="1.2.3.4", method="POST", host="app.org", path="/records", actor_id="bob", status=201)
    ct.observe_response(ev_loc, response_headers={"location": "/records/3013"})

    for oid in (3011, 3012, 3013):
        sc, rs = ct.score_request(RequestEvent(ts=now + 3, client_ip="1.2.3.4", method="GET", host="app.org", path=f"/records/{oid}", actor_id="bob"))
        assert sc == 0.0 and not rs

    # Cross-owner 1st read by alice -> 0.42 (colleague-safe ALERT)
    sc_r1, rs_r1 = ct.score_request(RequestEvent(ts=now + 4, client_ip="198.51.100.56", method="GET", host="app.org", path="/records/3012", actor_id="alice"))
    assert sc_r1 == 0.42 and rs_r1[0].code == "CAPABILITY_CROSS_OWNER_BOLA_SINGLE"

    # Cross-owner 2nd victim read by alice -> 0.88 (BLOCK)
    sc_r2, rs_r2 = ct.score_request(RequestEvent(ts=now + 4.5, client_ip="198.51.100.56", method="GET", host="app.org", path="/records/3011", actor_id="alice"))
    assert sc_r2 == 0.88 and rs_r2[0].code == "CAPABILITY_CROSS_OWNER_BOLA"

    # Cross-owner write by alice -> 0.90 (BLOCK)
    sc_w, rs_w = ct.score_request(RequestEvent(ts=now + 5, client_ip="198.51.100.56", method="DELETE", host="app.org", path="/records/3013", actor_id="alice"))
    assert sc_w == 0.90 and rs_w[0].code == "CAPABILITY_CROSS_OWNER_BOLA"


def test_capability_tracker_bounded_eviction_and_public_catalog():
    ct = CapabilityTracker({"max_sessions": 3, "max_ids_per_session": 2, "min_route_samples": 3})
    now = time.time()
    for i in range(5):
        ct.observe_response(
            RequestEvent(ts=now, client_ip="1.1.1.1", method="GET", host="app.org", path="/", actor_id=f"u{i}", status=200),
            response_body=json.dumps([{"id": i * 10 + 1}, {"id": i * 10 + 2}, {"id": i * 10 + 3}]),
        )
    assert len(ct._session_caps) <= 3
    for caps in ct._session_caps.values():
        assert len(caps) <= 2


def test_active_defense_pow_canary_and_quarantine():
    ad = ActiveDefenseEngine({"pow_enabled": True, "pow_difficulty": 8, "secret_key": "test-secret"})
    now = time.time()
    ev = RequestEvent(
        ts=now,
        client_ip="198.51.100.9",
        method="GET",
        host="app.org",
        path="/app",
        user_agent="Mozilla/5.0",
        headers={"Accept": "text/html"},
    )
    chal, diff = ad.issue_pow_challenge(ev, 0.55)
    sol = _solve(chal, diff)
    ok, why = ad.verify_pow_solution(chal, sol, ev)
    assert ok and why == "ok"

    # Replay of same challenge must fail
    ok_rep, why_rep = ad.verify_pow_solution(chal, sol, ev)
    assert not ok_rep and why_rep == "replayed_challenge"

    # Open redirect guard
    assert ad.sanitize_return_to("//evil.com") == "/"
    assert ad.sanitize_return_to("/ok?a=1") == "/ok?a=1"

    # Clearance cookie validation
    ck = ad.mint_clearance_cookie(ev).split(";", 1)[0]
    ev_with_ck = RequestEvent(
        ts=now + 1,
        client_ip="198.51.100.9",
        method="GET",
        host="app.org",
        path="/app",
        user_agent="Mozilla/5.0",
        headers={"Cookie": ck},
    )
    assert ad.has_valid_clearance(ev_with_ck)

    # A canary cookie stays valid when its holder's entity changes (login, new IP):
    # only a forged or altered cookie trips, and quarantine holds that entity only.
    ev_anon = RequestEvent(ts=now, client_ip="198.51.100.1", method="GET", host="app.org", path="/")
    ck_anon = ad.build_canary_set_cookie(ev_anon).split(";", 1)[0]
    ev_logged_in = RequestEvent(
        ts=now + 2, client_ip="198.51.100.77", method="GET", host="app.org", path="/",
        session_id="after-login", headers={"Cookie": ck_anon},
    )
    assert ad.check_canary_request(ev_logged_in) == (0.0, [])

    forged = ck_anon[:-1] + ("0" if ck_anon[-1] != "0" else "1")
    ev_forger = RequestEvent(
        ts=now + 2, client_ip="203.0.113.5", method="GET", host="app.org", path="/",
        session_id="forger", headers={"Cookie": forged},
    )
    sc_c, rs_c = ad.check_canary_request(ev_forger)
    assert sc_c == 0.98 and rs_c[0].code == "ACTIVE_CANARY_TRIGGERED"
    sc_q, rs_q = ad.check_quarantine(RequestEvent(ts=now + 3, client_ip="203.0.113.5", method="GET", host="app.org", path="/ok", session_id="forger"))
    assert sc_q == 0.96 and rs_q[0].code == "ACTIVE_QUARANTINE_BLOCK"
    # Someone else behind the same IP (a shared NAT) is not quarantined by default...
    assert ad.check_quarantine(RequestEvent(ts=now + 3, client_ip="203.0.113.5", method="GET", host="app.org", path="/ok", session_id="colleague")) == (0.0, [])
    # ...only with quarantine_scope: entity_and_ip.
    ad_ip = ActiveDefenseEngine({"secret_key": "k", "quarantine_scope": "entity_and_ip"})
    ad_ip.check_canary_request(RequestEvent(ts=now, client_ip="203.0.113.6", method="GET", host="app.org", path="/__mtawaf/trap/x", session_id="a"))
    assert ad_ip.check_quarantine(RequestEvent(ts=now + 1, client_ip="203.0.113.6", method="GET", host="app.org", path="/", session_id="b"))[0] == 0.96


def test_ext_proc_pow_canary_and_bola_end_to_end():
    geo = StaticGeoResolver({
        "198.51.100.10": GeoInfo(country="US", city="Austin", lat=30.267, lon=-97.743, asn=64500),
        "203.0.113.50": GeoInfo(country="JP", city="Tokyo", lat=35.676, lon=139.650, asn=64501),
    })
    cfg = PolicyConfig(
        shadow_mode=False,
        enforce_tiers={"step_up", "block"},
        active_defense={"pow_enabled": True, "pow_difficulty": 8, "secret_key": "e2e-secret"},
    )
    pipeline = MtawafPipeline(cfg, geo=geo)
    # Seed normal Austin session for alice
    pipeline.process_event(
        RequestEvent(
            ts=time.time() - 600.0,
            client_ip="198.51.100.10",
            method="GET",
            host="app.example.org",
            path="/dashboard",
            actor_id="alice@example.org",
            tls_ja4="ja4_home",
        )
    )

    t = get_ext_proc_types()
    svc = MtawafExtProcService(
        pipeline,
        ExtProcConfig(metrics_port=0, inspect_response_body=True, verbose=False),
        out_stream=io.StringIO(),
    )
    srv, port = create_ext_proc_grpc_server(svc, host="127.0.0.1", port=0, max_workers=4)
    srv.start()
    chan = grpc.insecure_channel(f"127.0.0.1:{port}")
    stub = chan.stream_stream(
        "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
        request_serializer=t["ProcessingRequest"].SerializeToString,
        response_deserializer=t["ProcessingResponse"].FromString,
    )
    try:
        # 1. Impossible travel browser request -> 429 PoW HTML challenge
        resps = list(stub(iter([
            _make_req_headers(
                {
                    ":method": "GET",
                    ":authority": "app.example.org",
                    ":path": "/dashboard",
                    "x-auth-request-email": "alice@example.org",
                    "x-tls-ja4": "ja4_tokyo",
                    "accept": "text/html",
                    "user-agent": "Mozilla/5.0",
                },
                src_addr="203.0.113.50",
            )
        ])))
        assert len(resps) == 1
        imm = resps[0].immediate_response
        assert imm.status.code == 429
        m_chal = re.search(r'name=challenge value="([^"]+)"', imm.body.decode("utf-8"))
        m_diff = re.search(r"d=(\d+),", imm.body.decode("utf-8"))
        assert m_chal is not None and m_diff is not None
        chal = m_chal.group(1)
        sol = _solve(chal, int(m_diff.group(1)))

        # 2. Submit solved PoW to POST /__mtawaf/verify -> 303 + clearance cookie
        form = urllib.parse.urlencode({"challenge": chal, "nonce": sol, "return_to": "/dashboard"}).encode("utf-8")
        v_resps = list(stub(iter([
            _make_req_headers(
                {
                    ":method": "POST",
                    ":authority": "app.example.org",
                    ":path": "/__mtawaf/verify",
                    "content-type": "application/x-www-form-urlencoded",
                    "user-agent": "Mozilla/5.0",
                },
                end_of_stream=False,
                src_addr="203.0.113.50",
            ),
            _make_req_body(form, end_of_stream=True),
        ])))
        v_imm = v_resps[-1].immediate_response
        assert v_imm.status.code == 303
        ck_val = ""
        for opt in v_imm.headers.set_headers:
            if opt.header.key.lower() == "set-cookie":
                ck_val = opt.header.raw_value.decode("utf-8").split(";", 1)[0]
        assert ck_val.startswith("__mtawaf_clearance=")

        # 3. Replay request with clearance cookie -> allowed (not 429)
        ok_resps = list(stub(iter([
            _make_req_headers(
                {
                    ":method": "GET",
                    ":authority": "app.example.org",
                    ":path": "/dashboard",
                    "x-auth-request-email": "alice@example.org",
                    "x-tls-ja4": "ja4_tokyo",
                    "accept": "text/html",
                    "user-agent": "Mozilla/5.0",
                    "cookie": ck_val,
                },
                src_addr="203.0.113.50",
            )
        ])))
        assert ok_resps[0].WhichOneof("response") == "request_headers"

        # 4. Attacker hits canary trap -> 403 BLOCK + quarantined
        trap_resps = list(stub(iter([
            _make_req_headers(
                {":method": "GET", ":authority": "app.example.org", ":path": "/__mtawaf/trap/c1.abc.def"},
                src_addr="203.0.113.66",
            )
        ])))
        assert trap_resps[0].immediate_response.status.code == 403
        q_resps = list(stub(iter([
            _make_req_headers(
                {":method": "GET", ":authority": "app.example.org", ":path": "/"},
                src_addr="203.0.113.66",
            )
        ])))
        assert q_resps[0].immediate_response.status.code == 403

        # 5. Cross-owner BOLA over ext_proc (gzip response body + single GET ALERT + DELETE 403 BLOCK)
        gz_xml = gzip.compress(b"<Records><Item><Code>5501</Code></Item></Records>")
        list(stub(iter([
            _make_req_headers(
                {":method": "GET", ":authority": "app.example.org", ":path": "/api/records", "x-auth-request-email": "bob@example.org"},
                src_addr="198.51.100.10",
            ),
            _make_resp_headers(200, {"content-type": "application/xml", "content-encoding": "gzip"}),
            _make_resp_body(gz_xml, end_of_stream=True),
        ])))
        # Bob fetches his own record once to confirm the /api/records -> /api/records/{id} value flow
        list(stub(iter([
            _make_req_headers(
                {":method": "GET", ":authority": "app.example.org", ":path": "/api/records/5501", "x-auth-request-email": "bob@example.org"},
                src_addr="198.51.100.10",
            ),
            _make_resp_headers(200, {"content-type": "application/xml"}),
        ])))
        # Single GET -> ALERT (passes request_headers with x-mtawaf-tier: alert)
        bola_get = list(stub(iter([
            _make_req_headers(
                {":method": "GET", ":authority": "app.example.org", ":path": "/api/records/5501", "x-auth-request-email": "eve@example.org"},
                src_addr="198.51.100.99",
            )
        ])))
        assert bola_get[0].WhichOneof("response") == "request_headers"
        hdrs_set = {
            h.header.key.lower(): h.header.raw_value.decode("utf-8")
            for h in bola_get[0].request_headers.response.header_mutation.set_headers
        }
        assert hdrs_set.get("x-mtawaf-intended-tier") == "alert"

        # Cross-owner DELETE -> 403 BLOCK
        bola_del = list(stub(iter([
            _make_req_headers(
                {":method": "DELETE", ":authority": "app.example.org", ":path": "/api/records/5501", "x-auth-request-email": "eve@example.org"},
                src_addr="198.51.100.99",
            )
        ])))
        assert bola_del[0].immediate_response.status.code == 403
    finally:
        chan.close()
        srv.stop(0).wait()
        svc.close()


def test_ext_proc_pow_json_secure_cookie_and_canary_link():
    geo = StaticGeoResolver({
        "198.51.100.10": GeoInfo(country="US", city="Austin", lat=30.267, lon=-97.743, asn=64500),
        "203.0.113.50": GeoInfo(country="JP", city="Tokyo", lat=35.676, lon=139.650, asn=64501),
    })
    cfg = PolicyConfig(
        shadow_mode=False,
        enforce_tiers={"step_up", "block"},
        active_defense={
            "pow_enabled": True,
            "pow_difficulty": 8,
            "pow_challenge_api": True,
            "canary_enabled": True,
            "canary_link_header": True,
            "secret_key": "e2e-json-secret",
        },
    )
    pipeline = MtawafPipeline(cfg, geo=geo)
    pipeline.process_event(
        RequestEvent(
            ts=time.time() - 600.0,
            client_ip="198.51.100.10",
            method="GET",
            host="api.example.org",
            path="/v1/me",
            actor_id="alice@example.org",
            tls_ja4="ja4_home",
        )
    )
    t = get_ext_proc_types()
    svc = MtawafExtProcService(
        pipeline,
        ExtProcConfig(metrics_port=0, inspect_response_body=False, verbose=False),
        out_stream=io.StringIO(),
    )
    srv, port = create_ext_proc_grpc_server(svc, host="127.0.0.1", port=0, max_workers=2)
    srv.start()
    chan = grpc.insecure_channel(f"127.0.0.1:{port}")
    stub = chan.stream_stream(
        "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
        request_serializer=t["ProcessingRequest"].SerializeToString,
        response_deserializer=t["ProcessingResponse"].FromString,
    )
    try:
        # 1. API client (Accept: application/json) -> 429 JSON PoW challenge
        resps = list(stub(iter([
            _make_req_headers(
                {
                    ":method": "GET",
                    ":authority": "api.example.org",
                    ":path": "/v1/me",
                    "x-auth-request-email": "alice@example.org",
                    "x-tls-ja4": "ja4_tokyo",
                    "accept": "application/json",
                },
                src_addr="203.0.113.50",
            )
        ])))
        imm = resps[0].immediate_response
        assert imm.status.code == 429
        payload = json.loads(imm.body.decode("utf-8"))
        assert payload["algorithm"] == "sha256-leading-zero-bits"
        assert payload["verify_path"] == "/__mtawaf/verify"

        # 2. HTTPS clearance cookie includes ; Secure, and canary response injects Link + Secure Set-Cookie
        ev_https = RequestEvent(
            ts=time.time(),
            client_ip="198.51.100.10",
            method="GET",
            host="api.example.org",
            path="/v1/me",
            headers={"x-forwarded-proto": "https"},
        )
        assert "; Secure" in pipeline.active_defense.mint_clearance_cookie(ev_https)
        assert "; Secure" in pipeline.active_defense.build_canary_set_cookie(ev_https)

        # Force WATCH/STEP_UP on response_headers to verify Link canary header injection
        pipeline.active_defense.pow_challenge_api = False
        can_resps = list(stub(iter([
            _make_req_headers(
                {
                    ":method": "GET",
                    ":authority": "api.example.org",
                    ":path": "/v1/me",
                    "x-forwarded-proto": "https",
                    "x-auth-request-email": "alice@example.org",
                    "x-tls-ja4": "ja4_tokyo",
                    "accept": "text/xml",
                },
                src_addr="203.0.113.50",
            ),
            _make_resp_headers(200),
        ])))
        rh_mut = can_resps[1].response_headers.response.header_mutation.set_headers
        rh_map = {h.header.key.lower(): h.header.raw_value.decode("utf-8") for h in rh_mut}
        assert "; Secure" in rh_map["set-cookie"]
        assert 'rel="nofollow"' in rh_map["link"] and "/__mtawaf/trap/" in rh_map["link"]
    finally:
        chan.close()
        srv.stop(0).wait()
        svc.close()


def test_bola_benchmark_zero_fp():
    rep = run_bola_benchmark()
    assert rep["total_events"] >= 3500
    assert rep["attacks_detected"] == rep["attacks_total"] == 12
    assert rep["benign_fps"] == 0
    assert rep["block_fpr"] == 0.0
    assert rep["step_up_fpr"] == 0.0
    assert rep["p50_ms"] < 0.25
    assert rep["p99_ms"] < 2.0


def test_zero_hardcoded_domain_or_id_keys():
    root = pathlib.Path(__file__).resolve().parents[1]
    forbidden = ("_ID_KEY_EXACT", "_ID_KEY_SUFFIXES", "patient", "invoice", "customer_id", "account_no")
    for rel in ("src/mtawaf/engines/capability.py", "src/mtawaf/engines/active_defense.py"):
        src = (root / rel).read_text(encoding="utf-8").lower()
        for tok in forbidden:
            assert tok.lower() not in src, f"Forbidden token {tok!r} found in {rel}"
