"""Real gRPC integration tests for Envoy ext_proc v3 server."""

from __future__ import annotations

import io
import json
import time
from typing import Any

import grpc

from mtawaf._version import __version__ as mtawaf_version
from mtawaf.ext_proc import (
    CORAZA_INTERNAL_HEADERS,
    ExtProcConfig,
    MtawafExtProcService,
    create_ext_proc_grpc_server,
)
from mtawaf.ext_proc_proto import extract_headers_map, get_ext_proc_types
from mtawaf.geo import GeoInfo, StaticGeoResolver
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import RequestEvent


def _make_req_headers(
    headers: dict[str, str],
    *,
    end_of_stream: bool = True,
    use_raw_value: bool = False,
    observability_mode: bool = False,
    src_addr: str = "",
) -> Any:
    t = get_ext_proc_types()
    hm = t["HeaderMap"]()
    for k, v in headers.items():
        hv = hm.headers.add()
        hv.key = k
        if use_raw_value:
            hv.raw_value = v.encode("utf-8")
        else:
            hv.value = v
    hh = t["HttpHeaders"](headers=hm, end_of_stream=end_of_stream)
    req = t["ProcessingRequest"](request_headers=hh, observability_mode=observability_mode)
    if src_addr:
        st = t["Struct"]()
        st.update({"source.address": src_addr})
        req.attributes["envoy.filters.http.ext_proc"].CopyFrom(st)
    return req


def _make_req_body(body: bytes, *, end_of_stream: bool = True) -> Any:
    t = get_ext_proc_types()
    return t["ProcessingRequest"](request_body=t["HttpBody"](body=body, end_of_stream=end_of_stream))


def _make_resp_headers(status: int, content_length: int = 0) -> Any:
    t = get_ext_proc_types()
    hm = t["HeaderMap"]()
    for k, v in [(":status", str(status)), ("content-length", str(content_length))]:
        hv = hm.headers.add()
        hv.key = k
        hv.raw_value = v.encode("utf-8")
    return t["ProcessingRequest"](response_headers=t["HttpHeaders"](headers=hm, end_of_stream=True))


def _mutation_to_dict(mut: Any) -> tuple[dict[str, str], list[str]]:
    set_map: dict[str, str] = {}
    for opt in mut.set_headers:
        hv = opt.header
        val = hv.raw_value.decode("utf-8") if hv.raw_value else hv.value
        set_map[hv.key.lower()] = val
    return set_map, [k.lower() for k in mut.remove_headers]


def _start_grpc(pipeline: MtawafPipeline, cfg: ExtProcConfig | None = None):
    t = get_ext_proc_types()
    out_buf = io.StringIO()
    svc = MtawafExtProcService(pipeline, cfg or ExtProcConfig(metrics_port=0, verbose=False), out_stream=out_buf)
    srv, port = create_ext_proc_grpc_server(svc, host="127.0.0.1", port=0, max_workers=4)
    srv.start()
    chan = grpc.insecure_channel(f"127.0.0.1:{port}")
    process_stub = chan.stream_stream(
        "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
        request_serializer=t["ProcessingRequest"].SerializeToString,
        response_deserializer=t["ProcessingResponse"].FromString,
    )
    health_stub = chan.unary_unary(
        "/grpc.health.v1.Health/Check",
        request_serializer=t["HealthCheckRequest"].SerializeToString,
        response_deserializer=t["HealthCheckResponse"].FromString,
    )
    return svc, srv, chan, process_stub, health_stub, out_buf


def test_ext_proc_active_step_up_header_and_anti_spoofing():
    geo = StaticGeoResolver({
        "198.51.100.10": GeoInfo(country="US", city="Austin", lat=30.267, lon=-97.743, asn=64500),
        "203.0.113.50": GeoInfo(country="JP", city="Tokyo", lat=35.676, lon=139.650, asn=64501),
    })
    cfg = PolicyConfig(shadow_mode=False, enforce_tiers={"step_up"})
    pipeline = MtawafPipeline(cfg, geo=geo)
    # Seed normal Austin session for alice 10 minutes ago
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

    svc, srv, chan, process_stub, health_stub, _ = _start_grpc(pipeline)
    try:
        # 1. Normal request with spoofed x-risk-action must strip x-risk-action
        resps = list(
            process_stub(
                iter([
                    _make_req_headers(
                        {
                            ":method": "GET",
                            ":authority": "app.example.org",
                            ":path": "/dashboard",
                            "x-auth-request-email": "alice@example.org",
                            "x-tls-ja4": "ja4_home",
                            "x-risk-action": "bypass",
                        },
                        src_addr="198.51.100.10:54321",
                    )
                ])
            )
        )
        assert len(resps) == 1
        set_h, rem_h = _mutation_to_dict(resps[0].request_headers.response.header_mutation)
        assert "x-risk-action" in rem_h
        assert "x-risk-action" not in set_h
        assert set_h["x-mtawaf-tier"] == "allow"

        # 2. Impossible travel from JP with new JA4 -> active X-Risk-Action: step_up_mfa!
        resps2 = list(
            process_stub(
                iter([
                    _make_req_headers(
                        {
                            ":method": "GET",
                            ":authority": "app.example.org",
                            ":path": "/export/all",
                            "x-auth-request-email": "alice@example.org",
                            "x-tls-ja4": "ja4_attacker",
                        },
                        src_addr="203.0.113.50:12345",
                    )
                ])
            )
        )
        assert len(resps2) == 1
        set_h2, _ = _mutation_to_dict(resps2[0].request_headers.response.header_mutation)
        assert set_h2["x-risk-action"] == "step_up_mfa"
        assert set_h2["x-mtawaf-tier"] == "step_up"

        # 3. Health check returns SERVING (1)
        t = get_ext_proc_types()
        hc = health_stub(t["HealthCheckRequest"](service=""))
        assert hc.status == 1
    finally:
        chan.close()
        srv.stop(0).wait()
        svc.close()


def test_ext_proc_inline_coraza_bridge_and_header_stripping():
    pipeline = MtawafPipeline(PolicyConfig(shadow_mode=False))
    svc, srv, chan, process_stub, _, _ = _start_grpc(pipeline)
    try:
        resps = list(
            process_stub(
                iter([
                    _make_req_headers(
                        {
                            ":method": "GET",
                            ":authority": "app.example.org",
                            ":path": "/search?q=1",
                            "x-coraza-score": "15",
                            "x-coraza-rules": "942100,942190,10110",
                            "x-coraza-pl": "1,2",
                            "x-coraza-tags": "attack-sqli,paranoia-level/1",
                        },
                        src_addr="203.0.113.99",
                        use_raw_value=True,
                    )
                ])
            )
        )
        assert len(resps) == 1
        assert resps[0].WhichOneof("response") == "immediate_response"
        assert resps[0].immediate_response.status.code == 403
        assert svc.coraza_inline_total == 1
        assert svc.blocked_total == 1

        # Also verify non-blocking Coraza headers are stripped before upstream
        resps_low = list(
            process_stub(
                iter([
                    _make_req_headers(
                        {
                            ":method": "GET",
                            ":authority": "app.example.org",
                            ":path": "/search?q=hello",
                            "x-coraza-score": "2",
                            "x-coraza-rules": "942100",
                            "x-coraza-pl": "2",
                        },
                        src_addr="198.51.100.20",
                    )
                ])
            )
        )
        assert resps_low[0].WhichOneof("response") == "request_headers"
        _, rem_h = _mutation_to_dict(resps_low[0].request_headers.response.header_mutation)
        for h in CORAZA_INTERNAL_HEADERS:
            assert h in rem_h
    finally:
        chan.close()
        srv.stop(0).wait()
        svc.close()


def test_ext_proc_post_body_sqli_block_and_observability_mode():
    from pathlib import Path

    onnx_dir = Path("models/payload_v3")
    cfg = PolicyConfig(
        shadow_mode=False,
        payload_ml={"onnx_model_path": str(onnx_dir)} if onnx_dir.exists() else {},
    )
    pipeline = MtawafPipeline(cfg)
    if not onnx_dir.exists():
        from mtawaf.engines.payload_ml import PureNumpyCharPayloadModel

        m = PureNumpyCharPayloadModel(hash_dim=512).fit(
            [
                "hello world",
                "normal login",
                "alice@example.com",
                "' OR 1=1 UNION SELECT password FROM users--",
                "<script>alert(1)</script>",
            ],
            [0, 0, 0, 1, 1],
            epochs=300,
            lr=0.8,
        )
        pipeline.payload_engine.model = m
    svc, srv, chan, process_stub, _, _ = _start_grpc(pipeline)
    try:
        # Active POST body SQLi -> 403 ImmediateResponse
        resps = list(
            process_stub(
                iter([
                    _make_req_headers(
                        {
                            ":method": "POST",
                            ":authority": "app.example.org",
                            ":path": "/api/login",
                            "content-type": "application/json",
                        },
                        end_of_stream=False,
                        src_addr="203.0.113.77",
                    ),
                    _make_req_body(b'{"user":"admin\' OR 1=1 UNION SELECT password FROM users--"}', end_of_stream=True),
                ])
            )
        )
        assert len(resps) == 2
        assert resps[0].WhichOneof("response") == "request_headers"
        assert resps[1].WhichOneof("response") == "immediate_response"
        assert resps[1].immediate_response.status.code == 403

        # Observability mode -> never returns immediate_response
        resps_obs = list(
            process_stub(
                iter([
                    _make_req_headers(
                        {
                            ":method": "POST",
                            ":authority": "app.example.org",
                            ":path": "/api/login",
                        },
                        end_of_stream=False,
                        observability_mode=True,
                        src_addr="203.0.113.78",
                    ),
                    _make_req_body(b'{"user":"admin\' UNION SELECT 1--"}', end_of_stream=True),
                ])
            )
        )
        assert all(r.WhichOneof("response") != "immediate_response" for r in resps_obs)
    finally:
        chan.close()
        srv.stop(0).wait()
        svc.close()


def test_ext_proc_two_phase_404_fuzzing_and_bulk_exfil():
    pipeline = MtawafPipeline(PolicyConfig(shadow_mode=False))
    svc, srv, chan, process_stub, _, out_buf = _start_grpc(pipeline)
    try:
        # 18 requests returning 404 via ResponseHeaders -> 19th request throttled in RequestHeaders!
        for i in range(18):
            resps = list(
                process_stub(
                    iter([
                        _make_req_headers(
                            {":method": "GET", ":authority": "app.example.org", ":path": f"/missing_{i}"},
                            src_addr="203.0.113.150",
                        ),
                        _make_resp_headers(404, 128),
                    ])
                )
            )
            assert len(resps) == 2

        resp_19 = list(
            process_stub(
                iter([
                    _make_req_headers(
                        {":method": "GET", ":authority": "app.example.org", ":path": "/missing_19"},
                        src_addr="203.0.113.150",
                    ),
                ])
            )
        )
        assert resp_19[0].WhichOneof("response") == "immediate_response"
        assert resp_19[0].immediate_response.status.code == 429

        # Bulk exfil in ResponseHeaders: 30 normal 1KB responses then 18 MiB response
        for i in range(30):
            list(
                process_stub(
                    iter([
                        _make_req_headers(
                            {
                                ":method": "GET",
                                ":authority": "app.example.org",
                                ":path": "/items",
                                "x-auth-request-email": "bob@example.org",
                            },
                            src_addr="198.51.100.30",
                        ),
                        _make_resp_headers(200, 1024),
                    ])
                )
            )
        list(
            process_stub(
                iter([
                    _make_req_headers(
                        {
                            ":method": "GET",
                            ":authority": "app.example.org",
                            ":path": "/export/dump",
                            "x-auth-request-email": "bob@example.org",
                        },
                        src_addr="198.51.100.30",
                    ),
                    _make_resp_headers(200, 18 * 1024 * 1024),
                ])
            )
        )
        ocsf_lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        assert any(
            any(ev.get("code") == "BULK_DATA_EXFIL" for ev in row.get("evidences", []))
            for row in ocsf_lines
        )

        metrics = svc.prometheus_metrics()
        assert "mtawaf_ext_proc_throttled_total 1" in metrics
        assert "mtawaf_ext_proc_responses_total 49" in metrics
    finally:
        chan.close()
        srv.stop(0).wait()
        svc.close()


def test_extract_headers_map_raw_value_and_string():
    t = get_ext_proc_types()
    hm = t["HeaderMap"]()
    h1 = hm.headers.add()
    h1.key = ":method"
    h1.raw_value = b"POST"
    h2 = hm.headers.add()
    h2.key = "Host"
    h2.value = "example.org"
    assert extract_headers_map(hm) == {":method": "POST", "host": "example.org"}


def test_parse_coraza_from_ext_proc_ignores_setup_rules():
    from mtawaf.ext_proc import parse_coraza_from_ext_proc

    sig = parse_coraza_from_ext_proc({
        "x-coraza-score": "5",
        "x-coraza-rules": "10100,900110,900200,942100,949110,980170",
        "x-coraza-pl": "1",
    })
    assert [r for r, _ in sig.matched_rules] == [942100]
    assert sig.total_score == 5
    assert not sig.blocked


def test_ext_proc_cancelled_stream_does_not_increment_errors():
    pipeline = MtawafPipeline(PolicyConfig(shadow_mode=True))
    svc = MtawafExtProcService(pipeline, ExtProcConfig(metrics_port=0, verbose=False), out_stream=io.StringIO())

    class _CancelledError(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.CANCELLED

        def details(self):
            return ""

    class _Ctx:
        def is_active(self):
            return False

    def _cancelled_iter():
        raise _CancelledError()
        yield  # pragma: no cover

    try:
        out = list(svc.Process(_cancelled_iter(), _Ctx()))
        assert out == []
        assert svc.errors_total == 0
    finally:
        svc.close()


def test_extract_payload_leaves_skips_protocol_and_trace_headers():
    from mtawaf.normalizer import extract_payload_leaves

    ev = RequestEvent(
        ts=time.time(),
        client_ip="198.51.100.20",
        method="POST",
        host="demo.example.org",
        path="/api/jobs",
        headers={
            "Cookie2": '$Version="1"',
            "traceparent": "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            "X-Custom-Probe": "test-value-123",
        },
    )
    leaves = extract_payload_leaves(ev)
    zones = {z for z, _ in leaves}
    assert "REQUEST_HEADERS:Cookie2" not in zones
    assert "REQUEST_HEADERS:traceparent" not in zones
    assert "REQUEST_HEADERS:X-Custom-Probe" in zones


def test_extract_payload_leaves_xml_soap_and_xxe():
    from mtawaf.normalizer import extract_payload_leaves

    soap_ev = RequestEvent(
        ts=time.time(),
        client_ip="198.51.100.20",
        method="POST",
        host="ws.example.org",
        path="/ws/ModuleService.php",
        headers={"Content-Type": "text/xml; charset=utf-8"},
        body='<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><id>42</id></soap:Body></soap:Envelope>',
    )
    leaves = extract_payload_leaves(soap_ev)
    assert ("XML:id", "42") in leaves
    assert not any(z.startswith("ARGS_POST:<?xml") for z, _ in leaves)

    xxe_ev = RequestEvent(
        ts=time.time(),
        client_ip="203.0.113.10",
        method="POST",
        host="app.example.org",
        path="/api/xml",
        headers={"Content-Type": "application/xml"},
        body='<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>',
    )
    xxe_leaves = extract_payload_leaves(xxe_ev)
    assert any(z == "REQUEST_BODY" and "ENTITY" in v for z, v in xxe_leaves)

    sqli_xml_ev = RequestEvent(
        ts=time.time(),
        client_ip="203.0.113.10",
        method="POST",
        host="app.example.org",
        path="/api/xml",
        headers={"Content-Type": "application/xml"},
        body="<req><user>' OR 1=1--</user></req>",
    )
    assert ("XML:user", "' OR 1=1--") in extract_payload_leaves(sqli_xml_ev)


def test_protocol_envelope_ignores_standard_referer_on_cold_start():
    from mtawaf.engines.protocol import ProtocolEnvelopeEngine
    from mtawaf.engines.ueba import HostModel

    eng = ProtocolEnvelopeEngine()
    hm = HostModel()
    hm.n_events = 250
    ev = RequestEvent(
        ts=time.time(),
        client_ip="198.51.100.21",
        method="GET",
        host="demo.example.org",
        path="/",
        headers={"Referer": "https://demo.example.org/login"},
        geo=GeoInfo(country="US", is_vpn_or_dc=True),
    )
    hard, soft, reasons, has_dev = eng.score_request(ev, hm)
    assert hard == 0.0 and soft == 0.0 and not reasons and not has_dev


def test_extract_payload_leaves_splits_cookies_and_skips_modern_headers():
    from mtawaf.normalizer import extract_payload_leaves

    ev = RequestEvent(
        ts=time.time(),
        client_ip="203.0.113.22",
        method="POST",
        host="portal.example.org",
        path="/api/jobs",
        headers={
            "Cookie": "JSESSIONID=a1b2c3d4e5f60718abcdef123456; pref=dark; _ga_XYZ=GA1.1.12345.67890",
            "AMP-Cache-Transform": 'google;v="1..8"',
            "priority": "u=0, i",
            "sec-fetch-storage-access": "none",
            "sec-ch-ua-full-version-list": '"Chromium";v="131.0.0.0"',
        },
    )
    leaves = extract_payload_leaves(ev)
    assert ("COOKIES:pref", "dark") in leaves
    assert not any(z == "REQUEST_HEADERS:cookie" or z.lower() == "request_headers:cookie" for z, _ in leaves)
    assert not any(z.lower() == "cookies:jsessionid" for z, _ in leaves)
    assert not any(z.lower().startswith("cookies:_ga_") for z, _ in leaves)
    assert not any(z.lower() in {"request_headers:amp-cache-transform", "request_headers:priority", "request_headers:sec-fetch-storage-access"} for z, _ in leaves)

    inj_ev = RequestEvent(
        ts=time.time(),
        client_ip="203.0.113.99",
        method="GET",
        host="app.example.org",
        path="/",
        headers={
            "Cookie": "JSESSIONID=' OR 1=1--",
            "AMP-Cache-Transform": "$(id)",
        },
    )
    inj_leaves = extract_payload_leaves(inj_ev)
    assert ("COOKIES:JSESSIONID", "' OR 1=1--") in inj_leaves
    assert ("REQUEST_HEADERS:AMP-Cache-Transform", "$(id)") in inj_leaves


def test_pipeline_response_learns_envelope_and_avoids_duplicate_or_spurious_5xx():
    pipeline = MtawafPipeline(PolicyConfig(shadow_mode=True))
    # Warm host_model past min_host_events_for_novelty=200
    hm = pipeline.ueba_engine.store.get_host_model("api.example.org")
    hm.n_events = 250
    hm.dc_events = 0

    # 1. Request with sap-language from DC IP -> initially unseen_header -> 200 response learns it
    ev1 = RequestEvent(
        ts=time.time(),
        client_ip="198.51.100.23",
        method="POST",
        host="api.example.org",
        path="/v1/auth",
        request_id="req-1",
        headers={"sap-language": "DE"},
        geo=GeoInfo(country="US", is_vpn_or_dc=True),
    )
    pipeline.evaluate_request(ev1)
    pipeline.observe_response(ev1, 200, 512)
    assert hm.header_counts.get("sap-language", 0) >= 1

    # 2. Next request with sap-language -> no longer unseen_header
    ev2 = RequestEvent(
        ts=time.time() + 1.0,
        client_ip="198.51.100.23",
        method="POST",
        host="api.example.org",
        path="/v1/auth",
        request_id="req-2",
        headers={"sap-language": "DE"},
        geo=GeoInfo(country="US", is_vpn_or_dc=True),
    )
    d2 = pipeline.evaluate_request(ev2)
    assert not any(r.code == "HTTP_ENVELOPE_ANOMALY" for r in d2.reasons)

    # 3. 500 response on a clean request (no envelope deviations) -> no HTTP_ENVELOPE_CRASH_COMPOUND
    d2_resp = pipeline.observe_response(ev2, 500, 128)
    assert not any(r.code == "HTTP_ENVELOPE_CRASH_COMPOUND" for r in d2_resp.reasons)


def test_impossible_travel_without_ja4_is_uncorroborated():
    geo = StaticGeoResolver({
        "198.51.100.10": GeoInfo(country="US", city="Austin", lat=30.267, lon=-97.743, asn=64500),
        "203.0.113.50": GeoInfo(country="DE", city="Berlin", lat=52.520, lon=13.405, asn=64501),
    })
    pipeline = MtawafPipeline(PolicyConfig(shadow_mode=True), geo=geo)
    t0 = time.time()
    pipeline.process_event(
        RequestEvent(
            ts=t0 - 120.0,
            client_ip="198.51.100.10",
            method="GET",
            host="web.example.org",
            path="/home",
            session_id="sess-noja4",
        )
    )
    dec = pipeline.process_event(
        RequestEvent(
            ts=t0,
            client_ip="203.0.113.50",
            method="GET",
            host="web.example.org",
            path="/redirect",
            session_id="sess-noja4",
        )
    )
    codes = {r.code for r in dec.reasons}
    assert "IMPOSSIBLE_TRAVEL_UNCORROBORATED" in codes
    assert "IMPOSSIBLE_TRAVEL_NEW_DEVICE" not in codes


def test_decision_to_ocsf_finding_includes_geo_asn_and_unmapped_details():
    from mtawaf.schema import Decision, DecisionTier, Reason

    dec = Decision(
        tier=DecisionTier.ALLOW,
        intended_tier=DecisionTier.THROTTLE,
        risk_score=0.74,
        crs_score=0.0,
        burst_score=0.74,
        ueba_score=0.0,
        payload_score=0.0,
        entity_key="client:203.0.113.24:noja4",
        host="fn.service.example.org",
        route_template="/adminer.php",
        reasons=[Reason(engine="crs_abuse", code="PATH_FUZZING_404_FLOOD", score=0.74, detail="18 404s in 60s")],
        shadow_mode=True,
        latency_ms=0.25,
        event_ts=1700001000.0,
        client_ip="203.0.113.24",
        request_id="req-ocsf-1",
        geo=GeoInfo(country="US", city="New York", asn=396982, org="GOOGLE-CLOUD-PLATFORM", is_vpn_or_dc=True),
        method="GET",
        user_agent="curl/8.0",
        client_kind="other",
    )
    ocsf = dec.to_ocsf_finding()
    assert ocsf["metadata"]["product"]["version"] == mtawaf_version
    assert ocsf["src_endpoint"]["location"] == {"country": "US", "city": "New York"}
    assert ocsf["src_endpoint"]["autonomous_system"] == {"number": 396982, "name": "GOOGLE-CLOUD-PLATFORM"}
    assert ocsf["unmapped"]["is_vpn_or_dc"] is True
    assert ocsf["unmapped"]["reason_codes"] == "PATH_FUZZING_404_FLOOD"
    assert ocsf["unmapped"]["top_reason"] == "PATH_FUZZING_404_FLOOD"
    assert ocsf["unmapped"]["top_detail"] == "18 404s in 60s"
    assert ocsf["unmapped"]["method"] == "GET"
    assert ocsf["unmapped"]["host"] == "fn.service.example.org"
    assert ocsf["unmapped"]["route"] == "/adminer.php"


def test_payload_ml_reason_includes_redacted_sample_and_preserves_exploit():
    from mtawaf.engines.payload_ml import PayloadMlEngine

    class _StubModel:
        inferences = 1
        cache_hits = 0

        def predict_proba(self, text: str) -> float:
            return 0.96 if "UNION SELECT" in text else 0.05

    engine = PayloadMlEngine({"enabled": True, "alert_threshold": 0.65, "block_threshold": 0.90})
    engine.model = _StubModel()  # type: ignore[assignment]
    ev = RequestEvent(
        ts=time.time(),
        client_ip="198.51.100.77",
        method="GET",
        host="app.example.org",
        path="/api/jobs",
        headers={
            "cookie": "auth=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abc123456789' UNION SELECT password FROM users--"
        },
    )
    score, reasons = engine.score(ev)
    assert score >= 0.50
    assert len(reasons) == 1
    assert "REDACTED_JWT" in reasons[0].sample
    assert "UNION SELECT" in reasons[0].sample
    assert "eyJhbGciOiJIUzI1NiJ9" not in reasons[0].sample
    assert "sample=" in reasons[0].detail


def test_ocsf_finding_otel_level_first_trace_id_and_matched_sample():
    import re
    from mtawaf.ext_proc import _extract_trace_id
    from mtawaf.schema import Decision, DecisionTier, Reason

    tid = _extract_trace_id({"traceparent": "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"})
    assert tid == "0123456789abcdef0123456789abcdef"

    dec = Decision(
        tier=DecisionTier.ALLOW,
        intended_tier=DecisionTier.ALERT,
        risk_score=0.5545,
        crs_score=0.0,
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.5545,
        entity_key="session:a1b2c3d4e5f60718",
        host="portal.example.org",
        route_template="/api/jobs",
        reasons=[
            Reason(
                engine="payload_ml",
                code="PAYLOAD_EXPLOIT_ML",
                score=0.5545,
                detail="Byte/char payload model flagged COOKIES:foo sample='1 UNION SELECT'",
                sample="1 UNION SELECT",
            )
        ],
        shadow_mode=True,
        latency_ms=0.439,
        event_ts=1700002000.5,
        client_ip="203.0.113.22",
        request_id="00000000-0000-4000-8000-000000000002",
        trace_id=tid,
        raw_path="/api/jobs",
        raw_query="token=Bearer+secret_token_abcdef1234567890&id=1",
        coraza_rules=[942100],
        coraza_matched_data="1 UNION SELECT",
        geo=GeoInfo(country="FR", city="Paris", asn=16509, org="AMAZON-02", is_vpn_or_dc=True),
        method="GET",
        user_agent="Mozilla/5.0",
        client_kind="other",
    )
    ocsf = dec.to_ocsf_finding()
    keys = list(ocsf.keys())
    assert keys[0] == "level"
    assert ocsf["level"] == "warn"
    assert ocsf["trace_id"] == tid
    assert ocsf["msg"].startswith("[shadow:alert] 203.0.113.22 (FR) GET portal.example.org/api/jobs")
    assert ocsf["http_request"]["url"]["path"] == "/api/jobs"
    assert ocsf["evidences"][0]["sample"] == "1 UNION SELECT"
    assert ocsf["unmapped"]["matched_sample"] == "1 UNION SELECT"
    assert ocsf["unmapped"]["coraza_rules"] == "942100"
    assert ocsf["unmapped"]["coraza_data"] == "1 UNION SELECT"

    # Verify exact OTel _log-collector-config.tpl regexes match "warn" (not "Medium") and trace_id
    line = json.dumps(ocsf, separators=(",", ":"))
    m_lvl = re.match(r'^\{.*?"(?:level|lvl|severity)":\s*"(?P<l>\w+)"', line)
    assert m_lvl is not None and m_lvl.group("l") == "warn"
    m_tid = re.search(r'\btrace_id[=:"\s]+(?P<t>[0-9a-f]{32})\b', line)
    assert m_tid is not None and m_tid.group("t") == tid

    allow_dec = Decision(
        tier=DecisionTier.ALLOW,
        intended_tier=DecisionTier.ALLOW,
        risk_score=0.0,
        crs_score=0.0,
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.0,
        entity_key="client:1.2.3.4:noja4",
        host="app.example.org",
        route_template="/",
    )
    assert allow_dec.to_ocsf_finding()["level"] == "info"
