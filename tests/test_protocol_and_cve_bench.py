"""Tests for Pillars 1-3: RFC parsing, protocol envelope, 5xx crash bursts, leak guard, and bench-cves."""

from __future__ import annotations

import base64
import gzip

from mtawaf.engines.crs_abuse import BurstAbuseTracker
from mtawaf.engines.payload_ml import PayloadMlEngine, PureNumpyCharPayloadModel, should_inspect_leaf
from mtawaf.engines.protocol import ProtocolEnvelopeEngine
from mtawaf.engines.ueba import HostModel
from mtawaf.eval.cve_bench import run_cve_benchmark
from mtawaf.geo import StaticGeoResolver
from mtawaf.normalizer import extract_payload_leaves, parse_multipart_parts
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, DecisionTier, GeoInfo, RequestEvent


def test_multipart_parsing_and_benign_multipart_zero_fp() -> None:
    ct = "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW"
    body = (
        "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n"
        'Content-Disposition: form-data; name="title"\r\n\r\n'
        "Quarterly Financial Report 2026\r\n"
        "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n"
        'Content-Disposition: form-data; name="notes"\r\n\r\n'
        "Please review the attached summary before Friday.\r\n"
        "------WebKitFormBoundary7MA4YWxkTrZu0gW--"
    )
    parts = parse_multipart_parts(ct, body)
    assert len(parts) == 2
    assert parts[0] == ("title", "", "Quarterly Financial Report 2026")
    assert parts[1][0] == "notes"

    ev = RequestEvent(ts=1.0, client_ip="198.51.100.1", host="app.example.com", method="POST", path="/upload", headers={"Content-Type": ct}, body=body)
    leaves = extract_payload_leaves(ev)
    zones = {z for z, _ in leaves}
    assert "MULTIPART:title" in zones
    assert "MULTIPART:notes" in zones
    assert "REQUEST_BODY" not in zones


def test_json_key_extraction_and_gating_precedence() -> None:
    ev = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.1",
        host="app.example.com",
        method="POST",
        path="/api/v1/orders",
        headers={"Content-Type": "application/json"},
        body='{"__proto__": {"isAdmin": true}, "$where": "this.pwd.length > 0"}',
    )
    leaves = extract_payload_leaves(ev)
    zones = {z for z, _ in leaves}
    assert "JSON_KEY:__proto__" in zones
    assert "JSON_KEY:$where" in zones
    for z, v in leaves:
        if z.startswith("JSON_KEY:"):
            assert should_inspect_leaf(z, v, ev) is True

    # Double-encoded traversal must NOT be skipped by _BASE64_TOKEN_RE
    ev_lfi = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.1",
        host="app.example.com",
        method="GET",
        path="/api/v4/projects/1/repository/files/..%252f..%252f..%252fetc%252fpasswd/raw",
    )
    lfi_leaves = extract_payload_leaves(ev_lfi)
    assert lfi_leaves
    assert should_inspect_leaf(lfi_leaves[0][0], lfi_leaves[0][1], ev_lfi) is True

    # Plain shell command in JSON body must be inspected
    ev_cmd = RequestEvent(ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="POST", path="/exec", body='{"cmd": "cat /etc/passwd"}')
    cmd_leaves = extract_payload_leaves(ev_cmd)
    assert any(z == "body:cmd" and should_inspect_leaf(z, v, ev_cmd) for z, v in cmd_leaves)


def test_rfc_protocol_checks_and_gzip_decompression() -> None:
    eng = ProtocolEnvelopeEngine()
    hm = HostModel()

    # Path differential ..;/
    ev_diff = RequestEvent(ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="GET", path="/api/v1/..;/admin/export")
    hp, _, reasons, _ = eng.score_request(ev_diff, hm)
    assert hp >= 0.75
    assert any(r.code == "PROTOCOL_PATH_DIFFERENTIAL" for r in reasons)

    # Header CRLF control chars
    ev_crlf = RequestEvent(ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="GET", path="/", headers={"X-Test": "ok\r\nInjected: 1"})
    hp, _, reasons, _ = eng.score_request(ev_crlf, hm)
    assert hp >= 0.85
    assert any(r.code == "PROTOCOL_HEADER_CONTROL_CHARS" for r in reasons)

    # Valid vs malformed Basic Auth
    valid_b64 = base64.b64encode(b"alice:secret").decode("ascii")
    ev_ok_auth = RequestEvent(ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="GET", path="/", headers={"Authorization": f"Basic {valid_b64}"})
    hp_ok, _, _, _ = eng.score_request(ev_ok_auth, hm)
    assert hp_ok == 0.0

    ev_bad_auth = RequestEvent(ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="GET", path="/", headers={"Authorization": "Basic QUFBQUFB==="})
    hp_bad, _, reasons_bad, _ = eng.score_request(ev_bad_auth, hm)
    assert hp_bad >= 0.75
    assert any(r.code == "PROTOCOL_MALFORMED_ENCODING" for r in reasons_bad)

    # Valid gzip decompresses cleanly; corrupted gzip fails validation
    ev_gz_ok = RequestEvent(
        ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="POST", path="/api/v1/orders",
        headers={"Content-Encoding": "gzip"}, raw_body=gzip.compress(b'{"ok": 1}'),
    )
    txt, ok = eng.try_decompress_body(ev_gz_ok)
    assert ok is True and txt == '{"ok": 1}'

    ev_gz_bad = RequestEvent(
        ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="POST", path="/api/v1/orders",
        headers={"Content-Encoding": "gzip"}, raw_body=b"\x1f\x8b\x08\x00\xff\xff\x00",
    )
    _, ok_bad = eng.try_decompress_body(ev_gz_bad)
    assert ok_bad is False


def test_envelope_single_deviation_benign_vs_crash_compound() -> None:
    eng = ProtocolEnvelopeEngine()
    hm = HostModel()
    for i in range(250):
        hm.observe("POST", "/api/v1/orders", 3303, "CH", False, bytes_sent=1024)
        hm.observe_status(200)
        hm.observe_envelope("POST", "/api/v1/orders", {"Content-Type": "application/json", "X-Client-Locale": "en-US"}, 20)

    # Single mild deviation (Content-Encoding: br) on 200 OK -> 0.0 (ALLOW)
    ev_br_ok = RequestEvent(
        ts=1.0, client_ip="198.51.100.1", host="app.example.com", method="POST", path="/api/v1/orders",
        headers={"Content-Encoding": "br", "Content-Type": "application/json"},
        geo=GeoInfo(country="US", asn=64500, is_vpn_or_dc=False), status=200,
    )
    hp, sp, reasons, had_devs = eng.score_request(ev_br_ok, hm)
    assert had_devs is True
    assert hp == 0.0 and sp == 0.0 and reasons == []

    # Same deviation triggering 500 crash -> HTTP_ENVELOPE_CRASH_COMPOUND
    ev_br_crash = RequestEvent(
        ts=2.0, client_ip="203.0.113.1", host="app.example.com", method="POST", path="/api/v1/orders",
        headers={"Content-Encoding": "br", "Content-Type": "application/json"},
        geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True), status=500,
    )
    _, sp_crash, reasons_crash, _ = eng.score_request(ev_br_crash, hm)
    assert sp_crash >= 0.55
    assert any(r.code == "HTTP_ENVELOPE_CRASH_COMPOUND" for r in reasons_crash)


def test_5xx_crash_burst_and_global_outage_suppression() -> None:
    bt = BurstAbuseTracker({"crash_5xx_threshold": 5, "crash_5xx_ratio": 0.50})
    t0 = 1000.0
    last_sc = 0.0
    last_reasons = []
    for i in range(5):
        ev = RequestEvent(ts=t0 + i, client_ip="203.0.113.1", host="app.example.com", method="POST", path="/index.php", status=500)
        last_sc, last_reasons = bt.score_and_update(ev, host_5xx_rate=0.01)
    assert last_sc >= 0.70
    assert any(r.code == "UPSTREAM_CRASH_5XX_BURST" for r in last_reasons)

    # During global outage (host_5xx_rate >= 0.10), do NOT fire UPSTREAM_CRASH_5XX_BURST
    sc_outage, r_outage = bt.score_and_update(
        RequestEvent(ts=t0 + 6, client_ip="203.0.113.1", host="app.example.com", method="POST", path="/index.php", status=500),
        host_5xx_rate=0.35,
    )
    assert sc_outage == 0.0 and not r_outage


def test_outbound_secret_leak_detection() -> None:
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=False))
    ev = RequestEvent(
        ts=1.0, client_ip="203.0.113.1", host="app.example.com", method="GET", path="/api/v1/export",
        response_body="root:x:0:0:root:/root:/bin/bash\n", status=200,
    )
    dec = pipe.process_event(ev)
    assert dec.tier == DecisionTier.BLOCK
    assert any(r.code == "OUTBOUND_SECRET_LEAK" for r in dec.reasons)

    ev_pem = RequestEvent(
        ts=2.0, client_ip="203.0.113.2", host="app.example.com", method="GET", path="/api/v1/key",
        response_body="-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...", status=200,
    )
    dec_pem = pipe.process_event(ev_pem)
    assert dec_pem.tier == DecisionTier.BLOCK
    assert any(r.code == "OUTBOUND_SECRET_LEAK" for r in dec_pem.reasons)


def test_cve_benchmark_zero_benign_fps() -> None:
    rep = run_cve_benchmark()
    assert rep["benign_fps"] == 0
    assert rep["attacks_detected"] >= 11


def test_should_inspect_leaf_skips_trivial_words_under_protocol_crs() -> None:
    ev_proto = RequestEvent(
        ts=1.0,
        client_ip="198.51.100.1",
        host="app.example.com",
        method="GET",
        path="/app.js",
        coraza=CorazaSignal(total_score=5, matched_rules=[(920420, "REQUEST_HEADERS:Content-Type"), (920180, "REQUEST_PROTOCOL")]),
    )
    assert should_inspect_leaf("ARGS_GET:ln", "javascript", ev_proto) is False
    assert should_inspect_leaf("CORAZA_DATA", "0", ev_proto) is False
    assert should_inspect_leaf("CORAZA_DATA", "HTTP/1.1", ev_proto) is False

    # Real payload CRS rule or genuine exploit shapes must still be inspected
    ev_payload_crs = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.1",
        host="app.example.com",
        method="GET",
        path="/search",
        coraza=CorazaSignal(total_score=5, matched_rules=[(942100, "ARGS_GET:q")]),
    )
    assert should_inspect_leaf("ARGS_GET:q", "http://169.254.169.254/latest", ev_payload_crs) is True
    assert should_inspect_leaf("ARGS_GET:q", "javascript:alert(1)", ev_proto) is True
    assert should_inspect_leaf("REQUEST_URI", "/../../../etc/passwd", ev_proto) is True
    assert should_inspect_leaf("JSON_KEY:__proto__", '"__proto__": {"isAdmin": true}', ev_proto) is True
    assert should_inspect_leaf("MULTIPART_FILENAME:file", "shell.php", ev_proto) is True
