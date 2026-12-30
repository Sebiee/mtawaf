"""Regression tests for v0.5.2 protocol, normalizer, redaction, and OCSF fixes."""

from __future__ import annotations

import threading
import time
import urllib.parse
from collections import OrderedDict

from mtawaf.engines.payload_ml import OnnxBytePayloadModel, PayloadMlEngine
from mtawaf.engines.protocol import ProtocolEnvelopeEngine
from mtawaf.engines.ueba import HostModel
from mtawaf.normalizer import decode_http_body, extract_payload_leaves, is_binary_content_type, redact_pii
from mtawaf.schema import Decision, DecisionTier, Reason, RequestEvent


def test_protocol_allows_valid_utf8_and_blocks_invalid_high_bit_or_ctrl():
    eng = ProtocolEnvelopeEngine()
    hm = HostModel()

    for label, q in [
        ("german", "city=" + urllib.parse.quote("München Straße ÄÖÜ")),
        ("french", "name=" + urllib.parse.quote("Élodie façade")),
        ("curly_quote", "q=" + urllib.parse.quote("O’Brien")),
        ("euro", "price=" + urllib.parse.quote("10€")),
        ("cjk", "q=" + urllib.parse.quote("東京")),
        ("arabic", "q=" + urllib.parse.quote("مرحبا")),
    ]:
        ev = RequestEvent(ts=1.0, client_ip="198.51.100.1", method="GET", host="app.example", path="/search", query=q)
        h, _, rs, _ = eng.score_request(ev, hm)
        assert h == 0.0 and not any(r.code == "PROTOCOL_BYPASS_ENCODING" for r in rs), f"FP on {label}: {rs}"

    # Invalid/non-UTF-8 high-bit, DEL, 0xFF, and C1 control codepoints with exploit metachars still block.
    for path in [
        "/testing%2522%80%2520accesskey=x",
        "/x?a=%22%7f%22",
        "/x?a=%27%ff%27",
        "/x?a=%3cscript%3e%c2%85",
    ]:
        ev = RequestEvent(ts=2.0, client_ip="203.0.113.10", method="GET", host="app.example", path=path)
        h, _, rs, _ = eng.score_request(ev, hm)
        assert h >= 0.76 and any(r.code == "PROTOCOL_BYPASS_ENCODING" for r in rs), f"Missed {path}"


def test_bom_xml_extracts_leaves_and_preserves_xxe_detection():
    soap = (
        "\ufeff<?xml version='1.0' encoding='utf-8'?>"
        "<soapenv:Envelope xmlns:soapenv='http://schemas.xmlsoap.org/soap/envelope/'>"
        "<soapenv:Body><GetItem><id>42</id></GetItem></soapenv:Body>"
        "</soapenv:Envelope>"
    )
    ev = RequestEvent(
        ts=1.0,
        client_ip="198.51.100.2",
        method="POST",
        host="api.example",
        path="/soap",
        headers={"content-type": "text/xml; charset=utf-8"},
        body=soap,
    )
    leaves = extract_payload_leaves(ev)
    zones = [z for z, _ in leaves]
    assert "XML:id" in zones
    assert "REQUEST_BODY" not in zones

    xxe = (
        "\ufeff<?xml version='1.0'?>"
        "<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>"
        "<r>&x;</r>"
    )
    ev_xxe = RequestEvent(
        ts=2.0,
        client_ip="203.0.113.11",
        method="POST",
        host="api.example",
        path="/soap",
        headers={"content-type": "text/xml; charset=utf-8"},
        body=xxe,
    )
    xxe_leaves = extract_payload_leaves(ev_xxe)
    assert any(z == "REQUEST_BODY" and "<!ENTITY" in v for z, v in xxe_leaves)


def test_multipart_skips_binary_parts_but_keeps_filename_and_svg():
    assert is_binary_content_type("application/pdf") is True
    assert is_binary_content_type("application/vnd.openxmlformats-officedocument.wordprocessingml.document") is True
    assert is_binary_content_type("image/png") is True
    assert is_binary_content_type("image/svg+xml") is False
    assert is_binary_content_type("application/atom+xml") is False

    boundary = "----TestBound"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="doc"; filename="report.pdf"\r\n'
        "Content-Type: application/pdf\r\n\r\n"
        "%PDF-1.7\nbinarygarbage\x00'\"<>\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="vec"; filename="icon.svg"\r\n'
        "Content-Type: image/svg+xml\r\n\r\n"
        "<svg onload=alert(1)></svg>\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="raw"; filename="weird.bin"\r\n'
        "Content-Type: text/plain\r\n\r\n"
        "PK\x03\x04zipbytes\r\n"
        f"--{boundary}--\r\n"
    )
    ev = RequestEvent(
        ts=1.0,
        client_ip="198.51.100.3",
        method="POST",
        host="app.example",
        path="/upload",
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        body=body,
    )
    leaves = extract_payload_leaves(ev)
    zones = {z: v for z, v in leaves}
    assert zones.get("MULTIPART_FILENAME:doc") == "report.pdf"
    assert "MULTIPART:doc" not in zones
    assert "MULTIPART:raw" not in zones
    assert "MULTIPART:vec" in zones and "onload=alert(1)" in zones["MULTIPART:vec"]


def test_decode_http_body_handles_utf16_bom_and_charset():
    xml = "<?xml version='1.0' encoding='utf-16'?><note>München</note>"
    assert decode_http_body(xml.encode("utf-16")) == xml
    assert decode_http_body(xml.encode("utf-16-le"), "text/xml; charset=utf-16le") == xml
    assert decode_http_body(xml.encode("utf-16-be"), "text/xml; charset=utf-16be") == xml
    assert decode_http_body("hello München".encode("utf-8"), "text/plain; charset=utf-8") == "hello München"


def test_redact_pii_masks_basic_auth_and_sensitive_kvs_but_keeps_attacks():
    assert redact_pii("Basic dXNlcjpzZWNyZXRwYXNzMTIz") == "Basic REDACTED_SECRET"
    assert redact_pii("Basic dXNlcjpwYXNz'1=1") == "Basic dXNlcjpwYXNz'1=1"
    assert redact_pii('{"user":"a","password":"MyPlainPassword9"}') == '{"user":"a","password":"REDACTED_SECRET"}'
    assert redact_pii('{"password":"\' OR 1=1--"}') == '{"password":"\' OR 1=1--"}'
    assert redact_pii("user=a&client_secret=supersecret123&x=1") == "user=a&client_secret=REDACTED_SECRET&x=1"
    assert redact_pii("password=<script>alert(1)</script>") == "password=<script>alert(1)</script>"


class _CookieFlagModel(OnnxBytePayloadModel):
    def __init__(self) -> None:  # noqa: D107
        self.max_bytes = 512
        self.model_sha256 = "abcdef0123456789"
        self.alert_threshold = None
        self.block_threshold = None
        self._cache_lock = threading.Lock()
        self._cache_size = 0
        self._cache = OrderedDict()
        self.inferences = 0
        self.cache_hits = 0

    def _score_window_counted(self, key: str) -> tuple[float, bool]:
        self.inferences += 1
        return 0.99, True


def test_payload_ml_masks_opaque_cookie_tokens_in_logs():
    eng = PayloadMlEngine({"enabled": True, "alert_threshold": 0.6, "block_threshold": 0.9}, model=_CookieFlagModel())
    tok = "a" * 32 + "&b=1"
    ev = RequestEvent(
        ts=time.time(),
        client_ip="198.51.100.9",
        method="GET",
        host="app.example",
        path="/x",
        headers={"cookie": f"custompref={tok}"},
    )
    _, reasons = eng.score(ev)
    assert reasons
    assert reasons[0].sample == "REDACTED_COOKIE_TOKEN"
    assert reasons[0].evidence["window"] == "REDACTED_COOKIE_TOKEN"


def test_ocsf_picks_highest_scoring_reason_and_exposes_request_id():
    r_low = Reason(engine="ueba", code="LOW_SIGNAL", score=0.25, detail="minor note", sample="low", evidence={})
    r_high = Reason(engine="payload_ml", code="PAYLOAD_EXPLOIT_ML", score=0.95, detail="exploit hit", sample="high", evidence={})
    dec = Decision(
        tier=DecisionTier.ALLOW,
        intended_tier=DecisionTier.BLOCK,
        risk_score=0.95,
        shadow_mode=True,
        crs_score=0.0,
        burst_score=0.0,
        ueba_score=0.25,
        payload_score=0.95,
        entity_key="ip:198.51.100.4",
        host="app.example",
        route_template="/api",
        client_ip="198.51.100.4",
        actor_id="",
        request_id="req-12345",
        reasons=[r_low, r_high],
        explain={"rule": "exploit_ge_block", "driver": "payload_ml", "value": 0.95, "threshold": 0.85},
    )
    ocsf = dec.to_ocsf_finding()
    assert ocsf["unmapped"]["request_id"] == "req-12345"
    assert ocsf["unmapped"]["top_reason"] == "PAYLOAD_EXPLOIT_ML"
    assert ocsf["unmapped"]["matched_sample"] == "high"
    assert "PAYLOAD_EXPLOIT_ML:" in ocsf["msg"]
