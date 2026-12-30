"""Tests for v11 canonicalization, zone tokens, batched windowing, and deterministic verifiers."""

from __future__ import annotations

import base64
from collections import OrderedDict
import threading

import numpy as np

from mtawaf.engines.payload_ml import OnnxBytePayloadModel, PayloadMlEngine
from mtawaf.engines.payload_verifiers import (
    verify_leaf,
    verify_markup_safety,
    verify_php_serialized,
    verify_strict_zone_invariants,
)
from mtawaf.normalizer import (
    ZONE_TOKEN_COOKIE,
    ZONE_TOKEN_FILENAME,
    ZONE_TOKEN_FORM,
    ZONE_TOKEN_GENERIC,
    ZONE_TOKEN_HEADER,
    ZONE_TOKEN_JSON_KEY,
    ZONE_TOKEN_JSON_VAL,
    ZONE_TOKEN_PATH,
    ZONE_TOKEN_QUERY,
    ZONE_TOKEN_XML,
    canonicalize_leaf,
    extract_payload_leaves,
    zone_token_id,
)
from mtawaf.schema import RequestEvent


def test_zone_token_id_mapping():
    assert zone_token_id("ARGS_GET:q") == ZONE_TOKEN_QUERY
    assert zone_token_id("QUERY_STRING") == ZONE_TOKEN_QUERY
    assert zone_token_id("ARGS_POST:msg") == ZONE_TOKEN_FORM
    assert zone_token_id("MULTIPART:field") == ZONE_TOKEN_FORM
    assert zone_token_id("MULTIPART_FILENAME:file") == ZONE_TOKEN_FILENAME
    assert zone_token_id("JSON_KEY:__proto__") == ZONE_TOKEN_JSON_KEY
    assert zone_token_id("body:user.name") == ZONE_TOKEN_JSON_VAL
    assert zone_token_id("XML:note") == ZONE_TOKEN_XML
    assert zone_token_id("DATA_URI_DECODED:ARGS_POST:icon") == ZONE_TOKEN_FORM
    assert zone_token_id("COOKIES:prefs") == ZONE_TOKEN_COOKIE
    assert zone_token_id("REQUEST_HEADERS:Referer") == ZONE_TOKEN_HEADER
    assert zone_token_id("REQUEST_URI") == ZONE_TOKEN_PATH
    assert zone_token_id("") == ZONE_TOKEN_GENERIC


def test_canonicalize_leaf_multipass_and_utf16():
    # Double URL + escaped unicode inside query value
    raw = "%5C%5Cu0074%5C%5Cu0068%5C%5Cu0065%5C%5Cu006e"
    assert canonicalize_leaf("ARGS_GET:q", raw) == "then"

    # Mixed HTML entity + URL encoding, plus '+' space decoding parity on non-base64 strings
    assert canonicalize_leaf("ARGS_GET:q", "%26%23x3c%3Bscript%26%23x3e%3Balert(1)") == "<script>alert(1)"
    assert canonicalize_leaf("ARGS_GET:q", "1%27+UNION+SELECT+password+FROM+users--") == "1' UNION SELECT password FROM users--"

    # NUL-interleaved UTF-16LE text leaf
    u16_le = "<script>alert(1)</script>".encode("utf-16-le").decode("latin-1")
    assert canonicalize_leaf("ARGS_POST:x", u16_le) == "<script>alert(1)</script>"


def test_extract_payload_leaves_decodes_active_base64_data_uri():
    benign_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg>'
    xss_svg = '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>'
    b_b64 = base64.b64encode(benign_svg.encode("utf-8")).decode("ascii")
    x_b64 = base64.b64encode(xss_svg.encode("utf-8")).decode("ascii")

    # Both percent-encoded and raw unencoded form-submitted base64 data URIs decode cleanly.
    ev_b = RequestEvent(ts=1.0, client_ip="203.0.113.1", method="POST", host="app.example", path="/icon", body=f"img=data:image/svg+xml;base64,{b_b64}")
    lb = extract_payload_leaves(ev_b)
    assert any(z == "ARGS_POST:img" and "[DECODED]" in v for z, v in lb)
    assert any(z == "DATA_URI_DECODED:ARGS_POST:img" and "<circle" in v for z, v in lb)

    ev_x = RequestEvent(ts=1.0, client_ip="203.0.113.1", method="POST", host="app.example", path="/icon", body=f"img=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2C{x_b64.replace('+', '%2B')}")
    lx = extract_payload_leaves(ev_x)
    assert any(z == "DATA_URI_DECODED:ARGS_POST:img" and "onload=" in v for z, v in lx)


def test_verify_php_serialized():
    benign = 'a:3:{s:4:"lang";s:2:"de";s:5:"theme";s:4:"dark";s:4:"page";i:12;}'
    assert verify_php_serialized(benign).action == "suppress_benign"

    # Scalar array carrying exploit text must NOT be suppressed
    tricky = 'a:1:{s:1:"q";s:25:"<script>alert(1)</script>";}'
    assert verify_php_serialized(tricky).action == "none"

    # Object instantiation gadgets MUST be confirmed
    gadget_o = 'O:8:"stdClass":1:{s:3:"cmd";s:2:"id";}'
    assert verify_php_serialized(gadget_o).action == "confirm_attack"
    gadget_c = 'C:11:"ArrayObject":12:{x:i:0;i:1;}'
    assert verify_php_serialized(gadget_c).action == "confirm_attack"


def test_verify_markup_safety():
    clean_soap = '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetItem><Id>42</Id></GetItem></soap:Body></soap:Envelope>'
    clean_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect x="2" y="2" width="20" height="20"/></svg>'
    assert verify_markup_safety(clean_soap).action == "soften_markup"
    assert verify_markup_safety(clean_svg).action == "soften_markup"

    for bad in [
        '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>',
        '<div><script>alert(1)</script></div>',
        '<p><a href="javascript:alert(1)">click</a></p>',
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
        '<xsl:stylesheet version="1.0"><xsl:value-of select="php:function(\'system\',\'id\')"/></xsl:stylesheet>',
    ]:
        assert verify_markup_safety(bad).action in ("none", "confirm_attack"), f"Should NOT soften: {bad}"


def test_verify_strict_zone_invariants():
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "shell.php.jpg").action == "confirm_attack"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "a.asp;.png").action == "confirm_attack"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "../../etc/cron.d/x").action == "confirm_attack"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "img.png; id").action == "confirm_attack"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "doc.pdf | curl http://example.com").action == "confirm_attack"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "a.txt; /bin/sh").action == "confirm_attack"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "report_2026.pdf").action == "none"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "rapport; version 2.pdf").action == "none"
    assert verify_strict_zone_invariants("MULTIPART_FILENAME:f", "résumé; été 2026.docx").action == "none"

    assert verify_strict_zone_invariants("JSON_KEY:__proto__", '"__proto__": {"isAdmin": true}').action == "confirm_attack"
    assert verify_strict_zone_invariants("JSON_KEY:name", '"name": "alice"').action == "none"

    assert verify_strict_zone_invariants("ARGS_GET:next", "ok\r\nSet-Cookie: admin=1").action == "confirm_attack"
    assert verify_leaf("ARGS_GET:q", "hello world").action == "none"


class _BatchStubSess:
    def __init__(self, logit: float = 0.0) -> None:
        self.calls: list[tuple[int, ...]] = []
        self.logit = logit

    def run(self, _outputs, inputs):
        arr = inputs["byte_ids"]
        self.calls.append(tuple(arr.shape))
        return [np.full((arr.shape[0],), self.logit, dtype=np.float32)]


def test_cascade_batching_zone_prefix_and_verifiers_in_engine():
    m = OnnxBytePayloadModel.__new__(OnnxBytePayloadModel)
    m.max_bytes = 512
    m.verifier_max_bytes = 1024
    m.zone_conditioned = False
    m.verifier_zone_conditioned = True
    m.stage1_gate_threshold = 0.30
    m.cascade_s1_weight = 0.30
    m.model_sha256 = "0" * 16
    m.alert_threshold = 0.90
    m.block_threshold = 0.98
    m.sess = _BatchStubSess(logit=0.5)  # s1 ~= 0.622 > gate 0.30
    m.in_name = "byte_ids"
    m._dynamic_seq = True
    m.verifier_sess = _BatchStubSess(logit=4.0)  # s2 ~= 0.982
    m.verifier_in_name = "byte_ids"
    m._verifier_dynamic_seq = True
    m._max_middle_windows = 6
    m._cache_lock = threading.Lock()
    m._cache_size = 64
    m._cache = OrderedDict()
    m._v_cache = OrderedDict()
    m.inferences = 0
    m.cache_hits = 0
    m.stage2_inferences = 0
    m.stage2_cache_hits = 0
    m.verifier_confirmations = 0
    m.verifier_suppressions = 0

    # Verify zone token prepended ONLY when enabled (Stage 1 pure-byte, Stage 2 zone-conditioned)
    assert m._encode_ids("abc", 512, ZONE_TOKEN_QUERY)[0] == ord("a") + 1
    assert m._encode_ids("abc", 1024, ZONE_TOKEN_QUERY, use_zone=True)[0] == ZONE_TOKEN_QUERY
    assert len(m._encode_ids("abc", 1024, ZONE_TOKEN_QUERY, use_zone=True)) == 4

    # Multiple windows score in ONE batched ONNX call
    long_txt = ("a" * 1200) + " 1' UNION SELECT password FROM users-- " + ("b" * 3000)
    r = m.score_windows(long_txt, zone_id=ZONE_TOKEN_QUERY)
    assert len(m.sess.calls) == 1 and m.sess.calls[0][0] >= 3

    # Engine fuses Stage 1 + Stage 2 and records evidence
    eng = PayloadMlEngine({"alert_threshold": 0.90, "block_threshold": 0.98}, model=m)
    ev = RequestEvent(ts=1.0, client_ip="203.0.113.5", method="GET", host="app.example", path="/x", query="q=1' UNION SELECT 1--")
    sc, reasons, insp = eng.score_detailed(ev)
    assert insp is True and sc >= 0.42 and reasons
    evd = reasons[0].evidence
    assert evd["stage2_prob"] is not None and evd["zone_id"] == ZONE_TOKEN_QUERY

    # Pure scalar PHP serialize() is deterministically suppressed
    ev_php = RequestEvent(
        ts=2.0,
        client_ip="203.0.113.5",
        method="GET",
        host="app.example",
        path="/x",
        query='state=a:2:{s:4:"lang";s:2:"de";s:4:"page";i:3;}',
    )
    sc_php, rs_php, _ = eng.score_detailed(ev_php)
    assert sc_php < 0.05 and rs_php == [] and m.verifier_suppressions >= 1


def test_onnx_manifest_null_fields_safe(tmp_path, monkeypatch):
    import json
    import sys
    import types

    model_file = tmp_path / "payload_encoder.onnx"
    model_file.write_bytes(b"fake-onnx")
    manifest = {
        "max_bytes": None,
        "zone_conditioned": False,
        "verifier_zone_conditioned": None,
        "verifier_model": None,
        "verifier_max_bytes": None,
        "stage1_gate_threshold": None,
        "cascade_s1_weight": None,
        "alert_threshold": 0.9958,
        "block_threshold": 0.99853,
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    class _FakeInput:
        name = "byte_ids"
        shape = ("batch", "seq")

    class _FakeSession:
        def __init__(self, *_a, **_kw):
            pass

        def get_inputs(self):
            return [_FakeInput()]

    fake_ort = types.SimpleNamespace(
        SessionOptions=lambda: types.SimpleNamespace(),
        GraphOptimizationLevel=types.SimpleNamespace(ORT_ENABLE_ALL=99),
        ExecutionMode=types.SimpleNamespace(ORT_SEQUENTIAL=0),
        InferenceSession=_FakeSession,
    )
    monkeypatch.setitem(sys.modules, "onnxruntime", fake_ort)

    m = OnnxBytePayloadModel(tmp_path, max_bytes=512, verify_sha256=False)
    assert m.max_bytes == 512
    assert m.verifier_sess is None
    assert m.verifier_zone_conditioned is False
    assert m.stage1_gate_threshold is None
    assert m.verifier_max_bytes == 1024
    assert m.cascade_s1_weight == 0.35
