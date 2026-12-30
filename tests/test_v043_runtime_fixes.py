"""Regression tests for v0.4.3 runtime fixes (gating, Engine 0 smuggling/bypass, body-phase blocks)."""

from __future__ import annotations

import io
import time
from typing import Any

from mtawaf.engines.crs_abuse import CrsDisambiguator, RouteBaselineStore
from mtawaf.engines.payload_ml import OnnxBytePayloadModel, PayloadMlEngine, should_inspect_leaf
from mtawaf.engines.protocol import ProtocolEnvelopeEngine
from mtawaf.engines.ueba import HostModel
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService
from mtawaf.ext_proc_proto import get_ext_proc_types
from mtawaf.normalizer import extract_payload_leaves
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, RequestEvent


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


def _req_headers(t: dict[str, Any], hdrs: dict[str, str], src: str, eos: bool = False) -> Any:
    req = t["ProcessingRequest"](request_headers=_headers(t, hdrs, eos))
    st = t["Struct"]()
    st.update({"source.address": src})
    req.attributes["envoy.filters.http.ext_proc"].CopyFrom(st)
    return req


def _resp_headers(t: dict[str, Any], hdrs: dict[str, str]) -> Any:
    return t["ProcessingRequest"](response_headers=_headers(t, hdrs, True))


def test_should_inspect_leaf_admits_schemes_crlf_amp_ser_and_cli_flags():
    ev = RequestEvent(ts=0.0, client_ip="203.0.113.10", method="GET", host="app.example", path="/")
    must_inspect = [
        ("ARGS_GET:url", "http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
        ("ARGS_GET:url", "gopher://127.0.0.1:6379/_FLUSHALL"),
        ("ARGS_GET:file", "php://filter/convert.base64-encode/resource=index.php"),
        ("ARGS_GET:u", "ldap://abc.oast.example/x"),
        ("ARGS_GET:u", "phar://uploads/a.jpg/x"),
        ("ARGS_POST:data", "rO0ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1ZZTaMLT7P4KxAwAC"),
        ("ARGS_POST:data", "AAEAAAD/////AQAAAAAAAAAMAgAAAFFTeXN0ZW0="),
        ("ARGS_POST:email", "user@example.com\r\nBcc: evil@example.org"),
        ("ARGS_POST:x", "1&whoami"),
        ("ARGS_POST:arg", "--output=/tmp/shell.php"),
        ("ARGS_POST:arg", "-o /tmp/out"),
    ]
    for zone, val in must_inspect:
        assert should_inspect_leaf(zone, val, ev) is True, f"should inspect {zone}={val!r}"

    must_skip = [
        ("ARGS_GET:q", "*"),
        ("ARGS_GET:q", "/"),
        ("ARGS_GET:q", "hello"),
        ("ARGS_GET:id", "550e8400-e29b-41d4-a716-446655440000"),
        ("ARGS_GET:tok", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"),
        ("ARGS_GET:url", "https://example.org/docs/getting-started"),
        ("ARGS_GET:lang", "en-US"),
    ]
    for zone, val in must_skip:
        assert should_inspect_leaf(zone, val, ev) is False, f"should skip {zone}={val!r}"


def test_protocol_engine_detects_smuggling_and_high_bit_bypass():
    eng = ProtocolEnvelopeEngine()
    hm = HostModel()

    ev_cl_te = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.11",
        method="POST",
        host="api.example",
        path="/",
        headers={"Content-Length": "4", "Transfer-Encoding": "chunked"},
        body="0\r\n\r\n",
    )
    h, _, rs, _ = eng.score_request(ev_cl_te, hm)
    assert h >= 0.90 and any(r.code == "PROTOCOL_REQUEST_SMUGGLING" for r in rs)

    ev_dup_cl = RequestEvent(
        ts=2.0,
        client_ip="203.0.113.11",
        method="POST",
        host="api.example",
        path="/",
        headers={"Content-Length": "10, 20"},
    )
    h, _, rs, _ = eng.score_request(ev_dup_cl, hm)
    assert h >= 0.90 and any(r.code == "PROTOCOL_REQUEST_SMUGGLING" for r in rs)

    ev_dup_te = RequestEvent(
        ts=3.0,
        client_ip="203.0.113.11",
        method="POST",
        host="api.example",
        path="/",
        headers={"Transfer-Encoding": "chunked, chunked"},
    )
    h, _, rs, _ = eng.score_request(ev_dup_te, hm)
    assert h >= 0.90 and any(r.code == "PROTOCOL_REQUEST_SMUGGLING" for r in rs)

    ev_hi = RequestEvent(
        ts=4.0,
        client_ip="203.0.113.12",
        method="GET",
        host="api.example",
        path="/testing%2522%80%2520accesskey=x",
    )
    h, _, rs, _ = eng.score_request(ev_hi, hm)
    assert h >= 0.76 and any(r.code == "PROTOCOL_BYPASS_ENCODING" for r in rs)

    # Normal POST with single Content-Length and normal UTF-8 query stay clean.
    ev_ok = RequestEvent(
        ts=5.0,
        client_ip="198.51.100.5",
        method="POST",
        host="api.example",
        path="/api/items",
        query="q=Z%C3%BCrich",
        headers={"Content-Length": "12", "Content-Type": "application/json"},
        body='{"name":"a"}',
    )
    h, s, rs, _ = eng.score_request(ev_ok, hm)
    assert h == 0.0 and s == 0.0 and rs == []


def test_ext_proc_counts_body_phase_coraza_blocks_without_app_403_noise():
    t = get_ext_proc_types()
    out = io.StringIO()
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    svc = MtawafExtProcService(pipe, ExtProcConfig(), out_stream=out)

    # Simulate 5 body-phase Coraza denials (request_headers seen, NOT evaluated yet -> response 406/413)
    for i, st_code in enumerate(("406", "406", "413", "406", "406")):
        list(svc.Process(iter([
            _req_headers(t, {":method": "POST", ":authority": "api.example", ":path": f"/upload/{i}"}, "203.0.113.40", eos=False),
            _resp_headers(t, {":status": st_code}),
        ]), _Ctx()))
    assert pipe.upstream_blocked_total == 5
    assert out.getvalue() == ""

    # Normal upstream app 403 and 400 (after request_headers, not evaluated yet) must NOT count as WAF blocks.
    for st_code in ("403", "400"):
        list(svc.Process(iter([
            _req_headers(t, {":method": "POST", ":authority": "api.example", ":path": "/api/form"}, "203.0.113.41", eos=False),
            _resp_headers(t, {":status": st_code}),
        ]), _Ctx()))
    assert pipe.upstream_blocked_total == 5

    # Next allowed request from 203.0.113.40 carries REPEATED_CRS_PROBING history.
    dec = pipe.evaluate_request(RequestEvent(
        ts=time.time(),
        client_ip="203.0.113.40",
        method="GET",
        host="api.example",
        path="/api/items",
        query="id=1",
    ))
    assert "REPEATED_CRS_PROBING" in {r.code for r in dec.reasons}


def test_unencoded_path_metachars_are_inspected_by_engine3():
    class _SpyModel:
        def __init__(self) -> None:
            self.seen: list[str] = []

        def predict_proba(self, text: str) -> float:
            self.seen.append(text)
            return 0.96 if ("'OR'" in text or "$(id)" in text) else 0.01

    spy = _SpyModel()
    eng = PayloadMlEngine({"enabled": True, "alert_threshold": 0.80, "block_threshold": 0.95}, model=spy)
    for path in ("/api/users/'OR'1'='1", "/v1/$(id)"):
        ev = RequestEvent(ts=1.0, client_ip="203.0.113.50", method="GET", host="api.example", path=path)
        sc, rs, inspected = eng.score_detailed(ev)
        assert inspected is True, f"expected inspection for {path}"
        assert sc >= 0.88 and any(r.code == "PAYLOAD_EXPLOIT_ML" for r in rs)

    # Clean path stays fast-skipped with zero model calls (verified clean).
    spy.seen.clear()
    ev_clean = RequestEvent(ts=2.0, client_ip="203.0.113.50", method="GET", host="api.example", path="/api/users/42")
    sc, rs, inspected = eng.score_detailed(ev_clean)
    assert inspected is True and sc == 0.0 and rs == [] and spy.seen == [] and eng.events_inspected == 2


def test_binary_content_type_skips_body_leaves_unless_crs_flagged():
    for ct in ("image/png", "application/pdf", "application/octet-stream"):
        ev = RequestEvent(
            ts=1.0,
            client_ip="198.51.100.1",
            method="POST",
            host="files.example",
            path="/upload",
            query="name='test",
            headers={"Content-Type": f"{ct}; charset=binary", "X-Custom": "<svg/onload=1>"},
            body='{"payload":"1\' UNION SELECT * FROM users--"}',
        )
        zones = {z for z, _ in extract_payload_leaves(ev)}
        assert "ARGS_GET:name" in zones
        assert "REQUEST_HEADERS:X-Custom" in zones
        assert not any(z.startswith(("body:", "REQUEST_BODY", "ARGS_POST:", "MULTIPART:")) for z in zones)

        ev_crs = RequestEvent(
            ts=2.0,
            client_ip="198.51.100.1",
            method="POST",
            host="files.example",
            path="/upload",
            headers={"Content-Type": ct},
            body='{"payload":"1\' UNION SELECT * FROM users--"}',
            coraza=CorazaSignal(total_score=5, matched_rules=[(942100, "SQLi")], paranoia_levels=[1]),
        )
        zones_crs = {z for z, _ in extract_payload_leaves(ev_crs)}
        assert any(z.startswith("body:") for z in zones_crs)


def test_onnx_budget_priority_sort_and_early_exit():
    import json
    import threading
    from collections import OrderedDict

    class _FakeOnnx(OnnxBytePayloadModel):
        def __init__(self) -> None:
            self.max_bytes = 512
            self.alert_threshold = 0.80
            self.block_threshold = 0.95
            self._cache_lock = threading.Lock()
            self._cache_size = 64
            self._cache = OrderedDict()
            self.inferences = 0
            self.cache_hits = 0
            self.seen: list[str] = []

        def _score_window_counted(self, key: str) -> tuple[float, bool]:
            with self._cache_lock:
                if key in self._cache:
                    self._cache.move_to_end(key)
                    self.cache_hits += 1
                    return self._cache[key], False
            self.seen.append(key)
            prob = 0.99 if "UNION SELECT" in key else 0.01
            with self._cache_lock:
                self.inferences += 1
                self._cache[key] = prob
            return prob, True

    fake = _FakeOnnx()
    eng = PayloadMlEngine(
        {"enabled": True, "alert_threshold": 0.80, "block_threshold": 0.95, "max_inferences_per_request": 4},
        model=fake,
    )

    # 12 unique uncacheable decoy fields -> strictly capped at 4 inferences and budget_exceeded incremented
    decoy_body = {f"d{i}": f"item{i}_'" for i in range(12)}
    ev_decoy = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.60",
        method="POST",
        host="api.example",
        path="/submit",
        headers={"Content-Type": "application/json"},
        body=json.dumps(decoy_body),
    )
    _, _, inspected = eng.score_detailed(ev_decoy)
    assert inspected is True
    assert fake.inferences == 4
    assert eng.budget_exceeded_requests == 1

    # 10 decoy fields + 1 dense SQLi leaf buried at the end -> priority sort runs SQLi first & early-exits in 1 call
    fake.inferences = 0
    fake.seen.clear()
    mixed_body = {f"x{i}": f"benign{i}'" for i in range(10)}
    mixed_body["last"] = "' UNION SELECT username,password FROM users WHERE '1'='1' -- ; ()"
    ev_mixed = RequestEvent(
        ts=2.0,
        client_ip="203.0.113.60",
        method="POST",
        host="api.example",
        path="/submit",
        headers={"Content-Type": "application/json"},
        body=json.dumps(mixed_body),
    )
    sc, rs, inspected = eng.score_detailed(ev_mixed)
    assert inspected is True
    assert fake.inferences == 1
    assert sc >= 0.88 and any(r.code == "PAYLOAD_EXPLOIT_ML" for r in rs)


def test_precompute_request_payload_matches_direct_evaluate_request():
    p1 = MtawafPipeline(PolicyConfig(shadow_mode=True))
    p2 = MtawafPipeline(PolicyConfig(shadow_mode=True))
    ev1 = RequestEvent(
        ts=10.0,
        client_ip="203.0.113.70",
        method="POST",
        host="api.example",
        path="/login",
        headers={"Content-Type": "application/json"},
        body='{"user":"alice","note":"hello"}',
    )
    ev2 = RequestEvent(
        ts=10.0,
        client_ip="203.0.113.70",
        method="POST",
        host="api.example",
        path="/login",
        headers={"Content-Type": "application/json"},
        body='{"user":"alice","note":"hello"}',
    )
    d1 = p1.evaluate_request(ev1)
    pre = p2.precompute_request_payload(ev2)
    d2 = p2.evaluate_request(ev2, precomputed_payload=pre)
    assert d1.tier == d2.tier
    assert d1.intended_tier == d2.intended_tier
    assert d1.risk_score == d2.risk_score
    assert [r.code for r in d1.reasons] == [r.code for r in d2.reasons]


def test_crs_safe_payload_ml_fp_veto():
    import numpy as np

    class _HighProbBooster:
        def predict_proba(self, _feats: Any) -> np.ndarray:
            return np.array([0.85], dtype=np.float32)

    rb = RouteBaselineStore()
    for i in range(5):
        rb.observe_benign(
            RequestEvent(
                ts=100.0 + i,
                client_ip="198.51.100.1",
                method="GET",
                host="cms.example",
                path="/data:image/png;base64,iVBORw0KGgo=",
                coraza=CorazaSignal(total_score=10, matched_rules=[(941130, "XSS"), (941170, "XSS")], paranoia_levels=[1]),
                client_kind="internal",
            )
        )
    dis = CrsDisambiguator(route_baselines=rb)
    dis.booster = _HighProbBooster()

    # (a) Multi-rule syntax FP (score=10) on known baseline route suppressed when Engine 3 inspected & cleared it
    ev_multi_fp = RequestEvent(
        ts=200.0,
        client_ip="198.51.100.1",
        method="GET",
        host="cms.example",
        path="/data:image/png;base64,iVBORw0KGgo=",
        coraza=CorazaSignal(total_score=10, matched_rules=[(941130, "XSS"), (941170, "XSS")], paranoia_levels=[1]),
        client_kind="internal",
    )
    sc_sup, _ = dis.score(ev_multi_fp, payload_ml_score=0.09, payload_ml_inspected=True)
    assert sc_sup <= 0.20

    # (d) Without payload_ml_inspected=True, score=10 multi-rule hit is NOT vetoed by the new branch
    sc_no_insp, _ = dis.score(ev_multi_fp, payload_ml_score=0.09, payload_ml_inspected=False)
    assert sc_no_insp >= 0.84

    # (b) Unseen PL2 syntax-only FP from proven regular/internal client suppressed when Engine 3 strongly cleared payload
    ev_pl2_fp = RequestEvent(
        ts=201.0,
        client_ip="198.51.100.9",
        method="POST",
        host="app.example",
        path="/api/save",
        coraza=CorazaSignal(total_score=8, matched_rules=[(941100, "XSS"), (942200, "SQLi")], paranoia_levels=[2]),
        client_kind="regular",
    )
    sc_pl2_sup, _ = dis.score(ev_pl2_fp, recent_4xx_rate=0.0, recent_crs_hits=0, payload_ml_score=0.05, payload_ml_inspected=True)
    assert sc_pl2_sup <= 0.25

    # (e) Same unseen PL2 hit from unknown "other" client (no route baseline) is NOT vetoed
    ev_pl2_other = RequestEvent(
        ts=201.5,
        client_ip="203.0.113.77",
        method="POST",
        host="app.example",
        path="/api/save",
        coraza=CorazaSignal(total_score=8, matched_rules=[(941100, "XSS"), (942200, "SQLi")], paranoia_levels=[2]),
        client_kind="other",
    )
    sc_pl2_other, _ = dis.score(ev_pl2_other, recent_4xx_rate=0.0, recent_crs_hits=0, payload_ml_score=0.05, payload_ml_inspected=True)
    assert sc_pl2_other >= 0.84

    # (c) File-access/LFI rule 930130 (/.env) is NEVER vetoed even if Engine 3 cleared it
    ev_env = RequestEvent(
        ts=202.0,
        client_ip="203.0.113.99",
        method="GET",
        host="app.example",
        path="/.env",
        coraza=CorazaSignal(total_score=5, matched_rules=[(930130, "Restricted File")], paranoia_levels=[2]),
        client_kind="other",
    )
    sc_env, _ = dis.score(ev_env, payload_ml_score=0.05, payload_ml_inspected=True)
    assert sc_env >= 0.84
