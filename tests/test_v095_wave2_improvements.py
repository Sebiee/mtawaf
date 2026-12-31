"""Wave 2 (v0.9.5) tests: Python <-> Rust parity for leaf-gating, multipart, JSON keys, protocol, graph FP fixes, and self-block corroborated recon throttling."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

import pytest

from mtawaf.native_engine import NativeMtawafPipeline, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig, combine_decision
from mtawaf.schema import DecisionTier, Reason, RequestEvent

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PAYLOAD_V15_DIR = _REPO_ROOT / "models" / "payload_v15"
_PAYLOAD_V14_DIR = _REPO_ROOT / "models" / "payload_v14"
_GRAPH_V2_DIR = _REPO_ROOT / "models" / "request_graph_v2"
_GRAPH_V1_DIR = _REPO_ROOT / "models" / "request_graph_v1"
_SEQ_V2_DIR = _REPO_ROOT / "models" / "behavior_seq_v2"


def _payload_model_dir() -> Path:
    if _PAYLOAD_V15_DIR.is_dir() and (_PAYLOAD_V15_DIR / "manifest.json").is_file():
        return _PAYLOAD_V15_DIR
    return _PAYLOAD_V14_DIR


def _graph_model_dir() -> Path | None:
    if _GRAPH_V2_DIR.is_dir() and (_GRAPH_V2_DIR / "manifest.json").is_file():
        return _GRAPH_V2_DIR
    if _GRAPH_V1_DIR.is_dir() and (_GRAPH_V1_DIR / "manifest.json").is_file():
        return _GRAPH_V1_DIR
    return None


def _ensure_ort_dylib() -> None:
    if os.environ.get("MTAWAF_ORT_DYLIB_PATH"):
        return
    for p in sorted((_REPO_ROOT / ".venv").glob("lib/python*/site-packages/onnxruntime/capi/libonnxruntime.so.1*")):
        os.environ["MTAWAF_ORT_DYLIB_PATH"] = str(p)
        return


def _pair(cfg_dict: dict[str, Any] | None = None) -> tuple[MtawafPipeline, NativeMtawafPipeline]:
    if find_native_library() is None:
        pytest.skip("libmtawaf_rs.so not built")
    _ensure_ort_dylib()
    d = dict(cfg_dict or {})
    d.setdefault("state_db_path", ":memory:")
    return MtawafPipeline(PolicyConfig.from_dict(d)), NativeMtawafPipeline(d)


def _ev(**kw: Any) -> RequestEvent:
    kw.setdefault("ts", 1_760_500_000.0)
    kw.setdefault("client_ip", "198.51.100.77")
    kw.setdefault("method", "GET")
    kw.setdefault("host", "app.example.com")
    kw.setdefault("path", "/api/v1/items")
    kw.setdefault("user_agent", "Mozilla/5.0")
    kw.setdefault("headers", {"host": kw["host"], "user-agent": kw["user_agent"], "accept": "application/json"})
    return RequestEvent(**kw)


def test_leaf_gating_skips_opaque_tokens_and_inspects_direct_paths() -> None:
    pdir = _payload_model_dir()
    if not pdir.is_dir():
        pytest.skip("no payload ONNX model available")
    cfg = {
        "internal_cidrs": [],
        "payload_ml": {"enabled": True, "onnx_model_path": str(pdir)},
    }
    py, rs = _pair(cfg)
    try:
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        hmac_hex = "a" * 64
        opaque_urn = "urn:example:resource:9f86d081884c7d659a2feaa0c55ad015"
        for q in (f"token={jwt}", f"sig={hmac_hex}", f"ref={opaque_urn}"):
            ev = _ev(path="/api/v1/profile", query=q)
            p_dec = py.process_event(ev)
            r_dec = rs.process_event(ev)
            assert p_dec.payload_score == 0.0, (q, p_dec.reasons)
            assert r_dec["scores"]["payload_ml"] == 0.0, (q, r_dec["reasons"])
            assert p_dec.intended_tier == DecisionTier.ALLOW
            assert r_dec["intended_tier"] == "allow"

        for q in (
            "file=/usr/local/apache2/conf/httpd.conf",
            "file=C:/boot.ini",
            "url=http://198.51.100.7/shell.php",
        ):
            ev = _ev(path="/api/v1/fetch", query=q)
            p_dec = py.process_event(ev)
            r_dec = rs.process_event(ev)
            assert p_dec.intended_tier == DecisionTier.BLOCK, (q, p_dec.intended_tier, p_dec.reasons)
            assert r_dec["intended_tier"] == "block", (q, r_dec["intended_tier"], r_dec["reasons"])
    finally:
        rs.close()


def test_multipart_filename_canonicalization_parity() -> None:
    pdir = _payload_model_dir()
    if not pdir.is_dir():
        pytest.skip("no payload ONNX model available")
    cfg = {
        "internal_cidrs": [],
        "payload_ml": {"enabled": True, "onnx_model_path": str(pdir)},
    }
    py, rs = _pair(cfg)
    try:
        boundary = "----mtawafBoundary"
        hdrs = {
            "host": "app.example.com",
            "user-agent": "Mozilla/5.0",
            "content-type": f"multipart/form-data; boundary={boundary}",
        }

        def _mp(disp_params: str, content: str = "hello") -> RequestEvent:
            body = (
                f"--{boundary}\r\n"
                f"Content-Disposition: form-data; name=\"file\"; {disp_params}\r\n"
                "Content-Type: application/octet-stream\r\n\r\n"
                f"{content}\r\n"
                f"--{boundary}--\r\n"
            )
            return _ev(method="POST", path="/upload", headers=dict(hdrs), body=body)

        b64_evil = base64.b64encode(b"../../etc/passwd").decode("ascii")
        b64_good = base64.b64encode(b"report-2026.pdf").decode("ascii")

        for evil_disp in (
            f'filename="=?utf-8?B?{b64_evil}?="',
            'filename*0="../../"; filename*1="etc/passwd"',
            r'filename="ok\"; filename=\"../../etc/passwd"',
        ):
            ev = _mp(evil_disp)
            p_dec = py.process_event(ev)
            r_dec = rs.process_event(ev)
            assert p_dec.intended_tier == DecisionTier.BLOCK, (evil_disp, p_dec.intended_tier, p_dec.reasons)
            assert r_dec["intended_tier"] == "block", (evil_disp, r_dec["intended_tier"], r_dec["reasons"])

        for benign_disp in (
            f'filename="=?utf-8?B?{b64_good}?="',
            'filename*0="quarterly-"; filename*1="summary.png"',
            'filename="photo.png"',
        ):
            ev = _mp(benign_disp)
            p_dec = py.process_event(ev)
            r_dec = rs.process_event(ev)
            assert p_dec.intended_tier == DecisionTier.ALLOW, (benign_disp, p_dec.reasons)
            assert r_dec["intended_tier"] == "allow", (benign_disp, r_dec["reasons"])
    finally:
        rs.close()


def test_flattened_json_proto_and_classloader_keys_vs_json_schema() -> None:
    pdir = _payload_model_dir()
    if not pdir.is_dir():
        pytest.skip("no payload ONNX model available")
    cfg = {
        "internal_cidrs": [],
        "payload_ml": {"enabled": True, "onnx_model_path": str(pdir)},
    }
    py, rs = _pair(cfg)
    try:
        hdrs = {"host": "app.example.com", "user-agent": "Mozilla/5.0", "content-type": "application/json"}
        for payload in (
            {"constructor.prototype.isAdmin": True},
            {"__proto__[polluted]": 1},
            {"class.module.classLoader.resources.context.parent.pipeline.first.pattern": "x"},
        ):
            ev = _ev(method="POST", path="/api/v1/settings", headers=dict(hdrs), body=json.dumps(payload))
            p_dec = py.process_event(ev)
            r_dec = rs.process_event(ev)
            assert p_dec.intended_tier == DecisionTier.BLOCK, (payload, p_dec.intended_tier, p_dec.reasons)
            assert r_dec["intended_tier"] == "block", (payload, r_dec["intended_tier"], r_dec["reasons"])

        benign_schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.com/schemas/item.json",
            "$defs": {"meta": {"type": "object", "properties": {"name": {"type": "string"}}}},
            "type": "object",
            "properties": {"meta": {"$ref": "#/$defs/meta"}, "tags": {"type": "array", "items": {"type": "string"}}},
        }
        ev = _ev(method="POST", path="/api/v1/schemas", headers=dict(hdrs), body=json.dumps(benign_schema))
        p_dec = py.process_event(ev)
        r_dec = rs.process_event(ev)
        assert p_dec.intended_tier == DecisionTier.ALLOW, p_dec.reasons
        assert r_dec["intended_tier"] == "allow", r_dec["reasons"]
    finally:
        rs.close()


def test_protocol_and_crlf_hardening_parity() -> None:
    pdir = _payload_model_dir()
    cfg: dict[str, Any] = {"internal_cidrs": []}
    if pdir.is_dir():
        cfg["payload_ml"] = {"enabled": True, "onnx_model_path": str(pdir)}
    py, rs = _pair(cfg)
    try:
        base_hdrs = {"host": "app.example.com", "user-agent": "Mozilla/5.0"}

        # 1. HTTPoxy CVE-2016-5385
        ev_proxy = _ev(client_ip="198.51.100.11", headers={**base_hdrs, "proxy": "http://198.51.100.99:8080"})
        assert py.process_event(ev_proxy).intended_tier == DecisionTier.BLOCK
        assert rs.process_event(ev_proxy)["intended_tier"] == "block"

        # 2. Method override header
        ev_mo = _ev(client_ip="198.51.100.12", method="GET", path="/api/v1/users", headers={**base_hdrs, "x-http-method-override": "DELETE"})
        assert py.process_event(ev_mo).intended_tier == DecisionTier.BLOCK
        assert rs.process_event(ev_mo)["intended_tier"] == "block"

        # 3. Range amplification (>= 10 ranges -> BLOCK; normal 1-2 ranges -> ALLOW)
        amp_range = "bytes=" + ",".join(f"{i}-{i}" for i in range(12))
        ev_amp = _ev(client_ip="198.51.100.13", path="/static/doc.pdf", headers={**base_hdrs, "range": amp_range})
        assert py.process_event(ev_amp).intended_tier == DecisionTier.BLOCK
        assert rs.process_event(ev_amp)["intended_tier"] == "block"

        for idx, ok_range in enumerate(("bytes=0-1023", "bytes=0-499, 500-999")):
            ev_ok = _ev(client_ip=f"198.51.100.{20 + idx}", path="/static/doc.pdf", headers={**base_hdrs, "range": ok_range})
            assert py.process_event(ev_ok).intended_tier == DecisionTier.ALLOW, ok_range
            assert rs.process_event(ev_ok)["intended_tier"] == "allow", ok_range

        # 4. Unicode LF+CR truncation in header / URI
        ev_ucrlf_hdr = _ev(client_ip="198.51.100.14", headers={**base_hdrs, "x-custom": "ok\u560a\u560dSet-Cookie:a=b"})
        assert py.process_event(ev_ucrlf_hdr).intended_tier == DecisionTier.BLOCK
        assert rs.process_event(ev_ucrlf_hdr)["intended_tier"] == "block"

        ev_ucrlf_uri = _ev(client_ip="198.51.100.15", path="/search", query="q=ok%E5%98%8A%E5%98%8DSet-Cookie:a=b", headers=dict(base_hdrs))
        assert py.process_event(ev_ucrlf_uri).intended_tier == DecisionTier.BLOCK
        assert rs.process_event(ev_ucrlf_uri)["intended_tier"] == "block"

        # 5. Double-CRLF body split in query vs benign multi-paragraph body
        if pdir.is_dir():
            ev_split_q = _ev(client_ip="198.51.100.16", path="/search", query="q=hi%0d%0a%0d%0aHTTP/1.1%20200%20OK", headers=dict(base_hdrs))
            assert py.process_event(ev_split_q).intended_tier == DecisionTier.BLOCK
            assert rs.process_event(ev_split_q)["intended_tier"] == "block"

        ev_para_body = _ev(
            client_ip="198.51.100.17",
            method="POST",
            path="/api/v1/notes",
            headers={**base_hdrs, "content-type": "text/plain"},
            body="Paragraph one.\r\n\r\nParagraph two with normal prose.\r\n\r\nThanks!",
        )
        assert py.process_event(ev_para_body).intended_tier == DecisionTier.ALLOW
        assert rs.process_event(ev_para_body)["intended_tier"] == "allow"
    finally:
        rs.close()


def test_multi_leaf_benign_analytics_and_streaming_zero_graph_fp() -> None:
    pdir = _payload_model_dir()
    gdir = _graph_model_dir()
    if not pdir.is_dir() or gdir is None:
        pytest.skip("payload or request_graph model missing")
    cfg = {
        "internal_cidrs": [],
        "payload_ml": {
            "enabled": True,
            "onnx_model_path": str(pdir),
            "request_graph_model_path": str(gdir),
        },
    }
    py, rs = _pair(cfg)
    try:
        cases = [
            _ev(
                host="www.googleadservices.com",
                path="/pagead/conversion/123456/",
                query="random=1760500000&cv=11&fst=1760500000&guid=ON&ref=https%3A%2F%2Fexample.com%2Fdocs--guide&label=AbCdEf--123&gtm=45be",
            ),
            _ev(
                method="POST",
                host="shop.example.com",
                path="/.well-known/telemetry/produce_batch",
                headers={"host": "shop.example.com", "user-agent": "Mozilla/5.0", "content-type": "application/json"},
                body=json.dumps({
                    "events": [
                        {"schema_id": "page_view/1.0", "payload": {"url": "https://example.com/a", "title": "Home", "seq": 1}},
                        {"schema_id": "page_view/1.0", "payload": {"url": "https://example.com/b", "title": "Cart", "seq": 2}},
                    ]
                }),
            ),
            _ev(
                method="POST",
                host="csp.example.com",
                path="/csp-report",
                headers={"host": "csp.example.com", "user-agent": "Mozilla/5.0", "content-type": "application/csp-report"},
                body=json.dumps({
                    "csp-report": {
                        "document-uri": "https://example.com/app",
                        "violated-directive": "script-src-elem",
                        "effective-directive": "script-src",
                        "blocked-uri": "https://cdn.example.net/widget.js",
                        "status-code": 200,
                    }
                }),
            ),
            _ev(
                host="rr1---sn-p5qs7nsr.example.net",
                path="/videoplayback",
                query="expire=1760590000&itag=251&source=youtube&requiressl=yes&mime=audio%2Fwebm&gir=yes&clen=482910&range=0-65535&rn=1&rbuf=0",
            ),
        ]
        for ev in cases:
            if ev.path == "/csp-report" and gdir == _GRAPH_V1_DIR:
                continue
            p_dec = py.process_event(ev)
            r_dec = rs.process_event(ev)
            p_codes = {r.code for r in p_dec.reasons}
            r_codes = {r["code"] for r in r_dec["reasons"]}
            assert "PAYLOAD_SPLIT_GRAPH_ML" not in p_codes, (ev.host, ev.path, p_dec.reasons)
            assert "PAYLOAD_SPLIT_GRAPH_ML" not in r_codes, (ev.host, ev.path, r_dec["reasons"])
            assert p_dec.intended_tier == DecisionTier.ALLOW, (ev.host, ev.path, p_dec.reasons)
            assert r_dec["intended_tier"] == "allow", (ev.host, ev.path, r_dec["reasons"])
    finally:
        rs.close()


def test_observe_self_block_and_corroborated_recon_throttle_policy() -> None:
    cfg = PolicyConfig.from_dict({"internal_cidrs": []})
    base_ev = _ev(client_ip="203.0.113.55", path="/admin/config")

    # Corroborated recon routes to THROTTLE
    r_corr = [
        Reason(
            engine="ueba",
            code="AGENTIC_RECON_SEQUENCE_ML",
            score=0.78,
            detail="corroborated",
            evidence={"corroborated_recon": True},
        )
    ]
    exp: dict[str, Any] = {}
    enf, intended, _ = combine_decision(
        cfg, base_ev, burst_score=0.0, ueba_score=0.78, payload_score=0.0, reasons=r_corr, explain=exp
    )
    assert intended == DecisionTier.THROTTLE
    assert enf == DecisionTier.THROTTLE
    assert exp["rule"] == "ueba_recon_ge_throttle"
    assert exp["driver"] == "ueba"

    # Uncorroborated recon stays at STEP_UP
    r_uncorr = [
        Reason(
            engine="ueba",
            code="AGENTIC_RECON_SEQUENCE_ML",
            score=0.78,
            detail="uncorroborated",
            evidence={"corroborated_recon": False},
        )
    ]
    enf2, intended2, _ = combine_decision(
        cfg, base_ev, burst_score=0.0, ueba_score=0.78, payload_score=0.0, reasons=r_uncorr
    )
    assert intended2 == DecisionTier.STEP_UP
    assert enf2 == DecisionTier.STEP_UP

    # Internal/Regular caps still downgrade THROTTLE to ALERT
    for kind in ("internal", "regular"):
        ev_k = _ev(client_ip="203.0.113.56", path="/admin/config", client_kind=kind)
        enf_k, intended_k, _ = combine_decision(
            cfg, ev_k, burst_score=0.0, ueba_score=0.78, payload_score=0.0, reasons=r_corr
        )
        assert intended_k == DecisionTier.ALERT, kind
        assert enf_k == DecisionTier.ALERT, kind

    # observe_self_block records probe without touching upstream_blocked_total (Python & Rust)
    py, rs = _pair({"internal_cidrs": []})
    try:
        ev_b = _ev(ts=1_760_500_100.0, client_ip="203.0.113.70", path="/.env")
        py.observe_self_block(ev_b, 403)
        rs.observe_self_block(ev_b, 403)
        assert py.upstream_blocked_total == 0
        prof = py.ueba_engine.store.get_actor(ev_b.entity_key)
        assert len(prof.session_events) == 1
        assert prof.session_events[0][8] is True
        assert "mtawaf_events_total 0" in rs.prometheus_metrics()
    finally:
        rs.close()


def test_behavior_seq_v2_cold_and_warm_recon_vs_benign() -> None:
    if not (_SEQ_V2_DIR.is_dir() and (_SEQ_V2_DIR / "manifest.json").is_file()):
        pytest.skip("models/behavior_seq_v2 not downloaded yet")

    cfg = {
        "internal_cidrs": [],
        "ueba": {"sequence_model_path": str(_SEQ_V2_DIR)},
    }
    py, rs = _pair(cfg)
    try:
        base_ts = 1_760_600_000.0

        # Cold-host 4-step self-blocked + 404 recon sequence -> THROTTLE
        ip_atk = "203.0.113.88"
        for i, p in enumerate(("/.env", "/admin/config", "/api-docs")):
            ev_b = _ev(ts=base_ts + i * 1.5, client_ip=ip_atk, path=p, status=403)
            py.observe_self_block(ev_b, 403)
            rs.observe_self_block(ev_b, 403)
        ev_follow = _ev(ts=base_ts + 6.0, client_ip=ip_atk, path="/server-status", status=404)
        p_dec = py.process_event(ev_follow)
        r_dec = rs.process_event(ev_follow)
        assert any(r.code == "AGENTIC_RECON_SEQUENCE_ML" for r in p_dec.reasons), p_dec.reasons
        assert any(r["code"] == "AGENTIC_RECON_SEQUENCE_ML" for r in r_dec["reasons"]), r_dec["reasons"]
        assert p_dec.intended_tier == DecisionTier.THROTTLE, (p_dec.intended_tier, p_dec.reasons)
        assert r_dec["intended_tier"] == "throttle", (r_dec["intended_tier"], r_dec["reasons"])

        # Benign 200 OK browsing stays ALLOW
        ip_ok = "203.0.113.89"
        for i, p in enumerate(("/docs", "/docs/intro", "/api/v1/items", "/api/v1/items/42", "/pricing")):
            ev_ok = _ev(ts=base_ts + 100.0 + i * 4.0, client_ip=ip_ok, path=p, status=200)
            assert py.process_event(ev_ok).intended_tier == DecisionTier.ALLOW
            assert rs.process_event(ev_ok)["intended_tier"] == "allow"

        # Single accidental 404 followed by 200 OK browsing stays ALLOW
        ip_one = "203.0.113.90"
        for i, (p, st) in enumerate((("/old-link", 404), ("/home", 200), ("/products", 200), ("/about", 200), ("/contact", 200))):
            ev_one = _ev(ts=base_ts + 200.0 + i * 5.0, client_ip=ip_one, path=p, status=st)
            assert py.process_event(ev_one).intended_tier == DecisionTier.ALLOW
            assert rs.process_event(ev_one)["intended_tier"] == "allow"
    finally:
        rs.close()
