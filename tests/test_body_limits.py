"""Standalone request body limits (engines/body_limits.py) and their path through policy and ext_proc."""

from mtawaf.engines.body_limits import BodyLimitsEngine
from mtawaf.ext_proc import MtawafExtProcService
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, RequestEvent

KIB = 1024


def _post(path: str = "/api/upload", body: bytes = b"", ct: str = "application/octet-stream") -> RequestEvent:
    return RequestEvent(
        ts=1_700_000_000.0,
        client_ip="203.0.113.9",
        method="POST",
        host="app.example.org",
        path=path,
        headers={"content-type": ct},
        raw_body=body,
    )


def _multipart(fields: dict[str, bytes], files: dict[str, tuple[str, str, bytes]] | None = None) -> tuple[bytes, str]:
    b = "XyZbOuNdArY"
    parts: list[bytes] = []
    for name, val in fields.items():
        parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode() + val + b"\r\n")
    for name, (fname, pct, data) in (files or {}).items():
        parts.append(
            f'--{b}\r\nContent-Disposition: form-data; name="{name}"; filename="{fname}"\r\nContent-Type: {pct}\r\n\r\n'.encode()
            + data
            + b"\r\n"
        )
    return b"".join(parts) + f"--{b}--\r\n".encode(), f"multipart/form-data; boundary={b}"


def test_defaults_and_mode_normalization():
    eng = BodyLimitsEngine()
    assert (eng.mode, eng.default_kib, eng.multipart_kib, eng.max_fields_kib, eng.exceptions_kib) == ("log", 128, 8192, 512, {})
    eng = BodyLimitsEngine({"mode": "bogus", "default_kib": 64, "multipart_kib": 1})
    assert eng.mode == "log"
    assert eng.multipart_kib == 64  # never below default_kib


def test_under_and_over_default_limit_log_mode():
    eng = BodyLimitsEngine({"mode": "log"})
    assert eng.evaluate(_post(body=b"a" * (128 * KIB))) == (None, [])
    status, reasons = eng.evaluate(_post(body=b"a" * (128 * KIB + 1)))
    assert status is None
    assert len(reasons) == 1
    r = reasons[0]
    assert (r.engine, r.code, r.score) == ("protocol", "PROTOCOL_BODY_LIMIT_EXCEEDED", 0.45)
    assert r.evidence == {"body_bytes": 128 * KIB + 1, "limit_bytes": 128 * KIB, "mode": "log"}


def test_total_raw_body_len_counts_bytes_ext_proc_did_not_buffer():
    eng = BodyLimitsEngine({"mode": "reject"})
    status, reasons = eng.evaluate(_post(body=b"a" * 100), total_raw_body_len=200 * KIB)
    assert status == 413
    assert reasons[0].score == 0.95
    assert reasons[0].evidence["body_bytes"] == 200 * KIB


def test_exception_path_raises_limit_and_ignores_params():
    eng = BodyLimitsEngine({"mode": "reject", "exceptions_kib": {"/home.jsf": 512}})
    assert eng.body_limit_bytes("/home.jsf;jsessionid=ABC", "application/x-www-form-urlencoded") == 512 * KIB
    assert eng.evaluate(_post("/home.jsf", b"a" * (300 * KIB))) == (None, [])
    status, reasons = eng.evaluate(_post("/home.jsf", b"a" * (513 * KIB)))
    assert status == 413 and reasons[0].evidence["limit_bytes"] == 512 * KIB
    # Other paths keep the default; an exception below the default never lowers it.
    assert eng.evaluate(_post("/other", b"a" * (300 * KIB)))[0] == 413
    assert BodyLimitsEngine({"exceptions_kib": {"/small": 4}}).body_limit_bytes("/small", "") == 128 * KIB


def test_multipart_on_exception_path_gets_multipart_limit():
    eng = BodyLimitsEngine({"mode": "reject", "multipart_kib": 1024, "exceptions_kib": {"/upload.jsf": 256}})
    ct = "multipart/form-data; boundary=x"
    assert eng.body_limit_bytes("/upload.jsf", ct) == 1024 * KIB
    assert eng.body_limit_bytes("/upload.jsf", "application/json") == 256 * KIB
    assert eng.body_limit_bytes("/elsewhere", ct) == 128 * KIB
    body, mct = _multipart({"title": b"report"}, {"file": ("scan.pdf", "application/pdf", b"%PDF-" + b"\x00" * (600 * KIB))})
    assert eng.evaluate(_post("/upload.jsf", body, mct)) == (None, [])
    assert eng.evaluate(_post("/elsewhere", body, mct))[0] == 413


def test_combined_multipart_fields_limit():
    cfg = {"mode": "log", "max_fields_kib": 16, "exceptions_kib": {"/upload": 1024}}
    eng = BodyLimitsEngine(cfg)
    small, ct = _multipart({"a": b"x" * (8 * KIB)})
    assert eng.evaluate(_post("/upload", small, ct)) == (None, [])
    big, ct = _multipart({"a": b"x" * (9 * KIB), "b": b"y" * (8 * KIB)})
    status, reasons = eng.evaluate(_post("/upload", big, ct))
    assert status is None
    assert reasons[0].code == "PROTOCOL_BODY_LIMIT_EXCEEDED" and reasons[0].score == 0.45
    assert reasons[0].evidence["limit_bytes"] == 16 * KIB
    assert reasons[0].evidence["field_bytes"] > 16 * KIB
    eng.reconfigure({**cfg, "mode": "reject"})
    status, reasons = eng.evaluate(_post("/upload", big, ct))
    assert status == 413 and reasons[0].score == 0.95


def test_mode_off_checks_nothing_and_buffers_default():
    eng = BodyLimitsEngine({"mode": "off", "exceptions_kib": {"/big": 4096}})
    assert eng.evaluate(_post(body=b"a" * (900 * KIB))) == (None, [])
    assert eng.stream_buffer_limit_bytes(_post("/big"), 16_384) == 16_384
    eng.reconfigure({"mode": "log", "exceptions_kib": {"/big": 4096}})
    assert eng.stream_buffer_limit_bytes(_post("/big"), 16_384) >= 4096 * KIB


def _pipe(**cfg) -> MtawafPipeline:
    return MtawafPipeline(PolicyConfig.from_dict({"payload_ml": {"enabled": False}, **cfg}))


def test_pipeline_reject_blocks_and_ext_proc_answers_413():
    pipe = _pipe(body_limits={"mode": "reject"}, policy={"preset": "balanced"})
    ev = _post(body=b"a" * (200 * KIB))
    pre = pipe.precompute_request_signals(ev)
    assert pre[5] == 413
    dec = pipe.evaluate_request(ev, precomputed_payload=pre[:5], body_limit_reasons=pre[6])
    assert dec.intended_tier == DecisionTier.BLOCK and dec.tier == DecisionTier.BLOCK
    assert "PROTOCOL_BODY_LIMIT_EXCEEDED" in {r.code for r in dec.reasons}
    resp = MtawafExtProcService(pipe)._build_request_action_response(dec, event=ev, is_body_phase=True, observability_mode=False)
    assert resp.immediate_response.status.code == 413


def test_pipeline_log_mode_only_alerts():
    pipe = _pipe(body_limits={"mode": "log"}, policy={"preset": "balanced"})
    dec = pipe.process_event(_post(body=b"a" * (200 * KIB)))
    assert "PROTOCOL_BODY_LIMIT_EXCEEDED" in {r.code for r in dec.reasons}
    assert dec.tier not in {DecisionTier.BLOCK, DecisionTier.THROTTLE}


def test_shadow_mode_records_but_does_not_enforce():
    pipe = _pipe(body_limits={"mode": "reject"}, shadow_mode=True, policy={"preset": "balanced"})
    dec = pipe.process_event(_post(body=b"a" * (200 * KIB)))
    assert dec.intended_tier == DecisionTier.BLOCK
    assert dec.tier == DecisionTier.ALLOW
    assert dec.shadow_mode is True


def test_static_rules_capability_gates_enforcement():
    body = b"a" * (200 * KIB)
    off = _pipe(body_limits={"mode": "reject"}, policy={"preset": "balanced", "capabilities": {"static_rules": "off"}})
    assert off.process_event(_post(body=body)).tier != DecisionTier.BLOCK
    shadow = _pipe(body_limits={"mode": "reject"}, policy={"preset": "balanced", "capabilities": {"static_rules": "shadow"}})
    assert shadow.process_event(_post(body=body)).tier != DecisionTier.BLOCK


def test_hot_reload_reconfigures_body_limits():
    pipe = _pipe(body_limits={"mode": "off"})
    assert pipe.body_limits.mode == "off"
    pipe.reload_config(PolicyConfig.from_dict({"body_limits": {"mode": "reject", "default_kib": 64}}))
    assert (pipe.body_limits.mode, pipe.body_limits.default_kib) == ("reject", 64)
