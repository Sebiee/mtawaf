"""v0.9.0 GPU Expansion tests: 1:1 Python <-> Rust differential parity for all 4 tracks."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from mtawaf.engines.capability import CapabilityTracker
from mtawaf.native_engine import NativeMtawafPipeline, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig, apply_exceptions, combine_decision
from mtawaf.schema import DecisionTier, Reason, RequestEvent

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SEQ_MODEL_DIR = _REPO_ROOT / "models" / "behavior_seq_v2"
_GRAPH_MODEL_DIR = _REPO_ROOT / "models" / "request_graph_v2"
_PAYLOAD_V14_DIR = _REPO_ROOT / "models" / "payload_v14"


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
    kw.setdefault("ts", 1_760_000_000.0)
    kw.setdefault("client_ip", "198.51.100.42")
    kw.setdefault("method", "GET")
    kw.setdefault("host", "app.example.com")
    kw.setdefault("path", "/api/v1/items")
    kw.setdefault("user_agent", "Mozilla/5.0")
    kw.setdefault("headers", {"host": kw["host"], "user-agent": kw["user_agent"], "accept": "application/json"})
    return RequestEvent(**kw)


def test_track1_capability_gbdt_v2_and_hybrid_scorer_parity() -> None:
    v2_path = _REPO_ROOT / "src" / "mtawaf" / "engines" / "capability_gbdt_v2.json"
    assert v2_path.is_file(), "capability_gbdt_v2.json missing"

    tracker = CapabilityTracker({"scorer": "hybrid"})
    assert tracker.scorer == "hybrid"
    assert tracker._gbdt_booster is not None

    cfg = {"internal_cidrs": [], "capability": {"scorer": "hybrid"}}
    py, rs = _pair(cfg)
    try:
        # 1. Automated CI CRUD lifecycle (404 -> PUT 200 -> GET 200 -> DELETE 200 -> 404) must remain benign
        base_ts = 1_760_100_000.0
        ci_seq = [
            ("GET", "/api/v1/ci-runs/run-1001", 404),
            ("PUT", "/api/v1/ci-runs/run-1001", 200),
            ("GET", "/api/v1/ci-runs/run-1001", 200),
            ("DELETE", "/api/v1/ci-runs/run-1001", 200),
            ("GET", "/api/v1/ci-runs/run-1001", 404),
        ]
        for i, (meth, path, status) in enumerate(ci_seq):
            ev = _ev(ts=base_ts + i * 2.0, client_ip="203.0.113.10", method=meth, path=path, status=status)
            py_d = py.process_event(ev)
            rs_d = rs.process_event(ev)
            assert py_d.intended_tier == DecisionTier.ALLOW, (i, py_d.reasons)
            assert rs_d["intended_tier"] == "allow", (i, rs_d["reasons"])

        # 2. Cross-tenant BOLA write on exclusive victim-owned resource must trigger identically
        def _feed_both(ev_in: RequestEvent) -> tuple[Any, dict[str, Any]]:
            return py.process_event(ev_in), rs.process_event(ev_in)

        # Victim A creates & accesses 6 distinct exclusive orders so route privacy & slot exclusivity learn
        for j in range(6):
            oid = f"ord-a-{1000 + j}"
            ts = base_ts + 20.0 + j * 10.0
            _feed_both(_ev(ts=ts, client_ip="203.0.113.20", actor_id="alice", method="POST", path="/api/v1/orders", status=201,
                           response_body=f'{{"id":"{oid}"}}'))
            _feed_both(_ev(ts=ts + 1.0, client_ip="203.0.113.20", actor_id="alice", method="GET", path=f"/api/v1/orders/{oid}", status=200))
            _feed_both(_ev(ts=ts + 2.0, client_ip="203.0.113.21", actor_id="bob", method="POST", path="/api/v1/orders", status=201,
                           response_body=f'{{"id":"ord-b-{2000 + j}"}}'))
            _feed_both(_ev(ts=ts + 3.0, client_ip="203.0.113.21", actor_id="bob", method="GET", path=f"/api/v1/orders/ord-b-{2000 + j}", status=200))

        # Attacker Bob attempts to read/delete Alice's exclusive order IDs
        py_hit = None
        rs_hit = None
        for j in range(4):
            ev_atk = _ev(ts=base_ts + 100.0 + j, client_ip="203.0.113.21", actor_id="bob", method="DELETE",
                         path=f"/api/v1/orders/ord-a-{1000 + j}", status=200)
            p_dec, r_dec = _feed_both(ev_atk)
            if p_dec.capability_score > 0.0:
                py_hit = p_dec
            r_cap = float(r_dec.get("scores", {}).get("capability", r_dec.get("capability_score", 0.0)))
            if r_cap > 0.0:
                rs_hit = (r_dec, r_cap)
        assert (py_hit is None) == (rs_hit is None)
        if py_hit is not None and rs_hit is not None:
            assert abs(py_hit.capability_score - rs_hit[1]) < 1e-3
    finally:
        rs.close()


def test_track2_behavior_seq_threshold_clamp_and_parity() -> None:
    if not _SEQ_MODEL_DIR.is_dir():
        pytest.skip("models/behavior_seq_v2 missing")

    cfg = {
        "internal_cidrs": [],
        "ueba": {
            "sequence_model_path": str(_SEQ_MODEL_DIR),
            "min_host_events_for_novelty": 50,
            "min_host_clients_for_novelty": 2,
        },
    }
    py, rs = _pair(cfg)
    try:
        # Safety floor must clamp ultra-low raw quantiles (e.g. 0.00047 / 0.03843)
        assert py.ueba_engine.seq_alert_thr >= 0.55
        assert py.ueba_engine.seq_block_thr >= 0.85
        assert py.ueba_engine.seq_block_thr >= py.ueba_engine.seq_alert_thr + 0.10

        # Warm up host model with normal benign 200 traffic from two clients
        t0 = 1_760_200_000.0
        for i in range(60):
            ip = "203.0.113.50" if i % 2 == 0 else "203.0.113.51"
            path = "/home" if i % 3 == 0 else "/api/v1/catalog"
            ev = _ev(ts=t0 + i * 20.0, client_ip=ip, path=path, status=200)
            py.process_event(ev)
            rs.process_event(ev)

        # Benign normal user browsing must NOT emit AGENTIC_RECON_SEQUENCE_ML
        for i, pth in enumerate(["/home", "/api/v1/catalog", "/docs", "/home", "/api/v1/catalog", "/docs"]):
            ev_ok = _ev(ts=t0 + 1500.0 + i * 12.0, client_ip="203.0.113.70", path=pth, status=200)
            p_dec = py.process_event(ev_ok)
            r_dec = rs.process_event(ev_ok)
            assert not any(r.code == "AGENTIC_RECON_SEQUENCE_ML" for r in p_dec.reasons)
            assert not any(r["code"] == "AGENTIC_RECON_SEQUENCE_ML" for r in r_dec["reasons"])

        # Polite multi-prefix agentic recon sequence mixing 200/404/403 on sensitive/recon endpoints
        recon_steps = [
            ("GET", "/swagger/v1/swagger.json", 200),
            ("GET", "/actuator/env", 404),
            ("GET", "/admin/users", 403),
            ("GET", "/debug/vars", 404),
            ("GET", "/internal/metrics", 403),
            ("GET", "/api-docs/openapi.json", 404),
            ("GET", "/console/config", 403),
            ("GET", "/backup/dump.sql", 404),
        ]
        py_seq_probs: list[float] = []
        rs_seq_probs: list[float] = []
        for i, (meth, pth, st) in enumerate(recon_steps):
            ev_rk = _ev(ts=t0 + 1600.0 + i * 1.5, client_ip="198.51.100.200", method=meth, path=pth, status=st)
            p_dec = py.process_event(ev_rk)
            r_dec = rs.process_event(ev_rk)
            for r in p_dec.reasons:
                if r.code == "AGENTIC_RECON_SEQUENCE_ML":
                    py_seq_probs.append(float(r.evidence["seq_prob"]))
            for r in r_dec["reasons"]:
                if r["code"] == "AGENTIC_RECON_SEQUENCE_ML":
                    rs_seq_probs.append(float(r["evidence"]["seq_prob"]))

        assert py_seq_probs and rs_seq_probs, (py_seq_probs, rs_seq_probs)
        assert len(py_seq_probs) == len(rs_seq_probs)
        for pp, rp in zip(py_seq_probs, rs_seq_probs):
            assert abs(pp - rp) < 1e-3, (pp, rp)
    finally:
        rs.close()


def test_track3_request_graph_split_payload_and_threshold_clamp() -> None:
    if not _GRAPH_MODEL_DIR.is_dir():
        pytest.skip("models/request_graph_v2 missing")
    if not _PAYLOAD_V14_DIR.is_dir():
        pytest.skip("models/payload_v14 not downloaded (the graph verifier runs behind the payload model)")

    cfg = {
        "internal_cidrs": [],
        "payload_ml": {
            "enabled": True,
            "onnx_model_path": str(_PAYLOAD_V14_DIR),
            "request_graph_model_path": str(_GRAPH_MODEL_DIR),
        },
    }
    py, rs = _pair(cfg)
    try:
        assert py.payload_engine.graph_alert_thr >= 0.55
        assert py.payload_engine.graph_block_thr >= 0.85
        assert py.payload_engine.graph_block_thr >= py.payload_engine.graph_alert_thr + 0.10

        # Split HPP SQLi across query parameters
        ev_sqli = _ev(
            path="/api/v1/search",
            query="a=1%27%2F%2A&b=%2A%2FUNION%2F%2A&c=%2A%2FSELECT%2F%2A&d=%2A%2F1%2C2%2C3--",
        )
        p_sqli = py.process_event(ev_sqli)
        r_sqli = rs.process_event(ev_sqli)
        p_codes = {r.code for r in p_sqli.reasons}
        r_codes = {r["code"] for r in r_sqli["reasons"]}
        assert ("PAYLOAD_SPLIT_GRAPH_ML" in p_codes or "PAYLOAD_EXPLOIT_ML" in p_codes), p_codes
        assert ("PAYLOAD_SPLIT_GRAPH_ML" in r_codes or "PAYLOAD_EXPLOIT_ML" in r_codes), r_codes
        assert p_sqli.intended_tier.value == r_sqli["intended_tier"]

        # JSON-array split command injection (normalizer emits repeated `body:cmd` leaves)
        ev_cmd = _ev(
            method="POST",
            path="/api/v1/exec",
            headers={"host": "app.example.com", "content-type": "application/json"},
            body='{"cmd":["/bin/sh","-c","id; cat /etc/passwd"]}',
        )
        p_cmd = py.process_event(ev_cmd)
        r_cmd = rs.process_event(ev_cmd)
        p_cmd_codes = {r.code for r in p_cmd.reasons}
        r_cmd_codes = {r["code"] for r in r_cmd["reasons"]}
        assert ("PAYLOAD_SPLIT_GRAPH_ML" in p_cmd_codes or "PAYLOAD_EXPLOIT_ML" in p_cmd_codes), p_cmd_codes
        assert ("PAYLOAD_SPLIT_GRAPH_ML" in r_cmd_codes or "PAYLOAD_EXPLOIT_ML" in r_cmd_codes), r_cmd_codes
        assert p_cmd.intended_tier == DecisionTier.BLOCK
        assert r_cmd["intended_tier"] == "block"

        # Benign multi-field JSON with /, (), = must remain ALLOW with zero PAYLOAD_SPLIT_GRAPH_ML
        ev_json_ben = _ev(
            method="POST",
            path="/api/v1/profile",
            headers={"host": "app.example.com", "content-type": "application/json"},
            body='{"tz":"Europe/Zurich","mime":"application/json","url":"https://example.org/docs?v=1","author":"M. Keller (CH)"}',
        )
        p_jb = py.process_event(ev_json_ben)
        r_jb = rs.process_event(ev_json_ben)
        assert p_jb.intended_tier == DecisionTier.ALLOW, p_jb.reasons
        assert r_jb["intended_tier"] == "allow", r_jb["reasons"]
        assert not any(r.code == "PAYLOAD_SPLIT_GRAPH_ML" for r in p_jb.reasons)
        assert not any(r["code"] == "PAYLOAD_SPLIT_GRAPH_ML" for r in r_jb["reasons"])

        # Multi-parameter benign clinical/search filter must remain ALLOW
        ev_ben = _ev(
            method="POST",
            path="/home.jsf",
            headers={"host": "app.example.com", "content-type": "application/x-www-form-urlencoded"},
            body="javax.faces.ViewState=-4829104712094712094%3A7192847192847192847&filter=name%3D%27Mueller%27&range=10-50&sort=updated--desc",
        )
        p_ben = py.process_event(ev_ben)
        r_ben = rs.process_event(ev_ben)
        assert p_ben.intended_tier == DecisionTier.ALLOW, p_ben.reasons
        assert r_ben["intended_tier"] == "allow", r_ben["reasons"]
    finally:
        rs.close()


def test_track4_exception_rule_attack_family_scoping_parity() -> None:
    cfg_dict = {
        "internal_cidrs": [],
        "exceptions": [
            {
                "name": "allow-sqli-docs-search",
                "hosts": ["app.example.com"],
                "routes": ["/search"],
                "attack_families": ["sqli"],
                "action": "suppress_reasons",
                "rationale": "docs search intentionally accepts SQL examples",
            }
        ],
    }
    cfg = PolicyConfig.from_dict(cfg_dict)
    ev = _ev(path="/search", route_template="/search", query="q=test")

    # SQLi reason must be suppressed on /search
    r_sqli = [Reason(engine="payload_ml", code="PAYLOAD_EXPLOIT_ML", score=0.95, detail="sqli", evidence={"attack_family": "sqli"})]
    enf, intd, _, rem, matched = apply_exceptions(
        cfg,
        ev,
        prev_route="",
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.95,
        reasons=r_sqli,
        enforced=DecisionTier.BLOCK,
        intended=DecisionTier.BLOCK,
        risk_score=0.95,
    )
    assert matched == ["allow-sqli-docs-search"]
    assert intd == DecisionTier.ALLOW and enf == DecisionTier.ALLOW and not rem

    # XSS reason on the exact same /search route must STILL be blocked!
    r_xss = [Reason(engine="payload_ml", code="PAYLOAD_EXPLOIT_ML", score=0.95, detail="xss", evidence={"attack_family": "xss"})]
    enf2, intd2, _, rem2, matched2 = apply_exceptions(
        cfg,
        ev,
        prev_route="",
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.95,
        reasons=r_xss,
        enforced=DecisionTier.BLOCK,
        intended=DecisionTier.BLOCK,
        risk_score=0.95,
    )
    assert not matched2
    assert intd2 == DecisionTier.BLOCK and enf2 == DecisionTier.BLOCK and len(rem2) == 1

    # End-to-end taxonomy check when payload_v14 is present
    if _PAYLOAD_V14_DIR.is_dir():
        py_v14, rs_v14 = _pair({**cfg_dict, "payload_ml": {"enabled": True, "onnx_model_path": str(_PAYLOAD_V14_DIR)}})
        try:
            assert py_v14.payload_engine.model is not None
            assert getattr(py_v14.payload_engine.model, "has_taxonomy_heads", False)
            # SQLi on /search MUST be suppressed by allow-sqli-docs-search (attack_families=["sqli"])
            ev_sqli_s = _ev(path="/search", query="q=1%27%20UNION%20SELECT%201%2C2%2C3--")
            p_sql = py_v14.process_event(ev_sqli_s)
            r_sql = rs_v14.process_event(ev_sqli_s)
            assert p_sql.intended_tier == DecisionTier.ALLOW, p_sql.reasons
            assert r_sql["intended_tier"] == "allow", r_sql["reasons"]

            # XSS on /search MUST STILL be blocked!
            ev_xss = _ev(path="/search", query="q=%3Cscript%3Ealert(1)%3C/script%3E")
            p_dec = py_v14.process_event(ev_xss)
            r_dec = rs_v14.process_event(ev_xss)
            assert p_dec.intended_tier == DecisionTier.BLOCK
            assert r_dec["intended_tier"] == "block"
            p_tax = [r.evidence for r in p_dec.reasons if r.code == "PAYLOAD_EXPLOIT_ML"]
            r_tax = [r["evidence"] for r in r_dec["reasons"] if r["code"] == "PAYLOAD_EXPLOIT_ML"]
            if p_tax and r_tax:
                assert p_tax[0].get("attack_family") == r_tax[0].get("attack_family")
                assert p_tax[0].get("peak_byte_offset") == r_tax[0].get("peak_byte_offset")
        finally:
            rs_v14.close()
