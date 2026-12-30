"""Tests for mtawaf v0.6.2 presets, per-capability enforcement, and first-principles fixes."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from mtawaf.backtest import HistoricalBacktestGate, TrafficPredicate
from mtawaf.engines.capability import CapabilityTracker
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig, combine_decision
from mtawaf.schema import DecisionTier, GeoInfo, Reason, RequestEvent


def _sha256_id(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:24].upper()


# --- 1. Presets, YAML Overrides & Validation ---


def test_presets_and_yaml_override_precedence(tmp_path: Path) -> None:
    p_perm = PolicyConfig(preset="permissive")
    assert p_perm.capability_mode("static_rules") == "enforce"
    assert p_perm.capability_mode("payload_ml") == "shadow"
    assert p_perm.capability_mode("capability_bola") == "shadow"
    assert p_perm.capability_mode("cohort") == "shadow"
    assert p_perm.block_score_threshold == 0.90

    p_bal = PolicyConfig(preset="balanced")
    assert p_bal.capability_mode("payload_ml") == "enforce"
    assert p_bal.block_score_threshold == 0.85

    p_str = PolicyConfig(preset="strict")
    assert p_str.block_score_threshold == 0.78
    assert p_str.allow_single_ueba_block is True

    # Explicit YAML values always win over preset (even when equal to dataclass defaults).
    cfg_file = tmp_path / "mtawaf.yaml"
    cfg_file.write_text(
        """
policy:
  preset: permissive
  block_score_threshold: 0.85
  capabilities:
    payload_ml: enforce
    ueba: "off"
body_limits:
  mode: reject
  default_kib: 256
""",
        encoding="utf-8",
    )
    loaded = PolicyConfig.from_yaml(cfg_file)
    assert loaded.preset == "permissive"
    assert loaded.block_score_threshold == 0.85
    assert loaded.throttle_score_threshold == 0.75
    assert loaded.capability_mode("payload_ml") == "enforce"
    assert loaded.capability_mode("ueba") == "off"
    assert loaded.capability_mode("cohort") == "shadow"
    assert loaded.body_limits["mode"] == "reject"
    assert loaded.body_limits["default_kib"] == 256

    with pytest.raises(ValueError, match="Unknown policy preset"):
        PolicyConfig(preset="ultra")
    with pytest.raises(ValueError, match="Unknown policy capability"):
        PolicyConfig(capabilities={"made_up_engine": "enforce"})
    with pytest.raises(ValueError, match="Invalid mode"):
        PolicyConfig(capabilities={"payload_ml": "block"})


def test_per_capability_enforcement_and_hot_reload(tmp_path: Path) -> None:
    cfg = PolicyConfig(preset="permissive")
    ev = RequestEvent(ts=10.0, client_ip="203.0.113.5", method="GET", host="app.example", path="/api/x")

    # Shadow capability emits intended BLOCK while enforced tier stays ALLOW.
    enf, intended, risk = combine_decision(
        cfg,
        ev,
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.95,
        reasons=[Reason(engine="payload_ml", code="PAYLOAD_EXPLOIT_ML", score=0.95, detail="test", evidence={"p": 0.95})],
    )
    assert intended == DecisionTier.BLOCK
    assert enf == DecisionTier.ALLOW
    assert risk == 0.95

    # Capability set to step_up caps BLOCK down to STEP_UP.
    cfg_su = PolicyConfig(preset="permissive", capabilities={"payload_ml": "step_up"})
    enf_su, int_su, _ = combine_decision(
        cfg_su,
        ev,
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.95,
        reasons=[Reason(engine="payload_ml", code="PAYLOAD_EXPLOIT_ML", score=0.95, detail="test", evidence={"p": 0.95})],
    )
    assert int_su == DecisionTier.BLOCK
    assert enf_su == DecisionTier.STEP_UP

    # Static DMZ block rule enforces immediately under permissive.
    ev_static = RequestEvent(
        ts=11.0,
        client_ip="203.0.113.6",
        method="GET",
        host="app.example",
        path="/.env",
    )
    enf_st, int_st, _ = combine_decision(
        cfg,
        ev_static,
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.0,
        protocol_score=0.98,
        reasons=[Reason(engine="protocol", code="STATIC_PROBE_BLOCK", score=0.98, detail="env", evidence={"kind": "static_uri"})],
    )
    assert int_st == DecisionTier.BLOCK
    assert enf_st == DecisionTier.BLOCK

    # Hot reload transitions permissive -> balanced live.
    cfg_path = tmp_path / "live.yaml"
    cfg_path.write_text("policy:\n  preset: permissive\n", encoding="utf-8")
    pipe = MtawafPipeline(PolicyConfig.from_yaml(cfg_path))
    svc = MtawafExtProcService(pipe, ExtProcConfig(emit_stdout=False, verbose=False))
    try:
        assert pipe.cfg.capability_mode("cohort") == "shadow"
        cfg_path.write_text("policy:\n  preset: balanced\n", encoding="utf-8")
        assert svc.reload_from_file(cfg_path) is True
        assert pipe.cfg.preset == "balanced"
        assert pipe.cfg.capability_mode("cohort") == "enforce"
    finally:
        pipe.close()


# --- 2. Fix A: Empirical-Bayes Enumeration Scorer ---


def test_fix_a_draft_404s_allowed_and_parent_slot_not_blamed() -> None:
    ct = CapabilityTracker()
    t = 1_767_000_000.0
    host = "rest.example.org"
    ip = "198.51.100.55"
    tok = "bearer:tenant_session_alpha"

    # Simulate realistic draft workflow: 30 distinct recordform IDs, mostly 200 OK with 4 draft 404s.
    enum_hits = 0
    for i in range(30):
        oid = _sha256_id(f"patientform-{i}")
        status = 404 if i in (2, 7, 14, 21) else 200
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip=ip,
            method="GET",
            host=host,
            path=f"/reg/depts/21/patientform/{oid}",
            status=status,
            bearer_principal=tok,
            headers={"Authorization": "Bearer x"},
        )
        _, rs = ct.score_request(ev)
        ct.observe_response(ev)
        if any(r.code == "CAPABILITY_UNSEEN_ID_ENUM" for r in rs):
            enum_hits += 1
    assert enum_hits == 0

    # Parent container slot (/reg/depts) must NOT accumulate leaf 404 errors.
    parent_errs = ct._error_window.get((f"ip:{ip}", host, "reg/depts"))
    assert not parent_errs


def test_fix_a_sequential_and_pure_404_scanners_still_caught() -> None:
    ct = CapabilityTracker()
    t = 1_767_000_000.0
    host = "api.example.org"

    # Sequential 404 scanner
    seq_codes: set[str] = set()
    for i in range(6):
        ev = RequestEvent(
            ts=t + i,
            client_ip="203.0.113.10",
            method="GET",
            host=host,
            path=f"/v1/accounts/{4000 + i}",
            actor_id="scanner_seq",
            status=404,
        )
        _, rs = ct.score_request(ev)
        ct.observe_response(ev)
        seq_codes.update(r.code for r in rs)
    assert "CAPABILITY_UNSEEN_ID_ENUM" in seq_codes

    # Pure-404 zero-2xx high-entropy scanner
    blind_codes: set[str] = set()
    for i in range(16):
        oid = _sha256_id(f"blind-guess-{i}")
        ev = RequestEvent(
            ts=t + 100 + i,
            client_ip="203.0.113.11",
            method="GET",
            host=host,
            path=f"/v1/depts/30/patients/{oid}",
            query=f"token=forged_attacker_token_{i:04d}",
            bearer_principal=f"bearer:forged_attacker_{i:04d}",
            headers={"Authorization": f"Bearer forged_attacker_token_{i:04d}"},
            status=404,
        )
        _, rs = ct.score_request(ev)
        ct.observe_response(ev)
        blind_codes.update(r.code for r in rs)
    assert "CAPABILITY_UNSEEN_ID_ENUM" in blind_codes


# --- 3. Fix B: Cohort Minimum Attacker Anchor & Benign Backtest Recording ---


def test_fix_b_unanchored_route_cohort_capped_at_alert_only() -> None:
    gate = HistoricalBacktestGate({"min_history_for_block": 10})
    host = "cms.example.org"
    for i in range(25):
        gate.record_benign(
            RequestEvent(
                ts=float(i),
                client_ip=f"198.51.100.{i % 5}",
                method="GET",
                host=host,
                path="/about",
                client_kind="regular",
            )
        )
    # Candidate with NO attacker anchor (bare host + route_template="/index.php") and no JA4/ASN on ref_event
    bare_pred = TrafficPredicate(host=host, route_template="/index.php")
    assert bare_pred.has_attacker_anchor() is False
    ref_ev = RequestEvent(ts=100.0, client_ip="203.0.113.99", method="GET", host=host, path="/index.php")
    rep = gate.gate_mitigation(bare_pred, ref_event=ref_ev, desired_action="block")
    assert rep.recommended_action == "alert_only"

    # Regular clients never hit active cohort mitigation rules
    pipe = MtawafPipeline(PolicyConfig(preset="balanced"))
    pipe.active_defense.activate_cohort_mitigation(
        TrafficPredicate(host=host, tls_ja4="t13d_shared"),
        action="block",
        now_ts=100.0,
        detail="test",
    )
    reg_ev = RequestEvent(
        ts=105.0,
        client_ip="198.51.100.2",
        method="GET",
        host=host,
        path="/index.php",
        tls_ja4="t13d_shared",
        client_kind="regular",
    )
    assert pipe.active_defense.check_cohort_mitigation(reg_ev) == (0.0, 0.0, [])

    # Benign regular page is recorded in BacktestRingBuffer
    pipe.process_event(
        RequestEvent(
            ts=110.0,
            client_ip="198.51.100.3",
            method="GET",
            host=host,
            path="/index.php",
            query="id=42",
            status=200,
            client_kind="regular",
        )
    )
    assert pipe.backtest_gate.buffer.host_count(host) >= 1
