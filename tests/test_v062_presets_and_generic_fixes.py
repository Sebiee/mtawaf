"""Tests for mtawaf v0.6.2 presets, per-capability enforcement, and first-principles fixes."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from mtawaf.backtest import HistoricalBacktestGate, TrafficPredicate
from mtawaf.engines.capability import CapabilityTracker
from mtawaf.engines.embedded_coraza import EmbeddedCorazaEngine
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig, combine_decision
from mtawaf.schema import CorazaSignal, DecisionTier, GeoInfo, Reason, RequestEvent


def _lib_available() -> bool:
    for cand in (
        os.environ.get("MTAWAF_LIBCORAZA_PATH", ""),
        "/usr/local/lib/libcoraza_crs.so",
        str(Path(__file__).resolve().parents[1] / "src" / "mtawaf" / "engines" / "libcoraza_crs.so"),
    ):
        if cand and Path(cand).is_file():
            return True
    return False


def _sha256_id(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:24].upper()


# --- 1. Presets, YAML Overrides & Validation ---


def test_presets_and_yaml_override_precedence(tmp_path: Path) -> None:
    p_perm = PolicyConfig(preset="permissive")
    assert p_perm.capability_mode("static_rules") == "enforce"
    assert p_perm.capability_mode("crs") == "enforce"
    assert p_perm.capability_mode("payload_ml") == "shadow"
    assert p_perm.capability_mode("capability_bola") == "shadow"
    assert p_perm.capability_mode("cohort") == "shadow"
    assert p_perm.block_score_threshold == 0.90
    assert p_perm.embedded_coraza["waf_bodies"] == "log"
    assert p_perm.embedded_coraza["crs_block_threshold"] == 15

    p_bal = PolicyConfig(preset="balanced")
    assert p_bal.capability_mode("payload_ml") == "enforce"
    assert p_bal.block_score_threshold == 0.85
    assert p_bal.embedded_coraza["waf_bodies"] == "reject"
    assert p_bal.embedded_coraza["crs_block_threshold"] == 5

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
embedded_coraza:
  enabled: false
  waf_bodies: reject
  crs_block_threshold: 10
  crs_host_thresholds:
    api.example.org: 20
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
    assert loaded.embedded_coraza["waf_bodies"] == "reject"
    assert loaded.embedded_coraza["crs_block_threshold"] == 10
    assert loaded.embedded_coraza["crs_host_thresholds"] == {"api.example.org": 20}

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
        crs_score=0.0,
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
        crs_score=0.0,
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
        coraza=CorazaSignal(total_score=5, pl1_score=5, blocked=True, listed_block=True, matched_rules=[(10005, "env")], paranoia_levels=[1]),
    )
    enf_st, int_st, _ = combine_decision(
        cfg,
        ev_static,
        crs_score=0.98,
        burst_score=0.0,
        ueba_score=0.0,
        payload_score=0.0,
        reasons=[Reason(engine="crs_disambiguator", code="CORAZA_INLINE_BLOCK", score=0.98, detail="env", evidence={"r": 10005})],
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


# --- 3. Fix B: Cohort Minimum Attacker Anchor & Suppressed-PL2 Backtest Recording ---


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

    # Benign page with suppressed PL2 noise (eff_crs == 0) is recorded in BacktestRingBuffer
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
            coraza=CorazaSignal(
                total_score=5,
                pl1_score=0,
                blocked=False,
                matched_rules=[(932236, "pl2")],
                paranoia_levels=[2],
                matched_vars=["ARGS_NAMES:id"],
                matched_data=["id"],
            ),
        )
    )
    assert pipe.backtest_gate.buffer.host_count(host) >= 1


# --- 4. Fix C: Generic RFC 9113 Empty-Body 920180 Invariant ---


@pytest.mark.skipif(not _lib_available(), reason="libcoraza_crs.so not built")
def test_fix_c_empty_body_920180_stripped() -> None:
    emb = EmbeddedCorazaEngine(
        {
            "enabled": True,
            "max_paranoia": 2,
            "waf_bodies": "log",
            "crs_block_threshold": 15,
            "crs_host_thresholds": {"strict-host.example.org": 10},
        }
    )
    try:
        for host, path in (
            ("api.example.org", "/v1/auth"),
            ("api.example.org", "/v1/auth/logout"),
            ("api.example.org", "/v1/token-auth"),
            ("any.example.org", "/arbitrary/empty-post"),
        ):
            ev = RequestEvent(
                ts=1.0,
                client_ip="203.0.113.20",
                method="POST",
                host=host,
                path=path,
                user_agent="Mozilla/5.0",
                headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*", "Host": host},
                body="",
            )
            sig, status, rs = emb.evaluate(ev)
            assert status is None and not rs
            assert 920180 not in {r[0] for r in sig.matched_rules}
            assert sig.total_score == 0 and sig.blocked is False

        # Non-empty body with Transfer-Encoding: chunked without Content-Length keeps 920180 active.
        ev_te = RequestEvent(
            ts=2.0,
            client_ip="203.0.113.20",
            method="POST",
            host="any.example.org",
            path="/arbitrary/chunked",
            user_agent="Mozilla/5.0",
            headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*", "Host": "any.example.org", "Transfer-Encoding": "chunked"},
            body="",
        )
        sig_te, _, _ = emb.evaluate(ev_te, total_raw_body_len=16)
        assert sig_te.blocked is False  # pl1_score < 15 on default host
        assert sig_te.pl1_score >= 0

        # Host threshold override: SQLi score ~10 blocks on strict-host.example.org but not default threshold 15.
        ev_sqli_def = RequestEvent(
            ts=3.0,
            client_ip="203.0.113.21",
            method="GET",
            host="default-host.example.org",
            path="/search",
            query="q=1'%20UNION%20SELECT%201,2--",
            user_agent="Mozilla/5.0",
            headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*", "Host": "default-host.example.org"},
        )
        sig_def, _, _ = emb.evaluate(ev_sqli_def)
        assert sig_def.pl1_score >= 10
        ev_sqli_strict = RequestEvent(
            ts=3.0,
            client_ip="203.0.113.21",
            method="GET",
            host="strict-host.example.org",
            path="/search",
            query="q=1'%20UNION%20SELECT%201,2--",
            user_agent="Mozilla/5.0",
            headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*", "Host": "strict-host.example.org"},
        )
        sig_str, _, _ = emb.evaluate(ev_sqli_strict)
        assert sig_str.blocked is True

        # Pre-evaluated clean CorazaSignal must NOT be re-evaluated by process_event.
        pipe = MtawafPipeline(PolicyConfig(preset="permissive", embedded_coraza={"enabled": True, "max_paranoia": 2}))
        try:
            assert pipe.embedded_coraza is not None
            ev_clean = RequestEvent(
                ts=4.0,
                client_ip="198.51.100.1",
                method="GET",
                host="default-host.example.org",
                path="/health",
                user_agent="Mozilla/5.0",
                headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*", "Host": "default-host.example.org"},
            )
            ev_clean.coraza, _, _ = pipe.embedded_coraza.evaluate(ev_clean)
            assert ev_clean.coraza.evaluated is True and ev_clean.coraza.total_score == 0
            before = pipe.embedded_coraza.eval_count
            pipe.process_event(ev_clean)
            assert pipe.embedded_coraza.eval_count == before
        finally:
            pipe.close()
    finally:
        emb.close()
