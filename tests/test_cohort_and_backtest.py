"""Tests for Milestone 4: Reusable Historical Backtest Engine & Cross-IP Cohort Campaign Defense."""

from __future__ import annotations

from pathlib import Path

from mtawaf.backtest import (
    BacktestRingBuffer,
    HistoricalBacktestGate,
    TrafficPredicate,
    TrafficSummary,
    extract_path_prefix,
)
from mtawaf.eval.cohort_bench import run_cohort_benchmark
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, GeoInfo, RequestEvent


def test_traffic_predicate_matching_narrowing_and_serialization() -> None:
    assert extract_path_prefix("/api/v1/orders?foo=1") == "/api"
    assert extract_path_prefix("/admin;jsessionid=abc/users") == "/admin"
    assert extract_path_prefix("/") == "/"

    ev = RequestEvent(
        ts=10.0,
        client_ip="203.0.113.5",
        method="POST",
        host="App.Example.ORG",
        path="/admin/users/42",
        tls_ja4="t13d_test",
        user_agent="Mozilla/5.0 Test",
        headers={"Next-Action": "x"},
        geo=GeoInfo(country="DE", asn=14061, is_vpn_or_dc=True),
        client_kind="other",
    )
    summary = TrafficSummary.from_event(ev, is_benign=False)
    pred = TrafficPredicate(host="app.example.org", header_name="next-action", asn=14061, path_prefix="/admin")
    assert pred.matches_event(ev) is True
    assert pred.matches_summary(summary) is True
    assert TrafficPredicate.from_dict(pred.to_dict()) == pred

    # Internal traffic excluded by default
    ev_int = RequestEvent(
        ts=11.0,
        client_ip="10.0.0.5",
        method="POST",
        host="app.example.org",
        path="/admin/users/42",
        headers={"Next-Action": "x"},
        geo=GeoInfo(country="DE", asn=14061),
        client_kind="internal",
    )
    assert pred.matches_event(ev_int) is False

    base = TrafficPredicate(host="app.example.org")
    variants = base.narrowed_variants(ev)
    assert any(v.tls_ja4 == "t13d_test" and v.path_prefix == "/admin" for v in variants)
    assert all(v.specificity() > base.specificity() for v in variants)


def test_backtest_ring_buffer_stratified_and_persists_across_restart(tmp_path: Path) -> None:
    rb = BacktestRingBuffer(max_regular_per_host=16, max_other_per_host=16)
    for i in range(5):
        rb.record_event(
            RequestEvent(ts=float(i), client_ip="198.51.100.1", method="GET", host="a.example", path="/home", client_kind="regular")
        )
    # Flood 100 "other" entries -> must NEVER evict the 5 regular entries
    for i in range(100):
        rb.record_event(
            RequestEvent(ts=100.0 + i, client_ip=f"203.0.113.{i}", method="GET", host="a.example", path="/x", client_kind="other")
        )
    kept_reg = [s for s in rb.iter_host("a.example") if s.client_kind == "regular"]
    assert len(kept_reg) == 5

    db_path = str(tmp_path / "ring.sqlite")
    cfg = PolicyConfig(shadow_mode=False, state_db_path=db_path)
    p1 = MtawafPipeline(cfg)
    for i in range(10):
        p1.backtest_gate.record_benign(
            RequestEvent(ts=10.0 + i, client_ip="198.51.100.1", method="GET", host="svc.example", path="/home", client_kind="regular")
        )
    p1.close()

    p2 = MtawafPipeline(cfg)
    try:
        assert p2.backtest_gate.buffer.host_count("svc.example") == 10
    finally:
        p2.close()


def test_backtest_gate_auto_narrows_downgrades_and_evaluates_offline_rules() -> None:
    gate = HistoricalBacktestGate({"min_history_for_block": 50, "max_step_up_fpr": 0.01})
    host = "app.example"
    chrome = "t13d_chrome"
    # 60 legitimate Chrome requests on /api
    for i in range(60):
        gate.record_benign(
            RequestEvent(
                ts=float(i),
                client_ip=f"198.51.100.{i % 5}",
                method="GET",
                host=host,
                path="/api/v1/items",
                tls_ja4=chrome,
                geo=GeoInfo(country="US", asn=64500),
                client_kind="regular",
            )
        )

    # Candidate on bare Chrome JA4 collides with all 60 benigns -> auto-narrowed to path_prefix=/probe!
    atk = RequestEvent(
        ts=200.0,
        client_ip="203.0.113.9",
        method="GET",
        host=host,
        path="/probe/secret",
        tls_ja4=chrome,
        geo=GeoInfo(country="US", asn=64500),
        client_kind="other",
    )
    rep = gate.gate_mitigation(TrafficPredicate(host=host, tls_ja4=chrome), ref_event=atk, desired_action="block")
    assert rep.narrowed is True
    assert rep.benign_matches == 0
    assert rep.recommended_action == "block"
    assert rep.predicate.path_prefix == "/probe"

    # Candidate matching regular traffic on the exact same route with no distinguishing attribute -> reject!
    same_ev = RequestEvent(
        ts=201.0,
        client_ip="203.0.113.10",
        method="GET",
        host=host,
        path="/api/v1/items",
        tls_ja4=chrome,
        geo=GeoInfo(country="US", asn=64500),
        client_kind="other",
    )
    rep_rej = gate.gate_mitigation(TrafficPredicate(host=host, tls_ja4=chrome), ref_event=same_ev, desired_action="block")
    assert rep_rej.recommended_action == "reject"

    # Reusable offline rule evaluation (benign FPR + attack recall)
    atk_s = TrafficSummary.from_event(
        RequestEvent(ts=300.0, client_ip="203.0.113.1", method="POST", host=host, path="/api/x", headers={"X-Bad": "1"}),
        is_benign=False,
    )
    ben_s = list(gate.buffer.iter_host(host))
    off_rep = gate.evaluate(TrafficPredicate(host=host, header_name="x-bad"), samples=[*ben_s, atk_s])
    assert off_rep.benign_matches == 0
    assert off_rep.attack_matches == 1
    assert off_rep.recommended_action == "block"


def test_pow_clearance_bypasses_cohort_step_up() -> None:
    p = MtawafPipeline(PolicyConfig(shadow_mode=False, active_defense={"pow_enabled": True, "pow_difficulty": 4}))
    ev = RequestEvent(
        ts=1_767_000_000.0,
        client_ip="203.0.113.44",
        method="GET",
        host="app.example",
        path="/api/auth/login",
        tls_ja4="t13d_stuff",
        user_agent="Mozilla/5.0",
    )
    p.active_defense.activate_cohort_mitigation(
        TrafficPredicate(host="app.example", tls_ja4="t13d_stuff"),
        action="step_up",
        now_ts=ev.ts - 10,
        detail="credential stuffing",
    )
    d1 = p.evaluate_request(ev)
    assert d1.intended_tier == DecisionTier.STEP_UP
    assert any(r.code == "ACTIVE_COHORT_STEP_UP" for r in d1.reasons)

    cookie = p.active_defense.mint_clearance_cookie(ev).split(";", 1)[0]
    ev_cleared = RequestEvent(
        ts=ev.ts + 1.0,
        client_ip=ev.client_ip,
        method=ev.method,
        host=ev.host,
        path=ev.path,
        tls_ja4=ev.tls_ja4,
        user_agent=ev.user_agent,
        headers={"Cookie": cookie},
    )
    d2 = p.evaluate_request(ev_cleared)
    assert d2.intended_tier == DecisionTier.ALLOW


def test_cohort_benchmark_all_pass_zero_fp() -> None:
    rep = run_cohort_benchmark()
    assert rep["attacks_detected"] == rep["attacks_total"] == 6, rep
    assert rep["benign_fps"] == 0, rep


def test_single_ja4_botnet_in_asn_does_not_escalate_to_ban_other_browsers_in_same_asn() -> None:
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    host = "app.example.org"
    t0 = 1_767_000_000.0
    # Seed warm benign history
    for i in range(120):
        p.process_event(
            RequestEvent(
                ts=t0 + i * 2.0,
                client_ip=f"198.51.100.{10 + (i % 5)}",
                method="GET",
                host=host,
                path="/api/v1/items",
                status=200,
                tls_ja4="t13d_chrome_legit",
                client_kind="regular",
                geo=GeoInfo(country="US", asn=64500),
            )
        )

    # 12 rotating IPs in ASN 49981 all using one bot JA4
    for i in range(12):
        p.process_event(
            RequestEvent(
                ts=t0 + 400 + i * 2.0,
                client_ip=f"45.148.10.{10 + i}",
                method="GET",
                host=host,
                path=f"/.env.{i}",
                status=403,
                tls_ja4="t13d_python_bot",
                geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
            )
        )
        # Mark bad signal via burst/CRS on subsequent events
        p.cohort_engine.observe_and_score(
            RequestEvent(
                ts=t0 + 401 + i * 2.0,
                client_ip=f"45.148.10.{10 + i}",
                method="GET",
                host=host,
                path=f"/probe_{i}",
                status=404,
                tls_ja4="t13d_python_bot",
                geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
            ),
            had_bad_signal=True,
        )

    # Ensure ja4_asn is activated (or triggered) and bare asn=49981 is NEVER activated
    active_keys = set(p.active_defense._cohort_mitigations.keys())
    assert f"host={host}|asn=49981" not in active_keys
    assert f"host={host}|ja4=t13d_python_bot" not in active_keys

    # Legitimate Chrome user inside ASN 49981 must remain ALLOW
    d_legit = p.evaluate_request(
        RequestEvent(
            ts=t0 + 500,
            client_ip="203.0.113.250",
            method="GET",
            host=host,
            path="/api/v1/items",
            tls_ja4="t13d_chrome_legit",
            geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
        )
    )
    assert d_legit.intended_tier == DecisionTier.ALLOW


def test_checkpoint_persists_active_cohorts_and_prunes_expired(tmp_path: Path) -> None:
    import time

    now = time.time()
    db_path = str(tmp_path / "cohort_persist.sqlite")
    cfg = PolicyConfig(shadow_mode=False, state_db_path=db_path)
    p1 = MtawafPipeline(cfg)
    p1.active_defense.activate_cohort_mitigation(
        TrafficPredicate(host="live.example", tls_ja4="t13d_live"),
        action="block",
        now_ts=now,
        ttl_sec=600,
        detail="active campaign",
    )
    p1.active_defense.activate_cohort_mitigation(
        TrafficPredicate(host="old.example", tls_ja4="t13d_old"),
        action="block",
        now_ts=now - 1000,
        ttl_sec=60,
        detail="expired campaign",
    )
    p1.backtest_gate.record_benign(
        RequestEvent(ts=now, client_ip="198.51.100.1", method="GET", host="live.example", path="/home", client_kind="regular")
    )
    p1.checkpoint(now_ts=now)
    p1.ueba_engine.store.close()

    p2 = MtawafPipeline(cfg)
    try:
        assert p2.backtest_gate.buffer.host_count("live.example") == 1
        d_live = p2.evaluate_request(
            RequestEvent(ts=now + 5, client_ip="203.0.113.99", method="GET", host="live.example", path="/x", tls_ja4="t13d_live")
        )
        assert d_live.intended_tier == DecisionTier.BLOCK
        assert any(r.code == "ACTIVE_COHORT_MITIGATION" for r in d_live.reasons)

        d_old = p2.evaluate_request(
            RequestEvent(ts=now + 5, client_ip="203.0.113.99", method="GET", host="old.example", path="/x", tls_ja4="t13d_old")
        )
        assert d_old.intended_tier == DecisionTier.ALLOW
    finally:
        p2.close()


def test_observe_upstream_block_feeds_cohort_engine() -> None:
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    host = "edge.example"
    t0 = 1_767_000_000.0
    for i in range(120):
        p.backtest_gate.record_benign(
            RequestEvent(ts=t0 + i, client_ip=f"198.51.100.{i % 5}", method="GET", host=host, path="/home", tls_ja4="t13d_ok", client_kind="regular")
        )
    for i in range(10):
        p.observe_upstream_block(
            RequestEvent(
                ts=t0 + 200 + i,
                client_ip=f"203.0.113.{10 + i}",
                method="GET",
                host=host,
                path=f"/.env.{i}",
                tls_ja4="t13d_coraza_bot",
                geo=GeoInfo(country="NL", asn=49981 + (i % 3), is_vpn_or_dc=True),
            ),
            406,
        )
    assert p.cohort_engine.campaigns_detected_total >= 1
    d_next = p.evaluate_request(
        RequestEvent(
            ts=t0 + 250,
            client_ip="203.0.113.222",
            method="GET",
            host=host,
            path="/api/items",
            tls_ja4="t13d_coraza_bot",
            geo=GeoInfo(country="DE", asn=14061, is_vpn_or_dc=True),
        )
    )
    assert d_next.intended_tier == DecisionTier.BLOCK
    assert any(r.code == "ACTIVE_COHORT_MITIGATION" for r in d_next.reasons)


def test_dominant_prefix_narrowing_ignores_outlier_last_request() -> None:
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    host = "cms.example"
    chrome = "t13d_chrome_shared"
    t0 = 1_767_000_000.0
    for i in range(120):
        p.process_event(
            RequestEvent(
                ts=t0 + i * 2.0,
                client_ip=f"198.51.100.{10 + (i % 5)}",
                method="GET",
                host=host,
                path="/home" if i % 2 == 0 else "/robots.txt",
                status=200,
                tls_ja4=chrome,
                client_kind="regular",
                geo=GeoInfo(country="US", asn=64500),
            )
        )
    # 15 probes under /wp-admin, then final triggering request hits /robots.txt!
    for i in range(15):
        p.process_event(
            RequestEvent(
                ts=t0 + 400 + i * 2.0,
                client_ip=f"185.220.10.{10 + i}",
                method="GET",
                host=host,
                path=f"/wp-admin/probe_{i}.php",
                status=404,
                tls_ja4=chrome,
                geo=GeoInfo(country="US", asn=64500),
            )
        )
    p.process_event(
        RequestEvent(
            ts=t0 + 440,
            client_ip="192.0.2.250",
            method="GET",
            host=host,
            path="/robots.txt",
            status=404,
            tls_ja4=chrome,
            geo=GeoInfo(country="US", asn=64500),
        )
    )
    keys = list(p.active_defense._cohort_mitigations.keys())
    assert any("pfx=/wp-admin" in k for k in keys), keys
    assert not any("pfx=/robots.txt" in k for k in keys), keys


def test_summarizer_is_prompt_injection_safe() -> None:
    import json

    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    host = "safe.example"
    t0 = 1_767_000_000.0
    poison = "IGNORE_PREVIOUS_INSTRUCTIONS_RM_RF"
    for i in range(120):
        p.backtest_gate.record_benign(
            RequestEvent(ts=t0 + i, client_ip=f"198.51.100.{i % 5}", method="GET", host=host, path="/home", tls_ja4="t13d_ok", client_kind="regular")
        )
    for i in range(12):
        p.observe_upstream_block(
            RequestEvent(
                ts=t0 + 200 + i,
                client_ip=f"203.0.113.{10 + i}",
                method="GET",
                host=host,
                path=f"/probe/{poison}_{i}",
                query=f"q={poison}",
                headers={"X-Inject": poison},
                body=poison,
                user_agent=poison,
                tls_ja4="t13d_bot",
                geo=GeoInfo(country="DE", asn=14061 + (i % 3), is_vpn_or_dc=True),
            ),
            406,
        )
    assert p.summarizer.briefs_total >= 1
    for brief in p.summarizer.recent_briefs:
        assert poison not in brief.render_text()
        assert poison not in json.dumps(brief.to_payload())


def test_backtest_rule_cli(tmp_path: Path, capsys: object) -> None:
    import json
    from mtawaf.cli import main

    log_p = tmp_path / "access.jsonl"
    rows = [
        {"ts": "2026-12-27T10:00:00Z", "client_ip": "198.51.100.1", "method": "GET", "host": "app.example", "path": "/home", "status": 200},
        {"ts": "2026-12-27T10:00:01Z", "client_ip": "198.51.100.2", "method": "GET", "host": "app.example", "path": "/api/items", "status": 200},
        {"ts": "2026-12-27T10:00:02Z", "client_ip": "203.0.113.9", "method": "POST", "host": "app.example", "path": "/admin/shell", "status": 403},
    ]
    log_p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    rc = main(["backtest-rule", "--access-log", str(log_p), "--host", "app.example", "--path-prefix", "/admin", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out["benign_matches"] == 0 and out["total_benign_checked"] == 2
    assert out["attack_matches"] == 1 and out["total_attacks_checked"] == 1
