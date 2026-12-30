"""Tests for v0.5.1 IDOR/capability/entropy refinements, persistent earned trust, and clean REST sync novelty guard."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from mtawaf.engines.burst_abuse import BurstAbuseTracker, RouteBaselineStore
from mtawaf.engines.ueba import UebaEngine, UebaStore
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, GeoInfo, RequestEvent


def _sha256_id(n: int) -> str:
    return hashlib.sha256(f"patient-{n}".encode("utf-8")).hexdigest()


def test_opaque_sha256_rest_sync_allowed_with_zero_errors():
    tracker = BurstAbuseTracker()
    t = 1_730_000_000.0
    for i in range(30):
        oid = _sha256_id(i)
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="198.51.100.46",
            method="GET" if i % 2 == 0 else "POST",
            host="app.example.org",
            path=f"/api/v1/depts/260/records/{oid}/forms",
            route_template="/api/v1/depts/{id}/records/{id}/forms",
            extracted_resource_id=oid,
            status=200 if i % 2 == 0 else 201,
        )
        sc, rs = tracker.score_and_update(ev)
        assert sc == 0.0
        assert not rs


def test_opaque_sha256_probing_with_errors_triggers_idor_enum():
    tracker = BurstAbuseTracker()
    t = 1_730_000_000.0
    codes: set[str] = set()
    max_sc = 0.0
    for i in range(20):
        oid = _sha256_id(1000 + i)
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="203.0.113.44",
            method="GET",
            host="app.example.org",
            path=f"/api/patients/{oid}",
            route_template="/api/patients/{id}",
            extracted_resource_id=oid,
            status=404 if i % 4 == 0 else 200,
        )
        sc, rs = tracker.score_and_update(ev)
        max_sc = max(max_sc, sc)
        codes.update(r.code for r in rs)
    assert "IDOR_ENUMERATION" in codes
    assert max_sc >= 0.70


def test_cold_start_sequential_patch_steps_up_instead_of_throttle():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    seen_tiers: set[DecisionTier] = set()
    seen_codes: set[str] = set()
    for i in range(1, 21):
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="198.51.100.77",
            method="PATCH",
            host="app.example.org",
            path=f"/patient/{i}",
            route_template="/patient/{id}",
            extracted_resource_id=str(i),
            status=200,
        )
        dec = pipe.process_event(ev)
        seen_tiers.add(dec.intended_tier)
        seen_codes.update(r.code for r in dec.reasons)
    assert "IDOR_SEQUENTIAL_WRITE_BURST" in seen_codes
    assert DecisionTier.STEP_UP in seen_tiers
    assert DecisionTier.THROTTLE not in seen_tiers
    assert DecisionTier.BLOCK not in seen_tiers


def test_capability_granted_sequential_patch_is_allowed():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    auth_hdr = {"authorization": "Bearer tok-nurse-alice"}
    # Listing response grants capability over patient IDs 1..20
    list_ev = RequestEvent(
        ts=t,
        client_ip="198.51.100.55",
        actor_id="nurse-alice",
        method="GET",
        host="app.example.org",
        path="/patient",
        headers=auth_hdr,
        status=200,
        response_body=json.dumps({"patients": [{"id": i} for i in range(1, 21)]}),
    )
    pipe.process_event(list_ev)

    for i in range(1, 21):
        ev = RequestEvent(
            ts=t + 10.0 + i * 2.0,
            client_ip="198.51.100.55",
            actor_id="nurse-alice",
            method="PATCH",
            host="app.example.org",
            path=f"/patient/{i}",
            route_template="/patient/{id}",
            extracted_resource_id=str(i),
            headers=auth_hdr,
            status=200,
        )
        dec = pipe.process_event(ev)
        assert dec.intended_tier == DecisionTier.ALLOW
        assert not any("IDOR" in r.code for r in dec.reasons)


def test_regular_partner_sequential_patch_raises_route_cardinality_baseline():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    for i in range(1, 21):
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="198.51.100.88",
            method="PATCH",
            host="app.example.org",
            path=f"/patient/{i}",
            route_template="/patient/{id}",
            extracted_resource_id=str(i),
            status=200,
            client_kind="regular",
        )
        dec = pipe.process_event(ev)
        assert dec.intended_tier == DecisionTier.ALLOW
    assert pipe.route_baselines.max_expected_ids("app.example.org", "/patient/{id}") >= 20


def test_cold_start_sequential_get_triggers_idor_enum():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    seen_tiers: set[DecisionTier] = set()
    seen_codes: set[str] = set()
    for i in range(20):
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="203.0.113.99",
            method="GET",
            host="app.example.org",
            path=f"/api/records/{1000 + i}",
            route_template="/api/records/{id}",
            extracted_resource_id=str(1000 + i),
            status=200,
        )
        dec = pipe.process_event(ev)
        seen_tiers.add(dec.intended_tier)
        seen_codes.update(r.code for r in dec.reasons)
    assert "IDOR_ENUMERATION" in seen_codes
    assert DecisionTier.THROTTLE in seen_tiers


def test_earned_regular_rare_route_persists_and_revokes(tmp_path: Path):
    db = tmp_path / "state.sqlite"
    ch = GeoInfo(country="US", city="Austin", lat=30.27, lon=-97.74, asn=64500, is_vpn_or_dc=False)
    dc = GeoInfo(country="DE", city="Frankfurt", lat=50.11, lon=8.68, asn=14061, is_vpn_or_dc=True)
    t = 1_730_000_000.0

    p1 = MtawafPipeline(PolicyConfig(shadow_mode=True, state_db_path=str(db)))
    baseline = [
        RequestEvent(
            ts=t + i,
            client_ip=f"198.51.100.{10 + (i % 6)}",
            method="GET",
            host="app.example.org",
            path="/home",
            status=200,
            client_kind="regular",
            geo=ch,
        )
        for i in range(250)
    ]
    p1.calibrate_benign(baseline)

    # 26 clean 2xx requests on a rare REST route -> promotes partner to regular via clean_rare >= 25
    for i in range(26):
        ev = RequestEvent(
            ts=t + 300 + i * 2.0,
            client_ip="198.51.100.200",
            method="POST",
            host="app.example.org",
            path="/rest/sync",
            status=200,
            geo=dc,
        )
        p1.process_event(ev)
    assert p1._earned_regular[("198.51.100.200", "app.example.org")][2] >= 25
    p1.close()

    # Reload from SQLite -> promoted trust must survive restart
    p2 = MtawafPipeline(PolicyConfig(shadow_mode=True, state_db_path=str(db)))
    ev_check = RequestEvent(
        ts=t + 900,
        client_ip="198.51.100.200",
        method="GET",
        host="app.example.org",
        path="/rest/sync",
        status=200,
        geo=dc,
    )
    p2._enrich_event(ev_check)
    assert ev_check.client_kind == "regular"

    # A single 404/bad signal immediately revokes promoted regular status
    ev_bad = RequestEvent(
        ts=t + 905,
        client_ip="198.51.100.200",
        method="GET",
        host="app.example.org",
        path="/rest/missing",
        status=404,
        geo=dc,
    )
    p2.process_event(ev_bad)
    ev_after = RequestEvent(
        ts=t + 910,
        client_ip="198.51.100.200",
        method="GET",
        host="app.example.org",
        path="/rest/sync",
        status=200,
        geo=dc,
    )
    p2._enrich_event(ev_after)
    assert ev_after.client_kind == "other"
    p2.close()


def test_host_novel_session_allows_single_prefix_zero_error_rest_sync():
    ch = GeoInfo(country="US", city="Austin", lat=30.27, lon=-97.74, asn=64500, is_vpn_or_dc=False)
    dc = GeoInfo(country="DE", city="Frankfurt", lat=50.11, lon=8.68, asn=14061, is_vpn_or_dc=True)
    eng = UebaEngine(UebaStore(":memory:"), cfg={})
    t = 1_730_000_000.0
    for i in range(250):
        eng.score_and_update(
            RequestEvent(
                ts=t + i * 5.0,
                client_ip=f"198.51.100.{10 + (i % 6)}",
                method="GET",
                host="app.example.org",
                path="/home",
                status=200,
                client_kind="regular",
                geo=ch,
            ),
            persist=True,
            is_baseline=True,
        )

    # Single-prefix zero-error REST sync (200/201) -> no HOST_NOVEL_SESSION_ANOMALY
    sync_seq = [
        ("POST", "/rest/auth", 200),
        ("POST", "/rest/patients", 201),
        ("PUT", "/rest/patients/abc123", 200),
        ("GET", "/rest/patients/abc123/forms", 200),
    ]
    for j, (m, p, st) in enumerate(sync_seq):
        sc, rs = eng.score_and_update(
            RequestEvent(
                ts=t + 2000 + j * 2.0,
                client_ip="198.51.100.16",
                method=m,
                host="app.example.org",
                path=p,
                status=st,
                geo=dc,
            ),
            persist=True,
        )
        assert not any(r.code == "HOST_NOVEL_SESSION_ANOMALY" for r in rs), f"unexpected FP on {m} {p}: {rs}"
        assert sc == 0.0

    # Multi-prefix rare writes from rare origin -> STILL flagged
    multi_seq = [
        ("POST", "/alpha/create", 200),
        ("POST", "/beta/update", 200),
        ("GET", "/gamma/list", 200),
        ("GET", "/delta/info", 200),
    ]
    caught_multi = False
    for j, (m, p, st) in enumerate(multi_seq):
        _, rs = eng.score_and_update(
            RequestEvent(
                ts=t + 3000 + j * 2.0,
                client_ip="203.0.113.201",
                method=m,
                host="app.example.org",
                path=p,
                status=st,
                geo=dc,
            ),
            persist=True,
        )
        if any(r.code == "HOST_NOVEL_SESSION_ANOMALY" for r in rs):
            caught_multi = True
    assert caught_multi
