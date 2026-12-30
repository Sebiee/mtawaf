"""Tests for Engine 2 (Account/JA4 Geo-Velocity, Markov Workflow, Bulk Exfil UEBA)."""

from mtawaf.engines.ueba import UebaEngine, UebaStore
from mtawaf.geo import GeoInfo
from mtawaf.schema import RequestEvent


def _ev(ts: float, ip: str, path: str, *, ja4: str, geo: GeoInfo, bytes_sent: int = 3000) -> RequestEvent:
    return RequestEvent(
        ts=ts,
        client_ip=ip,
        method="GET",
        host="app.example.org",
        path=path,
        status=200,
        bytes_sent=bytes_sent,
        tls_ja4=ja4,
        actor_id="alice@example.org",
        geo=geo,
    )


def test_ueba_vpn_toggle_vs_impossible_travel_takeover():
    ch = GeoInfo(country="US", city="Austin", lat=30.27, lon=-97.74, asn=64500)
    de_vpn = GeoInfo(country="DE", city="Frankfurt", lat=50.11, lon=8.68, asn=24940, is_vpn_or_dc=True)
    pk = GeoInfo(country="PK", city="Karachi", lat=24.86, lon=67.00, asn=9541)

    eng = UebaEngine(UebaStore(":memory:"), cfg={"min_actor_events_for_workflow": 6})
    t = 1_730_000_000.0
    # Establish normal CH workflow
    for i in range(6):
        eng.score_and_update(_ev(t + i * 60, "198.51.100.1", "/login", ja4="ja4_chrome", geo=ch))
        eng.score_and_update(_ev(t + i * 60 + 5, "198.51.100.1", "/whats-new", ja4="ja4_chrome", geo=ch))
        eng.score_and_update(_ev(t + i * 60 + 10, "198.51.100.1", "/forms/1", ja4="ja4_chrome", geo=ch))

    # Benign VPN toggle CH -> DE in 10m with SAME JA4 -> low score (<0.5)
    sc_vpn, reasons_vpn = eng.score_and_update(_ev(t + 1000, "203.0.113.50", "/whats-new", ja4="ja4_chrome", geo=de_vpn))
    assert sc_vpn < 0.50
    assert any(r.code == "IMPOSSIBLE_TRAVEL_SAME_JA4" for r in reasons_vpn)

    # Impossible travel CH/DE -> PK in 25m with NEW JA4 + /api/export-all + 40 MiB -> compounded takeover!
    sc_atk, reasons_atk = eng.score_and_update(
        _ev(t + 2500, "203.0.113.90", "/api/export-all", ja4="ja4_python", geo=pk, bytes_sent=40_000_000)
    )
    assert sc_atk >= 0.85
    codes = {r.code for r in reasons_atk}
    assert "IMPOSSIBLE_TRAVEL_NEW_DEVICE" in codes
    assert "WORKFLOW_SENSITIVE_JUMP" in codes
    assert "BULK_DATA_EXFIL" in codes
    assert "ACCOUNT_TAKEOVER_COMPOUND" in codes


def test_websocket_101_does_not_trigger_bulk_exfil_or_poison_baseline():
    ch = GeoInfo(country="US", city="Austin", lat=30.27, lon=-97.74, asn=64500)
    eng = UebaEngine(UebaStore(":memory:"), cfg={"min_actor_events_for_workflow": 10})
    t = 1_730_000_000.0
    for i in range(12):
        eng.score_and_update(_ev(t + i, "198.51.100.2", "/api/items", ja4="ja4_c", geo=ch, bytes_sent=1500))

    ws_ev = RequestEvent(
        ts=t + 20,
        client_ip="198.51.100.2",
        method="GET",
        host="app.example.org",
        path="/ws",
        status=101,
        bytes_sent=20_000_000,
        tls_ja4="ja4_c",
        actor_id="alice@example.org",
        geo=ch,
    )
    sc, reasons = eng.score_and_update(ws_ev)
    assert sc < 0.30
    assert not any(r.code == "BULK_DATA_EXFIL" for r in reasons)
    prof = eng.store.get_actor(ws_ev.entity_key)
    assert prof.bytes_n == 12
    assert prof.bytes_max == 1500


def test_learned_host_novel_session_anomaly_catches_cold_start_attacker():
    ch = GeoInfo(country="US", city="Austin", lat=30.27, lon=-97.74, asn=64500, is_vpn_or_dc=False)
    dc = GeoInfo(country="DE", city="Frankfurt", lat=50.11, lon=8.68, asn=14061, is_vpn_or_dc=True)
    eng = UebaEngine(UebaStore(":memory:"))
    t = 1_730_000_000.0

    # Warm up host model on 240 normal CH requests to common routes
    common_routes = ["/home", "/api/v1/tickets", "/api/v1/signshow", "/api/v1/taskbar"]
    for i in range(240):
        ev = RequestEvent(
            ts=t + i,
            client_ip=f"198.51.100.{10 + (i % 5)}",
            method="GET",
            host="tickets.example.org",
            path=common_routes[i % len(common_routes)],
            status=200,
            bytes_sent=2000,
            client_kind="regular",
            geo=ch,
        )
        eng.score_and_update(ev, persist=True, is_baseline=True)

    # 1. Normal new external user hitting common routes -> 0.0
    for j, rt in enumerate(common_routes):
        ev_ok = RequestEvent(
            ts=t + 500 + j,
            client_ip="198.51.100.200",
            method="GET",
            host="tickets.example.org",
            path=rt,
            status=200,
            client_kind="other",
            geo=ch,
        )
        sc_ok, _ = eng.score_and_update(ev_ok, persist=True)
        assert sc_ok == 0.0

    # 2. 2-request /robots.txt + /sitemap.xml bot -> 0.0 (below min_routes=4)
    for j, rt in enumerate(["/robots.txt", "/sitemap.xml"]):
        ev_bot = RequestEvent(
            ts=t + 600 + j,
            client_ip="203.0.113.201",
            method="GET",
            host="tickets.example.org",
            path=rt,
            status=404,
            client_kind="other",
            geo=dc,
        )
        sc_bot, _ = eng.score_and_update(ev_bot, persist=True)
        assert sc_bot == 0.0

    # 3. Cold-start datacenter attacker chaining unseen write + error routes -> caught!
    atk_seq = [
        ("POST", "/api/v1/signin", 401),
        ("GET", "/api/v1/packages", 200),
        ("POST", "/api/v1/packages", 302),
        ("POST", "/api/v1/users/password_reset", 422),
        ("POST", "/api/v1/users", 201),
        ("GET", "/poc_deadbeef.txt", 404),
    ]
    scores = []
    codes = set()
    for j, (m, p, st) in enumerate(atk_seq):
        ev_atk = RequestEvent(
            ts=t + 700 + j * 3,
            client_ip="203.0.113.250",
            method=m,
            host="tickets.example.org",
            path=p,
            status=st,
            client_kind="other",
            geo=dc,
        )
        sc, rs = eng.score_and_update(ev_atk, persist=True)
        scores.append(sc)
        codes.update(r.code for r in rs)

    assert "HOST_NOVEL_SESSION_ANOMALY" in codes
    assert max(scores) >= 0.52
    assert max(scores) < 0.85  # never auto-blocks on novelty alone


def test_host_model_normal_route_size_suppresses_attachment_fp():
    ch = GeoInfo(country="US", city="Austin", lat=30.27, lon=-97.74, asn=64500)
    eng = UebaEngine(UebaStore(":memory:"), cfg={"min_actor_events_for_workflow": 10})
    t = 1_730_000_000.0

    # Host baseline (from another user bob) learns that /api/v1/attachment/{id} routinely serves 3 MiB files
    for i in range(5):
        bev = _ev(t + i, "198.51.100.5", f"/api/v1/attachment/{i}", ja4="ja4_a", geo=ch, bytes_sent=3_100_000)
        bev.actor_id = "bob@example.org"
        eng.score_and_update(bev, persist=True, is_baseline=True)
    # Actor alice normally fetches 2 KB JSON endpoints, then downloads a 3.2 MiB attachment -> suppressed!
    for i in range(30):
        eng.score_and_update(_ev(t + 100 + i, "198.51.100.6", "/api/v1/items", ja4="ja4_b", geo=ch, bytes_sent=2000))
    sc_att, rs_att = eng.score_and_update(
        _ev(t + 200, "198.51.100.6", "/api/v1/attachment/99", ja4="ja4_b", geo=ch, bytes_sent=3_200_000)
    )
    assert not any(r.code == "BULK_DATA_EXFIL" for r in rs_att)

    # Unseen /export/all with 50 MiB still triggers BULK_DATA_EXFIL
    sc_exp, rs_exp = eng.score_and_update(
        _ev(t + 210, "198.51.100.6", "/export/all", ja4="ja4_b", geo=ch, bytes_sent=50_000_000)
    )
    assert sc_exp >= 0.64
    assert any(r.code == "BULK_DATA_EXFIL" for r in rs_exp)


def test_top_k_surprisal_resists_benign_get_padding_and_earned_trust():
    from mtawaf.pipeline import MtawafPipeline
    from mtawaf.policy import PolicyConfig

    ch = GeoInfo(country="US", city="Austin", lat=30.27, lon=-97.74, asn=64500, is_vpn_or_dc=False)
    dc = GeoInfo(country="DE", city="Frankfurt", lat=50.11, lon=8.68, asn=14061, is_vpn_or_dc=True)

    p = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    baseline = [
        RequestEvent(
            ts=t + i,
            client_ip=f"198.51.100.{10 + (i % 4)}",
            method="GET",
            host="tickets.example.org",
            path="/",
            status=200,
            bytes_sent=1500,
            client_kind="regular",
            geo=ch,
        )
        for i in range(250)
    ]
    p.calibrate_benign(baseline)

    # Normal user earns "regular" after 10 clean GET / requests
    for i in range(12):
        ev_u = RequestEvent(ts=t + 300 + i, client_ip="198.51.100.99", method="GET", host="tickets.example.org", path="/", status=200, geo=ch)
        p.process_event(ev_u)
    assert ("198.51.100.99", "tickets.example.org") in p._earned_regular
    assert p._earned_regular[("198.51.100.99", "tickets.example.org")][0] >= 10

    # Attacker pads with 5 benign GET / requests, then chains rare writes + errors -> STILL caught & never earns regular!
    seq = [
        ("GET", "/", 200),
        ("GET", "/", 200),
        ("GET", "/", 200),
        ("GET", "/", 200),
        ("GET", "/", 200),
        ("POST", "/api/v1/signin", 401),
        ("GET", "/api/v1/packages", 200),
        ("POST", "/api/v1/packages", 302),
        ("POST", "/api/v1/users/password_reset", 422),
        ("POST", "/api/v1/users", 201),
        ("GET", "/poc_deadbeef.txt", 404),
    ]
    caught = False
    for j, (m, path, st) in enumerate(seq):
        ev_a = RequestEvent(
            ts=t + 500 + j * 2,
            client_ip="203.0.113.250",
            method=m,
            host="tickets.example.org",
            path=path,
            status=st,
            geo=dc,
        )
        dec = p.process_event(ev_a)
        if any(r.code == "HOST_NOVEL_SESSION_ANOMALY" for r in dec.reasons):
            caught = True
    assert caught
    assert p._earned_regular[("203.0.113.250", "tickets.example.org")][0] < 10
