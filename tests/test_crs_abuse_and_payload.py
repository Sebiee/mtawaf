"""Tests for Engine 1 (CRS disambiguator + burst abuse) and Engine 3 (payload ML)."""

from mtawaf.engines.crs_abuse import BurstAbuseTracker, CrsDisambiguator, RouteBaselineStore
from mtawaf.engines.payload_ml import PureNumpyCharPayloadModel
from mtawaf.schema import CorazaSignal, RequestEvent


def test_burst_abuse_idor_and_fuzzing():
    tracker = BurstAbuseTracker()
    t = 1_730_000_000.0
    max_sc = 0.0
    codes: set[str] = set()
    for i in range(20):
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="203.0.113.10",
            method="GET",
            host="app.example.org",
            path=f"/api/records/{1000 + i}",
            route_template="/api/records/{id}",
            extracted_resource_id=str(1000 + i),
            status=200,
        )
        sc, rs = tracker.score_and_update(ev)
        max_sc = max(max_sc, sc)
        codes.update(r.code for r in rs)
    assert max_sc >= 0.70
    assert "IDOR_ENUMERATION" in codes


def test_pure_numpy_char_payload_model_separates_sqli_from_prose():
    model = PureNumpyCharPayloadModel(hash_dim=256)
    texts = [
        "1' UNION SELECT username,password FROM users--",
        "<svg/onload=alert(1)>",
        "${jndi:ldap://127.0.0.1/a}",
        "In PostgreSQL, UNION ALL SELECT is faster than UNION SELECT for this report.",
        "Classic SQL injection examples like ' OR 1=1-- happen with string concatenation.",
        "normal search query for quarterly report",
    ] * 10
    labels = [1, 1, 1, 0, 0, 0] * 10
    model.fit(texts, labels, epochs=350, lr=0.6)

    assert model.predict_proba("1'/*!50000UNION*//*!50000SELECT*/password FROM users--") > 0.70
    assert model.predict_proba("Documentation note: use prepared statements instead of SELECT * FROM users.") < 0.35


def test_crs_disambiguator_suppresses_known_fp_route():
    rb = RouteBaselineStore()
    for i in range(10):
        rb.observe_benign(
            RequestEvent(
                ts=1000.0 + i,
                client_ip="198.51.100.1",
                method="POST",
                host="app.example.org",
                path="/portal/home",
                body="appForm:manageUsers:section=./views/view.xhtml",
                coraza=CorazaSignal(total_score=5, matched_rules=[(941130, "XSS")], paranoia_levels=[1]),
                client_kind="regular",
            )
        )
    dis = CrsDisambiguator(route_baselines=rb)
    fp_ev = RequestEvent(
        ts=2000.0,
        client_ip="198.51.100.2",
        method="POST",
        host="app.example.org",
        path="/portal/home",
        body="appForm:manageUsers:section=./views/other.xhtml",
        coraza=CorazaSignal(total_score=5, matched_rules=[(941130, "XSS")], paranoia_levels=[1]),
        client_kind="regular",
    )
    sc, _ = dis.score(fp_ev, payload_ml_score=0.05)
    assert sc <= 0.25


def test_idor_route_baseline_suppresses_regular_batch_fetch():
    rb = RouteBaselineStore()
    rb.observe_actor_route_ids("app.example.org", "/api/items/{id}", 20)
    tracker = BurstAbuseTracker(route_baselines=rb)
    t = 1_730_000_000.0

    # Regular user fetching 25 valid items (200 OK) -> NOT flagged
    for i in range(25):
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="198.51.100.10",
            method="GET",
            host="app.example.org",
            path=f"/api/items/{100 + i}",
            route_template="/api/items/{id}",
            extracted_resource_id=str(100 + i),
            status=200,
            client_kind="regular",
        )
        sc, rs = tracker.score_and_update(ev)
        assert sc == 0.0
        assert not rs

    # Other client enumerating 55 items (> 2.5x * 20 = 50) -> flagged as IDOR_ENUMERATION
    codes: set[str] = set()
    for i in range(55):
        ev = RequestEvent(
            ts=t + i * 2.0,
            client_ip="203.0.113.88",
            method="GET",
            host="app.example.org",
            path=f"/api/items/{500 + i}",
            route_template="/api/items/{id}",
            extracted_resource_id=str(500 + i),
            status=404,
            client_kind="other",
        )
        _, rs = tracker.score_and_update(ev)
        codes.update(r.code for r in rs)
    assert "IDOR_ENUMERATION" in codes


def test_suppressed_crs_route_fp_does_not_trigger_repeated_crs_probing():
    from mtawaf.pipeline import MtawafPipeline
    from mtawaf.policy import PolicyConfig

    p = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    # Warm up /soap/endpoint as a known-noisy route (rule 920420 fires on 100% of benign 200 OK traffic)
    warmup = [
        RequestEvent(
            ts=t + i,
            client_ip=f"198.51.100.{10 + (i % 3)}",
            method="POST",
            host="ws.example.org",
            path="/soap/endpoint",
            status=200,
            client_kind="regular",
            coraza=CorazaSignal(total_score=5, matched_rules=[(920420, "Request content type is not allowed")], paranoia_levels=[1]),
        )
        for i in range(10)
    ]
    p.calibrate_benign(warmup)

    # New external client hitting /soap/endpoint 6 times with benign payload & 200 OK -> NOT flagged as REPEATED_CRS_PROBING
    for i in range(6):
        ev = RequestEvent(
            ts=t + 100 + i,
            client_ip="203.0.113.45",
            method="POST",
            host="ws.example.org",
            path="/soap/endpoint",
            status=200,
            coraza=CorazaSignal(total_score=5, matched_rules=[(920420, "Request content type is not allowed")], paranoia_levels=[1]),
        )
        dec = p.process_event(ev)
        assert not any(r.code == "REPEATED_CRS_PROBING" for r in dec.reasons)

    # Unknown route /admin/probe with CRS hits -> STILL triggers REPEATED_CRS_PROBING
    codes: set[str] = set()
    for i in range(6):
        ev_atk = RequestEvent(
            ts=t + 200 + i,
            client_ip="203.0.113.99",
            method="GET",
            host="ws.example.org",
            path="/admin/probe",
            query="q=test",
            status=404,
            coraza=CorazaSignal(total_score=5, matched_rules=[(942100, "SQL Injection")], paranoia_levels=[1]),
        )
        dec_atk = p.process_event(ev_atk)
        codes.update(r.code for r in dec_atk.reasons)
    assert "REPEATED_CRS_PROBING" in codes
