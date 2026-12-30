"""Tests for Engine 1 (burst abuse) and Engine 3 (payload ML)."""

from mtawaf.engines.burst_abuse import BurstAbuseTracker, RouteBaselineStore
from mtawaf.engines.payload_ml import PureNumpyCharPayloadModel
from mtawaf.schema import RequestEvent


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


def test_repeated_attack_flagged_requests_trigger_repeated_probing_only_with_attack_signal():
    tracker = BurstAbuseTracker()
    t = 1_730_000_000.0

    # External client, 6 benign 200 OK requests without attack signal -> NOT flagged
    for i in range(6):
        ev = RequestEvent(
            ts=t + 100 + i,
            client_ip="203.0.113.45",
            method="POST",
            host="ws.example.org",
            path="/soap/endpoint",
            status=200,
        )
        _, rs = tracker.score_and_update(ev, attack_score=0)
        assert not any(r.code == "REPEATED_PROBING" for r in rs)

    # Unknown route probed 6 times with attack-flagged payloads -> REPEATED_PROBING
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
        )
        _, rs = tracker.score_and_update(ev_atk, attack_score=5)
        codes.update(r.code for r in rs)
    assert "REPEATED_PROBING" in codes
