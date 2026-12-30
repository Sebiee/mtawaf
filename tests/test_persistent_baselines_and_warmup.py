"""Tests for v0.5 persistent host/route/transition baselines and diversity-aware warmup."""

from __future__ import annotations

from pathlib import Path

from mtawaf.engines.crs_abuse import RouteBaselineStore
from mtawaf.engines.payload_ml import PayloadMlEngine
from mtawaf.engines.protocol import ProtocolEnvelopeEngine
from mtawaf.engines.ueba import HostModel, UebaStore
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, GeoInfo, RequestEvent


def test_persistent_host_route_and_transition_baselines_survive_restart(tmp_path: Path) -> None:
    db_path = str(tmp_path / "mtawaf_state.sqlite")
    cfg = PolicyConfig(shadow_mode=True, state_db_path=db_path)
    p1 = MtawafPipeline(cfg)

    ch = GeoInfo(country="US", city="Austin", asn=64500, is_vpn_or_dc=False)
    t0 = 1_735_000_000.0
    routes = ["/home", "/api/v1/items", "/api/v1/orders"]
    for i in range(220):
        ev = RequestEvent(
            ts=t0 + i * 2.0,
            client_ip=f"198.51.100.{10 + (i % 5)}",
            method="GET",
            host="App.Example.ORG",
            path=routes[i % len(routes)],
            status=200,
            bytes_sent=1024,
            headers={"Content-Type": "application/json", "X-App-Client": "web"},
            client_kind="regular",
            geo=ch,
            coraza=CorazaSignal(total_score=5, matched_rules=[(920180, "proto")], paranoia_levels=[1]) if i < 5 else CorazaSignal(),
        )
        p1.process_event(ev)

    p1.route_baselines.observe_actor_route_ids("app.example.org", "/api/v1/items/{id}", 42)
    p1.ueba_engine.store.mark_host_dirty("app.example.org")
    p1.close()

    # Reopen brand-new pipeline on the same SQLite PVC path
    p2 = MtawafPipeline(cfg)
    try:
        hm = p2.ueba_engine.store.get_host_model("app.example.org")
        assert hm.is_warm(200, 5, 900.0) is True
        assert hm.n_events >= 220
        assert hm.header_counts.get("x-app-client", 0) >= 10
        assert p2.ueba_engine.store.global_transition_prob("app.example.org", "/home", "/api/v1/orders") > 0.5
        assert p2.ueba_engine.store.global_transition_prob("app.example.org", "/home", "/api/v1/items") < 0.05
        assert p2.route_baselines.max_expected_ids("app.example.org", "/api/v1/items/{id}") == 42
        rb = p2.route_baselines.get("app.example.org", "/home")
        assert rb is not None and rb.rule_counts.get(920180, 0) >= 1
    finally:
        p2.close()


def test_diversity_aware_warmup_blocks_homogeneous_premature_warm_and_keeps_stateless_active() -> None:
    hm_single = HostModel()
    ch = GeoInfo(country="US", asn=64500, is_vpn_or_dc=False)
    for i in range(250):
        hm_single.observe("GET", "/health", 3303, "CH", False, client_key="client:198.51.100.1:ja4a", ts=1000.0 + i * 0.4)
        hm_single.observe_envelope("GET", "/health", {"X-Health": "1"})

    # 250 events from 1 single client in 100s (< 900s) -> still cold!
    assert hm_single.is_warm(200, 5, 900.0) is False

    proto = ProtocolEnvelopeEngine()
    ev_env = RequestEvent(
        ts=2000.0,
        client_ip="203.0.113.10",
        method="POST",
        host="quiet.example.org",
        path="/api/login",
        headers={"X-Unknown-Header": "1", "X-Second-Unknown": "2"},
        geo=ch,
    )
    _, sp, rs, had_dev = proto.score_request(ev_env, hm_single)
    assert had_dev is False and sp == 0.0 and rs == []

    # Stateless smuggling MUST still fire even when host_model is completely cold (n_events == 0)
    ev_smug = RequestEvent(
        ts=2001.0,
        client_ip="203.0.113.11",
        method="POST",
        host="brandnew.example.org",
        path="/",
        headers={"Content-Length": "4", "Transfer-Encoding": "chunked"},
    )
    hp_smug, _, rs_smug, _ = proto.score_request(ev_smug, HostModel())
    assert hp_smug >= 0.90 and any(r.code == "PROTOCOL_REQUEST_SMUGGLING" for r in rs_smug)

    # Stateless Engine 3 payload ML MUST also fire at n_events == 0
    class _Spy:
        def predict_proba(self, _text: str) -> float:
            return 0.99

    pm = PayloadMlEngine({"enabled": True, "alert_threshold": 0.9, "block_threshold": 0.95}, model=_Spy())
    sc_ml, rs_ml = pm.score(RequestEvent(ts=2002.0, client_ip="203.0.113.12", method="GET", host="brandnew.example.org", path="/", query="q=' OR 1=1--"))
    assert sc_ml >= 0.88 and any(r.code == "PAYLOAD_EXPLOIT_ML" for r in rs_ml)

    # 5 distinct clients over 60s -> warm!
    hm_div = HostModel()
    for i in range(210):
        hm_div.observe("GET", "/home", 3303, "CH", False, client_key=f"client:198.51.100.{i % 5}:ja4", ts=1000.0 + i * 0.25)
    assert hm_div.is_warm(200, 5, 900.0) is True

    # 1 single client spanning >= 900s -> warm!
    hm_span = HostModel()
    for i in range(210):
        hm_span.observe("GET", "/home", 3303, "CH", False, client_key="client:198.51.100.9:ja4", ts=1000.0 + i * 5.0)
    assert hm_span.is_warm(200, 5, 900.0) is True


def test_attach_route_baselines_merges_without_wiping_bundle_stats(tmp_path: Path) -> None:
    db_path = str(tmp_path / "merge_state.sqlite")
    store1 = UebaStore(db_path)
    rb1 = RouteBaselineStore()
    store1.attach_route_baselines(rb1, load=False)
    rb1.observe_actor_route_ids("api.example.org", "/orders/{id}", 35)
    rb1.observe_benign(
        RequestEvent(
            ts=10.0,
            client_ip="198.51.100.1",
            method="POST",
            host="api.example.org",
            path="/orders/1",
            coraza=CorazaSignal(total_score=5, matched_rules=[(920420, "ct")], paranoia_levels=[1]),
        )
    )
    store1.flush(commit=True)
    store1.close()

    # Pre-populated bundle store with higher count on another rule
    rb2 = RouteBaselineStore()
    rb2.observe_actor_route_ids("api.example.org", "/orders/{id}", 10)
    rb2.observe_benign(
        RequestEvent(
            ts=20.0,
            client_ip="198.51.100.2",
            method="POST",
            host="api.example.org",
            path="/orders/2",
            coraza=CorazaSignal(total_score=5, matched_rules=[(941130, "xss")], paranoia_levels=[1]),
        )
    )
    store2 = UebaStore(db_path)
    loaded = store2.attach_route_baselines(rb2, load=True)
    store2.close()

    assert loaded == 1
    assert rb2.max_expected_ids("api.example.org", "/orders/{id}") == 35
    st = rb2.get("api.example.org", "/orders/{id}")
    assert st is not None
    assert st.rule_counts.get(920420, 0) == 1
    assert st.rule_counts.get(941130, 0) == 1
