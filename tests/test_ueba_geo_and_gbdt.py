"""Tests for Engine 2 (hashed session + GeoIP MMDB) and Engine 1 (local GBDT + PL2 readiness)."""

from __future__ import annotations

import json
from pathlib import Path

from mtawaf.adapters.envoy_jsonl import parse_envoy_record
from mtawaf.engines.crs_abuse import CrsDisambiguator
from mtawaf.engines.ueba import UebaEngine, UebaStore
from mtawaf.eval.replay import run_jsonl_replay
from mtawaf.geo import MaxMindGeoResolver, StaticGeoResolver
from mtawaf.normalizer import extract_hashed_session_id
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, DecisionTier, GeoInfo, RequestEvent
from mtawaf.training.train_gbdt import format_crs_training_report, train_crs_gbdt_local


def test_hashed_session_extraction_never_exposes_raw_token() -> None:
    raw = "A1B2C3D4E5F60718293A4B5C6D7E8F90"
    h1 = extract_hashed_session_id("app.example.org", f"/dashboard;jsessionid={raw}")
    h2 = extract_hashed_session_id("app.example.org", "/dashboard", {"Cookie": f"foo=bar; JSESSIONID={raw}"})
    h_other_host = extract_hashed_session_id("other.example.org", f"/dashboard;jsessionid={raw}")

    assert h1 is not None and len(h1) == 16
    assert h1 == h2
    assert h1 != h_other_host
    assert raw not in h1

    ev = parse_envoy_record(
        {
            "client.address": "198.51.100.10",
            "server.address": "app.example.org",
            "url.full": f"/home;jsessionid={raw}",
            "http.response.status_code": 200,
        }
    )
    assert ev.session_id == h1
    assert ev.entity_key == f"session:{h1}"


def test_ueba_session_hijack_impossible_travel_and_vpn_toggle() -> None:
    geo = StaticGeoResolver(
        entries={
            "198.51.100.1": GeoInfo(country="US", city="Austin", lat=30.267, lon=-97.743, asn=64500, org="ExampleNet"),
            "198.51.100.2": GeoInfo(country="US", city="New York", lat=40.712, lon=-74.006, asn=13335, org="Cloudflare", is_vpn_or_dc=True),
            "198.51.100.3": GeoInfo(country="PK", city="Lahore", lat=31.520, lon=74.358, asn=17557, org="PKT"),
        }
    )
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=False), geo=geo)
    sess = "sess-abc123456789"
    # Build 26 normal US events on the session
    for i in range(26):
        ev = RequestEvent(
            ts=1700000000.0 + i * 30.0,
            client_ip="198.51.100.1",
            client_kind="regular",
            host="app.example.org",
            method="GET",
            path="/dashboard" if i % 2 == 0 else "/records",
            session_id=sess,
            tls_ja4="t13d1516h2_ja4_chrome",
            bytes_sent=4096,
            status=200,
        )
        pipe.process_event(ev)

    # Same JA4 in New York -> VPN toggle (WATCH/ALERT, never BLOCK)
    vpn_ev = RequestEvent(
        ts=1700000900.0,
        client_ip="198.51.100.2",
        client_kind="other",
        host="app.example.org",
        method="GET",
        path="/dashboard",
        session_id=sess,
        tls_ja4="t13d1516h2_ja4_chrome",
        bytes_sent=4096,
        status=200,
    )
    dec_vpn = pipe.process_event(vpn_ev)
    assert dec_vpn.intended_tier in {DecisionTier.WATCH, DecisionTier.ALERT}
    assert any(r.code == "IMPOSSIBLE_TRAVEL_SAME_JA4" for r in dec_vpn.reasons)

    # Different JA4 from PK 10 min later hitting /export with bulk download -> BLOCK
    hijack_ev = RequestEvent(
        ts=1700001500.0,
        client_ip="198.51.100.3",
        client_kind="other",
        host="app.example.org",
        method="GET",
        path="/export/all",
        session_id=sess,
        tls_ja4="t13d1007h1_ja4_curl",
        bytes_sent=8_000_000,
        status=200,
    )
    dec_hijack = pipe.process_event(hijack_ev)
    assert dec_hijack.intended_tier == DecisionTier.BLOCK
    codes = {r.code for r in dec_hijack.reasons}
    assert "IMPOSSIBLE_TRAVEL_NEW_DEVICE" in codes
    assert "ACCOUNT_TAKEOVER_COMPOUND" in codes


def test_maxmind_resolver_cache_and_optional_real_mmdb() -> None:
    # Missing files degrade gracefully
    missing = MaxMindGeoResolver(city_mmdb="/nonexistent/city.mmdb", asn_mmdb="/nonexistent/asn.mmdb")
    assert not missing.is_loaded
    assert missing.resolve("1.1.1.1") is None

    city_p = Path(__file__).resolve().parents[1] / "data" / "geoip" / "city.mmdb"
    asn_p = Path(__file__).resolve().parents[1] / "data" / "geoip" / "asn.mmdb"
    if city_p.exists() and asn_p.exists():
        res = MaxMindGeoResolver(city_mmdb=str(city_p), asn_mmdb=str(asn_p))
        try:
            assert res.is_loaded
            assert res.resolve("10.0.0.1") is None  # private fast-skip
            g1 = res.resolve("8.8.8.8")
            g2 = res.resolve("::ffff:8.8.8.8")
            assert g1 is not None and g1.country == "US" and g1.asn == 15169
            assert g2 == g1
            assert res.cache_hits >= 1
        finally:
            res.close()


def test_train_crs_gbdt_local_and_pl2_readiness(tmp_path: Path) -> None:
    events: list[RequestEvent] = []
    # Clean regular traffic + 4 benign CRS hits on a JSF route
    for i in range(40):
        c = CorazaSignal(matched_rules=[(941130, "ARGS:profiles")], total_score=5, paranoia_levels=[1], matched_vars=["ARGS:profiles"]) if i < 4 else CorazaSignal()
        events.append(
            RequestEvent(
                ts=1700000000.0 + i,
                client_ip="198.51.100.20",
                client_kind="regular",
                host="portal.example.org",
                method="POST",
                path="/dashboard/view",
                body="appForm:manageUsers:section=./views/dashboard.xhtml",
                status=200,
                coraza=c,
            )
        )
    # Real attack blocked by Coraza
    for i in range(6):
        events.append(
            RequestEvent(
                ts=1700000500.0 + i,
                client_ip="203.0.113.77",
                client_kind="other",
                host="portal.example.org",
                method="GET",
                path="/search",
                query="q=1' UNION SELECT 1,2,3--",
                status=406,
                coraza=CorazaSignal(matched_rules=[(942100, "ARGS:q")], total_score=10, blocked=True, paranoia_levels=[1]),
            )
        )

    bundle_dir = tmp_path / "crs_gbdt_v1"
    rep = train_crs_gbdt_local(events, bundle_dir, seed=42)
    assert rep["val_roc_auc"] >= 0.90
    assert (bundle_dir / "crs_booster.json").exists()
    assert (bundle_dir / "route_baselines.json").exists()
    assert "198.51.100.20" not in (bundle_dir / "route_baselines.json").read_text(encoding="utf-8")

    txt = format_crs_training_report(rep)
    assert "READY_FOR_PL2_SHADOW" in txt or "NEEDS_TUNING" in txt
    assert "ctl:ruleRemoveTargetById=941130" in txt

    loaded = CrsDisambiguator.load_bundle(bundle_dir)
    assert loaded.booster is not None
    # Benign regular route hit should stay suppressed
    sc_reg, _ = loaded.score(events[0], payload_ml_score=0.02)
    assert sc_reg < 0.40


def test_26_feature_gbdt_cold_start_benign_vs_protocol_abuse(tmp_path: Path) -> None:
    assert CrsDisambiguator.FEATURE_DIM == 26
    bundle_dir = tmp_path / "crs_gbdt_v2"
    train_crs_gbdt_local([], bundle_dir, seed=42)
    loaded = CrsDisambiguator.load_bundle(bundle_dir)
    assert loaded.booster is not None

    # Cold-start non-DC 'other' client with 920180 (score=3, 200 OK, payload_ml=0.0) -> < 0.25
    ev_benign_other = RequestEvent(
        ts=1700000000.0,
        client_ip="198.51.100.77",
        client_kind="other",
        host="api.example.org",
        method="POST",
        path="/api/v1/auth",
        status=200,
        geo=GeoInfo(country="US", asn=64500, is_vpn_or_dc=False),
        coraza=CorazaSignal(total_score=3, matched_rules=[(920180, "REQUEST_PROTOCOL")], paranoia_levels=[1]),
    )
    sc_ben, _ = loaded.score(ev_benign_other, recent_4xx_rate=0.0, recent_crs_hits=0, payload_ml_score=0.0)
    assert sc_ben < 0.25

    # Cold-start DC 'other' client abusing protocol (score=8, 403, recent_4xx_rate=0.6) -> >= 0.55
    ev_proto_abuse = RequestEvent(
        ts=1700000001.0,
        client_ip="203.0.113.1",
        client_kind="other",
        host="api.example.org",
        method="POST",
        path="/api/v1/orders",
        status=403,
        geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
        coraza=CorazaSignal(
            total_score=8,
            matched_rules=[(920180, "REQUEST_PROTOCOL"), (920420, "REQUEST_HEADERS:Content-Type")],
            paranoia_levels=[1],
        ),
    )
    sc_abuse, _ = loaded.score(ev_proto_abuse, recent_4xx_rate=0.60, recent_crs_hits=3, payload_ml_score=0.05)
    assert sc_abuse >= 0.55

    # Real SQLi even on 200 OK -> >= 0.55
    ev_sqli = RequestEvent(
        ts=1700000002.0,
        client_ip="203.0.113.2",
        client_kind="other",
        host="api.example.org",
        method="GET",
        path="/search",
        query="q=1' UNION SELECT 1,2--",
        status=200,
        geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
        coraza=CorazaSignal(total_score=5, matched_rules=[(942100, "ARGS:q")], paranoia_levels=[1]),
    )
    sc_sqli, _ = loaded.score(ev_sqli, recent_4xx_rate=0.0, recent_crs_hits=0, payload_ml_score=0.90)
    assert sc_sqli >= 0.55


def test_jsonl_replay_dump_findings_and_ueba_summary(tmp_path: Path) -> None:
    log_p = tmp_path / "access.jsonl"
    dump_p = tmp_path / "findings.jsonl"
    rows = []
    for i in range(30):
        rows.append(
            json.dumps(
                {
                    "ts": 1700000000.0 + i,
                    "client.address": "203.0.113.55",
                    "server.address": "app.example.org",
                    "http.request.method": "GET",
                    "url.full": f"/missing-{i}" if i >= 10 else "/ok",
                    "http.response.status_code": 404 if i >= 10 else 200,
                }
            )
        )
    log_p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    rep = run_jsonl_replay(str(log_p), dump_findings_path=str(dump_p), verbose=False)
    assert dump_p.exists()
    lines = [ln for ln in dump_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) > 0
    first = json.loads(lines[0])
    assert "intended_tier" in first and "reasons" in first
    assert "ueba_geo_summary" in rep


def test_jsessionid_static_asset_and_pipeline_vpn_asn_defaults() -> None:
    from mtawaf.normalizer import is_static_asset

    assert is_static_asset("GET", "/javax.faces.resource/kernel.js.jsf;jsessionid=A1B2C3D4E5F60718293A4B5C6D7E8F90", "ln=javascript&v=1_10") is True
    assert is_static_asset("GET", "/page.html;x.js", "") is False
    assert is_static_asset("GET", "/page.html;jsessionid=A1B2C3D4E5F60718293A4B5C6D7E8F90", "") is False

    city_p = Path(__file__).resolve().parents[1] / "data" / "geoip" / "city.mmdb"
    asn_p = Path(__file__).resolve().parents[1] / "data" / "geoip" / "asn.mmdb"
    if city_p.exists() and asn_p.exists():
        pipe = MtawafPipeline(PolicyConfig(geo={"city_mmdb": str(city_p), "asn_mmdb": str(asn_p)}))
        try:
            g_google = pipe.geo.resolve("8.8.8.8")
            g_cf = pipe.geo.resolve("1.1.1.1")
            assert g_google is not None and g_google.is_vpn_or_dc is True
            assert g_cf is not None and g_cf.is_vpn_or_dc is True
        finally:
            pipe.geo.close()  # type: ignore[attr-defined]
