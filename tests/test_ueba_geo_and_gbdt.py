"""Tests for Engine 2 (hashed session + GeoIP MMDB), replay findings and static-asset detection."""

from __future__ import annotations

import json
from pathlib import Path

from mtawaf.adapters.envoy_jsonl import parse_envoy_record
from mtawaf.engines.ueba import UebaEngine, UebaStore
from mtawaf.eval.replay import run_jsonl_replay
from mtawaf.geo import MaxMindGeoResolver, StaticGeoResolver
from mtawaf.normalizer import extract_hashed_session_id
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, GeoInfo, RequestEvent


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
