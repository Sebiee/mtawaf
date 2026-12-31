"""Differential Python <-> Rust Pareto regression tests for behavioral engines (v1.0.0).

Verifies zero false positives across generic multi-tenant B2B partner APIs, collaborative
sub-collection POST form saves, public entrypoints/docs/favicons, 503 service-unavailable
responses, passive PDF manual downloads, and regional/timeout session shifts — while
preserving 100% detection on every paired attack twin in both Python and Rust.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mtawaf.backtest import TrafficPredicate
from mtawaf.geo import StaticGeoResolver
from mtawaf.native_engine import NativeMtawafPipeline, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, GeoInfo, RequestEvent


def _make_pair(extra_cfg: dict[str, Any] | None = None, *, db_dir: Path | None = None) -> tuple[MtawafPipeline, NativeMtawafPipeline]:
    assert find_native_library() is not None, "Rust native engine libmtawaf_rs.so must be built"
    base: dict[str, Any] = {
        "shadow_mode": False,
        "state_db_path": str(db_dir / "py.sqlite") if db_dir else ":memory:",
        "internal_cidrs": [],
        "policy": {
            "preset": "balanced",
        },
        "active_defense": {
            "enabled": True,
            "pow_enabled": True,
            "pow_difficulty": 8,
            "secret_key": "0123456789abcdef0123456789abcdef",
        },
    }
    if extra_cfg:
        for k, v in extra_cfg.items():
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                base[k] = {**base[k], **v}
            else:
                base[k] = v
    py_cfg = PolicyConfig.from_dict(base)
    rs_dict = dict(base)
    if db_dir:
        rs_dict["state_db_path"] = str(db_dir / "rs.sqlite")
    return MtawafPipeline(py_cfg), NativeMtawafPipeline(rs_dict)


def _both_process(py: MtawafPipeline, rs: NativeMtawafPipeline, ev: RequestEvent) -> tuple[Any, dict[str, Any]]:
    # Pass an unmutated copy into Rust dict conversion before Python enriches in-place
    ev_dict: dict[str, Any] = {
        "ts": ev.ts,
        "client_ip": ev.client_ip,
        "method": ev.method,
        "host": ev.host,
        "path": ev.path,
        "query": ev.query,
        "status": ev.status,
        "bytes_sent": ev.bytes_sent,
        "user_agent": ev.user_agent,
        "tls_ja4": ev.tls_ja4,
        "actor_id": ev.actor_id or "",
        "session_id": ev.session_id or "",
        "bearer_principal": ev.bearer_principal or "",
        "client_kind": ev.client_kind,
        "headers": dict(ev.headers),
        "body": ev.body,
        "response_body": ev.response_body,
    }
    if ev.geo is not None:
        ev_dict["geo"] = {
            "country": ev.geo.country,
            "city": ev.geo.city,
            "lat": ev.geo.lat,
            "lon": ev.geo.lon,
            "asn": ev.geo.asn,
            "org": ev.geo.org,
            "is_vpn_or_dc": ev.geo.is_vpn_or_dc,
        }
    dp = py.process_event(ev)
    dr = rs.process_event(ev_dict)
    return dp, dr


def test_pareto_partner_rest_api_sustained_volume_with_occasional_422_and_scale_drift() -> None:
    py, rs = _make_pair()
    try:
        host = "api.registry.example.org"
        t = 1_767_000_000.0
        domestic = GeoInfo(country="AT", city="Vienna", lat=48.2082, lon=16.3738, asn=64501, is_vpn_or_dc=False)
        partner_geo = GeoInfo(country="AT", city="Graz", lat=47.0707, lon=15.4395, asn=64502, is_vpn_or_dc=False)
        dc_geo = GeoInfo(country="NL", city="Amsterdam", lat=52.3676, lon=4.9041, asn=49981, is_vpn_or_dc=True)

        # Java HttpURLConnection M2M client with default Accept: text/html, image/gif, * must NEVER be treated as HTML browser
        java_ev = RequestEvent(
            ts=t,
            client_ip="198.51.100.64",
            method="GET",
            host=host,
            path="/tenant_a/status",
            user_agent="Java/17.0.9",
            headers={"Accept": "text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2"},
        )
        assert py.active_defense.is_browser_request(java_ev) is False

        # Warm host to 1,200 events dominated by /v1/heartbeat so tenant routes have <1.5% relative share (Zipf scale drift)
        for i in range(1200):
            ev_bg = RequestEvent(
                ts=t + i * 1.0,
                client_ip=f"198.51.100.{10 + (i % 8)}",
                method="GET",
                host=host,
                path="/v1/heartbeat" if i % 10 != 0 else "/v1/catalog",
                status=200,
                client_kind="regular",
                geo=domestic,
            )
            _both_process(py, rs, ev_bg)

        # Partner integration starts with an initial 404 check, then sends 90 multi-route REST calls with occasional 422s
        partner_routes = [
            ("POST", "/tenant_a/auth/refresh"),
            ("GET", "/tenant_a/units/12/cases"),
            ("POST", "/tenant_a/units/12/cases"),
            ("PUT", "/tenant_a/units/12/sync"),
            ("POST", "/tenant_b/units/19/forms"),
        ]
        for step_i in range(90):
            m, p = partner_routes[step_i % len(partner_routes)]
            # Inject an initial 404 on step 0 and occasional 422 validation responses every 25 requests
            st = 404 if step_i == 0 else (422 if step_i in (25, 55) else (201 if m == "POST" else 200))
            ev_p = RequestEvent(
                ts=t + 1500.0 + step_i * 2.0,
                client_ip="198.51.100.64",
                method=m,
                host=host,
                path=p,
                status=st,
                user_agent="Java/17.0.9",
                headers={"Accept": "application/json"},
                geo=partner_geo,
            )
            dp, dr = _both_process(py, rs, ev_p)
            py_codes = {r.code for r in dp.reasons}
            rs_codes = {r["code"] for r in dr["reasons"]}
            assert "HOST_NOVEL_SESSION_ANOMALY" not in py_codes, (step_i, py_codes)
            assert "HOST_NOVEL_SESSION_ANOMALY" not in rs_codes, (step_i, rs_codes)
            assert dp.tier == DecisionTier.ALLOW and dr["tier"] == "allow", (step_i, dp.tier, dr["tier"])

        # Verify partner recovered earned regular trust after clean 2xx streak despite step-0 404 & step-55 422
        probe_check = RequestEvent(ts=t + 1800.0, client_ip="198.51.100.64", method="GET", host=host, path="/tenant_a/units/12/cases")
        py._enrich_event(probe_check)
        assert probe_check.client_kind == "regular"

        # Attack Twin: Cold-start datacenter attacker chaining unseen routes + errors -> caught in BOTH!
        atk_seq = [
            ("POST", "/api/v2/signin", 401),
            ("GET", "/api/v2/packages", 200),
            ("POST", "/api/v2/packages", 302),
            ("POST", "/api/v2/password_reset", 422),
            ("POST", "/api/v2/accounts", 201),
            ("GET", "/unseen_probe_xyz.txt", 404),
        ]
        py_caught = False
        rs_caught = False
        for j, (m, p, st) in enumerate(atk_seq):
            ev_atk = RequestEvent(
                ts=t + 2000.0 + j * 2.0,
                client_ip="203.0.113.241",
                method=m,
                host=host,
                path=p,
                status=st,
                geo=dc_geo,
            )
            dp, dr = _both_process(py, rs, ev_atk)
            if any(r.code == "HOST_NOVEL_SESSION_ANOMALY" for r in dp.reasons):
                py_caught = True
            if any(r["code"] == "HOST_NOVEL_SESSION_ANOMALY" for r in dr["reasons"]):
                rs_caught = True
        assert py_caught and rs_caught
    finally:
        rs.close()


@pytest.mark.parametrize("scorer", ["bayesian", "gbdt", "hybrid"])
def test_pareto_collaborative_team_subcollection_form_autosave_vs_cross_unit_bola(scorer: str) -> None:
    py, rs = _make_pair({"capability": {"enabled": True, "scorer": scorer}})
    try:
        host = "api.clinical.example.org"
        t = 1_767_100_000.0

        # Clinician A creates/saves forms across 8 shared records in unit 289
        shared_records = [f"REC-{8800 + i}" for i in range(8)]
        for i, rid in enumerate(shared_records):
            ev_a = RequestEvent(
                ts=t + i * 2.0,
                client_ip="198.51.100.45",
                method="POST",
                host=host,
                path=f"/portal/units/289/records/{rid}/forms",
                query="autosubmit=True",
                actor_id="clinician_a",
                headers={"Authorization": "Bearer jwt-a"},
                status=201,
            )
            dp, dr = _both_process(py, rs, ev_a)
            assert dp.tier == DecisionTier.ALLOW and dr["tier"] == "allow"

        # Clinician B (colleague in unit 289) auto-saves forms across ALL 8 shared records -> NEVER blocked!
        for j, rid in enumerate(shared_records):
            ev_b = RequestEvent(
                ts=t + 100.0 + j * 2.0,
                client_ip="198.51.100.46",
                method="POST",
                host=host,
                path=f"/portal/units/289/records/{rid}/forms",
                query="autosubmit=True",
                actor_id="clinician_b",
                headers={"Authorization": "Bearer jwt-b"},
                status=201 if j % 2 == 0 else 200,
            )
            dp, dr = _both_process(py, rs, ev_b)
            assert dp.tier == DecisionTier.ALLOW, (scorer, j, rid, dp.tier, dp.reasons)
            assert dr["tier"] == "allow", (scorer, j, rid, dr["tier"], dr["reasons"])
            # After establishing unit 289 membership on j=0, subsequent form saves have zero BOLA alert noise too
            if j >= 2:
                assert dp.intended_tier == DecisionTier.ALLOW, (scorer, j, dp.reasons)
                assert dr["intended_tier"] == "allow", (scorer, j, dr["reasons"])

        # Attack Twin 1: Outsider attempts terminal DELETE on unit 512's exclusive record -> BLOCK on hit #1!
        ev_own_other = RequestEvent(
            ts=t + 300.0,
            client_ip="198.51.100.90",
            method="POST",
            host=host,
            path="/portal/units/512/records/REC-9999",
            actor_id="clinician_a",
            headers={"Authorization": "Bearer jwt-a"},
            status=201,
        )
        _both_process(py, rs, ev_own_other)

        ev_atk_del = RequestEvent(
            ts=t + 305.0,
            client_ip="203.0.113.77",
            method="DELETE",
            host=host,
            path="/portal/units/512/records/REC-9999",
            actor_id="attacker_eve",
            headers={"Authorization": "Bearer jwt-eve"},
            status=200,
        )
        dp_del, dr_del = _both_process(py, rs, ev_atk_del)
        assert dp_del.tier == DecisionTier.BLOCK and dr_del["tier"] == "block", (scorer, dp_del.reasons, dr_del["reasons"])
        assert "CAPABILITY_CROSS_OWNER_BOLA" in {r.code for r in dp_del.reasons}
        assert "CAPABILITY_CROSS_OWNER_BOLA" in {r["code"] for r in dr_del["reasons"]}
    finally:
        rs.close()


def test_pareto_cohort_and_active_defense_never_block_homepage_favicon_docs_or_503_geofence(tmp_path: Path) -> None:
    py, rs = _make_pair(db_dir=tmp_path)
    try:
        host = "portal.docs.example.org"
        t = 1_767_200_000.0
        isp_geo = GeoInfo(country="DE", city="Munich", lat=48.1351, lon=11.5820, asn=64510, is_vpn_or_dc=False)
        dc_geo = GeoInfo(country="NL", city="Amsterdam", lat=52.3676, lon=4.9041, asn=49981, is_vpn_or_dc=True)

        # 1. From empty state: 8 external visitors hit GET / and GET /favicon receiving 503 geo-fence/maintenance answers
        for i in range(8):
            for path in ("/", "/favicon"):
                ev_503 = RequestEvent(
                    ts=t + i * 2.0,
                    client_ip=f"198.51.100.{20 + i}",
                    method="GET",
                    host=host,
                    path=path,
                    status=503,
                    tls_ja4=f"t13d_browser_{i % 4}",
                    geo=isp_geo,
                )
                dp, dr = _both_process(py, rs, ev_503)
                assert dp.tier == DecisionTier.ALLOW and dr["tier"] == "allow"

        # 2. 60 ordinary ISP visitors browse /, /favicon, and /docs/introduction.html (200 OK)
        for i in range(60):
            p = ("/", "/favicon", "/docs/introduction.html")[i % 3]
            ev_vis = RequestEvent(
                ts=t + 50.0 + i,
                client_ip=f"198.51.100.{40 + (i % 15)}",
                method="GET",
                host=host,
                path=p,
                status=200,
                tls_ja4="t13d_chrome_common",
                geo=isp_geo,
            )
            dp, dr = _both_process(py, rs, ev_vis)
            assert dp.tier == DecisionTier.ALLOW and dr["tier"] == "allow"

        # 3. Direct guard: attempting to activate a cohort block targeting GET / or /docs/introduction.html is rejected
        bad_root = TrafficPredicate(host=host, asn=64510, route_template="/")
        bad_docs = TrafficPredicate(host=host, tls_ja4="t13d_chrome_common", route_template="/docs/introduction.html")
        assert bad_root.targets_public_get_entrypoint() is True
        assert bad_docs.targets_public_get_entrypoint() is True
        assert py.active_defense.activate_cohort_mitigation(bad_root, action="block", now_ts=t + 200.0) is False
        assert py.active_defense.activate_cohort_mitigation(bad_docs, action="block", now_ts=t + 200.0) is False

        # Subsequent homepage & docs visitors remain 100% ALLOW
        for p in ("/", "/favicon", "/docs/introduction.html"):
            ev_ok = RequestEvent(
                ts=t + 210.0,
                client_ip="198.51.100.199",
                method="GET",
                host=host,
                path=p,
                status=200,
                tls_ja4="t13d_chrome_common",
                geo=isp_geo,
            )
            dp, dr = _both_process(py, rs, ev_ok)
            assert dp.tier == DecisionTier.ALLOW and dr["tier"] == "allow"

        # Attack Twin: Dedicated 8-IP datacenter fuzzer inducing real 500 Internal Server Error crashes on POST /api/render -> BLOCK!
        for i in range(10):
            ev_crash = RequestEvent(
                ts=t + 300.0 + i,
                client_ip=f"203.0.113.{30 + i}",
                method="POST",
                host=host,
                path="/api/render",
                status=500,
                tls_ja4="t13d_crash_bot",
                geo=dc_geo,
            )
            _both_process(py, rs, ev_crash)

        ev_next_bot = RequestEvent(
            ts=t + 320.0,
            client_ip="203.0.113.180",
            method="POST",
            host=host,
            path="/api/render",
            status=500,
            tls_ja4="t13d_crash_bot",
            geo=dc_geo,
        )
        dp_bot, dr_bot = _both_process(py, rs, ev_next_bot)
        assert dp_bot.tier == DecisionTier.BLOCK and dr_bot["tier"] == "block"
        assert "ACTIVE_COHORT_MITIGATION" in {r.code for r in dp_bot.reasons}
        assert "ACTIVE_COHORT_MITIGATION" in {r["code"] for r in dr_bot["reasons"]}
    finally:
        py.close()
        rs.close()


def test_pareto_ueba_pdf_manual_download_and_timeout_lifecycle_immunity() -> None:
    geo_map = {
        "198.51.100.10": GeoInfo(country="DE", city="Frankfurt", lat=50.1109, lon=8.6821, asn=64500),
        "198.51.100.11": GeoInfo(country="DE", city="Munich", lat=48.1351, lon=11.5820, asn=64501),  # ~304 km same-country POP jump
        "203.0.113.88": GeoInfo(country="JP", city="Tokyo", lat=35.6762, lon=139.6503, asn=4713, is_vpn_or_dc=True),
    }
    py = MtawafPipeline(PolicyConfig.from_dict({"shadow_mode": False, "policy": {"preset": "balanced"}}), geo=StaticGeoResolver(geo_map))
    rs = NativeMtawafPipeline({"shadow_mode": False, "state_db_path": ":memory:", "policy": {"preset": "balanced"}})
    try:
        host = "portal.app.example.org"
        t = 1_767_300_000.0
        for i in range(30):
            ev = RequestEvent(
                ts=t + i * 10.0,
                client_ip="198.51.100.10",
                method="GET",
                host=host,
                path="/home.jsf",
                status=200,
                bytes_sent=2048,
                actor_id="clinician_1",
                tls_ja4="t13d_desktop",
                geo=geo_map["198.51.100.10"],
            )
            _both_process(py, rs, ev)

        # 1. User downloads a 15 MiB PDF manual -> 0 BULK_DATA_EXFIL in both Python and Rust
        ev_pdf = RequestEvent(
            ts=t + 320.0,
            client_ip="198.51.100.10",
            method="GET",
            host=host,
            path="/manuals/user-handbook-v4.pdf",
            status=200,
            bytes_sent=15 * 1024 * 1024,
            actor_id="clinician_1",
            tls_ja4="t13d_desktop",
            geo=geo_map["198.51.100.10"],
        )
        dp_pdf, dr_pdf = _both_process(py, rs, ev_pdf)
        assert "BULK_DATA_EXFIL" not in {r.code for r in dp_pdf.reasons}
        assert "BULK_DATA_EXFIL" not in {r["code"] for r in dr_pdf["reasons"]}
        assert dp_pdf.tier in (DecisionTier.ALLOW, DecisionTier.WATCH)
        assert dr_pdf["tier"] in ("allow", "watch")

        # 2. Regional ~304 km same-country ISP/mobile shift + new JA4 on /home.jsf -> ALLOW (below 650 km min_km)
        ev_reg = RequestEvent(
            ts=t + 340.0,
            client_ip="198.51.100.11",
            method="GET",
            host=host,
            path="/home.jsf",
            status=200,
            bytes_sent=2048,
            actor_id="clinician_1",
            tls_ja4="t13d_mobile_safari",
            geo=geo_map["198.51.100.11"],
        )
        dp_reg, dr_reg = _both_process(py, rs, ev_reg)
        assert dp_reg.tier == DecisionTier.ALLOW and dr_reg["tier"] == "allow"

        # 3. Even across 9,300 km on /timeout.jsf (session expiry redirect), lifecycle route never steps up or blocks
        ev_to = RequestEvent(
            ts=t + 350.0,
            client_ip="203.0.113.88",
            method="GET",
            host=host,
            path="/timeout.jsf",
            status=200,
            bytes_sent=1024,
            actor_id="clinician_1",
            tls_ja4="t13d_new_stack",
            geo=geo_map["203.0.113.88"],
        )
        dp_to, dr_to = _both_process(py, rs, ev_to)
        assert "IMPOSSIBLE_TRAVEL_NEW_DEVICE" not in {r.code for r in dp_to.reasons}
        assert "IMPOSSIBLE_TRAVEL_NEW_DEVICE" not in {r["code"] for r in dr_to["reasons"]}
        assert dp_to.tier in (DecisionTier.ALLOW, DecisionTier.WATCH)
        assert dr_to["tier"] in ("allow", "watch")

        # 4. Attack Twin: Re-anchor Frankfurt session, then 9,300 km jump + new JA4 + /api/export/all 25 MiB dump -> BLOCK
        _both_process(
            py,
            rs,
            RequestEvent(
                ts=t + 355.0,
                client_ip="198.51.100.10",
                method="GET",
                host=host,
                path="/home.jsf",
                status=200,
                bytes_sent=2048,
                actor_id="clinician_1",
                tls_ja4="t13d_desktop",
                geo=geo_map["198.51.100.10"],
            ),
        )
        ev_hijack = RequestEvent(
            ts=t + 360.0,
            client_ip="203.0.113.88",
            method="GET",
            host=host,
            path="/api/export/all",
            status=200,
            bytes_sent=25 * 1024 * 1024,
            actor_id="clinician_1",
            tls_ja4="t13d_curl_attacker",
            geo=geo_map["203.0.113.88"],
        )
        dp_hj, dr_hj = _both_process(py, rs, ev_hijack)
        assert dp_hj.tier == DecisionTier.BLOCK and dr_hj["tier"] == "block"
        assert "ACCOUNT_TAKEOVER_COMPOUND" in {r.code for r in dp_hj.reasons}
        assert "ACCOUNT_TAKEOVER_COMPOUND" in {r["code"] for r in dr_hj["reasons"]}
    finally:
        rs.close()


def test_pareto_burst_abuse_sparse_partner_idor_and_503_immunity() -> None:
    py, rs = _make_pair()
    try:
        host = "api.partner.example.org"
        t = 1_767_400_000.0

        # 1. Partner reading & updating 30 sparse non-sequential composite/numeric IDs with 0% errors -> ALLOW
        sparse_ids = [f"104-{100023 + i * 317}" for i in range(30)]
        for i, oid in enumerate(sparse_ids):
            ev_s = RequestEvent(
                ts=t + i * 1.5,
                client_ip="198.51.100.120",
                method="GET" if i % 2 == 0 else "PUT",
                host=host,
                path=f"/v1/units/14/records/{oid}",
                status=200,
            )
            dp, dr = _both_process(py, rs, ev_s)
            assert "IDOR_ENUMERATION" not in {r.code for r in dp.reasons}
            assert "IDOR_ENUMERATION" not in {r["code"] for r in dr["reasons"]}
            assert dp.tier == DecisionTier.ALLOW and dr["tier"] == "allow"

        # 2. Clean visitor hitting 8 x 503 Service Unavailable responses -> 0 UPSTREAM_CRASH_5XX_BURST
        for i in range(8):
            ev_503 = RequestEvent(
                ts=t + 100.0 + i,
                client_ip="198.51.100.121",
                method="GET",
                host=host,
                path="/portal/landing",
                status=503,
            )
            dp5, dr5 = _both_process(py, rs, ev_503)
            assert "UPSTREAM_CRASH_5XX_BURST" not in {r.code for r in dp5.reasons}
            assert "UPSTREAM_CRASH_5XX_BURST" not in {r["code"] for r in dr5["reasons"]}
            assert dp5.tier == DecisionTier.ALLOW and dr5["tier"] == "allow"

        # 3. Attack Twin A: Sequential numeric enumeration 5000..5019 -> IDOR_ENUMERATION THROTTLE
        py_idor = False
        rs_idor = False
        for i in range(20):
            ev_seq = RequestEvent(
                ts=t + 200.0 + i,
                client_ip="203.0.113.150",
                method="GET",
                host=host,
                path=f"/v1/units/14/records/{5000 + i}",
                status=200,
            )
            dp_i, dr_i = _both_process(py, rs, ev_seq)
            # Detected as a throttle; enforcement is paced (no attack evidence), see test_throttle_pacing.py.
            if dp_i.intended_tier == DecisionTier.THROTTLE and "IDOR_ENUMERATION" in {r.code for r in dp_i.reasons}:
                py_idor = True
            if dr_i["intended_tier"] == "throttle" and "IDOR_ENUMERATION" in {r["code"] for r in dr_i["reasons"]}:
                rs_idor = True
        assert py_idor and rs_idor

        # 4. Attack Twin B: 6 x 500 Internal Server Error crash probes -> UPSTREAM_CRASH_5XX_BURST THROTTLE
        for i in range(6):
            ev_500 = RequestEvent(
                ts=t + 300.0 + i,
                client_ip="203.0.113.151",
                method="POST",
                host=host,
                path="/v1/parse",
                status=500,
            )
            dp_c, dr_c = _both_process(py, rs, ev_500)
        assert dp_c.intended_tier == DecisionTier.THROTTLE and dr_c["intended_tier"] == "throttle"
        assert "UPSTREAM_CRASH_5XX_BURST" in {r.code for r in dp_c.reasons}
        assert "UPSTREAM_CRASH_5XX_BURST" in {r["code"] for r in dr_c["reasons"]}
    finally:
        rs.close()


def test_pareto_sqlite_persisted_stale_cohort_rule_purged_on_startup(tmp_path: Path) -> None:
    """Poisoned SQLite cohort rules matching benign regular users or public GET entrypoints are dropped on restart."""
    py1, rs1 = _make_pair(db_dir=tmp_path)
    host = "app.portal.example.org"
    t = 1_767_500_000.0
    isp_geo = GeoInfo(country="DE", city="Berlin", lat=52.5200, lon=13.4050, asn=64512)
    try:
        # Record regular user POST /home.jsf activity in backtest ring buffer
        for i in range(15):
            ev = RequestEvent(
                ts=t + i * 2.0,
                client_ip="198.51.100.99",
                method="POST",
                host=host,
                path="/home.jsf",
                status=200,
                client_kind="regular",
                tls_ja4="t13d_browser_regular",
                geo=isp_geo,
            )
            _both_process(py1, rs1, ev)
    finally:
        py1.close()
        rs1.close()

    # Inject poisoned stale cohort rules (simulating legacy v0.6.2 false-alarm state) directly into both SQLite DBs
    import sqlite3

    poisoned = json.dumps(
        [
            {
                "predicate": {"host": host, "asn": 64512, "route_template": "/home.jsf"},
                "action": "block",
                "expires_ts": 4_102_444_800.0,
                "reason": "stale legacy false alarm",
            },
            {
                "predicate": {"host": host, "asn": 64512, "path_prefix": "/"},
                "action": "block",
                "expires_ts": 4_102_444_800.0,
                "reason": "stale root prefix block",
            },
        ]
    )
    for db_file in (tmp_path / "py.sqlite", tmp_path / "rs.sqlite"):
        with sqlite3.connect(db_file) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO state_kv (key, value) VALUES (?, ?)",
                ("cohort_mitigations_v1", poisoned),
            )
            conn.commit()

    # Restart pipelines from those SQLite DBs -> both poisoned rules MUST be purged on load!
    py2, rs2 = _make_pair(db_dir=tmp_path)
    try:
        for meth, p in (("POST", "/home.jsf"), ("GET", "/")):
            ev_check = RequestEvent(
                ts=t + 100.0,
                client_ip="198.51.100.99",
                method=meth,
                host=host,
                path=p,
                status=200,
                tls_ja4="t13d_browser_regular",
                geo=isp_geo,
            )
            dp, dr = _both_process(py2, rs2, ev_check)
            assert "ACTIVE_COHORT_MITIGATION" not in {r.code for r in dp.reasons}
            assert "ACTIVE_COHORT_MITIGATION" not in {r["code"] for r in dr["reasons"]}
            assert dp.tier == DecisionTier.ALLOW and dr["tier"] == "allow"
    finally:
        py2.close()
        rs2.close()

