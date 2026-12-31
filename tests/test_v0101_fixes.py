"""v0.10.1: novelty is not attack, paced throttles, internal clients and attack evidence, probe paths.

Every case runs on both engines (Python reference and native Rust) and must agree.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from mtawaf.native_engine import NativeMtawafPipeline, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, RequestEvent

HOST = "rest.example.org"
T0 = 1_760_000_000.0


def _pair(cfg_dict: dict[str, Any] | None = None) -> tuple[MtawafPipeline, NativeMtawafPipeline]:
    if find_native_library() is None:
        pytest.skip("libmtawaf_rs.so not built")
    d = dict(cfg_dict or {})
    d.setdefault("state_db_path", ":memory:")
    d.setdefault("internal_cidrs", [])
    return MtawafPipeline(PolicyConfig.from_dict(d)), NativeMtawafPipeline(d)


def _ev(**kw: Any) -> RequestEvent:
    kw.setdefault("ts", T0)
    kw.setdefault("client_ip", "203.0.113.20")
    kw.setdefault("method", "GET")
    kw.setdefault("host", HOST)
    kw.setdefault("path", "/api/items")
    kw.setdefault("user_agent", "Mozilla/5.0")
    kw.setdefault("status", 200)
    hdrs = {"host": kw["host"], "user-agent": kw["user_agent"], "accept": "application/json"}
    hdrs.update(kw.pop("extra_headers", {}))
    kw.setdefault("headers", hdrs)
    return RequestEvent(**kw)


def _both(py: MtawafPipeline, rs: NativeMtawafPipeline, ev: RequestEvent) -> tuple[str, str, set[str], str, str, set[str]]:
    dp = py.process_event(ev)
    dr = rs.process_event(ev)
    return (
        dp.tier.value,
        dp.intended_tier.value,
        {r.code for r in dp.reasons},
        dr["tier"],
        dr["intended_tier"],
        {r["code"] for r in dr["reasons"]},
    )


def _warm_host(py: MtawafPipeline, rs: NativeMtawafPipeline) -> float:
    """A host with a learned header envelope: 260 requests from 6 clients over 1,300 s."""
    ts = T0
    for i in range(260):
        ts = T0 + i * 5.0
        _both(py, rs, _ev(ts=ts, client_ip=f"192.0.2.{10 + i % 6}", path=f"/api/items/{i % 7}"))
    return ts


def _forms(n: int) -> list[str]:
    # Scattered, non-consecutive form IDs, as a registry partner reads them.
    return [f"/siris/depts/144/patientform/{1100389 + k * 7919}/forms/{21672803 + k * 104729}" for k in range(n)]


def test_unseen_login_header_does_not_void_the_partner_exemption() -> None:
    """The 2026-12-31 false positive: a partner logs in with headers the host never saw (a soft,
    novelty-only protocol score), then reads scattered patient forms one every 6 s with 200s.
    Before v0.10.1 the login counted as an attack, voided the sparse-partner exemption of the
    IDOR rule, and the 15th form was throttled."""
    py, rs = _pair()
    try:
        ts = _warm_host(py, rs) + 10.0
        ip = "203.0.113.40"
        login = _ev(ts=ts, client_ip=ip, method="POST", path="/siris/auth", user_agent="SAP NetWeaver Application Server (1.0;758)",
                    extra_headers={"sap-language": "DE", "sap-client": "100"})
        p_tier, _, p_codes, r_tier, _, r_codes = _both(py, rs, login)
        assert "HTTP_ENVELOPE_ANOMALY" in p_codes and "HTTP_ENVELOPE_ANOMALY" in r_codes, (p_codes, r_codes)
        assert p_tier == r_tier
        for k, path in enumerate(_forms(25)):
            ev = _ev(ts=ts + 6.0 * (k + 1), client_ip=ip, path=path, user_agent="SAP NetWeaver Application Server (1.0;758)")
            p_tier, p_int, p_codes, r_tier, r_int, r_codes = _both(py, rs, ev)
            assert "IDOR_ENUMERATION" not in p_codes | r_codes, (k, p_codes, r_codes)
            assert p_tier == r_tier == "allow" and p_int == r_int, (k, p_tier, r_tier, p_int, r_int)
    finally:
        rs.close()


def test_attack_evidence_still_voids_the_partner_exemption() -> None:
    """Twin: the same reads after a real probe (static rule) are enumeration with attack evidence:
    throttled, and refused outright (no pacing)."""
    py, rs = _pair()
    try:
        ip = "203.0.113.41"
        p_tier, _, _, r_tier, _, _ = _both(py, rs, _ev(ts=T0, client_ip=ip, path="/.env"))
        assert p_tier == r_tier == "block"
        tiers = []
        for k, path in enumerate(_forms(20)):
            p_tier, p_int, p_codes, r_tier, r_int, r_codes = _both(py, rs, _ev(ts=T0 + 6.0 * (k + 1), client_ip=ip, path=path))
            assert (p_tier, p_int) == (r_tier, r_int), (k, p_tier, r_tier)
            tiers.append(p_tier)
            if k >= 14:
                assert "IDOR_ENUMERATION" in p_codes and "IDOR_ENUMERATION" in r_codes
        assert tiers[14:] == ["throttle"] * (len(tiers) - 14)
    finally:
        rs.close()


def _seq_reads(py: MtawafPipeline, rs: NativeMtawafPipeline, ip: str, n: int, gap_s: float) -> list[tuple[str, str]]:
    out = []
    for i in range(n):
        p_tier, p_int, _, r_tier, r_int, _ = _both(py, rs, _ev(ts=T0 + gap_s * i, client_ip=ip, path=f"/v1/records/{5000 + i}"))
        assert (p_tier, p_int) == (r_tier, r_int), (i, p_tier, r_tier, p_int, r_int)
        out.append((p_tier, p_int))
    return out


def test_behavioral_throttle_is_paced_not_a_ban() -> None:
    """Consecutive-ID reads without attack evidence trip IDOR_ENUMERATION (intended throttle).
    At or below the pace (30/min by default) every request passes; a fast client gets a short
    burst, then 429s for what exceeds the pace."""
    py, rs = _pair()
    try:
        slow = _seq_reads(py, rs, "203.0.113.50", 30, 6.0)
        assert any(i == "throttle" for _, i in slow)
        assert all(t == "allow" for t, _ in slow)

        fast = _seq_reads(py, rs, "203.0.113.51", 60, 0.5)
        throttled = [t for t, i in fast if i == "throttle"]
        assert throttled.count("throttle") >= 20
        assert throttled.count("allow") >= 5
    finally:
        rs.close()


def test_pace_zero_refuses_every_throttled_request() -> None:
    py, rs = _pair({"policy": {"throttle_pace_per_min": 0}})
    try:
        slow = _seq_reads(py, rs, "203.0.113.52", 30, 6.0)
        assert all(t == "throttle" for t, i in slow if i == "throttle")
        assert any(i == "throttle" for _, i in slow)
    finally:
        rs.close()


def test_internal_clients_are_blocked_on_attack_evidence_only() -> None:
    py, rs = _pair({"internal_cidrs": ["198.51.100.0/24"]})
    try:
        p_tier, p_int, _, r_tier, r_int, _ = _both(py, rs, _ev(client_ip="198.51.100.7", path="/.env"))
        assert p_tier == r_tier == "block" and p_int == r_int == "block"
        # Behavioral grounds (a 404 flood) stay capped at alert for internal networks.
        for i in range(30):
            p_tier, p_int, _, r_tier, r_int, _ = _both(
                py, rs, _ev(ts=T0 + 10.0 + i * 0.5, client_ip="198.51.100.8", path=f"/missing-{i}", status=404)
            )
            assert (p_tier, p_int) == (r_tier, r_int)
            assert p_int in ("allow", "watch", "alert"), (i, p_int)
    finally:
        rs.close()


@pytest.mark.parametrize(
    ("path", "blocked"),
    [
        ("/actuator/env", True),
        ("/api/actuator/heapdump", True),
        ("/old/phpinfo.php", True),
        ("/_profiler/phpinfo", True),
        ("/server-status", True),
        ("/jolokia/read/java.lang:type=Runtime", True),
        ("/actuator/health", False),
        ("/api/servers/status", False),
        ("/wp-login.php", False),
    ],
)
def test_builtin_probe_paths(path: str, blocked: bool) -> None:
    py, rs = _pair()
    try:
        p_tier, _, p_codes, r_tier, _, r_codes = _both(py, rs, _ev(client_ip="203.0.113.60", path=path))
        assert p_tier == r_tier
        assert ("STATIC_PROBE_BLOCK" in p_codes) == ("STATIC_PROBE_BLOCK" in r_codes) == blocked, (p_codes, r_codes)
    finally:
        rs.close()


def test_configured_probe_patterns_block_and_reload() -> None:
    cfg = {"protocol": {"static_probe_patterns": [r"/wp-login\.php", r"^/zabbix/"]}}
    py, rs = _pair(cfg)
    try:
        for path in ("/wp-login.php", "/WP-LOGIN.PHP", "/zabbix/index.php"):
            p_tier, _, p_codes, r_tier, _, r_codes = _both(py, rs, _ev(client_ip="203.0.113.61", path=path))
            assert p_tier == r_tier == "block" and "STATIC_PROBE_BLOCK" in p_codes & r_codes, path
        p_tier, _, _, r_tier, _, _ = _both(py, rs, _ev(client_ip="203.0.113.62", path="/xmlrpc.php"))
        assert p_tier == r_tier == "allow"

        new = {"state_db_path": ":memory:", "internal_cidrs": [], "protocol": {"static_probe_patterns": [r"/xmlrpc\.php"]}}
        py.reload_config(PolicyConfig.from_dict(new))
        assert rs.reload(new)
        p_tier, _, _, r_tier, _, _ = _both(py, rs, _ev(client_ip="203.0.113.63", path="/xmlrpc.php"))
        assert p_tier == r_tier == "block"
        p_tier, _, _, r_tier, _, _ = _both(py, rs, _ev(client_ip="203.0.113.64", path="/wp-login.php"))
        assert p_tier == r_tier == "allow"
    finally:
        rs.close()


def test_invalid_probe_pattern_is_rejected() -> None:
    bad = {"state_db_path": ":memory:", "protocol": {"static_probe_patterns": ["(unclosed"]}}
    with pytest.raises(ValueError):
        PolicyConfig.from_dict(bad)
    py, rs = _pair({"protocol": {"static_probe_patterns": [r"/wp-login\.php"]}})
    try:
        assert not rs.reload(bad)
        p_tier, _, _, r_tier, _, _ = _both(py, rs, _ev(client_ip="203.0.113.65", path="/wp-login.php"))
        assert r_tier == "block", "a rejected reload keeps the old patterns"
    finally:
        rs.close()


_PAYLOAD_DIR = Path(__file__).resolve().parents[1] / "models" / "payload_v14"
_JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
_TOOL_UA = "python-requests/2.31.0"


def _campaign_pair(extra: dict[str, Any] | None = None) -> tuple[MtawafPipeline, NativeMtawafPipeline]:
    if not _PAYLOAD_DIR.is_dir():
        pytest.skip("models/payload_v14 not present")
    cfg: dict[str, Any] = {"payload_ml": {"onnx_model_path": str(_PAYLOAD_DIR)}}
    cfg.update(extra or {})
    return _pair(cfg)


def test_campaign_memory_follows_tooling_across_addresses() -> None:
    """Scanners rotate addresses but keep their tooling. Once a TLS fingerprint + User-Agent was
    blocked on attack evidence from 2 addresses, a third address with the same tooling is
    blocked on weak evidence of its own (payload 0.45: alone only an alert)."""
    py, rs = _campaign_pair()
    try:
        weak = {"path": "/api/search", "query": "q=alert --", "user_agent": _TOOL_UA, "tls_ja4": _JA4}

        _both(py, rs, _ev(ts=T0, client_ip="203.0.113.70", path="/.env", user_agent=_TOOL_UA, tls_ja4=_JA4))
        # One address blocked: not yet a campaign.
        p_tier, _, p_codes, r_tier, _, r_codes = _both(py, rs, _ev(ts=T0 + 5, client_ip="203.0.113.72", **weak))
        assert p_tier == r_tier == "alert" and "CAMPAIGN_FINGERPRINT" not in p_codes | r_codes, (p_tier, r_tier)

        _both(py, rs, _ev(ts=T0 + 10, client_ip="203.0.113.71", path="/.git/config", user_agent=_TOOL_UA, tls_ja4=_JA4))
        p_tier, _, p_codes, r_tier, _, r_codes = _both(py, rs, _ev(ts=T0 + 20, client_ip="203.0.113.73", **weak))
        assert p_tier == r_tier == "block", (p_tier, r_tier)
        assert "CAMPAIGN_FINGERPRINT" in p_codes & r_codes

        # Same tooling, no evidence of its own: passes.
        p_tier, _, _, r_tier, _, _ = _both(
            py, rs, _ev(ts=T0 + 25, client_ip="203.0.113.74", path="/api/items", user_agent=_TOOL_UA, tls_ja4=_JA4)
        )
        assert p_tier == r_tier == "allow"
        # Same weak evidence, other tooling (a browser): only an alert.
        p_tier, _, p_codes, r_tier, _, r_codes = _both(
            py, rs, _ev(ts=T0 + 30, client_ip="203.0.113.75", path="/api/search", query="q=alert --", tls_ja4="t13d1517h2_8daaf6152771_b6f405a00624")
        )
        assert p_tier == r_tier == "alert" and "CAMPAIGN_FINGERPRINT" not in p_codes | r_codes
        # After the memory's TTL (1 h): only an alert again.
        p_tier, _, _, r_tier, _, _ = _both(py, rs, _ev(ts=T0 + 3700, client_ip="203.0.113.76", **weak))
        assert p_tier == r_tier == "alert"
    finally:
        rs.close()


def test_campaign_memory_ignores_internal_clients_and_can_be_off() -> None:
    py, rs = _campaign_pair({"internal_cidrs": ["198.51.100.0/24"], "active_defense": {"campaign_memory": False}})
    try:
        for i, ip in enumerate(("203.0.113.80", "203.0.113.81")):
            _both(py, rs, _ev(ts=T0 + i, client_ip=ip, path="/.env", user_agent=_TOOL_UA, tls_ja4=_JA4))
        weak = {"path": "/api/search", "query": "q=alert --", "user_agent": _TOOL_UA, "tls_ja4": _JA4}
        p_tier, _, _, r_tier, _, _ = _both(py, rs, _ev(ts=T0 + 5, client_ip="203.0.113.82", **weak))
        assert p_tier == r_tier == "alert"
    finally:
        rs.close()
    py, rs = _campaign_pair({"internal_cidrs": ["198.51.100.0/24"]})
    try:
        for i, ip in enumerate(("203.0.113.83", "203.0.113.84")):
            _both(py, rs, _ev(ts=T0 + i, client_ip=ip, path="/.env", user_agent=_TOOL_UA, tls_ja4=_JA4))
        weak = {"path": "/api/search", "query": "q=alert --", "user_agent": _TOOL_UA, "tls_ja4": _JA4}
        p_tier, _, p_codes, r_tier, _, r_codes = _both(py, rs, _ev(ts=T0 + 5, client_ip="198.51.100.9", **weak))
        assert "CAMPAIGN_FINGERPRINT" not in p_codes | r_codes and p_tier == r_tier
    finally:
        rs.close()
