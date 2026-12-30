"""Benchmark suite for Milestone 4: Cross-IP Cohort Campaign Defense & Historical Backtest Gate."""

from __future__ import annotations

from typing import Any

from mtawaf.backtest import HistoricalBacktestGate, TrafficPredicate, TrafficSummary
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, DecisionTier, GeoInfo, RequestEvent

_FLAG_TIERS = {DecisionTier.STEP_UP, DecisionTier.THROTTLE, DecisionTier.BLOCK}


def _seed_benign_history(
    pipe: MtawafPipeline,
    host: str,
    t0: float,
    *,
    count: int = 120,
    ja4: str = "t13d1516h2_chrome_legit",
    asn: int = 3303,
    country: str = "CH",
    is_dc: bool = False,
) -> None:
    routes = ["/home", "/api/v1/items", "/api/v1/profile", "/docs/help"]
    geo = GeoInfo(country=country, asn=asn, is_vpn_or_dc=is_dc)
    for i in range(count):
        ev = RequestEvent(
            ts=t0 + i * 2.0,
            client_ip=f"198.51.100.{10 + (i % 6)}",
            method="GET",
            host=host,
            path=routes[i % len(routes)],
            status=200,
            bytes_sent=1200,
            tls_ja4=ja4,
            client_kind="regular",
            geo=geo,
        )
        pipe.process_event(ev)


def run_cohort_benchmark() -> dict[str, Any]:
    """Evaluate 6 distributed rotating-IP attack scenarios and 5 benign twin scenarios."""
    attack_results: list[dict[str, Any]] = []
    benign_results: list[dict[str, Any]] = []
    t0 = 1_767_000_000.0

    # --- Attack 1: Rotating-IP AI agent 404 recon (shared rare JA4 across multiple ASNs) ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    host = "shop.example.org"
    _seed_benign_history(p, host, t0, count=120)
    atk_ja4 = "t13d1007h1_agent_recon"
    caught = False
    for i in range(18):
        ev = RequestEvent(
            ts=t0 + 400 + i * 2.0,
            client_ip=f"203.0.113.{10 + i}",
            method="GET",
            host=host,
            path=f"/probe/secret_{i}.json",
            status=404,
            tls_ja4=atk_ja4,
            geo=GeoInfo(country="DE", asn=14061 + (i % 4), is_vpn_or_dc=True),
        )
        d = p.process_event(ev)
        if d.intended_tier in _FLAG_TIERS and any(r.code in {"DISTRIBUTED_CAMPAIGN_COHORT", "ACTIVE_COHORT_MITIGATION"} for r in d.reasons):
            caught = True
    # Subsequent unseen IP caught on request #1 via active cohort rule
    d_next = p.evaluate_request(RequestEvent(
        ts=t0 + 460,
        client_ip="203.0.113.200",
        method="GET",
        host=host,
        path="/probe/final.json",
        tls_ja4=atk_ja4,
        geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
    ))
    req1_caught = d_next.intended_tier in _FLAG_TIERS
    attack_results.append({"name": "1. Rotating-IP AI agent 404 recon (JA4 cohort)", "detected": caught and req1_caught})

    # --- Attack 2: Cloud-ASN distributed scanner (rotating JA4 + IP, same ASN) ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    _seed_benign_history(p, host, t0, count=120)
    caught = False
    for i in range(10):
        ev = RequestEvent(
            ts=t0 + 400 + i * 2.0,
            client_ip=f"45.148.10.{10 + i}",
            method="GET",
            host=host,
            path=f"/.env.{i}",
            status=403,
            tls_ja4=f"t13d_rot_{i}",
            geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
            coraza=CorazaSignal(total_score=5, matched_rules=[(930130, "LFI")], paranoia_levels=[1]),
        )
        d = p.process_event(ev)
        if any(r.code in {"DISTRIBUTED_CAMPAIGN_COHORT", "ACTIVE_COHORT_MITIGATION"} for r in d.reasons):
            caught = True
    d_next = p.evaluate_request(RequestEvent(
        ts=t0 + 440,
        client_ip="203.0.113.250",
        method="GET",
        host=host,
        path="/api/v1/items",
        tls_ja4="t13d_rot_new",
        geo=GeoInfo(country="NL", asn=49981, is_vpn_or_dc=True),
    ))
    attack_results.append({"name": "2. Cloud-ASN rotating-JA4 CRS scanner", "detected": caught and d_next.intended_tier in _FLAG_TIERS})

    # --- Attack 3: Browser-mimicking Chrome proxy botnet (must auto-narrow to protect real Chrome users!) ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    chrome_ja4 = "t13d1516h2_chrome_legit"
    _seed_benign_history(p, host, t0, count=120, ja4=chrome_ja4, asn=64500, country="US", is_dc=False)
    caught = False
    for i in range(18):
        ev = RequestEvent(
            ts=t0 + 400 + i * 2.0,
            client_ip=f"192.0.2.{10 + i}",
            method="GET",
            host=host,
            path=f"/wp-recon/item_{i}",
            status=404,
            tls_ja4=chrome_ja4,
            geo=GeoInfo(country="US", asn=64500, is_vpn_or_dc=False),
        )
        d = p.process_event(ev)
        if any(r.code in {"DISTRIBUTED_CAMPAIGN_COHORT", "ACTIVE_COHORT_MITIGATION", "ACTIVE_COHORT_STEP_UP"} for r in d.reasons):
            caught = True
    d_bot_next = p.evaluate_request(RequestEvent(
        ts=t0 + 460,
        client_ip="192.0.2.222",
        method="GET",
        host=host,
        path="/wp-recon/final",
        tls_ja4=chrome_ja4,
        geo=GeoInfo(country="US", asn=64500, is_vpn_or_dc=False),
    ))
    attack_results.append({
        "name": "3. Chrome-mimicking proxy botnet (auto-narrowed)",
        "detected": caught and d_bot_next.intended_tier in _FLAG_TIERS and p.backtest_gate.narrowed_total >= 1,
    })

    # Benign Twin 1: Concurrent legitimate Chrome user on /api/v1/items must NOT be hit by narrowed rule!
    d_legit_chrome = p.evaluate_request(RequestEvent(
        ts=t0 + 461,
        client_ip="198.51.100.250",
        method="GET",
        host=host,
        path="/api/v1/items",
        tls_ja4=chrome_ja4,
        geo=GeoInfo(country="US", asn=64500, is_vpn_or_dc=False),
    ))
    benign_results.append({"name": "1. Legitimate Chrome user during Chrome-JA4 botnet", "fp": d_legit_chrome.intended_tier != DecisionTier.ALLOW})

    # --- Attack 4: Distributed credential stuffing across rotating IPs ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    _seed_benign_history(p, host, t0, count=120)
    caught = False
    for i in range(14):
        ev = RequestEvent(
            ts=t0 + 400 + i * 2.0,
            client_ip=f"192.0.2.{10 + i}",
            method="POST",
            host=host,
            path="/api/auth/login",
            status=401,
            tls_ja4="t13d_stuff_bot",
            geo=GeoInfo(country="US", asn=14618, is_vpn_or_dc=True),
        )
        d = p.process_event(ev)
        if d.intended_tier == DecisionTier.STEP_UP or any(r.code == "DISTRIBUTED_CAMPAIGN_COHORT" for r in d.reasons):
            caught = True
    attack_results.append({"name": "4. Distributed credential stuffing (step_up)", "detected": caught})

    # --- Attack 5: Distributed 5xx crash induction ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    _seed_benign_history(p, host, t0, count=120)
    caught = False
    for i in range(10):
        ev = RequestEvent(
            ts=t0 + 400 + i * 2.0,
            client_ip=f"198.18.5.{10 + i}",
            method="POST",
            host=host,
            path="/api/render",
            status=500,
            tls_ja4="t13d_fuzzer",
            geo=GeoInfo(country="FR", asn=16276, is_vpn_or_dc=True),
        )
        d = p.process_event(ev)
        if any(r.code in {"DISTRIBUTED_CAMPAIGN_COHORT", "ACTIVE_COHORT_MITIGATION"} for r in d.reasons):
            caught = True
    attack_results.append({"name": "5. Distributed 5xx crash spray", "detected": caught})

    # --- Attack 6: Slow high-surprisal rare-route sweep on warm host ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    _seed_benign_history(p, host, t0, count=220)
    caught = False
    for i in range(14):
        ev = RequestEvent(
            ts=t0 + 600 + i * 4.0,
            client_ip=f"198.19.8.{10 + i}",
            method="GET",
            host=host,
            path=f"/rare_admin_probe_{i}",
            status=404 if i % 2 == 0 else 200,
            tls_ja4="t13d_slow_agent",
            geo=GeoInfo(country="US", asn=14061, is_vpn_or_dc=True),
        )
        d = p.process_event(ev)
        if any(r.code in {"DISTRIBUTED_CAMPAIGN_COHORT", "ACTIVE_COHORT_STEP_UP", "ACTIVE_COHORT_MITIGATION"} for r in d.reasons):
            caught = True
    attack_results.append({"name": "6. Slow warm-host high-surprisal sweep", "detected": caught})

    # --- Benign Twin 2: Flash crowd (many new IPs, all 200 OK on normal routes) ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False))
    _seed_benign_history(p, host, t0, count=120)
    flash_fp = False
    for i in range(40):
        d = p.process_event(RequestEvent(
            ts=t0 + 400 + i,
            client_ip=f"198.51.100.{i + 1}",
            method="GET",
            host=host,
            path="/home" if i % 2 == 0 else "/api/v1/items",
            status=200,
            tls_ja4="t13d_flash_browser",
            geo=GeoInfo(country="US", asn=64500, is_vpn_or_dc=False),
        ))
        if d.intended_tier != DecisionTier.ALLOW:
            flash_fp = True
    benign_results.append({"name": "2. Flash crowd (40 new IPs, 200 OK)", "fp": flash_fp})

    # --- Benign Twin 3: Shared internal university/office NAT during active campaign ---
    p = MtawafPipeline(PolicyConfig(shadow_mode=False, internal_cidrs=["10.20.0.0/16"]))
    _seed_benign_history(p, host, t0, count=120)
    p.active_defense.activate_cohort_mitigation(
        TrafficPredicate(host=host, tls_ja4="t13d_shared"),
        action="block",
        now_ts=t0 + 300,
        detail="test",
    )
    d_int = p.evaluate_request(RequestEvent(
        ts=t0 + 310,
        client_ip="10.20.1.55",
        method="GET",
        host=host,
        path="/api/v1/items",
        tls_ja4="t13d_shared",
    ))
    benign_results.append({"name": "3. Internal NAT exempt from cohort mitigation", "fp": d_int.intended_tier != DecisionTier.ALLOW})

    # --- Benign Twin 4: Insufficient history safety cap (block -> step_up) ---
    gate = HistoricalBacktestGate({"min_history_for_block": 100})
    rep_cold = gate.gate_mitigation(
        TrafficPredicate(host="new.example.org", tls_ja4="t13d_cold"),
        ref_event=RequestEvent(ts=t0, client_ip="203.0.113.1", method="GET", host="new.example.org", path="/x", tls_ja4="t13d_cold"),
        desired_action="block",
    )
    benign_results.append({"name": "4. Cold history caps block -> step_up", "fp": rep_cold.recommended_action != "step_up"})

    # --- Benign Twin 5: Reusable offline rule backtest (blocks bad header, 0 benign FPs) ---
    samples = [
        TrafficSummary.from_event(
            RequestEvent(ts=t0 + i, client_ip="198.51.100.1", method="POST", host=host, path="/api/v1/orders", headers={"Content-Type": "application/json"}, client_kind="regular"),
            is_benign=True,
        )
        for i in range(150)
    ] + [
        TrafficSummary.from_event(
            RequestEvent(ts=t0 + 200 + i, client_ip="203.0.113.1", method="POST", host=host, path="/", headers={"Next-Action": "x"}, client_kind="other"),
            is_benign=False,
        )
        for i in range(5)
    ]
    rule_rep = gate.evaluate(TrafficPredicate(host=host, header_name="next-action"), samples=samples, desired_action="block")
    benign_results.append({
        "name": "5. Reusable offline rule backtest (0 benign FP, 5/5 attack recall)",
        "fp": not (rule_rep.benign_matches == 0 and rule_rep.attack_matches == 5 and rule_rep.recommended_action == "block"),
    })

    return {
        "attacks_detected": sum(1 for r in attack_results if r["detected"]),
        "attacks_total": len(attack_results),
        "benign_fps": sum(1 for r in benign_results if r["fp"]),
        "benign_total": len(benign_results),
        "attack_rows": attack_results,
        "benign_rows": benign_results,
    }


def format_cohort_benchmark(rep: dict[str, Any]) -> str:
    lines = [
        "=== mtawaf Cohort Campaign & Historical Backtest Benchmark ===",
        f"Attacks detected: {rep['attacks_detected']}/{rep['attacks_total']}",
        f"Benign twins FP : {rep['benign_fps']}/{rep['benign_total']}",
        "",
        "Attacks:",
    ]
    for r in rep["attack_rows"]:
        lines.append(f"  [{'PASS' if r['detected'] else 'MISS'}] {r['name']}")
    lines.append("Benign twins:")
    for r in rep["benign_rows"]:
        lines.append(f"  [{'OK  ' if not r['fp'] else 'FP  '}] {r['name']}")
    return "\n".join(lines)
