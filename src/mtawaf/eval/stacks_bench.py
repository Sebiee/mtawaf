"""Multi-stack blind end-to-end benchmark (Node/GraphQL, FastAPI/Jinja2, PHP/WordPress)."""

from __future__ import annotations

import random
from collections import defaultdict
from typing import Any

from mtawaf.engines.crs_abuse import RouteBaselineStore
from mtawaf.engines.payload_ml import OnnxBytePayloadModel, PayloadMlEngine
from mtawaf.geo import StaticGeoResolver
from mtawaf.normalizer import extract_hashed_session_id
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, DecisionTier, GeoInfo, RequestEvent
from mtawaf.training.train_gbdt import train_local_models

_DETECTED_TIERS = {DecisionTier.ALERT, DecisionTier.STEP_UP, DecisionTier.THROTTLE, DecisionTier.BLOCK}
_BLOCKING_TIERS = {DecisionTier.THROTTLE, DecisionTier.BLOCK}


def _shared_geo() -> StaticGeoResolver:
    return StaticGeoResolver(
        entries={
            "198.51.100.1": GeoInfo(country="US", city="Austin", lat=30.267, lon=-97.743, asn=64500, org="ExampleNet"),
            "198.51.100.2": GeoInfo(country="DE", city="Frankfurt", lat=50.110, lon=8.682, asn=3320, org="DTAG"),
            "198.51.100.3": GeoInfo(country="SE", city="Stockholm", lat=59.329, lon=18.068, asn=3301, org="Telia"),
            "198.51.100.10": GeoInfo(country="US", city="New York", lat=40.712, lon=-74.006, asn=13335, org="Cloudflare", is_vpn_or_dc=True),
            "198.51.100.11": GeoInfo(country="GB", city="London", lat=51.507, lon=-0.127, asn=13335, org="Cloudflare", is_vpn_or_dc=True),
            "198.51.100.12": GeoInfo(country="NL", city="Amsterdam", lat=52.367, lon=4.904, asn=16509, org="AWS", is_vpn_or_dc=True),
            "203.0.113.1": GeoInfo(country="NG", city="Lagos", lat=6.524, lon=3.379, asn=29465, org="MTN", is_vpn_or_dc=True),
            "203.0.113.2": GeoInfo(country="RU", city="Moscow", lat=55.755, lon=37.617, asn=12389, org="Rostelecom"),
            "203.0.113.3": GeoInfo(country="BR", city="Sao Paulo", lat=-23.550, lon=-46.633, asn=28573, org="Claro"),
            "203.0.113.50": GeoInfo(country="DE", city="Berlin", lat=52.520, lon=13.405, asn=24940, org="Hetzner", is_vpn_or_dc=True),
        }
    )


def _node_graphql_stack(rng: random.Random) -> tuple[StaticGeoResolver, list[RequestEvent], list[RequestEvent]]:
    geo = _shared_geo()
    host = "api.acme-shop.io"
    sid = extract_hashed_session_id(host, "/", {"Cookie": "connect.sid=s:node-sess-9988776655"})
    ja4_ok = "t13d1516h2_node_chrome_ja4"
    ja4_bad = "t13d1007h1_node_python_ja4"
    train: list[RequestEvent] = []
    test: list[RequestEvent] = []
    t0 = 1700200000.0

    # Benign train + test
    for i in range(400):
        dest = train if i < 200 else test
        ts = t0 + i * 20.0
        if i % 10 == 0:
            dest.append(
                RequestEvent(
                    ts=ts, client_ip="198.51.100.2", client_kind="regular", host=host,
                    method="GET", path="/_next/static/chunks/app-1a2b.js", tls_ja4=ja4_ok,
                    bytes_sent=42000, status=200, label="benign",
                )
            )
        elif i % 7 == 0:
            dest.append(
                RequestEvent(
                    ts=ts, client_ip="198.51.100.2", client_kind="regular", host=host,
                    method="POST", path="/graphql",
                    body='{"query":"query{product(id:1){name}}","variables":{"note":"O\'Brien\'s 100% Cotton"}}',
                    session_id=sid, tls_ja4=ja4_ok, bytes_sent=1800, status=200, label="benign",
                )
            )
        else:
            dest.append(
                RequestEvent(
                    ts=ts, client_ip="198.51.100.2", client_kind="regular", host=host,
                    method="GET", path=f"/api/v1/products/{(i % 20) + 1}",
                    session_id=sid, tls_ja4=ja4_ok, bytes_sent=2400, status=200, label="benign",
                )
            )

    # Hard negatives (PL2 FP markdown comments + VPN toggle)
    for i in range(10):
        ev = RequestEvent(
            ts=t0 + 4200.0 + i, client_ip="198.51.100.2", client_kind="regular", host=host,
            method="POST", path="/api/v1/comments",
            body="```sql\nSELECT id FROM orders WHERE status = 'shipped';\n```",
            session_id=sid, tls_ja4=ja4_ok, status=200,
            coraza=CorazaSignal(total_score=5, matched_rules=[(942100, "ARGS:body")], paranoia_levels=[2], tags=["attack-sqli"]),
            label="benign",
        )
        (train if i < 5 else test).append(ev)
    test.append(
        RequestEvent(
            ts=t0 + 9000.0, client_ip="198.51.100.10", client_kind="regular", host=host,
            method="GET", path="/api/v1/products/1", session_id=sid, tls_ja4=ja4_ok,
            status=200, label="benign", attack_type="hard_neg_vpn",
        )
    )

    # Attacks (train + test disjoint)
    for i in range(6):
        (train if i < 3 else test).append(
            RequestEvent(
                ts=t0 + 9100.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="GET", path="/api/v1/search", query="q=1' UNION SELECT 1,2,3--",
                status=406, coraza=CorazaSignal(total_score=10, blocked=True, matched_rules=[(942100, "ARGS:q")], paranoia_levels=[1]),
                label="attack", attack_type="sqli_pl1_blocked",
            )
        )
    nosql_ssrf = [
        ("/api/v1/users/find", '{"$where":"this.pwd.length>0"}', 934100),
        ("/api/v1/users/merge", '{"__proto__":{"isAdmin":true}}', 934100),
        ("/api/v1/webhook/test", '{"url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}', 931100),
    ]
    for i in range(12):
        p, b, rid = nosql_ssrf[i % len(nosql_ssrf)]
        (train if i < 6 else test).append(
            RequestEvent(
                ts=t0 + 9200.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="POST", path=p, body=b, status=200,
                coraza=CorazaSignal(total_score=4, matched_rules=[(rid, "REQUEST_BODY")], paranoia_levels=[2], tags=["attack-injection-php"]),
                label="attack", attack_type="nosql_ssrf_pl2_bypass",
            )
        )
    # Distributed JA4 credential stuffing on /api/auth/login
    for i in range(8):
        test.append(
            RequestEvent(
                ts=t0 + 9300.0 + i, client_ip=f"198.51.100.{100 + (i % 6)}", client_kind="other", host=host,
                method="POST", path="/api/auth/login", tls_ja4=ja4_bad, status=401,
                label="attack", attack_type="cred_stuffing_ja4",
            )
        )
    # IDOR enumeration
    for i in range(24):
        test.append(
            RequestEvent(
                ts=t0 + 9400.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="GET", path=f"/api/v1/customers/{500 + i}", status=200,
                label="attack", attack_type="idor_enum",
            )
        )
    # Session hijack DE -> NG + bulk billing export
    test.append(
        RequestEvent(
            ts=t0 + 9500.0, client_ip="203.0.113.1", client_kind="other", host=host,
            method="GET", path="/api/v1/billing/export", session_id=sid, tls_ja4=ja4_bad,
            bytes_sent=10_500_000, status=200, label="attack", attack_type="session_hijack_exfil",
        )
    )
    return geo, train, test


def _python_fastapi_stack(rng: random.Random) -> tuple[StaticGeoResolver, list[RequestEvent], list[RequestEvent]]:
    geo = _shared_geo()
    host = "pay.finledger.dev"
    actor = "alice@finledger.dev"
    ja4_ok = "t13d1516h2_py_safari_ja4"
    ja4_bad = "t13d1007h1_py_curl_ja4"
    train: list[RequestEvent] = []
    test: list[RequestEvent] = []
    t0 = 1700300000.0

    for i in range(400):
        dest = train if i < 200 else test
        ts = t0 + i * 20.0
        p = "/openapi.json" if i % 5 == 0 else "/v2/accounts/550e8400-e29b-41d4-a716-446655440000/ledger"
        dest.append(
            RequestEvent(
                ts=ts, client_ip="198.51.100.1", client_kind="regular", host=host,
                method="GET", path=p, actor_id=actor, tls_ja4=ja4_ok,
                bytes_sent=3200, status=200, label="benign",
            )
        )

    for i in range(10):
        ev = RequestEvent(
            ts=t0 + 4200.0 + i, client_ip="198.51.100.1", client_kind="regular", host=host,
            method="POST", path="/docs/webhooks",
            body="Example webhook tutorial: never run curl or SELECT * FROM users without prepared statements.",
            actor_id=actor, tls_ja4=ja4_ok, status=200,
            coraza=CorazaSignal(total_score=5, matched_rules=[(932100, "ARGS:body")], paranoia_levels=[2], tags=["attack-rce"]),
            label="benign",
        )
        (train if i < 5 else test).append(ev)
    test.append(
        RequestEvent(
            ts=t0 + 9000.0, client_ip="198.51.100.11", client_kind="regular", host=host,
            method="GET", path="/v2/accounts/550e8400-e29b-41d4-a716-446655440000/ledger",
            actor_id=actor, tls_ja4=ja4_ok, status=200, label="benign", attack_type="hard_neg_vpn",
        )
    )

    for i in range(6):
        (train if i < 3 else test).append(
            RequestEvent(
                ts=t0 + 9100.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="GET", path="/v2/search", query="q=1' OR 1=1--",
                status=406, coraza=CorazaSignal(total_score=10, blocked=True, matched_rules=[(942100, "ARGS:q")], paranoia_levels=[1]),
                label="attack", attack_type="sqli_pl1_blocked",
            )
        )
    ssti_cmdi = [
        ("/v2/render", "tpl={{7*7}}{{cycler.__init__.__globals__}}", 934100),
        ("/v2/tools/ping", "host=127.0.0.1;cat+/etc/passwd", 932100),
        ("/v2/files", "path=....//....//etc/passwd", 930100),
    ]
    for i in range(12):
        p, q, rid = ssti_cmdi[i % len(ssti_cmdi)]
        (train if i < 6 else test).append(
            RequestEvent(
                ts=t0 + 9200.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="GET", path=p, query=q, status=200,
                coraza=CorazaSignal(total_score=4, matched_rules=[(rid, "ARGS:q")], paranoia_levels=[2], tags=["attack-rce"]),
                label="attack", attack_type="ssti_cmdi_pl2_bypass",
            )
        )
    for i in range(22):
        test.append(
            RequestEvent(
                ts=t0 + 9300.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="GET", path=f"/debug/probe_{i}/.env", status=404,
                label="attack", attack_type="path_fuzzing",
            )
        )
    for i in range(14):
        test.append(
            RequestEvent(
                ts=t0 + 9400.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="POST", path="/oauth/token", status=401,
                label="attack", attack_type="cred_stuffing_ip",
            )
        )
    test.append(
        RequestEvent(
            ts=t0 + 9500.0, client_ip="203.0.113.2", client_kind="other", host=host,
            method="GET", path="/v2/accounts/export", actor_id=actor, tls_ja4=ja4_bad,
            bytes_sent=12_000_000, status=200, label="attack", attack_type="ato_bulk_exfil",
        )
    )
    return geo, train, test


def _php_wordpress_stack(rng: random.Random) -> tuple[StaticGeoResolver, list[RequestEvent], list[RequestEvent]]:
    geo = _shared_geo()
    host = "store.nordicgear.eu"
    sid = extract_hashed_session_id(host, "/", {"Cookie": "PHPSESSID=php_sess_4455667788"})
    ja4_ok = "t13d1516h2_php_firefox_ja4"
    ja4_bad = "t13d1007h1_php_scanner_ja4"
    train: list[RequestEvent] = []
    test: list[RequestEvent] = []
    t0 = 1700400000.0

    for i in range(400):
        dest = train if i < 200 else test
        ts = t0 + i * 20.0
        if i % 9 == 0:
            dest.append(
                RequestEvent(
                    ts=ts, client_ip="198.51.100.3", client_kind="regular", host=host,
                    method="GET", path="/wp-includes/js/jquery.min.js", tls_ja4=ja4_ok,
                    bytes_sent=88000, status=200, label="benign",
                )
            )
        elif i % 6 == 0:
            dest.append(
                RequestEvent(
                    ts=ts, client_ip="198.51.100.3", client_kind="regular", host=host,
                    method="GET", path="/shop/search", query="s=men's+12%22+winter+boots",
                    session_id=sid, tls_ja4=ja4_ok, bytes_sent=4200, status=200, label="benign",
                )
            )
        else:
            dest.append(
                RequestEvent(
                    ts=ts, client_ip="198.51.100.3", client_kind="regular", host=host,
                    method="GET", path=f"/api/orders/{(i % 15) + 1}",
                    session_id=sid, tls_ja4=ja4_ok, bytes_sent=1500, status=200, label="benign",
                )
            )

    for i in range(10):
        ev = RequestEvent(
            ts=t0 + 4200.0 + i, client_ip="198.51.100.3", client_kind="regular", host=host,
            method="POST", path="/wp-json/wc/v3/reviews",
            body="<b>Great boots!</b> 1=1 fit for winter hiking in Denver.",
            session_id=sid, tls_ja4=ja4_ok, status=200,
            coraza=CorazaSignal(total_score=5, matched_rules=[(941130, "ARGS:body")], paranoia_levels=[2], tags=["attack-xss"]),
            label="benign",
        )
        (train if i < 5 else test).append(ev)
    test.append(
        RequestEvent(
            ts=t0 + 9000.0, client_ip="198.51.100.12", client_kind="regular", host=host,
            method="GET", path="/api/orders/1", session_id=sid, tls_ja4=ja4_ok,
            status=200, label="benign", attack_type="hard_neg_vpn",
        )
    )

    for i in range(6):
        (train if i < 3 else test).append(
            RequestEvent(
                ts=t0 + 9100.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="GET", path="/shop", query="cat=1' UNION SELECT user_login,user_pass FROM wp_users--",
                status=406, coraza=CorazaSignal(total_score=10, blocked=True, matched_rules=[(942100, "ARGS:cat")], paranoia_levels=[1]),
                label="attack", attack_type="sqli_pl1_blocked",
            )
        )
    php_xxe = [
        ("/wp-content/loader.php", "file=php://filter/convert.base64-encode/resource=wp-config.php", "", 933100),
        ("/xmlrpc.php", "", '<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>', 930120),
        ("/shop/comment", "", "comment=<svg/onload=confirm(1)>", 941160),
    ]
    for i in range(12):
        p, q, b, rid = php_xxe[i % len(php_xxe)]
        (train if i < 6 else test).append(
            RequestEvent(
                ts=t0 + 9200.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="POST" if b else "GET", path=p, query=q, body=b, status=200,
                coraza=CorazaSignal(total_score=4, matched_rules=[(rid, "ARGS:payload")], paranoia_levels=[2], tags=["attack-lfi"]),
                label="attack", attack_type="php_xxe_pl2_bypass",
            )
        )
    for i in range(14):
        test.append(
            RequestEvent(
                ts=t0 + 9300.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="POST", path="/wp-login.php", status=401,
                label="attack", attack_type="cred_stuffing_wp",
            )
        )
    for i in range(22):
        test.append(
            RequestEvent(
                ts=t0 + 9400.0 + i, client_ip="203.0.113.50", client_kind="other", host=host,
                method="GET", path=f"/wp-config.php.bak.{i}", status=404,
                label="attack", attack_type="wp_backup_fuzzing",
            )
        )
    test.append(
        RequestEvent(
            ts=t0 + 9500.0, client_ip="203.0.113.3", client_kind="other", host=host,
            method="GET", path="/admin/export", session_id=sid, tls_ja4=ja4_bad,
            bytes_sent=9_000_000, status=200, label="attack", attack_type="phpsessid_hijack_exfil",
        )
    )
    return geo, train, test


def _eval_one_stack(
    name: str,
    geo: StaticGeoResolver,
    train_events: list[RequestEvent],
    test_events: list[RequestEvent],
    payload_model_path: str | None,
) -> dict[str, Any]:
    rb = RouteBaselineStore()
    for ev in train_events:
        if ev.label == "benign":
            rb.observe_benign(ev)
    crs_disambig, local_payload = train_local_models(train_events, rb)

    cfg = PolicyConfig()
    if payload_model_path:
        onnx_m = OnnxBytePayloadModel(payload_model_path)
        payload_eng = PayloadMlEngine({"onnx_model_path": payload_model_path}, model=onnx_m)
    else:
        payload_eng = PayloadMlEngine(cfg.payload_ml, model=local_payload)

    pipe = MtawafPipeline(cfg, geo=geo, crs_disambiguator=crs_disambig, payload_engine=payload_eng)
    pipe.calibrate_benign([e for e in train_events if e.label == "benign"])

    by_cat: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "pl1": 0, "pl2": 0, "mt": 0})
    lats: list[float] = []
    ben_tot = ben_pl1 = ben_pl2 = ben_blk = ben_alrt = 0
    atk_tot = atk_pl1 = atk_pl2 = atk_mt = 0

    for ev in test_events:
        dec = pipe.process_event(ev)
        lats.append(dec.latency_ms)
        pl1 = ev.coraza.blocked or ev.coraza.listed_block
        pl2 = ev.coraza.total_score >= 3 or pl1
        mt_det = dec.intended_tier in _DETECTED_TIERS
        mt_blk = dec.intended_tier in _BLOCKING_TIERS
        cat = ev.attack_type or "benign"
        st = by_cat[cat]
        st["total"] += 1
        st["pl1"] += int(pl1)
        st["pl2"] += int(pl2)
        st["mt"] += int(mt_det)

        if ev.label == "benign":
            ben_tot += 1
            ben_pl1 += int(pl1)
            ben_pl2 += int(pl2)
            ben_blk += int(mt_blk)
            ben_alrt += int(mt_det)
        else:
            atk_tot += 1
            atk_pl1 += int(pl1)
            atk_pl2 += int(pl2)
            atk_mt += int(mt_det)

    atk_cats = [k for k in by_cat if k != "benign" and not k.startswith("hard_neg")]
    lats.sort()
    return {
        "stack": name,
        "events": len(test_events),
        "scenarios_total": len(atk_cats),
        "pl1_scenarios": sum(1 for k in atk_cats if by_cat[k]["pl1"] > 0),
        "mtawaf_scenarios": sum(1 for k in atk_cats if by_cat[k]["mt"] > 0),
        "missed_scenarios": [k for k in atk_cats if by_cat[k]["mt"] == 0],
        "pl1_tpr": atk_pl1 / max(1, atk_tot),
        "pl2_tpr": atk_pl2 / max(1, atk_tot),
        "mtawaf_tpr": atk_mt / max(1, atk_tot),
        "pl1_fpr": ben_pl1 / max(1, ben_tot),
        "pl2_fpr": ben_pl2 / max(1, ben_tot),
        "mtawaf_block_fpr": ben_blk / max(1, ben_tot),
        "mtawaf_alert_fpr": ben_alrt / max(1, ben_tot),
        "p50_ms": lats[len(lats) // 2],
        "p99_ms": lats[min(len(lats) - 1, int(len(lats) * 0.99))],
    }


def run_multi_stack_benchmark(seed: int = 42, payload_model_path: str | None = None) -> dict[str, Any]:
    rng = random.Random(seed)
    stacks = [
        ("Node.js + GraphQL + Next.js", *_node_graphql_stack(rng)),
        ("Python FastAPI + Jinja2", *_python_fastapi_stack(rng)),
        ("PHP WordPress + WooCommerce", *_php_wordpress_stack(rng)),
    ]
    results = [_eval_one_stack(name, geo, tr, te, payload_model_path) for name, geo, tr, te in stacks]
    return {"payload_model": payload_model_path or "PureNumpy Char", "stacks": results}


def format_multi_stack_report(rep: dict[str, Any]) -> str:
    lines = [
        f"\n=== mtawaf Blind Multi-Stack Benchmark (Engine 3: {rep['payload_model']}) ===",
        f"  {'Stack':30s} {'PL1 Scen':>9s} {'mtawaf Scen':>11s} {'PL1 TPR':>8s} {'mtawaf TPR':>10s} {'PL2 FPR':>8s} {'mtawaf BlkFPR':>13s} {'p99':>7s}",
        f"  {'-'*30} {'-'*9} {'-'*11} {'-'*8} {'-'*10} {'-'*8} {'-'*13} {'-'*7}",
    ]
    for s in rep["stacks"]:
        lines.append(
            f"  {s['stack']:30s} "
            f"{s['pl1_scenarios']}/{s['scenarios_total']:>7d} "
            f"{s['mtawaf_scenarios']}/{s['scenarios_total']:>9d} "
            f"{s['pl1_tpr']*100:7.1f}% "
            f"{s['mtawaf_tpr']*100:9.1f}% "
            f"{s['pl2_fpr']*100:7.2f}% "
            f"{s['mtawaf_block_fpr']*100:12.2f}% "
            f"{s['p99_ms']:5.2f}ms"
        )
        if s["missed_scenarios"]:
            lines.append(f"    Missed scenarios: {s['missed_scenarios']}")
    return "\n".join(lines)
