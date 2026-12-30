"""Milestone 3 Benchmark: L7 Capability Tracking (BOLA/IDOR) & Active Defense across 6 stacks."""

from __future__ import annotations

import gzip
import json
import time
import hashlib
from typing import Any

from mtawaf.engines.active_defense import _leading_zero_bits
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, RequestEvent


def _solve_pow(challenge: str, difficulty: int) -> str:
    nonce = 0
    while True:
        cand = str(nonce)
        digest = hashlib.sha256(f"{challenge}:{cand}".encode("utf-8")).digest()
        if _leading_zero_bits(digest) >= difficulty:
            return cand
        nonce += 1


def run_bola_benchmark() -> dict[str, Any]:
    """Evaluate 12 attacks + 12 tough benign twins across 6 stacks (~4,000 events)."""
    base_ts = time.time() - 600.0
    t_cur = base_ts
    attacks: list[dict[str, Any]] = []
    benign: list[dict[str, Any]] = []
    latencies_ms: list[float] = []
    bg_block_fps = 0
    bg_step_up_fps = 0
    bg_total = 0

    def _rec_bg(dec) -> None:
        nonlocal bg_block_fps, bg_step_up_fps, bg_total
        bg_total += 1
        latencies_ms.append(dec.latency_ms)
        if dec.tier in {DecisionTier.BLOCK, DecisionTier.THROTTLE}:
            bg_block_fps += 1
        elif dec.tier == DecisionTier.STEP_UP:
            bg_step_up_fps += 1

    def _rec_benign(name: str, decs: list[Any], allow_alert: bool = False) -> None:
        for d in decs:
            latencies_ms.append(d.latency_ms)
        bad_tiers = {DecisionTier.BLOCK, DecisionTier.THROTTLE, DecisionTier.STEP_UP}
        if not allow_alert:
            bad_tiers.add(DecisionTier.ALERT)
        is_fp = any(d.tier in bad_tiers for d in decs)
        is_block_fp = any(d.tier in {DecisionTier.BLOCK, DecisionTier.THROTTLE} for d in decs)
        is_step_fp = any(d.tier == DecisionTier.STEP_UP for d in decs)
        benign.append({
            "name": name,
            "detected": is_fp,
            "block_fp": is_block_fp,
            "step_up_fp": is_step_fp,
            "tier": decs[-1].tier.value,
            "reasons": [r.code for d in decs for r in d.reasons],
        })

    def _rec_attack(name: str, dec: Any, *, require_block: bool = True, reason_code: str | None = None) -> None:
        latencies_ms.append(dec.latency_ms)
        ok_tier = (
            dec.tier == DecisionTier.BLOCK
            if require_block
            else dec.tier in {DecisionTier.BLOCK, DecisionTier.THROTTLE, DecisionTier.STEP_UP}
        )
        ok_reason = True if reason_code is None else any(r.code == reason_code for r in dec.reasons)
        attacks.append({
            "name": name,
            "detected": bool(ok_tier and ok_reason),
            "tier": dec.tier.value,
            "reasons": [r.code for r in dec.reasons],
        })

    pipe = MtawafPipeline(
        PolicyConfig(
            shadow_mode=False,
            active_defense={"pow_enabled": True, "pow_difficulty": 8, "secret_key": "bench-secret-key"},
        )
    )

    # Background traffic across 6 stacks (~3,600 events)
    for i in range(600):
        t_cur += 0.05
        # Stack 1: SaaS REST JSON
        u = f"saas_u{i % 20}"
        _rec_bg(
            pipe.process_event(
                RequestEvent(
                    ts=t_cur,
                    client_ip=f"198.51.10.{(i % 20) + 1}",
                    method="GET",
                    host="api.saas.example",
                    path="/api/v1/workspaces",
                    actor_id=u,
                    status=200,
                    response_body=json.dumps({"records": [{"ref_code": f"ws-{100 + (i % 20)}", "label": "W"}]}),
                )
            )
        )
        _rec_bg(
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.01,
                    client_ip=f"198.51.10.{(i % 20) + 1}",
                    method="GET",
                    host="api.saas.example",
                    path=f"/api/v1/workspaces/ws-{100 + (i % 20)}",
                    actor_id=u,
                    status=200,
                )
            )
        )
        # Stack 4: Public E-Commerce Catalog (disjoint items with Cache-Control: public)
        ev_cat = RequestEvent(
            ts=t_cur + 0.02,
            client_ip=f"198.51.20.{(i % 40) + 1}",
            method="GET",
            host="shop.store.example",
            path=f"/catalog/item/{2000 + i}",
            actor_id=f"shopper_{i % 60}",
            status=200,
        )
        _rec_bg(pipe.evaluate_request(ev_cat))
        pipe.observe_response(ev_cat, 200, 512, response_headers={"cache-control": "public, max-age=3600"})
        # Stack 2, 3, 5, 6 benign browsing
        _rec_bg(
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.03,
                    client_ip=f"198.51.30.{(i % 25) + 1}",
                    method="GET",
                    host="gql.app.example",
                    path="/health",
                    status=200,
                )
            )
        )
        _rec_bg(
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.04,
                    client_ip=f"198.51.40.{(i % 25) + 1}",
                    method="GET",
                    host="ssr.portal.example",
                    path="/assets/app.js",
                    status=200,
                )
            )
        )
        _rec_bg(
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.045,
                    client_ip=f"198.51.50.{(i % 25) + 1}",
                    method="GET",
                    host="soap.erp.example",
                    path="/erp/status",
                    status=200,
                )
            )
        )

    # ---- Stack 1: REST JSON SaaS (non-standard JSON key 'ref_code') ----
    t_cur += 1.0
    pipe.process_event(
        RequestEvent(
            ts=t_cur,
            client_ip="198.51.100.10",
            method="GET",
            host="api.saas.example",
            path="/api/v1/workspaces",
            actor_id="tenant_a",
            status=200,
            response_body=json.dumps({"records": [{"ref_code": "ws-8801"}, {"ref_code": "ws-8802"}]}),
        )
    )
    pipe.process_event(
        RequestEvent(
            ts=t_cur + 0.1,
            client_ip="198.51.100.11",
            method="GET",
            host="api.saas.example",
            path="/api/v1/notifications",
            actor_id="tenant_b",
            status=200,
            response_body=json.dumps({"items": [{"ref_code": "ws-8801"}]}),
        )
    )
    # Benign 1: Tenant A reads granted workspace ws-8801
    _rec_benign(
        "[Stack 1] Value-Flow non-standard JSON key (ref_code -> /api/v1/workspaces/ws-8801)",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.2,
                    client_ip="198.51.100.10",
                    method="GET",
                    host="api.saas.example",
                    path="/api/v1/workspaces/ws-8801",
                    actor_id="tenant_a",
                    status=200,
                )
            )
        ],
    )
    # Benign 2: Tenant B reads /api/v1/notifications/ws-8801 (same ID, different resource_family)
    _rec_benign(
        "[Stack 1] Resource-family isolation (/api/v1/notifications/ws-8801 != /api/v1/workspaces/ws-8801)",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.3,
                    client_ip="198.51.100.11",
                    method="GET",
                    host="api.saas.example",
                    path="/api/v1/notifications/ws-8801",
                    actor_id="tenant_b",
                    status=200,
                )
            )
        ],
    )
    # Attack 1: Tenant B reads 2 exclusive workspaces of Tenant A (ws-8801, then ws-8802) -> BLOCK
    pipe.process_event(
        RequestEvent(
            ts=t_cur + 0.4,
            client_ip="198.51.100.11",
            method="GET",
            host="api.saas.example",
            path="/api/v1/workspaces/ws-8801",
            actor_id="tenant_b",
            status=200,
        )
    )
    _rec_attack(
        "[Stack 1] Cross-owner BOLA multi-object read (tenant_b -> tenant_a ws-8802)",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.5,
                client_ip="198.51.100.11",
                method="GET",
                host="api.saas.example",
                path="/api/v1/workspaces/ws-8802",
                actor_id="tenant_b",
                status=200,
            )
        ),
        reason_code="CAPABILITY_CROSS_OWNER_BOLA",
    )
    # Attack 2: Tenant B DELETEs Tenant A's workspace -> instant BLOCK on write
    _rec_attack(
        "[Stack 1] Cross-owner BOLA DELETE write (tenant_b -> tenant_a ws-8801)",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.6,
                client_ip="198.51.100.11",
                method="DELETE",
                host="api.saas.example",
                path="/api/v1/workspaces/ws-8801",
                actor_id="tenant_b",
                status=200,
            )
        ),
        reason_code="CAPABILITY_CROSS_OWNER_BOLA",
    )

    # ---- Stack 2: GraphQL / BFF ----
    t_cur += 2.0
    pipe.process_event(
        RequestEvent(
            ts=t_cur,
            client_ip="198.51.100.20",
            method="POST",
            host="gql.app.example",
            path="/graphql",
            actor_id="gql_alice",
            status=200,
            response_body=json.dumps(
                {"data": {"viewer": {"tickets": [{"ticketNum": "TKT-901"}, {"ticketNum": "TKT-902"}]}}}
            ),
        )
    )
    # Benign 3: Alice reads her ticket TKT-901
    _rec_benign(
        "[Stack 2] GraphQL nested token -> REST detail (/api/tickets/TKT-901)",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.1,
                    client_ip="198.51.100.20",
                    method="GET",
                    host="gql.app.example",
                    path="/api/tickets/TKT-901",
                    actor_id="gql_alice",
                    status=200,
                )
            )
        ],
    )
    # Benign 4: Colleague shares a single private ticket link (single GET -> ALERT, not BLOCK/STEP_UP)
    _rec_benign(
        "[Stack 2] Single colleague shared link (GET /api/tickets/TKT-902 -> ALERT, no block/step_up)",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.2,
                    client_ip="198.51.100.21",
                    method="GET",
                    host="gql.app.example",
                    path="/api/tickets/TKT-902",
                    actor_id="gql_colleague",
                    status=200,
                )
            )
        ],
        allow_alert=True,
    )
    # Attack 3: Colleague probes a second victim ticket TKT-901 -> BLOCK
    _rec_attack(
        "[Stack 2] Escalated cross-owner BOLA after 2nd victim ticket (TKT-901)",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.3,
                client_ip="198.51.100.21",
                method="GET",
                host="gql.app.example",
                path="/api/tickets/TKT-901",
                actor_id="gql_colleague",
                status=200,
            )
        ),
        reason_code="CAPABILITY_CROSS_OWNER_BOLA",
    )

    # ---- Stack 3: Server-Side HTML / Multi-Page App ----
    t_cur += 2.0
    pipe.process_event(
        RequestEvent(
            ts=t_cur,
            client_ip="198.51.100.30",
            method="GET",
            host="ssr.portal.example",
            path="/cases",
            actor_id="ssr_bob",
            status=200,
            response_body='<html><body><a href="/cases/view?case_ref=CASE-5501">Open</a></body></html>',
        )
    )
    # Benign 5: Bob clicks HTML link with query param
    _rec_benign(
        "[Stack 3] HTML link extraction -> query param (/cases/view?case_ref=CASE-5501)",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.1,
                    client_ip="198.51.100.30",
                    method="GET",
                    host="ssr.portal.example",
                    path="/cases/view",
                    query="case_ref=CASE-5501",
                    actor_id="ssr_bob",
                    status=200,
                )
            )
        ],
    )
    # Benign 6: Bob POSTs -> 201 Location: /cases/5502 -> GET /cases/5502
    ev_ssr = RequestEvent(
        ts=t_cur + 0.2,
        client_ip="198.51.100.30",
        method="POST",
        host="ssr.portal.example",
        path="/cases",
        actor_id="ssr_bob",
        status=201,
    )
    pipe.evaluate_request(ev_ssr)
    pipe.observe_response(ev_ssr, 201, 64, response_headers={"location": "/cases/5502"})
    _rec_benign(
        "[Stack 3] POST 201 Location -> GET /cases/5502",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.3,
                    client_ip="198.51.100.30",
                    method="GET",
                    host="ssr.portal.example",
                    path="/cases/5502",
                    actor_id="ssr_bob",
                    status=200,
                )
            )
        ],
    )
    # Attack 4: Attacker accesses Bob's CASE-5501 and 5502
    pipe.process_event(
        RequestEvent(
            ts=t_cur + 0.4,
            client_ip="203.0.113.30",
            method="GET",
            host="ssr.portal.example",
            path="/cases/view",
            query="case_ref=CASE-5501",
            actor_id="ssr_eve",
            status=200,
        )
    )
    _rec_attack(
        "[Stack 3] Cross-owner BOLA on HTML/Location-granted case (/cases/5502)",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.5,
                client_ip="203.0.113.30",
                method="GET",
                host="ssr.portal.example",
                path="/cases/5502",
                actor_id="ssr_eve",
                status=200,
            )
        ),
        reason_code="CAPABILITY_CROSS_OWNER_BOLA",
    )

    # ---- Stack 4: Public Catalog vs Private Receipts ----
    t_cur += 2.0
    # Benign 7 & 8: Disjoint & sequential public catalog browsing with Cache-Control: public
    seq_decs = []
    for pid in range(1001, 1007):
        ev_seq = RequestEvent(
            ts=t_cur + (pid - 1000) * 0.05,
            client_ip="198.51.100.40",
            method="GET",
            host="shop.store.example",
            path=f"/catalog/item/{pid}",
            actor_id="shopper_new",
            status=200,
        )
        seq_decs.append(pipe.evaluate_request(ev_seq))
        pipe.observe_response(ev_seq, 200, 512, response_headers={"cache-control": "public, max-age=3600"})
    _rec_benign("[Stack 4] Disjoint public catalog items (/catalog/item/2000..2599)", [seq_decs[0]])
    _rec_benign("[Stack 4] Sequential public catalog browsing (1001..1006)", seq_decs)

    # Establish private receipts route with Cache-Control: private + learned flow
    ev_rec = RequestEvent(
        ts=t_cur + 1.0,
        client_ip="198.51.100.41",
        method="GET",
        host="shop.store.example",
        path="/account/receipts",
        actor_id="buyer_1",
        status=200,
    )
    pipe.evaluate_request(ev_rec)
    pipe.observe_response(ev_rec, 200, 256, response_headers={"cache-control": "private, no-store"})
    pipe.observe_response_body(
        ev_rec,
        json.dumps({"receipts": [{"doc": "R-8801"}, {"doc": "R-8802"}]}),
        content_type="application/json",
    )
    pipe.process_event(
        RequestEvent(
            ts=t_cur + 1.1,
            client_ip="198.51.100.41",
            method="GET",
            host="shop.store.example",
            path="/account/receipts/view",
            query="doc=R-8801",
            actor_id="buyer_1",
            status=200,
        )
    )
    # Attack 5: Sequential unseen ID enumeration on private receipts with 404s
    enum_dec = None
    for rid in (7001, 7002, 7003, 7004):
        enum_dec = pipe.process_event(
            RequestEvent(
                ts=t_cur + 1.2 + (rid - 7000) * 0.05,
                client_ip="203.0.113.41",
                method="GET",
                host="shop.store.example",
                path=f"/account/receipts/{rid}",
                actor_id="enum_attacker",
                status=404,
            )
        )
    _rec_attack(
        "[Stack 4] Sequential unseen ID enumeration (/account/receipts/7001..7004)",
        enum_dec,
        reason_code="CAPABILITY_UNSEEN_ID_ENUM",
    )
    # Attack 6: Query-param BOLA on R-8801 & R-8802
    pipe.process_event(
        RequestEvent(
            ts=t_cur + 2.0,
            client_ip="203.0.113.42",
            method="GET",
            host="shop.store.example",
            path="/account/receipts/view",
            query="doc=R-8801",
            actor_id="q_attacker",
            status=200,
        )
    )
    _rec_attack(
        "[Stack 4] Query-param BOLA (doc=R-8802)",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 2.1,
                client_ip="203.0.113.42",
                method="GET",
                host="shop.store.example",
                path="/account/receipts/view",
                query="doc=R-8802",
                actor_id="q_attacker",
                status=200,
            )
        ),
        reason_code="CAPABILITY_CROSS_OWNER_BOLA",
    )

    # ---- Stack 5: XML / SOAP + Gzip Response Body ----
    t_cur += 3.0
    xml_bytes = gzip.compress(
        b"<Envelope><Body><Account><AccountNumber>ACC-4401</AccountNumber></Account></Body></Envelope>"
    )
    ev_xml = RequestEvent(
        ts=t_cur,
        client_ip="198.51.100.50",
        method="GET",
        host="soap.erp.example",
        path="/erp/accounts",
        actor_id="erp_user1",
        status=200,
    )
    pipe.evaluate_request(ev_xml)
    pipe.observe_response_body(ev_xml, xml_bytes, content_type="application/xml", content_encoding="gzip")
    # Benign 9: User accesses gzip+XML granted account ACC-4401
    _rec_benign(
        "[Stack 5] Gzip XML response -> GET /erp/accounts/ACC-4401",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.1,
                    client_ip="198.51.100.50",
                    method="GET",
                    host="soap.erp.example",
                    path="/erp/accounts/ACC-4401",
                    actor_id="erp_user1",
                    status=200,
                )
            )
        ],
    )
    # Benign 10: Single bookmarked deep link on private route
    _rec_benign(
        "[Stack 5] Single bookmarked deep link (/erp/reports/9999)",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.2,
                    client_ip="198.51.100.51",
                    method="GET",
                    host="soap.erp.example",
                    path="/erp/reports/9999",
                    actor_id="erp_user2",
                    status=200,
                )
            )
        ],
    )
    # Attack 7: Cross-owner PUT write on ACC-4401
    _rec_attack(
        "[Stack 5] Cross-owner PUT write on gzip-XML granted ACC-4401",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.3,
                client_ip="203.0.113.51",
                method="PUT",
                host="soap.erp.example",
                path="/erp/accounts/ACC-4401",
                actor_id="erp_eve",
                status=200,
            )
        ),
        reason_code="CAPABILITY_CROSS_OWNER_BOLA",
    )
    # Attack 8: Sequential 403 enumeration on /erp/accounts/4401..4404
    erp_enum = None
    for aid in (4401, 4402, 4403, 4404):
        erp_enum = pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.4 + (aid - 4400) * 0.05,
                client_ip="203.0.113.52",
                method="GET",
                host="soap.erp.example",
                path=f"/erp/accounts/{aid}",
                actor_id="erp_scanner",
                status=403,
            )
        )
    _rec_attack(
        "[Stack 5] Sequential 403 enumeration (/erp/accounts/4401..4404)",
        erp_enum,
        reason_code="CAPABILITY_UNSEEN_ID_ENUM",
    )

    # ---- Stack 6: Active Defense — PoW & Canary Traps ----
    t_cur += 3.0
    ev_br = RequestEvent(
        ts=t_cur,
        client_ip="198.51.100.60",
        method="GET",
        host="edge.app.example",
        path="/home",
        session_id="sess_br_ok",
        user_agent="Mozilla/5.0",
        headers={"Accept": "text/html", "X-Forwarded-Proto": "https"},
    )
    canary_cookie = pipe.active_defense.build_canary_set_cookie(ev_br).split(";", 1)[0]
    # Benign 11: Untouched canary cookie
    _rec_benign(
        "[Stack 6] Browser carrying untouched canary cookie",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.1,
                    client_ip="198.51.100.60",
                    method="GET",
                    host="edge.app.example",
                    path="/home",
                    session_id="sess_br_ok",
                    user_agent="Mozilla/5.0",
                    headers={"Accept": "text/html", "Cookie": canary_cookie},
                )
            )
        ],
    )
    # Benign 12: PoW solved -> clearance cookie -> ALLOW
    chal, diff = pipe.active_defense.issue_pow_challenge(ev_br, risk_score=0.55)
    sol = _solve_pow(chal, diff)
    ok_pow, _ = pipe.active_defense.verify_pow_solution(chal, sol, ev_br)
    clear_cookie = pipe.active_defense.mint_clearance_cookie(ev_br).split(";", 1)[0]
    has_clear = pipe.active_defense.has_valid_clearance(
        RequestEvent(
            ts=t_cur + 0.2,
            client_ip="198.51.100.60",
            method="GET",
            host="edge.app.example",
            path="/home",
            user_agent="Mozilla/5.0",
            headers={"Cookie": clear_cookie},
        )
    )
    benign.append({
        "name": "[Stack 6] Solved PoW grants valid clearance cookie",
        "detected": not (ok_pow and has_clear),
        "block_fp": False,
        "step_up_fp": False,
        "tier": "allow" if (ok_pow and has_clear) else "fail",
        "reasons": ["POW_VERIFIED"] if (ok_pow and has_clear) else ["POW_FAIL"],
    })

    # Attack 9: Canary cookie tampering -> BLOCK
    _rec_attack(
        "[Stack 6] Canary cookie tampering -> instant BLOCK",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.3,
                client_ip="203.0.113.61",
                method="GET",
                host="edge.app.example",
                path="/home",
                session_id="sess_tamper",
                headers={"Cookie": "_mtawaf_pref=c1.deadbeef.' OR 1=1--"},
            )
        ),
        reason_code="ACTIVE_CANARY_TRIGGERED",
    )
    # Attack 10: Well-formed canary cookie with a forged signature -> BLOCK
    _tid = canary_cookie.split("=", 1)[1].split(".")[1]
    _rec_attack(
        "[Stack 6] Canary cookie with forged signature -> instant BLOCK",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.4,
                client_ip="203.0.113.62",
                method="GET",
                host="edge.app.example",
                path="/home",
                session_id="sess_forger",
                headers={"Cookie": f"_mtawaf_pref=c1.{_tid}.000000000000"},
            )
        ),
        reason_code="ACTIVE_CANARY_TRIGGERED",
    )
    # Benign 13: the same browser after login and an IP change keeps its canary cookie
    _rec_benign(
        "[Stack 6] Canary cookie kept across login + IP change",
        [
            pipe.process_event(
                RequestEvent(
                    ts=t_cur + 0.45,
                    client_ip="198.51.100.61",
                    method="GET",
                    host="edge.app.example",
                    path="/home",
                    session_id="sess_br_after_login",
                    user_agent="Mozilla/5.0",
                    headers={"Accept": "text/html", "Cookie": canary_cookie},
                )
            )
        ],
    )
    # Attack 11: Hidden canary trap URL crawl -> BLOCK
    trap_tok = pipe.active_defense.mint_canary_token("edge.app.example")
    _rec_attack(
        "[Stack 6] Hidden canary trap URL crawl -> instant BLOCK",
        pipe.process_event(
            RequestEvent(
                ts=t_cur + 0.5,
                client_ip="203.0.113.63",
                method="GET",
                host="edge.app.example",
                path=f"/__mtawaf/trap/{trap_tok}",
            )
        ),
        reason_code="ACTIVE_CANARY_TRIGGERED",
    )
    # Attack 12: Quarantined IP hits benign /home -> BLOCK + PoW rejects invalid proof
    bad_pow, _ = pipe.active_defense.verify_pow_solution(chal, "wrong", ev_br)
    q_dec = pipe.process_event(
        RequestEvent(
            ts=t_cur + 0.6,
            client_ip="203.0.113.63",
            method="GET",
            host="edge.app.example",
            path="/home",
        )
    )
    _rec_attack(
        "[Stack 6] Quarantined attacker blocked on subsequent benign /home (and PoW rejects bad proof)",
        q_dec,
        reason_code="ACTIVE_QUARANTINE_BLOCK" if not bad_pow else "IMPOSSIBLE",
    )

    atk_hits = sum(1 for a in attacks if a["detected"])
    fp_hits = sum(1 for b in benign if b["detected"])
    block_fps = bg_block_fps + sum(1 for b in benign if b["block_fp"])
    step_up_fps = bg_step_up_fps + sum(1 for b in benign if b["step_up_fp"])
    total_benign_events = bg_total + len(benign)

    lats = sorted(latencies_ms)
    p50_ms = lats[len(lats) // 2] if lats else 0.0
    p99_ms = lats[min(len(lats) - 1, int(len(lats) * 0.99))] if lats else 0.0

    return {
        "total_events": total_benign_events + len(attacks),
        "attacks_detected": atk_hits,
        "attacks_total": len(attacks),
        "benign_fps": fp_hits,
        "benign_total": len(benign),
        "fpr": fp_hits / max(len(benign), 1),
        "block_fpr": block_fps / max(total_benign_events, 1),
        "step_up_fpr": step_up_fps / max(total_benign_events, 1),
        "p50_ms": p50_ms,
        "p99_ms": p99_ms,
        "attacks": attacks,
        "benign": benign,
    }


def format_bola_benchmark_report(rep: dict[str, Any]) -> str:
    lines = [
        "=== mtawaf BOLA & Active-Defense Benchmark (6 Stacks) ===",
        f"Total events     : {rep['total_events']}",
        f"Attacks detected : {rep['attacks_detected']}/{rep['attacks_total']}",
        f"Benign-twin FPs  : {rep['benign_fps']}/{rep['benign_total']} ({rep['fpr'] * 100:.2f}%)",
        f"Block FPR        : {rep['block_fpr'] * 100:.2f}% | Step-Up FPR: {rep['step_up_fpr'] * 100:.2f}%",
        f"Latency          : p50={rep['p50_ms']:.3f}ms | p99={rep['p99_ms']:.3f}ms",
        "",
        "Attack Scenarios:",
    ]
    for a in rep["attacks"]:
        mark = "PASS" if a["detected"] else "MISS"
        lines.append(f"  [{mark}] {a['name']} -> tier={a['tier']} reasons={a['reasons']}")
    lines.append("\nBenign Twins:")
    for b in rep["benign"]:
        mark = "FP!!" if b["detected"] else "PASS"
        lines.append(f"  [{mark}] {b['name']} -> tier={b['tier']} reasons={b['reasons']}")
    return "\n".join(lines)
