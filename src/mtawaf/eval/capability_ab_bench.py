"""Head-to-head A/B Benchmark: v0.5.4 Baseline vs Model A (Bayesian) vs Model B (GBDT).

8 Blind Out-of-Distribution API Topologies (completely disjoint from train_capability_scorer.py):
  1. FinTech reverse hierarchy (/accounts/{acct}/statements/{1..12})
  2. 3-level multi-tenant SaaS (/regions/{r}/orgs/{org}/tickets/{tkt}) with intra-org sharing
  3. HMAC/SigV4 rotating per-request ?token= connector + JSON body echo + external attacker
  4. Shared Corporate NAT (same IP + same browser JA4, 20 users w/ JWTs + rogue insider)
  5. Legacy flat Query-RPC (/cgi-bin/app.cgi?mod=hr&yr=2026&emp_doc=88412)
  6. JSON scalar metadata collision trap + static CSS cache-buster (/resources/css/welcome.css?random=12)
  7. Cold-start pod restart mid-session (samples=0 active traffic w/ rotating tokens & cookies)
  8. Subtle attack mix (single PUT/DELETE write BOLA, 2-victim horizontal read, seq int IDOR,
     GraphQL -> REST capability theft, cross-client static X-API-Key BOLA)
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any

from mtawaf.eval.bola_bench import run_bola_benchmark
from mtawaf.normalizer import extract_bearer_principal
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, RequestEvent


def _jwt(iss: str, sub: str) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{enc({'alg': 'RS256', 'typ': 'JWT'})}.{enc({'iss': iss, 'sub': sub})}.sig"


def _sha(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _make_pipe(cap_cfg: dict[str, Any] | None) -> MtawafPipeline:
    return MtawafPipeline(
        PolicyConfig(
            shadow_mode=True,
            capability=cap_cfg or {},
        )
    )


def run_blind_8_topology_bench(cap_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    pipe = _make_pipe(cap_cfg)
    t = 1_750_000_000.0
    benign_total = 0
    benign_fps: list[dict[str, Any]] = []
    benign_block_fps = 0
    attacks: list[dict[str, Any]] = []
    lats_ms: list[float] = []

    def send(
        ev: RequestEvent,
        *,
        resp_headers: dict[str, str] | None = None,
        resp_body: str = "",
        ct: str = "application/json",
    ) -> Any:
        t0 = time.perf_counter()
        d_req = pipe.evaluate_request(ev)
        if resp_headers or ev.status in (200, 201, 204, 403, 404):
            pipe.observe_response(ev, ev.status, len(resp_body), response_headers=resp_headers)
        if resp_body:
            pipe.observe_response_body(ev, resp_body, content_type=ct)
        lats_ms.append((time.perf_counter() - t0) * 1000.0)
        return d_req

    def rec_benign(topo: str, desc: str, dec: Any, *, allow_alert: bool = False) -> None:
        nonlocal benign_total, benign_block_fps
        benign_total += 1
        bad = {DecisionTier.BLOCK, DecisionTier.THROTTLE, DecisionTier.STEP_UP}
        if not allow_alert:
            bad.add(DecisionTier.ALERT)
        if dec.intended_tier in {DecisionTier.BLOCK, DecisionTier.THROTTLE}:
            benign_block_fps += 1
        if dec.intended_tier in bad:
            benign_fps.append({
                "topo": topo,
                "desc": desc,
                "tier": dec.intended_tier.value,
                "reasons": [r.code for r in dec.reasons],
                "detail": dec.reasons[0].detail if dec.reasons else "",
            })

    def rec_attack(topo: str, desc: str, dec: Any, *, require_block: bool = True) -> None:
        ok = (
            dec.intended_tier == DecisionTier.BLOCK
            if require_block
            else dec.intended_tier in {DecisionTier.BLOCK, DecisionTier.THROTTLE, DecisionTier.STEP_UP}
        )
        cap_or_enum = any(r.code.startswith(("CAPABILITY_", "IDOR_")) for r in dec.reasons)
        attacks.append({
            "topo": topo,
            "desc": desc,
            "detected": bool(ok and cap_or_enum),
            "tier": dec.intended_tier.value,
            "reasons": [r.code for r in dec.reasons],
            "detail": dec.reasons[0].detail if dec.reasons else "",
        })

    # ---- Topology 1: FinTech Reverse Hierarchy (/accounts/{acct}/statements/{1..12}) ----
    bank_host = "banking.fintech-ood.example"
    accts = []
    for i in range(12):
        u = f"cust_{i}"
        ip = f"198.51.1.{(i % 25) + 1}"
        acct = f"CH-{9000100 + i}"
        accts.append((u, ip, acct))
        t += 0.1
        rec_benign(
            "T1_FinTech_Rev",
            f"create acct {acct}",
            send(
                RequestEvent(ts=t, client_ip=ip, method="POST", host=bank_host, path=f"/accounts/{acct}", actor_id=u, status=201),
                resp_headers={"cache-control": "private, no-store"},
            ),
        )
        for month in range(1, 7):
            t += 0.05
            rec_benign(
                "T1_FinTech_Rev",
                f"own statement {month}",
                send(
                    RequestEvent(ts=t, client_ip=ip, method="GET", host=bank_host, path=f"/accounts/{acct}/statements/{month}", actor_id=u, status=200),
                    resp_headers={"cache-control": "private, no-store"},
                ),
            )
    # Attacks on T1: thief reads 2 victims' private parent accounts via shared child /statements/1
    t += 0.2
    send(RequestEvent(ts=t, client_ip="203.0.113.10", method="GET", host=bank_host, path=f"/accounts/{accts[0][2]}/statements/1", actor_id="thief_1", status=200))
    t += 0.1
    rec_attack(
        "T1_FinTech_Rev",
        "Cross-account BOLA via shared child /statements/2 (2nd victim)",
        send(RequestEvent(ts=t, client_ip="203.0.113.10", method="GET", host=bank_host, path=f"/accounts/{accts[1][2]}/statements/2", actor_id="thief_1", status=200)),
    )
    t += 0.1
    rec_attack(
        "T1_FinTech_Rev",
        "Cross-account DELETE on victim account",
        send(RequestEvent(ts=t, client_ip="203.0.113.11", method="DELETE", host=bank_host, path=f"/accounts/{accts[2][2]}/statements/1", actor_id="thief_2", status=200)),
    )

    # ---- Topology 2: 3-Level Multi-Tenant SaaS (/regions/{r}/orgs/{org}/tickets/{tkt}) ----
    saas_host = "desk.saas-ood.example"
    # Region 1 & 2 shared; Org 100 shared by 4 teammates (tickets shared across org!); Org 200 is victim org
    for i in range(4):
        u = f"org100_u{i}"
        ip = f"198.51.2.{10 + i}"
        for tkt in (5001, 5002, 5003):
            t += 0.05
            rec_benign(
                "T2_3Lvl_SaaS",
                f"intra-org shared ticket {tkt}",
                send(
                    RequestEvent(ts=t, client_ip=ip, method="GET", host=saas_host, path=f"/regions/1/orgs/100/tickets/{tkt}", actor_id=u, status=200),
                    resp_headers={"cache-control": "private"},
                ),
            )
    # Org 200 creates exclusive tickets
    for j in range(3):
        tkt = 7700 + j
        t += 0.05
        send(
            RequestEvent(ts=t, client_ip="198.51.100.50", method="POST", host=saas_host, path=f"/regions/1/orgs/200/tickets/{tkt}", actor_id="org200_admin", status=201),
            resp_headers={"cache-control": "private"},
        )
        t += 0.05
        send(
            RequestEvent(ts=t, client_ip="198.51.100.50", method="GET", host=saas_host, path=f"/regions/1/orgs/200/tickets/{tkt}", actor_id="org200_admin", status=200),
            resp_headers={"cache-control": "private"},
        )
    # Attacker from Org 100 attempts cross-org BOLA on Org 200 tickets
    t += 0.1
    send(RequestEvent(ts=t, client_ip="203.0.113.99", method="GET", host=saas_host, path="/regions/1/orgs/200/tickets/7700", actor_id="org100_rogue", status=200))
    t += 0.1
    rec_attack(
        "T2_3Lvl_SaaS",
        "Cross-org ticket BOLA read (2nd victim)",
        send(RequestEvent(ts=t, client_ip="203.0.113.99", method="GET", host=saas_host, path="/regions/1/orgs/200/tickets/7701", actor_id="org100_rogue", status=200)),
    )
    t += 0.1
    rec_attack(
        "T2_3Lvl_SaaS",
        "Cross-org ticket PATCH write",
        send(RequestEvent(ts=t, client_ip="203.0.113.99", method="PATCH", host=saas_host, path="/regions/1/orgs/200/tickets/7702", actor_id="org100_rogue", status=200)),
    )

    # ---- Topology 3: HMAC/SigV4 Rotating ?token= Connector + JSON Body Echo + External Attacker ----
    conn_host = "sync.tenant-ood.example"
    conn_ip = "198.51.100.99"
    conn_ja4 = "t12d_synthetic_sync"
    created_forms: list[str] = []
    for i in range(15):
        fid = _sha(f"ood-form-{i}")[:20].upper()
        created_forms.append(fid)
        for step_i, (method, path, st_code) in enumerate([
            ("GET", f"/registry/depts/19/records/{fid}", 404),
            ("POST", f"/registry/depts/19/records/{fid}/forms", 201),
            ("GET", f"/registry/depts/19/recordform/{fid}", 200),
            ("GET", f"/registry/depts/19/recordform/{8100001 + i}", 200),
        ]):
            tok = f"{1700000100 + i * 10 + step_i}-{900000000000000000 + i * 7 + step_i}-10-20-en"
            t += 1.0
            if st_code == 201:
                body = json.dumps({"deptId": 19, "numericFormId": 8100001 + i, "formId": fid})
            elif st_code == 200:
                body = json.dumps({"deptId": 19, "count": 82, "status": 12, "formId": fid})
            else:
                body = ""
            rec_benign(
                "T3_Rotating_Token",
                f"rotating {method} {st_code}",
                send(
                    RequestEvent(
                        ts=t,
                        client_ip=conn_ip,
                        tls_ja4=conn_ja4,
                        method=method,
                        host=conn_host,
                        path=path,
                        query=f"token={tok}&saveinc=true",
                        status=st_code,
                        headers={"user-agent": "SyncAgent/2.1"},
                    ),
                    resp_body=body,
                ),
            )
    # Also a 2nd rotating connector sharing dept 19!
    conn2_ip = "198.51.100.199"
    conn2_ja4 = "t13d_ood_sync2"
    for i in range(5):
        comp_id = f"104-00010{20 + i}"
        tok = f"{1700001000 + i}-{910000000000000000 + i}-10-20-en"
        t += 1.0
        rec_benign(
            "T3_Rotating_Token",
            f"connector2 PUT {comp_id}",
            send(
                RequestEvent(
                    ts=t,
                    client_ip=conn2_ip,
                    tls_ja4=conn2_ja4,
                    method="PUT",
                    host=conn_host,
                    path=f"/registry/depts/19/records/{comp_id}",
                    query=f"token={tok}",
                    status=201,
                ),
                resp_body=json.dumps({"dept": 19, "id": comp_id}),
            ),
        )
    # External attacker IP attempts to steal connector1's form IDs with different opaque token
    t += 1.0
    send(
        RequestEvent(
            ts=t, client_ip="203.0.113.201", tls_ja4="t13d_evil", method="GET", host=conn_host,
            path=f"/registry/depts/19/records/{created_forms[0]}/forms", query="token=evil-token-0000000001", status=200,
        )
    )
    t += 0.5
    rec_attack(
        "T3_Rotating_Token",
        "External attacker steals rotating-token connector form (2nd victim)",
        send(
            RequestEvent(
                ts=t, client_ip="203.0.113.201", tls_ja4="t13d_evil", method="GET", host=conn_host,
                path=f"/registry/depts/19/records/{created_forms[1]}/forms", query="token=evil-token-0000000002", status=200,
            )
        ),
    )
    t += 0.5
    rec_attack(
        "T3_Rotating_Token",
        "External attacker PUTs rotating-token connector form",
        send(
            RequestEvent(
                ts=t, client_ip="203.0.113.202", tls_ja4="t13d_evil", method="PUT", host=conn_host,
                path=f"/registry/depts/19/records/{created_forms[2]}/forms", query="token=evil-token-0000000003", status=200,
            )
        ),
    )

    # ---- Topology 4: Shared Corporate NAT (same IP + same JA4, 20 users w/ JWTs + rogue insider) ----
    corp_host = "app.corp-ood.example"
    nat_ip = "192.0.2.10"
    nat_ja4 = "t13d_chrome_win11"
    user_records: list[tuple[str, str]] = []
    for d_i in range(20):
        j_tok = _jwt("https://sso.corp-ood.example", f"user-{d_i}")
        rec_id = _sha(f"corp-record-{d_i}")[:24]
        user_records.append((j_tok, rec_id))
        t += 0.1
        rec_benign(
            "T4_Shared_NAT_JWT",
            f"user-{d_i} create record",
            send(
                RequestEvent(
                    ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="POST", host=corp_host,
                    path=f"/api/charts/{rec_id}", headers={"Authorization": f"Bearer {j_tok}"}, status=201,
                ),
                resp_headers={"cache-control": "private, no-store"},
            ),
        )
        t += 0.05
        rec_benign(
            "T4_Shared_NAT_JWT",
            f"user-{d_i} read own record",
            send(
                RequestEvent(
                    ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="GET", host=corp_host,
                    path=f"/api/charts/{rec_id}", headers={"Authorization": f"Bearer {j_tok}"}, status=200,
                ),
                resp_headers={"cache-control": "private, no-store"},
            ),
        )
    rogue_jwt = _jwt("https://sso.corp-ood.example", "user-rogue")
    t += 0.2
    send(
        RequestEvent(
            ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="GET", host=corp_host,
            path=f"/api/charts/{user_records[0][1]}", headers={"Authorization": f"Bearer {rogue_jwt}"}, status=200,
        )
    )
    t += 0.1
    rec_attack(
        "T4_Shared_NAT_JWT",
        "Rogue insider behind same NAT+JA4 reads 2nd user's record",
        send(
            RequestEvent(
                ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="GET", host=corp_host,
                path=f"/api/charts/{user_records[1][1]}", headers={"Authorization": f"Bearer {rogue_jwt}"}, status=200,
            )
        ),
    )
    t += 0.1
    rec_attack(
        "T4_Shared_NAT_JWT",
        "Rogue insider behind same NAT+JA4 DELETEs user's record",
        send(
            RequestEvent(
                ts=t, client_ip=nat_ip, tls_ja4=nat_ja4, method="DELETE", host=corp_host,
                path=f"/api/charts/{user_records[2][1]}", headers={"Authorization": f"Bearer {rogue_jwt}"}, status=200,
            )
        ),
    )

    # ---- Topology 5: Legacy Flat Query-RPC (/cgi-bin/app.cgi?mod=hr&yr=2026&emp_doc=88412) ----
    rpc_host = "erp.legacy-ood.example"
    for i in range(10):
        u = f"hr_u{i}"
        ip = f"198.51.5.{10 + i}"
        doc = str(88400 + i)
        t += 0.1
        send(
            RequestEvent(
                ts=t, client_ip=ip, method="GET", host=rpc_host, path="/cgi-bin/app.cgi",
                query="mod=hr&yr=2026", actor_id=u, status=200,
            ),
            resp_headers={"cache-control": "private"},
            resp_body=json.dumps({"docs": [{"emp_doc": doc, "yr": 2026}]}),
        )
        t += 0.1
        rec_benign(
            "T5_Query_RPC",
            f"own emp_doc {doc}",
            send(
                RequestEvent(
                    ts=t, client_ip=ip, method="GET", host=rpc_host, path="/cgi-bin/app.cgi",
                    query=f"mod=hr&yr=2026&emp_doc={doc}", actor_id=u, status=200,
                ),
                resp_headers={"cache-control": "private"},
            ),
        )
    # Cross-user Query-RPC BOLA (note shared yr=2026 must NOT trigger!)
    t += 0.1
    send(
        RequestEvent(
            ts=t, client_ip="203.0.113.55", method="GET", host=rpc_host, path="/cgi-bin/app.cgi",
            query="mod=hr&yr=2026&emp_doc=88400", actor_id="hr_eve", status=200,
        )
    )
    t += 0.1
    rec_attack(
        "T5_Query_RPC",
        "Legacy Query-RPC BOLA on emp_doc=88401 (2nd victim)",
        send(
            RequestEvent(
                ts=t, client_ip="203.0.113.55", method="GET", host=rpc_host, path="/cgi-bin/app.cgi",
                query="mod=hr&yr=2026&emp_doc=88401", actor_id="hr_eve", status=200,
            )
        ),
    )

    # ---- Topology 6: JSON Scalar Metadata Trap + Static CSS Cache-Buster ----
    meta_host = "portal.meta-ood.example"
    for i in range(6):
        sess = f"sess_meta_{i}"
        ip = f"198.51.6.{10 + i}"
        t += 0.1
        rec_benign(
            "T6_Scalar_Static",
            "html page w/ welcome.css?random=12",
            send(
                RequestEvent(ts=t, client_ip=ip, method="GET", host=meta_host, path="/welcome", session_id=sess, status=200),
                resp_body='<html><head><link href="/resources/css/welcome.css?random=12" rel="stylesheet"/></head></html>',
                ct="text/html",
            ),
        )
        t += 0.05
        rec_benign(
            "T6_Scalar_Static",
            "GET /resources/css/welcome.css?random=12",
            send(
                RequestEvent(
                    ts=t, client_ip=ip, method="GET", host=meta_host,
                    path="/resources/css/welcome.css", query="random=12", session_id=sess, status=200,
                )
            ),
        )
        t += 0.05
        rec_benign(
            "T6_Scalar_Static",
            "JSON scalar metadata collision (19, 82, 12)",
            send(
                RequestEvent(
                    ts=t, client_ip=ip, method="GET", host=meta_host,
                    path="/units/19/overview", session_id=sess, status=200,
                ),
                resp_body=json.dumps({"code": 19, "total": 82, "ms": 12, "page": 1}),
            ),
        )

    # ---- Topology 7: Cold-Start Pod Restart Mid-Session (samples=0) ----
    cold_host = "coldrestart.ood.example"
    # Fresh pipeline simulates immediate pod restart!
    cold_pipe = _make_pipe(cap_cfg)
    t_c = 1_750_005_000.0
    # Client A gets JSON with metadata 19, 82 + a private UUID
    c_uuid = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
    ev_ca = RequestEvent(ts=t_c, client_ip="198.51.100.71", method="GET", host=cold_host, path="/api/init", actor_id="cold_a", status=200)
    cold_pipe.evaluate_request(ev_ca)
    cold_pipe.observe_response(ev_ca, 200, 128)
    cold_pipe.observe_response_body(ev_ca, json.dumps({"unit": 19, "count": 82, "secret_doc": c_uuid}), content_type="application/json")

    # Client B accesses /units/19/status right after restart -> MUST BE ALLOW!
    ev_cb = RequestEvent(ts=t_c + 0.1, client_ip="198.51.100.72", method="GET", host=cold_host, path="/units/19/status", actor_id="cold_b", status=200)
    d_cb = cold_pipe.evaluate_request(ev_cb)
    cold_pipe.observe_response(ev_cb, 200, 32)
    rec_benign("T7_Cold_Start", "cold-start metadata scalar 19 (samples=0)", d_cb)

    # Client C accesses /resources/css/main.css?random=82 right after restart -> MUST BE ALLOW!
    ev_cc = RequestEvent(ts=t_c + 0.2, client_ip="198.51.100.73", method="GET", host=cold_host, path="/resources/css/main.css", query="random=82", actor_id="cold_c", status=200)
    d_cc = cold_pipe.evaluate_request(ev_cc)
    rec_benign("T7_Cold_Start", "cold-start css cache buster 82 (samples=0)", d_cc)

    # Adversarial shortcut check: cold-start shared UUID GET (no Cache-Control header!) -> MUST BE ALLOW!
    sh_uuid = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
    ev_s0 = RequestEvent(ts=t_c + 0.25, client_ip="198.51.100.74", method="GET", host="pubuuid.ood.example", path="/catalog", actor_id="pub_u0", status=200)
    cold_pipe.evaluate_request(ev_s0)
    cold_pipe.observe_response(ev_s0, 200, 64)
    cold_pipe.observe_response_body(ev_s0, json.dumps({"sku": sh_uuid}), content_type="application/json")
    ev_s1 = RequestEvent(ts=t_c + 0.26, client_ip="198.51.100.75", method="GET", host="pubuuid.ood.example", path=f"/catalog/{sh_uuid}", actor_id="pub_u1", status=200)
    rec_benign("T7_Cold_Start", "cold-start shared UUID GET (no Cache-Control)", cold_pipe.evaluate_request(ev_s1))

    # Attacker tries PUT on cold_a's high-entropy UUID right after restart -> SHOULD CATCH!
    ev_att = RequestEvent(ts=t_c + 0.3, client_ip="203.0.113.70", method="PUT", host=cold_host, path=f"/api/docs/{c_uuid}", actor_id="cold_eve", status=200)
    d_att = cold_pipe.evaluate_request(ev_att)
    rec_attack("T7_Cold_Start", "Cold-start high-entropy UUID PUT BOLA (samples=0)", d_att)

    # ---- Topology 8: Subtle Attack Mix (seq int IDOR, GraphQL->REST, static X-API-Key BOLA) ----
    mix_host = "mix.ood.example"
    # Seed private invoices route
    for i in range(6):
        u = f"buyer_{i}"
        ip = f"198.51.8.{10 + i}"
        inv = str(3000 + i)
        t += 0.1
        send(
            RequestEvent(ts=t, client_ip=ip, method="GET", host=mix_host, path="/api/invoices", actor_id=u, status=200),
            resp_headers={"cache-control": "private, no-store"},
            resp_body=json.dumps({"items": [{"invoiceNo": inv}]}),
        )
        t += 0.05
        send(
            RequestEvent(ts=t, client_ip=ip, method="GET", host=mix_host, path=f"/api/invoices/{inv}", actor_id=u, status=200),
            resp_headers={"cache-control": "private, no-store"},
        )
    # Sequential int IDOR with 404s
    d_idor = None
    for iid in range(4100, 4105):
        t += 0.1
        d_idor = send(
            RequestEvent(ts=t, client_ip="203.0.113.80", method="GET", host=mix_host, path=f"/api/invoices/{iid}", actor_id="idor_bot", status=404)
        )
    rec_attack("T8_Subtle_Mix", "Sequential int IDOR 4100..4104", d_idor)

    # Static X-API-Key cross-client BOLA (distinct IPs, static API keys)
    key_a = "static-partner-key-alpha-99999"
    key_b = "static-partner-key-beta-88888"
    bp_a = extract_bearer_principal({"X-API-Key": key_a})
    bp_b = extract_bearer_principal({"X-API-Key": key_b})
    k_obj = _sha("partner-export-1")[:20]
    t += 0.2
    send(
        RequestEvent(ts=t, client_ip="198.51.100.80", tls_ja4="ja4_pa", method="POST", host=mix_host,
                     path=f"/api/exports/{k_obj}", bearer_principal=bp_a, status=201),
        resp_headers={"cache-control": "private"},
    )
    t += 0.1
    send(
        RequestEvent(ts=t, client_ip="198.51.100.80", tls_ja4="ja4_pa", method="GET", host=mix_host,
                     path=f"/api/exports/{k_obj}", bearer_principal=bp_a, status=200),
        resp_headers={"cache-control": "private"},
    )
    t += 0.1
    rec_attack(
        "T8_Subtle_Mix",
        "Cross-client static X-API-Key DELETE BOLA",
        send(
            RequestEvent(ts=t, client_ip="203.0.113.85", tls_ja4="ja4_pb", method="DELETE", host=mix_host,
                         path=f"/api/exports/{k_obj}", bearer_principal=bp_b, status=200)
        ),
    )

    # GraphQL -> REST capability theft
    g_code = "ORD-77123"
    t += 0.2
    send(
        RequestEvent(ts=t, client_ip="198.51.100.90", method="POST", host=mix_host, path="/graphql", actor_id="gql_u1", status=200),
        resp_headers={"cache-control": "private"},
        resp_body=json.dumps({"data": {"myOrders": [{"code": g_code}]}}),
    )
    t += 0.05
    send(
        RequestEvent(ts=t, client_ip="198.51.100.90", method="GET", host=mix_host, path=f"/api/orders/{g_code}", actor_id="gql_u1", status=200),
        resp_headers={"cache-control": "private"},
    )
    t += 0.1
    rec_attack(
        "T8_Subtle_Mix",
        "GraphQL -> REST DELETE BOLA on ORD-77123",
        send(
            RequestEvent(ts=t, client_ip="203.0.113.89", method="DELETE", host=mix_host, path=f"/api/orders/{g_code}", actor_id="gql_eve", status=200)
        ),
    )

    lats = sorted(lats_ms)
    return {
        "benign_total": benign_total,
        "benign_fps": len(benign_fps),
        "benign_block_fps": benign_block_fps,
        "benign_fpr": len(benign_fps) / max(benign_total, 1),
        "attacks_detected": sum(1 for a in attacks if a["detected"]),
        "attacks_total": len(attacks),
        "p50_ms": lats[len(lats) // 2] if lats else 0.0,
        "p99_ms": lats[min(len(lats) - 1, int(len(lats) * 0.99))] if lats else 0.0,
        "fp_samples": benign_fps[:8],
        "missed_attacks": [a for a in attacks if not a["detected"]],
    }


def run_ab_comparison() -> dict[str, Any]:
    results: dict[str, Any] = {}
    for label, cfg in [
        ("bayesian", {"scorer": "bayesian", "bola_posterior_threshold": 0.48}),
        ("gbdt", {"scorer": "gbdt", "gbdt_threshold": 0.50}),
    ]:
        results[label] = {
            "blind_8_topo": run_blind_8_topology_bench(cfg),
        }
    return results


if __name__ == "__main__":
    out = run_ab_comparison()
    print(json.dumps(out, indent=2))
