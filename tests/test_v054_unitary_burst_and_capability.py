"""Tests for v0.5.4 unitary capability, API token principal, 201 upsert, and cross-host CRS burst fixes."""

from __future__ import annotations

import base64
import hashlib
import json

from mtawaf.normalizer import extract_bearer_principal, id_entropy_bits
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, DecisionTier, RequestEvent


def _sha256_id(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{enc({'alg': 'RS256', 'typ': 'JWT'})}.{enc(claims)}.sig"


def test_extract_bearer_principal_headers_and_rfc6750_query():
    jwt_tok = _jwt({"iss": "https://iam.example/realms/a", "sub": "svc-sync"})
    p_auth = extract_bearer_principal({"Authorization": f"Bearer {jwt_tok}"})
    p_q_jwt = extract_bearer_principal({}, f"access_token={jwt_tok}&foo=bar")
    assert p_auth == p_q_jwt and p_auth is not None and p_auth.startswith("bearer:")

    p_hdr_key = extract_bearer_principal({"X-API-Key": "secret-api-key-123456"})
    p_hdr_auth = extract_bearer_principal({"X-Auth-Token": "secret-api-key-123456"})
    p_q_tok = extract_bearer_principal({}, "token=secret-api-key-123456&page=1")
    assert p_hdr_key == p_hdr_auth == p_q_tok and p_q_tok is not None and "secret" not in p_q_tok

    # Short query tokens (<16 chars) are ignored to avoid treating flags/enums as principals
    assert extract_bearer_principal({}, "token=short123") is None
    assert extract_bearer_principal({}, "api_key=abc") is None

    # Cryptographic ID entropy helper
    assert id_entropy_bits("123456789012345678") == 0.0
    assert id_entropy_bits("abc") == 0.0
    assert id_entropy_bits(_sha256_id("obj-1")) >= 180.0
    assert id_entropy_bits("550e8400-e29b-41d4-a716-446655440000") >= 96.0


def test_cross_host_repeated_crs_probing_semantics():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    crs_hit = CorazaSignal(total_score=10, blocked=True, matched_rules=[(930130, "LFI")])

    # 1. Single-host CRS noise on cms.example: clean request on portal.example is NOT throttled
    ip_nat = "198.51.100.10"
    for i in range(4):
        pipe.observe_upstream_block(
            RequestEvent(
                ts=t + i,
                client_ip=ip_nat,
                method="GET",
                host="cms.example",
                path=f"/data:image/png;{i}",
                coraza=crs_hit,
            ),
            406,
        )
    dec_same = pipe.evaluate_request(
        RequestEvent(ts=t + 10, client_ip=ip_nat, method="GET", host="cms.example", path="/home")
    )
    assert "REPEATED_CRS_PROBING" in {r.code for r in dec_same.reasons}

    dec_other_clean = pipe.evaluate_request(
        RequestEvent(ts=t + 11, client_ip=ip_nat, method="GET", host="portal.example", path="/home")
    )
    assert "REPEATED_CRS_PROBING" not in {r.code for r in dec_other_clean.reasons}

    # As soon as a 2nd host also sees a CRS hit, horizontal probing triggers globally
    pipe.observe_upstream_block(
        RequestEvent(ts=t + 12, client_ip=ip_nat, method="GET", host="portal.example", path="/.env", coraza=crs_hit),
        406,
    )
    dec_third = pipe.evaluate_request(
        RequestEvent(ts=t + 13, client_ip=ip_nat, method="GET", host="portal.example", path="/")
    )
    assert "REPEATED_CRS_PROBING" in {r.code for r in dec_third.reasons}

    # 2. Pure horizontal spraying (2 hits host A + 2 hits host B) throttles host C
    ip_scan = "203.0.113.77"
    for i, h in enumerate(("a.example", "a.example", "b.example", "b.example")):
        pipe.observe_upstream_block(
            RequestEvent(ts=t + 100 + i, client_ip=ip_scan, method="GET", host=h, path="/.env", coraza=crs_hit),
            406,
        )
    dec_c = pipe.evaluate_request(
        RequestEvent(ts=t + 110, client_ip=ip_scan, method="GET", host="c.example", path="/index.html")
    )
    assert "REPEATED_CRS_PROBING" in {r.code for r in dec_c.reasons}


def test_ext_proc_route_baseline_fp_prior_parity_with_process_event():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    noisy = CorazaSignal(total_score=5, matched_rules=[(942100, "SQLi FP")], tags=["attack-sqli"])
    for i in range(40):
        ev = RequestEvent(
            ts=t + i,
            client_ip=f"198.51.100.{20 + (i % 5)}",
            method="GET",
            host="app.example",
            path="/legacy/search",
            coraza=noisy,
            status=200,
            client_kind="regular",
        )
        pipe.route_baselines.observe_benign(ev)

    # New external client hitting the chronically noisy route via ext_proc request+response path
    # should discount accumulated effective_crs_score identically to process_event.
    for i in range(6):
        ev = RequestEvent(
            ts=t + 200 + i,
            client_ip="203.0.113.50",
            method="GET",
            host="app.example",
            path="/legacy/search",
            request_id=f"req-{i}",
            coraza=noisy,
        )
        pipe.evaluate_request(ev)
        pipe.observe_response(ev, 200, 128)
    w = pipe.burst_tracker._by_ip.get("203.0.113.50")
    assert w is not None
    # Raw would be 6 * 5 = 30; with fp_prior=1.0 discount (0.15x) it is <= 6 (or 0 if crs_score <= 0.20)
    assert w.sum_crs < 8


def test_client_addressed_check_then_create_upsert_allowed_and_earns_trust():
    for mode in ("process_event", "ext_proc"):
        pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
        t = 1_730_000_000.0
        tok = "tok-connector-998877665544332211"
        ip = "198.51.100.210"
        host = "api.example.org"
        seq = 0
        for i in range(25):
            oid = _sha256_id(f"patient-{i}")
            steps = [
                ("GET", f"/v1/depts/30/patients/{oid}", f"token={tok}", 404),
                ("POST", "/v1/depts/30/patients/", f"token={tok}", 201),
                ("POST", f"/v1/depts/30/patients/{oid}", f"token={tok}", 201),
            ]
            for method, path, query, status in steps:
                seq += 1
                ev = RequestEvent(
                    ts=t + seq * 1.5,
                    client_ip=ip,
                    method=method,
                    host=host,
                    path=path,
                    query=query,
                    status=status if mode == "process_event" else 200,
                    request_id=f"{mode}-{seq}",
                )
                if mode == "process_event":
                    dec = pipe.process_event(ev)
                    assert dec.intended_tier == DecisionTier.ALLOW, (mode, i, method, status, dec.reasons)
                else:
                    dec_req = pipe.evaluate_request(ev)
                    dec_resp = pipe.observe_response(ev, status, 64)
                    assert dec_req.intended_tier == DecisionTier.ALLOW, (mode, i, method, status, dec_req.reasons)
                    assert dec_resp.intended_tier == DecisionTier.ALLOW, (mode, i, method, status, dec_resp.reasons)
                codes = {r.code for r in (dec.reasons if mode == "process_event" else dec_req.reasons + dec_resp.reasons)}
                assert "IDOR_ENUMERATION" not in codes
                assert "CAPABILITY_UNSEEN_ID_ENUM" not in codes

        # Client accumulates clean 2xxs (only the very first pre-creation 404 before any 201 counts).
        trust = pipe._earned_regular.get((ip, host))
        assert trust is not None and trust[1] <= 1 and (trust[0] >= 10 or trust[2] >= 25), trust


def test_batch_pre_creation_checks_allowed_after_proven_creations():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0
    tok = "tok-batch-1122334455667788"
    ip = "198.51.100.211"
    for i in range(3):
        oid = _sha256_id(f"existing-{i}")
        dec = pipe.process_event(
            RequestEvent(
                ts=t + i,
                client_ip=ip,
                method="POST",
                host="api.example.org",
                path=f"/v1/depts/30/patients/{oid}",
                query=f"token={tok}",
                status=201,
            )
        )
        assert dec.intended_tier == DecisionTier.ALLOW
    for j in range(20):
        oid = _sha256_id(f"new-check-{j}")
        dec = pipe.process_event(
            RequestEvent(
                ts=t + 10 + j,
                client_ip=ip,
                method="GET",
                host="api.example.org",
                path=f"/v1/depts/30/patients/{oid}",
                query=f"token={tok}",
                status=404,
            )
        )
        assert dec.intended_tier == DecisionTier.ALLOW, (j, dec.reasons)


def test_crypto_id_probe_without_creation_or_cross_owner_still_caught():
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True))
    t = 1_730_000_000.0

    # 1. Attacker probing 16 bogus SHA-256 IDs with NO 201 creations -> caught by BOTH engines
    seen_codes: set[str] = set()
    for i in range(16):
        oid = _sha256_id(f"guess-{i}")
        dec = pipe.process_event(
            RequestEvent(
                ts=t + i,
                client_ip="203.0.113.81",
                method="GET",
                host="api.example.org",
                path=f"/v1/depts/30/patients/{oid}",
                query=f"token=forged_attacker_token_{i:04d}",
                status=404,
            )
        )
        seen_codes.update(r.code for r in dec.reasons)
    assert "IDOR_ENUMERATION" in seen_codes
    assert "CAPABILITY_UNSEEN_ID_ENUM" in seen_codes

    # 2. Token B touching an object created (201) by Token A -> CAPABILITY_CROSS_OWNER_BOLA
    target_oid = _sha256_id("alice-exclusive-record")
    pipe.process_event(
        RequestEvent(
            ts=t + 50,
            client_ip="198.51.100.12",
            method="POST",
            host="api.example.org",
            path=f"/v1/depts/30/patients/{target_oid}",
            query="token=alice-exclusive-token-9999",
            status=201,
        )
    )
    dec_bola = pipe.process_event(
        RequestEvent(
            ts=t + 55,
            client_ip="203.0.113.82",
            method="GET",
            host="api.example.org",
            path=f"/v1/depts/30/patients/{target_oid}",
            query="token=mallory-other-token-8888",
            status=200,
        )
    )
    assert any(r.code.startswith("CAPABILITY_CROSS_OWNER_BOLA") for r in dec_bola.reasons)
