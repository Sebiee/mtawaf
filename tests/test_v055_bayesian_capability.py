"""Tests for v0.5.5 Engine 4 Empirical-Bayes (default) & pluggable GBDT capability scorers."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from mtawaf.engines.capability import CapabilityTracker
from mtawaf.normalizer import extract_bearer_principal, has_static_asset_extension, normalize_route
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, RequestEvent


def _jwt(iss: str, sub: str) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{enc({'alg': 'RS256', 'typ': 'JWT'})}.{enc({'iss': iss, 'sub': sub})}.sig"


def _sha(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def test_normalize_route_composite_and_leaf_extraction():
    assert normalize_route("/tenant/depts/127/records/104-0001023") == (
        "/tenant/depts/{id}/records/{id}",
        "104-0001023",
    )
    assert normalize_route("/depts/19/recordform/8100001") == (
        "/depts/{id}/recordform/{id}",
        "8100001",
    )
    assert has_static_asset_extension("/resources/css/welcome.css?random=12") is True
    assert has_static_asset_extension("/api/records/5501") is False


def test_principal_taxonomy_jwt_vs_opaque():
    j1 = extract_bearer_principal({"Authorization": f"Bearer {_jwt('https://idp.ex', 'u1')}"})
    j2 = extract_bearer_principal({"Authorization": f"Bearer {_jwt('https://idp.ex', 'u2')}"})
    op1 = extract_bearer_principal({}, "token=1700000100-900000000000000001-10-20-en")
    op2 = extract_bearer_principal({"Authorization": "Bearer opaque-nonce-00001-abcdef123456"})
    assert j1 is not None and j1.startswith("bearer:jwt:") and j1 != j2
    assert op1 is not None and op1.startswith("bearer:opq:")
    assert op2 is not None and op2.startswith("bearer:opq:") and op1 != op2
    assert CapabilityTracker().scorer == "bayesian"


@pytest.mark.parametrize("scorer", ["bayesian", "gbdt"])
def test_rotating_query_and_header_opaque_tokens_zero_fp_and_catch_external(scorer: str):
    cfg = {"scorer": scorer, "gbdt_threshold": 0.50} if scorer == "gbdt" else {"scorer": scorer}
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=True, capability=cfg))
    t = 1_760_000_000.0
    host = "rest.tenant.example"

    # Connector 1 rotates ?token= on every request while echoing JSON scalars (19, 82, 12)
    created_ids: list[str] = []
    for i in range(6):
        fid = _sha(f"form-{i}")[:20].upper()
        created_ids.append(fid)
        for j, (method, path, st_code) in enumerate([
            ("GET", f"/reg/depts/19/patients/{fid}", 404),
            ("POST", f"/reg/depts/19/patients/{fid}/forms", 201),
            ("GET", f"/reg/depts/19/patientform/{fid}", 200),
        ]):
            tok = f"{1700000100 + i * 10 + j}-{900000000000000000 + i * 5 + j}-10-20-en"
            ev = RequestEvent(
                ts=t + i * 3 + j,
                client_ip="198.51.100.64",
                tls_ja4="t12d_conn1",
                method=method,
                host=host,
                path=path,
                query=f"token={tok}&saveinc=true",
                status=st_code,
            )
            dec = pipe.evaluate_request(ev)
            assert dec.intended_tier == DecisionTier.ALLOW, (scorer, i, j, dec.reasons)
            pipe.observe_response(ev, st_code, 64)
            if st_code == 200:
                pipe.observe_response_body(
                    ev,
                    json.dumps({"dept": 19, "count": 82, "status": 12, "id": fid}),
                    content_type="application/json",
                )

    # Connector 2 rotates Authorization: Bearer <opaque> header on the same dept 19
    for r in range(5):
        tok = f"opaque-sigv4-nonce-{r:04d}-abcdef123456"
        ev = RequestEvent(
            ts=t + 100 + r,
            client_ip="198.51.100.100",
            tls_ja4="t13d_conn2",
            method="POST" if r == 0 else "GET",
            host=host,
            path="/v2/abt/44/fall/998811",
            headers={"Authorization": f"Bearer {tok}"},
            status=201 if r == 0 else 200,
        )
        dec = pipe.evaluate_request(ev)
        assert dec.intended_tier == DecisionTier.ALLOW, (scorer, r, dec.reasons)
        pipe.observe_response(ev, ev.status, 32)
        pipe.observe_response_body(ev, json.dumps({"abt": 44, "id": 998811}), content_type="application/json")

    # External attacker IP stealing connector 2's object with PUT -> BLOCK
    ev_ext_put = RequestEvent(
        ts=t + 120,
        client_ip="203.0.113.200",
        tls_ja4="t13d_evil",
        method="PUT",
        host=host,
        path="/v2/abt/44/fall/998811",
        headers={"Authorization": "Bearer evil-opaque-nonce-9999-xyz123"},
        status=200,
    )
    dec_ext_put = pipe.evaluate_request(ev_ext_put)
    assert dec_ext_put.intended_tier == DecisionTier.BLOCK, (scorer, dec_ext_put.reasons)
    assert any(r.code == "CAPABILITY_CROSS_OWNER_BOLA" for r in dec_ext_put.reasons)

    # External attacker IP stealing 2 victims' form IDs from connector 1 -> BLOCK
    ev_ext_g1 = RequestEvent(
        ts=t + 121,
        client_ip="203.0.113.201",
        tls_ja4="t13d_evil",
        method="GET",
        host=host,
        path=f"/reg/depts/19/patients/{created_ids[0]}/forms",
        query="token=evil-token-0000000000001",
        status=200,
    )
    pipe.evaluate_request(ev_ext_g1)
    ev_ext_g2 = RequestEvent(
        ts=t + 122,
        client_ip="203.0.113.201",
        tls_ja4="t13d_evil",
        method="GET",
        host=host,
        path=f"/reg/depts/19/patients/{created_ids[1]}/forms",
        query="token=evil-token-0000000000002",
        status=200,
    )
    dec_ext_g2 = pipe.evaluate_request(ev_ext_g2)
    assert dec_ext_g2.intended_tier == DecisionTier.BLOCK, (scorer, dec_ext_g2.reasons)


@pytest.mark.parametrize("scorer", ["bayesian", "gbdt"])
def test_reverse_hierarchy_static_cb_and_shared_nat_jwt(scorer: str):
    cfg = {"scorer": scorer, "gbdt_threshold": 0.50} if scorer == "gbdt" else {"scorer": scorer}
    ct = CapabilityTracker(cfg)
    t = 1_760_000_000.0

    # 1. Reverse hierarchy: /accounts/{acct}/statements/{1..6}
    for i in range(6):
        acct = f"CH-{9000 + i}"
        e = RequestEvent(ts=t + i, client_ip=f"10.1.0.{i}", method="POST", host="bank.ex", path=f"/accounts/{acct}", actor_id=f"u{i}", status=201)
        ct.score_request(e)
        ct.observe_response(e, response_headers={"cache-control": "private"})
        for m in range(1, 5):
            e2 = RequestEvent(ts=t + i + m * 0.01, client_ip=f"10.1.0.{i}", method="GET", host="bank.ex", path=f"/accounts/{acct}/statements/{m}", actor_id=f"u{i}", status=200)
            sc, rs = ct.score_request(e2)
            assert sc == 0.0 and not rs, (scorer, acct, m, rs)
            ct.observe_response(e2, response_headers={"cache-control": "private"})

    sc_del, rs_del = ct.score_request(
        RequestEvent(ts=t + 20, client_ip="203.0.113.5", method="DELETE", host="bank.ex", path="/accounts/CH-9000/statements/1", actor_id="eve", status=200)
    )
    assert sc_del == 0.90 and any(r.code == "CAPABILITY_CROSS_OWNER_BOLA" for r in rs_del)

    # 2. Static asset cache-buster & monocase path words ('resources' never extracted)
    e_html = RequestEvent(ts=t + 30, client_ip="10.2.0.1", method="GET", host="web.ex", path="/welcome", session_id="s1", status=200)
    ct.observe_response(e_html, response_body='<html><link href="/resources/css/welcome.css?random=12"/></html>', content_type="text/html")
    e_css = RequestEvent(ts=t + 31, client_ip="10.2.0.2", method="GET", host="web.ex", path="/resources/css/welcome.css", query="random=12", session_id="s2", status=200)
    extracted = ct.extract_request_object_ids(e_css)
    assert all(oid != "resources" for _, oid in extracted)
    sc_css, rs_css = ct.score_request(e_css)
    assert sc_css == 0.0 and not rs_css

    # 3. Shared corporate NAT (same IP + same JA4) with distinct JWT principals
    ja = extract_bearer_principal({"Authorization": f"Bearer {_jwt('https://sso.ex', 'dr-a')}"})
    jb = extract_bearer_principal({"Authorization": f"Bearer {_jwt('https://sso.ex', 'dr-b')}"})
    rid = _sha("chart-a")[:24]
    e_ca = RequestEvent(ts=t + 40, client_ip="192.0.2.10", tls_ja4="chrome", method="POST", host="ehr.ex", path=f"/api/charts/{rid}", bearer_principal=ja, status=201)
    ct.score_request(e_ca)
    ct.observe_response(e_ca, response_headers={"cache-control": "private"})
    sc_nat, rs_nat = ct.score_request(
        RequestEvent(ts=t + 41, client_ip="192.0.2.10", tls_ja4="chrome", method="DELETE", host="ehr.ex", path=f"/api/charts/{rid}", bearer_principal=jb, status=200)
    )
    assert sc_nat == 0.90 and any(r.code == "CAPABILITY_CROSS_OWNER_BOLA" for r in rs_nat)


def test_cold_start_shared_uuid_get_zero_fp_on_default_bayesian():
    ct = CapabilityTracker()
    assert ct.scorer == "bayesian"
    t = 1_760_000_000.0
    for idx, uid in enumerate(("9f8e7d6c-5b4a-4321-9876-543210fedcba", "1a2b3c4d-5e6f-4789-8012-3456789abcde")):
        e0 = RequestEvent(ts=t + idx * 2, client_ip="10.5.0.1", method="GET", host="themes.ex", path="/themes", actor_id="u0", status=200)
        ct.observe_response(e0, response_body=json.dumps({"themeId": uid}))
        e1 = RequestEvent(ts=t + idx * 2 + 1, client_ip="10.5.0.2", method="GET", host="themes.ex", path=f"/themes/{uid}", actor_id="u1", status=200)
        sc, rs = ct.score_request(e1)
        assert sc == 0.0 and not rs
