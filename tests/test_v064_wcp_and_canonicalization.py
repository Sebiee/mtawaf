"""Tests for v0.6.4 universal canonicalization, WCP-class verifiers, and payload ML gating."""

from __future__ import annotations

from mtawaf.engines.payload_ml import PayloadMlEngine
from mtawaf.engines.payload_verifiers import verify_strict_zone_invariants
from mtawaf.normalizer import canonicalize_leaf
from mtawaf.schema import RequestEvent


def test_overlong_utf8_iis_unicode_c0_hex_and_shell_var_canonicalization() -> None:
    # 6-byte overlong UTF-8 dot/slash
    assert canonicalize_leaf("ARGS_GET:p", "%fc%80%80%80%80%ae%fc%80%80%80%80%ae%c0/etc%c0/passwd") == "../etc/passwd"
    # 2-byte illegal lead byte + literal/encoded ASCII separator
    assert canonicalize_leaf("ARGS_GET:p", "..%01%c0%5C..%01%c0%5Cetc%c0%5Cissue") == r"..\..\etc\issue"
    assert canonicalize_leaf("ARGS_GET:p", "..%01%c1%1cetc%c1%1cissue") == r"..\etc\issue"
    # IIS %uXXXX & Unicode slash/dot homoglyphs
    assert canonicalize_leaf("ARGS_GET:p", "..%01%u2215..%01%u2215etc%u2215issue") == "../../etc/issue"
    assert canonicalize_leaf("ARGS_GET:p", "%uff0e%uff0e/etc/issue") == "../etc/issue"
    # Hex-literal separators adjacent to traversal / OS paths
    assert canonicalize_leaf("ARGS_GET:p", "..%010x2f..%010x2fetc0x2fpasswd") == "../../etc/passwd"
    assert canonicalize_leaf("ARGS_GET:p", "..%010x5cwindows0x5csystem320x5cdrivers0x5cetc0x5chosts") == r"..\windows\system32\drivers\etc\hosts"
    # Shell variable-interleaved Unix paths
    assert canonicalize_leaf("ARGS_GET:p", "$u/bin$u/cat$u $u/etc$u/passwd$u") == "/bin/cat /etc/passwd"


def test_verifiers_utf7_traversal_unc_optional_chain_and_multiline_graphql() -> None:
    # UTF-7 XML XXE bypass
    assert verify_strict_zone_invariants(
        "ARGS_GET:p",
        '<?xml version="1.0" encoding="UTF-7"?>+ADwAIQ-DOCTYPE foo+AFs +ADwAIQ-ELEMENT foo ANY +AD4+',
    ).action == "confirm_attack"

    # OS-sensitive traversal & UNC admin share
    assert verify_strict_zone_invariants("ARGS_GET:p", "../../etc/issue").action == "confirm_attack"
    assert verify_strict_zone_invariants("ARGS_GET:p", r"..\windows\system32\drivers\etc\hosts").action == "confirm_attack"
    assert verify_strict_zone_invariants("ARGS_GET:p", r"\\::1\c$\users\default\ntuser.dat").action == "confirm_attack"
    assert verify_strict_zone_invariants("ARGS_GET:p", "../../foo/bar").action == "confirm_attack"

    # ES2020 optional chaining DOM XSS sink
    assert verify_strict_zone_invariants("ARGS_GET:p", "confirm?.(document?.cookie)").action == "confirm_attack"
    assert verify_strict_zone_invariants("ARGS_GET:p", "prompt?.(document?.cookie)").action == "confirm_attack"

    # Multi-line benign GraphQL GET query must not trigger CRLF header injection
    gql = "query GetItem {\n  item(id: 1) {\n    name\n    price\n  }\n}"
    assert verify_strict_zone_invariants("ARGS_GET:query", gql).action == "none"


def test_payload_ml_too_clean_request_sets_verified_flag() -> None:
    class _StubModel:
        def predict_proba(self, _text: str) -> float:
            return 0.0001

    eng = PayloadMlEngine({"enabled": True}, model=_StubModel())
    ev_clean = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.10",
        method="GET",
        host="app.example.org",
        path="/api/js/57961089",
        query="t=ip",
    )
    sc, rs, verified = eng.score_detailed(ev_clean)
    assert sc == 0.0 and rs == [] and verified is True

    # Fast-skip clean request with zero query/body also returns verified=True
    ev_bare = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.10",
        method="GET",
        host="app.example.org",
        path="/health",
    )
    sc2, rs2, verified2 = eng.score_detailed(ev_bare)
    assert sc2 == 0.0 and rs2 == [] and verified2 is True


def test_extract_payload_leaves_preserves_overlong_and_shellshock_confirmed() -> None:
    from mtawaf.normalizer import extract_payload_leaves

    for pat in (
        "%fc%80%80%80%80%ae%fc%80%80%80%80%ae%c0/etc%c0/passwd",
        "..%01%c0%5C..%01%c0%5Cetc%c0%5Cissue",
        "..%01%c1%1cetc%c1%1cissue",
    ):
        ev_get = RequestEvent(ts=1.0, client_ip="192.0.2.1", method="GET", host="bench.local", path="/", query=f"p={pat}")
        vals = [v for z, v in extract_payload_leaves(ev_get) if z == "ARGS_GET:p"]
        assert vals and "\ufffd" not in vals[0], f"GET replacement char leak for {pat}: {vals}"
        ev_post = RequestEvent(ts=1.0, client_ip="192.0.2.1", method="POST", host="bench.local", path="/", body=f"p={pat}")
        pvals = [v for z, v in extract_payload_leaves(ev_post) if z == "ARGS_POST:p"]
        assert pvals and "\ufffd" not in pvals[0], f"POST replacement char leak for {pat}: {pvals}"

    # Shellshock must be confirmed by the verifier
    assert verify_strict_zone_invariants("ARGS_GET:p", "() { :; }; /bin/eject").action == "confirm_attack"
