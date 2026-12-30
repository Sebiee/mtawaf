"""Tests for v0.6.4 universal canonicalization, WCP-class verifiers, and CRS/ML parity."""

from __future__ import annotations

from mtawaf.engines.crs_abuse import _can_arbitrate_pl1_syntax_fp, _is_notorious_pl2_fp
from mtawaf.engines.embedded_coraza import EmbeddedCorazaEngine
from mtawaf.engines.payload_ml import PayloadMlEngine
from mtawaf.engines.payload_verifiers import verify_strict_zone_invariants
from mtawaf.normalizer import canonicalize_leaf
from mtawaf.schema import CorazaSignal, RequestEvent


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
        coraza=CorazaSignal(total_score=5, pl1_score=0, matched_rules=[(932236, "pl2")], paranoia_levels=[2], evaluated=True),
    )
    sc, rs, verified = eng.score_detailed(ev_clean)
    assert sc == 0.0 and rs == [] and verified is True

    # Fast-skip clean request with zero query/body/CRS also returns verified=True
    ev_bare = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.10",
        method="GET",
        host="app.example.org",
        path="/health",
    )
    sc2, rs2, verified2 = eng.score_detailed(ev_bare)
    assert sc2 == 0.0 and rs2 == [] and verified2 is True


def test_cookie_only_and_pl2_920230_and_graphql_921150_arbitration() -> None:
    # Cookie-only PL2 noise on bodyless GET
    ev_ck_pl2 = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.11",
        method="GET",
        host="shop.example.org",
        path="/account",
        headers={"Cookie": 'consent={"v":2,"ads":false}'},
        coraza=CorazaSignal(
            total_score=10,
            pl1_score=0,
            matched_rules=[(932236, "pl2"), (942440, "pl2")],
            paranoia_levels=[2, 2],
            matched_vars=["REQUEST_COOKIES:consent"],
            evaluated=True,
        ),
    )
    assert _is_notorious_pl2_fp(ev_ck_pl2, 0.001, True, 0) is True

    # Cookie-only PL1 multi-rule cleared when Engine 3 < 0.004
    ev_ck_pl1 = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.12",
        method="GET",
        host="shop.example.org",
        path="/account",
        headers={"Cookie": 'prefs={"lang":"en","tz":"UTC","theme":"light"}'},
        coraza=CorazaSignal(
            total_score=25,
            pl1_score=25,
            blocked=True,
            matched_rules=[(942200, "pl1"), (942340, "pl1"), (942370, "pl1"), (942430, "pl1"), (942440, "pl1")],
            paranoia_levels=[1, 1, 1, 1, 1],
            matched_vars=["REQUEST_COOKIES:prefs"],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_ck_pl1, 0.0005, True, 0) is True

    # PL2 920230 double-encoded browser Client-Hints on analytics GET
    ev_920230 = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.13",
        method="GET",
        host="analytics.example.org",
        path="/g/collect",
        query="v=2&uab=Google%2520Chrome",
        coraza=CorazaSignal(
            total_score=5,
            pl1_score=0,
            matched_rules=[(920230, "pl2")],
            paranoia_levels=[2],
            matched_vars=["ARGS_GET:uab"],
            evaluated=True,
        ),
    )
    assert _is_notorious_pl2_fp(ev_920230, 0.0002, True, 0) is True

    # Benign GraphQL GET with 921150
    ev_gql = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.14",
        method="GET",
        host="shop.example.org",
        path="/graphql",
        query="query=query+GetConfig+%7B+config+%7B+siteName+%7D+%7D",
        coraza=CorazaSignal(
            total_score=10,
            pl1_score=10,
            blocked=True,
            matched_rules=[(921150, "pl1"), (942430, "pl2")],
            paranoia_levels=[1, 2],
            matched_vars=["ARGS_GET:query"],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_gql, 0.0005, True, 0) is True


def test_embedded_coraza_cms_probe_rules_gated() -> None:
    # Without loading the .so, test _check_static_blocklist directly
    eng_off = object.__new__(EmbeddedCorazaEngine)
    eng_off.static_blocklist = True
    eng_off.block_cms_probes = False
    ev_wp = RequestEvent(ts=1.0, client_ip="203.0.113.20", method="GET", host="blog.example.org", path="/wp-content/uploads/a.jpg")
    ev_pma = RequestEvent(ts=1.0, client_ip="203.0.113.20", method="GET", host="ops.example.org", path="/phpmyadmin/")
    ev_env = RequestEvent(ts=1.0, client_ip="203.0.113.20", method="GET", host="app.example.org", path="/.env")

    assert eng_off._check_static_blocklist(ev_wp, ev_wp.path) is None
    assert eng_off._check_static_blocklist(ev_pma, ev_pma.path) is None
    assert eng_off._check_static_blocklist(ev_env, ev_env.path) is not None

    eng_on = object.__new__(EmbeddedCorazaEngine)
    eng_on.static_blocklist = True
    eng_on.block_cms_probes = True
    hit_wp = eng_on._check_static_blocklist(ev_wp, ev_wp.path)
    hit_pma = eng_on._check_static_blocklist(ev_pma, ev_pma.path)
    assert hit_wp is not None and hit_wp[0].matched_rules[0][0] == 10003
    assert hit_pma is not None and hit_pma[0].matched_rules[0][0] == 10009


def test_extract_payload_leaves_preserves_overlong_and_malformed_port_safe() -> None:
    from mtawaf.engines.crs_abuse import _is_high_signal_pl2_tp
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

    # Malformed UTF-7 port must never raise ValueError in _is_high_signal_pl2_tp
    ev_bad_port = RequestEvent(
        ts=1.0,
        client_ip="192.0.2.2",
        method="GET",
        host="app.example.org",
        path="/",
        query="p=http://evil.test:1337+ACI/x",
        coraza=CorazaSignal(total_score=5, pl1_score=0, matched_rules=[(931130, "pl2")], paranoia_levels=[2], matched_data=["http://evil.test:1337+ACI/x"], evaluated=True),
    )
    assert _is_high_signal_pl2_tp(ev_bad_port, 0.0) == 0.72

    # Shellshock must be confirmed by verifier and never arbitrated by CRS PL1 syntax fallback
    assert verify_strict_zone_invariants("ARGS_GET:p", "() { :; }; /bin/eject").action == "confirm_attack"
    ev_sh = RequestEvent(
        ts=1.0,
        client_ip="192.0.2.3",
        method="GET",
        host="app.example.org",
        path="/",
        query="p=()%20%7B%20:%3B%20%7D%3B%20echo%20hi",
        coraza=CorazaSignal(total_score=5, pl1_score=5, blocked=True, matched_rules=[(932171, "pl1")], paranoia_levels=[1], evaluated=True),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_sh, 0.001, True, 0) is False
