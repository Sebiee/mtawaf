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


def test_rfc3629_and_cve2000_0884_nibble_overflow_python_rust_parity() -> None:
    from mtawaf.native_engine import NativeMtawafPipeline, find_native_library
    from mtawaf.normalizer import extract_payload_leaves

    cases = [
        ("..%e0%81%9c..%e0%81%9cwindows%e0%81%9cwin.ini", r"..\..\windows\win.ini"),
        ("..%bg%qf..%bg%qfetc%bg%qfpasswd", "../../etc/passwd"),
        ("..%c0%qf..%c0%9vetc%c0%qfhosts", "../../etc/hosts"),
        ("..%c1%pc..%c1%8swindows%c1%pcsystem32%c1%pcdrivers%c1%pcetc%c1%pchosts", r"..\..\windows\system32\drivers\etc\hosts"),
        ("..%e0%80%qf..%e0%81%pcwin.ini", "../..\\win.ini"),
        ("..%af..%afetc/passwd", "../../etc/passwd"),
        ("..%2525252f..%2525252fetc/passwd", "../../etc/passwd"),
    ]
    for raw_q, expected in cases:
        ev_g = RequestEvent(ts=1.0, client_ip="192.0.2.10", method="GET", host="bench.local", path="/", query=f"p={raw_q}")
        vals_g = [v for z, v in extract_payload_leaves(ev_g) if z == "ARGS_GET:p"]
        assert vals_g == [expected], f"GET {raw_q!r} -> {vals_g!r} != {expected!r}"

        ev_p = RequestEvent(
            ts=1.0,
            client_ip="192.0.2.10",
            method="POST",
            host="bench.local",
            path="/",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=f"p={raw_q}",
        )
        vals_p = [v for z, v in extract_payload_leaves(ev_p) if z == "ARGS_POST:p"]
        assert vals_p == [expected], f"POST {raw_q!r} -> {vals_p!r} != {expected!r}"

    # Benign percent tokens must remain completely untouched
    for benign_q in ("50%off%sale", "100%+guaranteed"):
        ev_b = RequestEvent(ts=1.0, client_ip="192.0.2.11", method="GET", host="bench.local", path="/", query=f"q={benign_q}")
        vals_b = [v for z, v in extract_payload_leaves(ev_b) if z == "ARGS_GET:q"]
        assert vals_b and "\ufffd" not in vals_b[0]

    # Linear-time O(N) block-comment folding (zero ReDoS on truncated star banners + >256B body)
    import time

    banner = "/*" + ("*" * 48) + ("a" * 350) + " /* tail */"
    t0 = time.perf_counter()
    folded = canonicalize_leaf("ARGS_POST:doc", banner)
    assert (time.perf_counter() - t0) < 0.02 and "/* tail */" not in folded

    from pathlib import Path

    if find_native_library() is not None and Path("models/payload_v14").is_dir():
        with NativeMtawafPipeline(
            {
                "shadow_mode": False,
                "state_db_path": ":memory:",
                "payload_ml": {"enabled": True, "onnx_model_path": "models/payload_v14"},
                "cohort": {"enabled": False},
                "active_defense": {"enabled": False},
            }
        ) as pipe:
            for raw_q, _ in cases:
                dec = pipe.process_event(
                    {
                        "ts": 1700000000.0,
                        "client_ip": "198.51.100.77",
                        "method": "POST",
                        "host": "bench.local",
                        "path": "/lookup",
                        "query": "",
                        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                        "body": f"p={raw_q}",
                        "user_agent": "Mozilla/5.0",
                        "client_kind": "other",
                    }
                )
                assert dec["tier"] == "block", f"Rust pipeline failed to block {raw_q!r}: {dec}"
