"""Unit tests for generic RFC/protocol, decoding, static-check, verifier, and PL2 disambiguation upgrades."""

from __future__ import annotations

import base64

from mtawaf.engines.crs_abuse import CrsDisambiguator
from mtawaf.engines.payload_ml import should_inspect_leaf
from mtawaf.engines.payload_verifiers import verify_leaf
from mtawaf.engines.protocol import ProtocolEnvelopeEngine
from mtawaf.engines.ueba import HostModel
from mtawaf.normalizer import (
    canonicalize_leaf,
    extract_payload_leaves,
    has_suspect_path_chars,
    is_binary_content_type,
    is_static_asset,
)
from mtawaf.schema import CorazaSignal, RequestEvent


def _ev(
    method: str = "GET",
    host: str = "app.example.org",
    path: str = "/api/search",
    query: str = "",
    headers: dict[str, str] | None = None,
    body: str = "",
    coraza: CorazaSignal | None = None,
    client_kind: str = "other",
) -> RequestEvent:
    return RequestEvent(
        ts=1_700_000_000.0,
        client_ip="198.51.100.10",
        method=method,
        host=host,
        path=path,
        query=query,
        status=200,
        headers=headers or {},
        body=body,
        raw_body=body.encode("utf-8", errors="replace"),
        coraza=coraza or CorazaSignal(),
        client_kind=client_kind,
    )


def test_opportunistic_b64_decoding_and_rejections():
    sqli_json = base64.b64encode(b'{"user_id": "5755 and sleep(12)=1", "receiver": "a@b"}').decode()
    ev = _ev(query=f"p={sqli_json}")
    leaves = extract_payload_leaves(ev)
    assert any(z == "B64_DECODED:body:user_id" and "sleep(12)" in v for z, v in leaves)

    ssrf_seg = base64.b64encode(b"http://169.254.169.254/#test.js").decode()
    assert has_suspect_path_chars(f"/ro/{ssrf_seg}/-12345.js")
    assert not is_static_asset("GET", f"/ro/{ssrf_seg}/-12345.js", "")
    ev_path = _ev(path=f"/ro/{ssrf_seg}/-12345.js")
    leaves_path = extract_payload_leaves(ev_path)
    assert any(z == "B64_DECODED:REQUEST_URI" and "169.254.169.254" in v for z, v in leaves_path)

    # Random binary bytes, UUID, and hex token must NOT decode
    bin_b64 = base64.b64encode(bytes(range(128, 160))).decode()
    ev_bin = _ev(query=f"tok={bin_b64}&id=550e8400-e29b-41d4-a716-446655440000&h=deadbeef0123456789abcdef01234567")
    assert not any(z.startswith("B64_DECODED:") for z, _ in extract_payload_leaves(ev_bin))


def test_static_asset_hardening_preserves_legit_cms_assets():
    is_static_asset.cache_clear()
    assert not is_static_asset("GET", '/designs/bbb%22class%3D%22gfm%22a%3D%27.png', "")
    assert not is_static_asset("GET", "/../../etc/passwd%00.png", "")
    assert not is_static_asset("GET", "/runner/project/1/cache\x1b[0;m.js", "")
    assert not is_static_asset("GET", "///evil.example/a.js", "")
    # Legitimate CMS/JSF files must still pass
    assert is_static_asset("GET", "/fileadmin/Report%202026%20(1).png", "")
    assert is_static_asset("GET", "/_assets/081fa96a/JavaScript/utility.js", "")
    assert is_static_asset("GET", "/javax.faces.resource/welcome.css.jsf", "ln=css")
    assert not is_static_asset("GET", "/resources/css/welcome.css", "random=12")


def test_multipart_svg_mime_spoofing_and_external_ssrf_vs_clean_svg():
    assert not is_binary_content_type("image/svg+xml")
    assert is_binary_content_type("image/png")

    bnd = "----TestBnd"
    svg_ssrf = (
        f"--{bnd}\r\n"
        'Content-Disposition: form-data; name="image"; filename="photo.png"\r\n'
        "Content-Type: image/svg+xml\r\n\r\n"
        '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
        '<image xlink:href="http://169.254.169.254/latest/meta-data/"/></svg>\r\n'
        f"--{bnd}--\r\n"
    )
    ev = _ev(method="POST", path="/upload", headers={"Content-Type": f"multipart/form-data; boundary={bnd}"}, body=svg_ssrf)
    leaves = extract_payload_leaves(ev)
    assert any(z == "MULTIPART_MISMATCH:image" for z, _ in leaves)
    assert any(z == "MULTIPART:image" and "169.254.169.254" in v for z, v in leaves)
    assert verify_leaf("MULTIPART_MISMATCH:image", "filename=photo.png").action == "confirm_attack"
    assert verify_leaf("MULTIPART:image", '<svg xmlns="http://www.w3.org/2000/svg"><image xlink:href="http://169.254.169.254/"/></svg>').action == "confirm_attack"

    # Lying Content-Type: image/png with <svg body must NOT be skipped
    lied = (
        f"--{bnd}\r\n"
        'Content-Disposition: form-data; name="avatar"; filename="avatar.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
        '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>\r\n'
        f"--{bnd}--\r\n"
    )
    ev_lied = _ev(method="POST", path="/upload", headers={"Content-Type": f"multipart/form-data; boundary={bnd}"}, body=lied)
    assert any(z == "MULTIPART_MISMATCH:avatar" for z, _ in extract_payload_leaves(ev_lied))

    # Clean logo.svg with no external URL must NOT trigger confirm_attack
    clean_svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/></svg>'
    assert verify_leaf("MULTIPART:logo", clean_svg).action != "confirm_attack"


def test_engine0_rfc_and_parser_differentials():
    eng = ProtocolEnvelopeEngine()
    hm = HostModel()

    # ANSI control byte in path
    hs, _, reasons, _ = eng.score_request(_ev(path="/runner/project/1/cache\x1b[0;m"), hm)
    assert hs >= 0.78 and any(r.code == "PROTOCOL_PATH_DIFFERENTIAL" for r in reasons)

    # Encoded query/double-slash smuggling inside path segment
    hs, _, reasons, _ = eng.score_request(_ev(path="/-/grafana/avatar/test%3fd%3dredirect.example%252fa"), hm)
    assert hs >= 0.78 and any(r.code == "PROTOCOL_PATH_DIFFERENTIAL" for r in reasons)

    # Protocol-relative multi-slash external host vs benign file
    hs, _, reasons, _ = eng.score_request(_ev(path="///evil.example/redirect"), hm)
    assert hs >= 0.78 and any(r.code == "PROTOCOL_PATH_DIFFERENTIAL" for r in reasons)
    hs_ok, _, _, _ = eng.score_request(_ev(path="//index.html"), hm)
    assert hs_ok == 0.0

    # Invalid Host header authority (RFC 9110 §7.2)
    hs, _, reasons, _ = eng.score_request(_ev(host="attacker.example/victim.example", headers={"Host": "attacker.example/victim.example"}), hm)
    assert hs >= 0.85 and any(r.code == "PROTOCOL_INVALID_HOST_HEADER" for r in reasons)

    # Duplicate identical Content-Length (RFC 9112 §6.3)
    hs, _, reasons, _ = eng.score_request(_ev(method="POST", headers={"Content-Length": "5, 5"}, body="hello"), hm)
    assert hs >= 0.88 and any(r.code == "PROTOCOL_REQUEST_SMUGGLING" for r in reasons)

    # RFC 3986 userinfo @ authority spoofing
    hs, _, reasons, _ = eng.score_request(_ev(query="u=https%3A%2F%2Ftrusted.example%40evil.example%2Fx.svg"), hm)
    assert hs >= 0.78 and any(r.code == "PROTOCOL_URL_PARSER_DIFFERENTIAL" for r in reasons)

    # Backend routing @-path injection
    hs, _, reasons, _ = eng.score_request(_ev(query="Email=autodiscover/autodiscover.json@outlook.com&Protocol=ActiveSync"), hm)
    assert hs >= 0.78 and any(r.code == "PROTOCOL_URL_PARSER_DIFFERENTIAL" for r in reasons)

    # Unicode compatibility dot in URL param & canonicalize_leaf
    hs, _, reasons, _ = eng.score_request(_ev(query="url=blocked%E3%80%82com"), hm)
    assert hs >= 0.78 and any(r.code == "PROTOCOL_URL_PARSER_DIFFERENTIAL" for r in reasons)
    assert canonicalize_leaf("ARGS_GET:url", "http://169%E3%80%82254%E3%80%82169%E3%80%82254/") == "http://169.254.169.254/"

    # Bare CR splitting hostname token
    hs, _, reasons, _ = eng.score_request(_ev(method="POST", body="text=fakewebsite.tw%0ditter.com&cards=1"), hm)
    assert hs >= 0.78 and any(r.code == "PROTOCOL_URL_PARSER_DIFFERENTIAL" for r in reasons)


def test_verifiers_jsfuck_attr_breakout_cli_flags_backtick_and_smtp():
    jsfuck = "[][(![]+[])[+[]]+([![]]+[][[]])[+!+[]+[+[]]]+(![]+[])[!+[]+!+[]]]"
    assert verify_leaf("ARGS_GET:q", jsfuck).action == "confirm_attack"

    assert verify_leaf("REQUEST_URI", '/designs/bbb"class="gfm"a=\'.png').action == "confirm_attack"
    assert verify_leaf("MULTIPART_FILENAME:f", 'x"onerror="alert(1).png').action == "confirm_attack"

    ev = _ev(query="ref=--no-index")
    assert should_inspect_leaf("ARGS_GET:ref", "--no-index", ev)
    assert verify_leaf("ARGS_GET:ref", "--no-index").action == "confirm_attack"
    assert verify_leaf("body:doc", "Pass the --no-index flag in your terminal when comparing files.").action != "confirm_attack"

    assert verify_leaf("XML:string", "`cat options.xml`").action == "confirm_attack"
    assert verify_leaf("body:markdown", "Please run `cat options.xml` locally to inspect defaults.").action != "confirm_attack"

    assert verify_leaf("body:email", "a@b.example\r\nRCPT TO:<evil@b.example>").action == "confirm_attack"
    assert verify_leaf("body:note", "Line 1\nData\nLine 3").action != "confirm_attack"


def test_crs_disambiguator_pl2_fp_suppression_vs_tp_confirmation():
    dis = CrsDisambiguator()

    # FP: 932236 solely on ARGS_NAMES:id
    ev_id = _ev(
        query="id=1042&page=1",
        coraza=CorazaSignal(total_score=5, matched_rules=[(932236, "pl2")], paranoia_levels=[2], matched_vars=["ARGS_NAMES:id"], matched_data=["id"]),
    )
    p_id, r_id = dis.score(ev_id, payload_ml_score=0.01, payload_ml_inspected=True)
    assert p_id < 0.30 and not r_id

    # FP: 931130 on same-site OAuth redirect_uri
    ev_oauth = _ev(
        host="auth.example.org",
        query="redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback",
        coraza=CorazaSignal(total_score=5, matched_rules=[(931130, "pl2")], paranoia_levels=[2], matched_vars=["ARGS:redirect_uri"], matched_data=["https://app.example.org/callback"]),
    )
    p_oa, r_oa = dis.score(ev_oauth, payload_ml_score=0.01, payload_ml_inspected=True)
    assert p_oa < 0.30 and not r_oa

    # FP: single-rule noisy PL2 prose hit cleared by Engine 3
    ev_prose = _ev(
        method="POST",
        body=">>> It's response was: ok",
        coraza=CorazaSignal(total_score=5, matched_rules=[(942120, "pl2")], paranoia_levels=[2]),
    )
    p_pr, r_pr = dis.score(ev_prose, payload_ml_score=0.005, payload_ml_inspected=True)
    assert p_pr < 0.30 and not r_pr

    # TP: cross-domain 931130 with @ userinfo & .svg
    ev_rfi = _ev(
        host="search.example.org",
        query="u=https%3A%2F%2Ftrusted.example.org%40evil.example%2Fpoc.svg",
        coraza=CorazaSignal(total_score=5, matched_rules=[(931130, "pl2")], paranoia_levels=[2], matched_data=["https://trusted.example.org@evil.example/poc.svg"]),
    )
    p_rfi, r_rfi = dis.score(ev_rfi, payload_ml_score=0.01, payload_ml_inspected=True)
    assert p_rfi >= 0.70 and r_rfi

    # TP: 920271 invalid URI bytes
    ev_920 = _ev(
        path="/test",
        coraza=CorazaSignal(total_score=5, matched_rules=[(920271, "pl2")], paranoia_levels=[2]),
    )
    p_920, r_920 = dis.score(ev_920, payload_ml_score=0.01, payload_ml_inspected=True)
    assert p_920 >= 0.60 and r_920
