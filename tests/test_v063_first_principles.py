"""Tests for v0.6.3 first-principles hardening, formal verifiers, and native defenses."""

from __future__ import annotations

import json

from mtawaf.backtest import HistoricalBacktestGate, TrafficPredicate
from mtawaf.engines.capability import CapabilityTracker
from mtawaf.engines.cohort import CohortCampaignEngine
from mtawaf.engines.crs_abuse import CrsDisambiguator, _can_arbitrate_pl1_syntax_fp, _is_synthetic_coraza_key_artifact
from mtawaf.engines.payload_ml import OnnxBytePayloadModel, should_inspect_leaf
from mtawaf.engines.payload_verifiers import verify_graphql_safety, verify_markup_safety, verify_ssrf_target
from mtawaf.engines.protocol import ProtocolEnvelopeEngine
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService
from mtawaf.ext_proc_proto import get_ext_proc_types
from mtawaf.normalizer import extract_graphql_string_args, normalize_route
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, GeoInfo, RequestEvent


def test_ext_proc_mode_override_on_static_assets_only() -> None:
    pipe = MtawafPipeline(PolicyConfig())
    svc = MtawafExtProcService(pipe, ExtProcConfig(emit_stdout=False, verbose=False))
    t = get_ext_proc_types()

    def _run_headers(path: str) -> object:
        hm = t["HeaderMap"]()
        for k, v in [(":method", "GET"), (":authority", "app.example.org"), (":path", path), ("user-agent", "Mozilla/5.0")]:
            hv = hm.headers.add()
            hv.key = k
            hv.raw_value = v.encode("utf-8")
        req = t["ProcessingRequest"](request_headers=t["HttpHeaders"](headers=hm, end_of_stream=True))
        return list(svc.Process(iter([req]), None))[0]

    static_resp = _run_headers("/static/app.bundle.js")
    assert static_resp.HasField("mode_override")
    assert static_resp.mode_override.response_header_mode == 2  # SKIP

    api_resp = _run_headers("/api/v1/profile")
    assert not api_resp.HasField("mode_override")


def test_full_body_128kb_windowing_and_homogeneous_padding_skip() -> None:
    ev = RequestEvent(ts=1.0, client_ip="203.0.113.10", method="POST", host="app.example.org", path="/api/submit")
    assert should_inspect_leaf("body:text", "A" * 33000, ev) is False

    # Construct a lightweight mock OnnxBytePayloadModel without loading ORT
    m = object.__new__(OnnxBytePayloadModel)
    m.max_bytes = 512
    m._max_middle_windows = 6
    payload = "UNION SELECT username, password FROM users--"
    text = ("A" * 45000) + payload + ("B" * 45000)
    wins = m._candidate_windows(text)
    assert any(payload in w for _, w in wins), "Exploit at offset 45,000 must be captured in candidate windows"


def test_native_dmz_static_guards_without_coraza() -> None:
    eng = ProtocolEnvelopeEngine({"enabled": True, "static_guards": True})
    pipe = MtawafPipeline(PolicyConfig(embedded_coraza={"enabled": False}))

    for path, ua in [
        ("/etc/passwd", "Mozilla/5.0"),
        ("/.env", "Mozilla/5.0"),
        ("/images/%c0%afetc/shadow", "Mozilla/5.0"),
        ("/api/health", "sqlmap/1.8"),
    ]:
        ev = RequestEvent(ts=1.0, client_ip="203.0.113.20", method="GET", host="app.example.org", path=path, user_agent=ua)
        hard, _, rs, _ = eng.score_request(ev, pipe.ueba_engine.store.get_host_model(ev.host))
        assert hard >= 0.95, f"Expected static block on {path} ua={ua}"
        assert rs[0].code == "STATIC_PROBE_BLOCK"

    # Legitimate WordPress static asset path must NOT be blocked by stack-agnostic DMZ guards
    wp_ev = RequestEvent(ts=1.0, client_ip="203.0.113.20", method="GET", host="blog.example.org", path="/wp-includes/js/jquery.min.js")
    hard_wp, _, _, _ = eng.score_request(wp_ev, pipe.ueba_engine.store.get_host_model(wp_ev.host))
    assert hard_wp == 0.0


def test_outbound_secret_leak_guard() -> None:
    eng = ProtocolEnvelopeEngine({"enabled": True})
    hm = MtawafPipeline(PolicyConfig()).ueba_engine.store.get_host_model("app.example.org")

    for bad_body in [
        "DB_HOST=db.internal\nDB_PASSWORD=s3cr3tPass!\nSTRIPE_SECRET=rk_real_9876543210abcdef\n",
        "connection=postgres://appuser:VerySecretPw99@db.internal:5432/prod",
        '{"token":"' + "sk_" + "live_" + '51NxAbCdEfGhIjKlMnOpQrStUv"}',
        '{"gh":"' + "ghp_" + '1234567890abcdef1234567890abcdef1234"}',
    ]:
        ev = RequestEvent(ts=1.0, client_ip="203.0.113.30", method="GET", host="app.example.org", path="/debug", response_body=bad_body)
        hard, _, rs = eng.score_response(ev, hm)
        assert hard >= 0.90, f"Expected leak block on: {bad_body}"
        assert rs[0].code == "OUTBOUND_SECRET_LEAK"

    # Normal JWT response and placeholder docs must NOT trigger outbound secret leak
    for ok_body in [
        '{"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}',
        "DATABASE_URL=postgres://user:changeme@example.com:5432/mydb\nAPI_KEY=your_api_key_here\n",
    ]:
        ev = RequestEvent(ts=1.0, client_ip="203.0.113.30", method="GET", host="app.example.org", path="/api/login", response_body=ok_body)
        hard, _, _ = eng.score_response(ev, hm)
        assert hard == 0.0, f"Unexpected FP on: {ok_body}"


def test_two_sided_markup_verifier() -> None:
    assert verify_markup_safety("<marquee onstart=alert(1)>hi</marquee>").action == "confirm_attack"
    assert verify_markup_safety('"><link rel=stylesheet href=//evil.test/x.css>').action == "confirm_attack"
    assert verify_markup_safety("<video src=x onloadeddata=alert(1)></video>").action == "confirm_attack"

    rich_html = '<article class="post"><h2>Release Notes</h2><p>Read <a href="https://example.org/docs">docs</a>.</p></article>'
    assert verify_markup_safety(rich_html).action == "soften_markup"

    # Active tag strictly inside Markdown fenced code block must NOT be confirmed as an attack
    md_doc = "Example warning:\n```html\n<script>alert(1)</script>\n```\nAlways escape user HTML."
    assert verify_markup_safety(md_doc).action != "confirm_attack"


def test_graphql_verifier_and_arg_extraction() -> None:
    clean_gql = 'query GetUser($id: ID!) { user(id: $id) { id name email } }'
    assert verify_graphql_safety(clean_gql).action == "suppress_benign"

    # SSTI / introspection / embedded SQLi must NOT be suppressed
    assert verify_graphql_safety("{{7*7}}{{self._TemplateReference__context}}").action == "none"
    assert verify_graphql_safety("query { __schema { types { name } } }").action == "none"
    atk_gql = 'query { search(term: "a\' UNION SELECT password FROM users--") { id } }'
    assert verify_graphql_safety(atk_gql).action == "none"
    assert any("UNION SELECT" in s for s in extract_graphql_string_args(atk_gql))


def test_ssrf_verifier_and_header_exclusions() -> None:
    for url in [
        "gopher://127.0.0.1:6379/_INFO",
        "http://169.254.169.254/latest/meta-data/",
        "http://0x7f000001/admin",
        "http://0177.0.0.1/admin",
        "http://[::ffff:169.254.169.254]/latest/",
        "http://127.0.0.1.nip.io/secret",
    ]:
        assert verify_ssrf_target("ARGS_GET:url", url).action == "confirm_attack", f"Missed SSRF: {url}"

    for hdr_zone in ("REQUEST_HEADERS:Origin", "REQUEST_HEADERS:Referer", "REQUEST_HEADERS:Host"):
        assert verify_ssrf_target(hdr_zone, "http://127.0.0.1:8080/app").action == "none"


def test_ordinal_bola_prefixed_ids() -> None:
    assert normalize_route("/api/v1/orders/ORD-500000") == ("/api/v1/orders/{id}", "ORD-500000")
    assert normalize_route("/missing-10") == ("/missing-10", "")

    tracker = CapabilityTracker({"enabled": True, "unseen_enum_threshold": 3, "enum_posterior_threshold": 0.45})
    for i in range(6):
        ev = RequestEvent(
            ts=1000.0 + i,
            client_ip="203.0.113.77",
            method="GET",
            host="shop.example.org",
            path=f"/api/v1/orders/ORD-{500000 + i}",
            actor_id="alice",
            status=404 if i < 5 else 200,
        )
        sc, rs = tracker.score_request(ev)
        if sc >= 0.70 and any(r.code == "CAPABILITY_UNSEEN_ID_ENUM" for r in rs):
            return
        tracker.observe_response(ev)
    raise AssertionError("Expected sequential prefixed-ID BOLA enumeration detection")


def test_cohort_payment_decline_surge_and_ip_prefix_fallback() -> None:
    coh = CohortCampaignEngine({"enabled": True, "min_pay_fail_events": 6, "min_pay_fail_ips": 3})
    gate = HistoricalBacktestGate({"min_history_for_block": 30})
    hit = None
    for i in range(8):
        ev = RequestEvent(
            ts=2000.0 + i,
            client_ip=f"198.51.100.{10 + (i % 4)}",  # same /24, no GeoIP ASN
            method="POST",
            host="pay.example.org",
            path="/payments/authorize",
            tls_ja4="t13d1516h2_bot_card_ja4",
            status=402,
        )
        sc, rs, pred, act, snap = coh.observe_and_score(ev, had_bad_signal=False)
        if pred is not None:
            hit = (sc, rs, pred, act, snap)
            break
    assert hit is not None
    assert "payment decline surge" in hit[1][0].detail
    assert hit[2].tls_ja4 == "t13d1516h2_bot_card_ja4"
    assert hit[2].ip_prefix == "198.51.100.0/24"
    assert gate.min_history_for_block == 30


def test_rule_id_agnostic_crs_arbitration() -> None:
    ev_json = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.40",
        method="POST",
        host="api.example.org",
        path="/api/v1/config",
        body=json.dumps({"services": [{"name": "api", "retries": 3}]}),
        coraza=CorazaSignal(
            total_score=10,
            pl1_score=5,
            blocked=True,
            matched_rules=[(932235, "pl1"), (942430, "pl2")],
            paranoia_levels=[1, 2],
            matched_vars=["ARGS_NAMES:json.services.0.retries", "ARGS_NAMES:json.services.0.name"],
            evaluated=True,
        ),
    )
    assert _is_synthetic_coraza_key_artifact(ev_json) is True
    assert _can_arbitrate_pl1_syntax_fp(ev_json, 0.001, True, 0) is True

    # Lone uncorroborated PL1 syntax rule (even outside hardcoded list) cleared when Engine 3 < 0.015
    ev_lone = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.41",
        method="POST",
        host="api.example.org",
        path="/api/v1/note",
        body="hello world this is a regular comment",
        coraza=CorazaSignal(
            total_score=5,
            pl1_score=5,
            blocked=True,
            matched_rules=[(942150, "pl1")],
            paranoia_levels=[1],
            matched_vars=["ARGS:body"],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_lone, 0.002, True, 0) is True
    assert _can_arbitrate_pl1_syntax_fp(ev_lone, 0.05, True, 0) is False
    dis = CrsDisambiguator()
    sc, _ = dis.score(ev_lone, payload_ml_score=0.002, payload_ml_inspected=True)
    assert sc <= 0.25

    # Multi-rule syntax-only PL1 (score=15) cleared when Engine 3 < 0.004 & zero confirm_attack verifiers
    ev_multi = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.42",
        method="POST",
        host="api.example.org",
        path="/api/v1/config",
        body=json.dumps({"rules": [{"field": "status", "op": "eq", "value": "active"}]}),
        coraza=CorazaSignal(
            total_score=15,
            pl1_score=15,
            blocked=True,
            matched_rules=[(942100, "pl1"), (941100, "pl1"), (932100, "pl1")],
            paranoia_levels=[1, 1, 1],
            matched_vars=["ARGS:body"],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_multi, 0.001, True, 0) is True
    assert _can_arbitrate_pl1_syntax_fp(ev_multi, 0.01, True, 0) is False


def test_coraza_json_dotkey_lfi_mirage_and_strict_lone_932130() -> None:
    # Nested JSON {"metadata": {"labels": {"env": "prod"}}} flattened by Coraza creates a fake ".env" key
    ev_mirage = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.43",
        method="POST",
        host="api.example.org",
        path="/cms/posts",
        body=json.dumps({"metadata": {"labels": {"env": "prod"}, "notes": "a -- b"}}),
        coraza=CorazaSignal(
            total_score=10,
            pl1_score=5,
            blocked=True,
            matched_rules=[(930120, "pl1"), (942440, "pl2")],
            paranoia_levels=[1, 2],
            matched_vars=["ARGS_NAMES:json.metadata.labels.env", "ARGS:json.metadata.notes"],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_mirage, 0.0008, True, 0) is True

    # Real ".env" or traversal in JSON AST must NEVER be arbitrated
    for bad_body in [
        json.dumps({"metadata": {"labels": {"env": "prod"}}, "file": ".env"}),
        json.dumps({"metadata": {"labels": {"env": "prod"}}, "path": "../../etc/passwd"}),
    ]:
        ev_real = RequestEvent(
            ts=1.0,
            client_ip="203.0.113.43",
            method="POST",
            host="api.example.org",
            path="/cms/posts",
            body=bad_body,
            coraza=ev_mirage.coraza,
        )
        assert _can_arbitrate_pl1_syntax_fp(ev_real, 0.0008, True, 0) is False

    # Lone 932130 (pl1_score=5, payload_ml_score=0.0018) arbitrated; paired PL1 or higher ML score stays blocked
    ev_932130_ok = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.44",
        method="POST",
        host="api.example.org",
        path="/cms/posts",
        body=json.dumps({"log": "ValueError: invalid literal for int() with base 10"}),
        coraza=CorazaSignal(
            total_score=10,
            pl1_score=5,
            blocked=True,
            matched_rules=[(932130, "pl1"), (932200, "pl2")],
            paranoia_levels=[1, 2],
            matched_vars=["ARGS:json.log"],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_932130_ok, 0.0018, True, 0) is True
    assert _can_arbitrate_pl1_syntax_fp(ev_932130_ok, 0.0075, True, 0) is False

    ev_932130_pair = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.44",
        method="POST",
        host="api.example.org",
        path="/cms/posts",
        body=json.dumps({"log": "test"}),
        coraza=CorazaSignal(
            total_score=10,
            pl1_score=10,
            blocked=True,
            matched_rules=[(932130, "pl1"), (932380, "pl1")],
            paranoia_levels=[1, 1],
            matched_vars=["ARGS:json.log"],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_932130_pair, 0.0018, True, 0) is False


def test_sustained_auth_failure_spray_escalates_to_block() -> None:
    coh = CohortCampaignEngine({"enabled": True, "min_auth_fail_events": 12, "min_auth_fail_ips": 4})
    # Below 16 fails: stays step_up
    res_step = None
    for i in range(12):
        ev = RequestEvent(
            ts=3000.0 + i,
            client_ip=f"198.51.100.{1 + (i % 4)}",
            method="POST",
            host="auth.example.org",
            path="/login",
            tls_ja4="t13d1516h2_spray_ja4",
            status=401,
        )
        sc, rs, pred, act, snap = coh.observe_and_score(ev, had_bad_signal=False)
        if pred is not None:
            res_step = (sc, act)
    assert res_step is not None and res_step[1] == "step_up"

    # Fresh cohort at 16+ fails across 5+ IPs with 0 2xx: escalates to block (still gated by backtest_gate)
    coh2 = CohortCampaignEngine({"enabled": True, "min_auth_fail_events": 12, "min_auth_fail_ips": 4})
    res_blk = None
    for i in range(16):
        ev = RequestEvent(
            ts=4000.0 + i,
            client_ip=f"198.51.100.{1 + (i % 5)}",
            method="POST",
            host="auth.example.org",
            path="/login",
            tls_ja4="t13d1516h2_spray_ja4",
            status=401,
        )
        sc, rs, pred, act, snap = coh2.observe_and_score(ev, had_bad_signal=False)
        if pred is not None:
            res_blk = (sc, act)
            if act == "block":
                break
    assert res_blk is not None
    # Note: cooldown may hold first trigger at 12; verify directly with higher batch of distinct IPs
    coh3 = CohortCampaignEngine({"enabled": True, "min_auth_fail_events": 12, "min_auth_fail_ips": 4})
    # 11 fails across 5 IPs (below 12) then jump via 17? Wait: cooldown triggers at 12, then after cooldown_sec triggers block
    for i in range(12):
        ev = RequestEvent(
            ts=5000.0 + i,
            client_ip=f"198.51.100.{1 + (i % 5)}",
            method="POST",
            host="auth.example.org",
            path="/login",
            tls_ja4="t13d1516h2_spray_ja4",
            status=401,
        )
        coh3.observe_and_score(ev, had_bad_signal=False)
    for i in range(5):
        ev = RequestEvent(
            ts=5125.0 + i,
            client_ip=f"198.51.100.{1 + (i % 5)}",
            method="POST",
            host="auth.example.org",
            path="/login",
            tls_ja4="t13d1516h2_spray_ja4",
            status=401,
        )
        sc, rs, pred, act, snap = coh3.observe_and_score(ev, had_bad_signal=False)
        if act == "block":
            assert sc >= 0.85
            return
    raise AssertionError("Expected sustained auth failure spray to escalate to block after cooldown")


def test_request_phase_blocks_do_not_poison_shared_ja4_webhook_cohort() -> None:
    pipe = MtawafPipeline(PolicyConfig(shadow_mode=False, embedded_coraza={"enabled": False}))
    try:
        shared_ja4 = "t13d0912h1_shared_http_lib"
        for i in range(12):
            ev = RequestEvent(
                ts=6000.0 + i,
                client_ip=f"198.51.100.{10 + i}",
                method="POST",
                host="api.example.org",
                path="/api/v1/webhooks/receive",
                tls_ja4=shared_ja4,
                user_agent="Mozilla/5.0",
                headers={"X-Middleware-Subrequest": "middleware:middleware"},
                body='{"url":"http://169.254.169.254/latest/meta-data/"}',
            )
            d = pipe.evaluate_request(ev)
            assert d.intended_tier.value == "block"
        assert not pipe.active_defense._cohort_mitigations

        # Clean server-to-server webhook sharing the exact same JA4 and route must remain allowed
        clean = RequestEvent(
            ts=6020.0,
            client_ip="198.51.100.200",
            method="POST",
            host="api.example.org",
            path="/api/v1/webhooks/receive",
            tls_ja4=shared_ja4,
            user_agent="Mozilla/5.0",
            body='{"event":"invoice.paid","signature":"abc123def456"}',
        )
        d_clean = pipe.evaluate_request(clean)
        assert d_clean.intended_tier.value == "allow"
    finally:
        pipe.close()


def test_pl2_931130_oauth2_and_markdown_prose_arbitration() -> None:
    from mtawaf.engines.crs_abuse import _is_high_signal_pl2_tp, _is_notorious_pl2_fp

    ev_oauth = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.50",
        method="GET",
        host="app.example.org",
        path="/search",
        query="redirect_uri=https://idp.partner.example/cb?next=https://app.example.org/done",
        coraza=CorazaSignal(
            total_score=5,
            pl1_score=0,
            blocked=False,
            matched_rules=[(931130, "pl2")],
            paranoia_levels=[2],
            matched_data=["https://idp.partner.example/cb?next=https://app.example.org/done"],
            evaluated=True,
        ),
    )
    assert _is_high_signal_pl2_tp(ev_oauth, 0.0, payload_ml_score=0.0014, payload_ml_inspected=True) == 0.0
    assert _is_notorious_pl2_fp(ev_oauth, 0.0014, True, 0) is True

    # Real IP-based RFI/SSRF with 931130 must still trigger high-signal TP
    ev_ip = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.51",
        method="GET",
        host="app.example.org",
        path="/fetch",
        query="url=http://198.51.100.5/shell.php",
        coraza=CorazaSignal(
            total_score=5,
            pl1_score=0,
            blocked=False,
            matched_rules=[(931130, "pl2")],
            paranoia_levels=[2],
            matched_data=["http://198.51.100.5/shell.php"],
            evaluated=True,
        ),
    )
    assert _is_high_signal_pl2_tp(ev_ip, 0.0, payload_ml_score=0.0014, payload_ml_inspected=True) == 0.72

    # Fenced Markdown doc with https:// link triggering PL2 931130 + PL1 syntax rules
    ev_md = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.52",
        method="POST",
        host="app.example.org",
        path="/cms/posts",
        body=json.dumps({"content": "Docs: https://docs.example.net/guide\n```sql\nSELECT * FROM items;\n```\n"}),
        coraza=CorazaSignal(
            total_score=20,
            pl1_score=15,
            blocked=True,
            matched_rules=[(931130, "pl2"), (932235, "pl1"), (942120, "pl1"), (942430, "pl2")],
            paranoia_levels=[2, 1, 1, 2],
            evaluated=True,
        ),
    )
    assert _can_arbitrate_pl1_syntax_fp(ev_md, 0.0104, True, 0) is True

    # PL2-only prose cleared decisively by Engine 3 (< 0.01) even without triple backticks
    ev_pl2_prose = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.53",
        method="POST",
        host="app.example.org",
        path="/cms/posts",
        body=json.dumps({"content": "Meeting notes:\nLocation: Austin\nStatus: approved"}),
        coraza=CorazaSignal(
            total_score=15,
            pl1_score=0,
            blocked=False,
            matched_rules=[(932200, "pl2"), (942440, "pl2"), (942510, "pl2")],
            paranoia_levels=[2, 2, 2],
            evaluated=True,
        ),
    )
    assert _is_notorious_pl2_fp(ev_pl2_prose, 0.0019, True, 0) is True


def test_generic_ssrf_xxe_multipart_json_crlf_and_header_cve_verifiers() -> None:
    from mtawaf.engines.payload_verifiers import verify_leaf, verify_strict_zone_invariants
    from mtawaf.normalizer import extract_payload_leaves

    # Zone-exact CRLF: normal prose / fenced HTTP lines in body must not FP
    assert verify_strict_zone_invariants("body:content", "Agenda\nLocation: Austin\nSet-Cookie: explained").action == "none"
    assert verify_strict_zone_invariants("body:content", "Example:\n```\nHTTP/1.1 200 OK\nContent-Type: text/plain\n```").action == "none"
    assert verify_strict_zone_invariants("REQUEST_HEADERS:Referer", "https://example.org/x\r\nSet-Cookie: admin=1").action == "confirm_attack"

    # Expanded SSRF coverage
    for url in [
        "http://app.169.254.169.254.nip.io/latest/meta-data/",
        "http://localtest.me:8080/internal",
        "http://168.63.129.16/machine/?comp=goalstate",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
    ]:
        assert verify_ssrf_target("ARGS_GET:url", url).action == "confirm_attack", f"Missed SSRF: {url}"

    # XInclude & external DTD
    assert verify_markup_safety('<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></doc>').action == "confirm_attack"
    assert verify_markup_safety('<!DOCTYPE foo SYSTEM "http://evil.test/x.dtd"><foo/>').action == "confirm_attack"

    # RFC 5987 filename* and web.config & duplicate filenames
    mp_body = (
        "--b\r\n"
        "Content-Disposition: form-data; name=\"file\"; filename=\"safe.txt\"; filename*=UTF-8''shell.php\r\n"
        "Content-Type: text/plain\r\n\r\nhi\r\n--b--\r\n"
    )
    ev_mp = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.60",
        method="POST",
        host="app.example.org",
        path="/api/v1/upload",
        headers={"Content-Type": "multipart/form-data; boundary=b"},
        body=mp_body,
    )
    leaves_mp = extract_payload_leaves(ev_mp)
    assert any(z == "MULTIPART_MISMATCH:file" for z, _ in leaves_mp)
    assert any(z == "MULTIPART_FILENAME:file" and verify_leaf(z, v).action == "confirm_attack" for z, v in leaves_mp)
    assert verify_leaf("MULTIPART_FILENAME:file", "web.config").action == "confirm_attack"

    # Prototype pollution & MongoDB query keys (while sparing JSON Schema $schema/$id)
    assert verify_leaf("JSON_KEY:constructor.prototype", '"prototype": {"isAdmin": true}').action == "confirm_attack"
    assert verify_leaf("JSON_KEY:user[$ne]", "user[$ne]").action == "confirm_attack"
    assert verify_leaf("JSON_KEY:$schema", '"$schema": "https://json-schema.org/draft/2020-12/schema"').action == "none"

    # Suspect standard header extraction (%0d%0a in Referer)
    ev_ref = RequestEvent(
        ts=1.0,
        client_ip="203.0.113.61",
        method="GET",
        host="app.example.org",
        path="/",
        headers={"Referer": "https://example.org/%0d%0aSet-Cookie:%20a=1"},
    )
    assert any(z == "REQUEST_HEADERS:Referer" for z, _ in extract_payload_leaves(ev_ref))

    # Protocol header CVE guards
    eng = ProtocolEnvelopeEngine({"enabled": True, "static_guards": True})
    hm = MtawafPipeline(PolicyConfig(embedded_coraza={"enabled": False})).ueba_engine.store.get_host_model("app.example.org")
    for hdrs, expected_code in [
        ({"Connection": "close, X-Forwarded-For"}, "PROTOCOL_HOP_BY_HOP_ABUSE"),
        ({"X-Middleware-Subrequest": "middleware:middleware:middleware"}, "PROTOCOL_AUTH_BYPASS_HEADER"),
        ({"X-Original-URL": "/admin/delete"}, "PROTOCOL_AUTH_BYPASS_HEADER"),
        ({"Range": "bytes=" + ",".join(f"0-{i}" for i in range(25))}, "PROTOCOL_RANGE_AMPLIFICATION"),
    ]:
        ev_h = RequestEvent(ts=1.0, client_ip="203.0.113.62", method="GET", host="app.example.org", path="/public", headers=hdrs)
        hard_h, _, rs_h, _ = eng.score_request(ev_h, hm)
        assert hard_h >= 0.88 and any(r.code == expected_code for r in rs_h), f"Missed {expected_code} for {hdrs}"
