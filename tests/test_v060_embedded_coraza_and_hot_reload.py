"""Tests for v0.6.0: EmbeddedCorazaEngine (native libcoraza_crs.so), PL1+PL2 arbitration, relaxed gate, and hot reload."""

from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path

import pytest

from mtawaf.engines.crs_abuse import CrsDisambiguator
from mtawaf.engines.embedded_coraza import EmbeddedCorazaEngine
from mtawaf.engines.payload_ml import should_inspect_leaf
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig, combine_decision
from mtawaf.schema import CorazaSignal, DecisionTier, RequestEvent

_SO_CANDIDATES = (
    Path("/usr/local/lib/libcoraza_crs.so"),
    Path(__file__).resolve().parents[1] / "src" / "mtawaf" / "engines" / "libcoraza_crs.so",
)
_HAS_SO = any(p.is_file() for p in _SO_CANDIDATES)


def _ev(
    method: str = "GET",
    host: str = "app.example.org",
    path: str = "/",
    query: str = "",
    headers: dict[str, str] | None = None,
    body: str = "",
    user_agent: str = "Mozilla/5.0",
    coraza: CorazaSignal | None = None,
) -> RequestEvent:
    hdrs = dict(headers or {})
    if user_agent and not any(k.lower() == "user-agent" for k in hdrs):
        hdrs["User-Agent"] = user_agent
    return RequestEvent(
        ts=1_700_000_000.0,
        client_ip="198.51.100.20",
        method=method,
        host=host,
        path=path,
        query=query,
        status=200,
        user_agent=user_agent,
        headers=hdrs,
        body=body,
        raw_body=body.encode("utf-8", errors="replace"),
        coraza=coraza or CorazaSignal(),
        client_kind="other",
    )


@pytest.mark.skipif(not _HAS_SO, reason="libcoraza_crs.so not built")
def test_embedded_coraza_pl1_pl2_static_rules_and_exclusions():
    eng = EmbeddedCorazaEngine(
        {
            "enabled": True,
            "max_paranoia": 2,
            "waf_bodies": "reject",
            "default_body_limit_kib": 128,
            "multipart_max_kib": 8192,
            "max_combined_fields_kib": 512,
            "body_exceptions_kib": {"/form": 512},
            "static_blocklist": True,
            "block_cms_probes": True,
        }
    )
    try:
        # Clean GET /
        sig, status, reasons = eng.evaluate(_ev(path="/dashboard"))
        assert sig.total_score == 0 and sig.pl1_score == 0 and not sig.blocked and status is None and not reasons

        # Static DMZ scanner UA -> 406 listed_block
        sig_ua, st_ua, _ = eng.evaluate(_ev(user_agent="sqlmap/1.8"))
        assert sig_ua.listed_block and sig_ua.blocked and st_ua == 406

        # Static DMZ sensitive file probe -> 406 listed_block
        sig_env, st_env, _ = eng.evaluate(_ev(path="/.env"))
        assert sig_env.listed_block and sig_env.blocked and st_env == 406

        # Static DMZ disallowed method -> 405
        sig_m, st_m, rs_m = eng.evaluate(_ev(method="TRACE"))
        assert sig_m.listed_block and st_m == 405 and any(r.code == "STATIC_DISALLOWED_METHOD" for r in rs_m)

        # Static DMZ rule 10008: Content-Encoding: br -> 415
        sig_br, st_br, rs_br = eng.evaluate(
            _ev(method="POST", path="/api/data", headers={"Content-Encoding": "br"}, body="x")
        )
        assert sig_br.listed_block and st_br == 415 and any(r.code == "STATIC_UNSUPPORTED_ENCODING" for r in rs_br)

        # PL1 SQLi detected in single pass
        sig_sqli, st_sqli, _ = eng.evaluate(_ev(path="/search", query="q=1' UNION SELECT 1,2,3--"))
        assert sig_sqli.pl1_score >= 5 and sig_sqli.blocked and st_sqli is None
        assert any(pl <= 1 for pl in sig_sqli.paranoia_levels)

        # PL2-only rule detected alongside PL1=0
        sig_pl2, _, _ = eng.evaluate(_ev(path="/api/items", query="id=1042"))
        assert sig_pl2.pl1_score == 0 and not sig_pl2.blocked and sig_pl2.total_score >= 5
        assert any(r[0] == 932236 for r in sig_pl2.matched_rules)

        # Body over 128 KiB default -> 413
        big = "x=" + ("a" * (132 * 1024))
        _, st_big, rs_big = eng.evaluate(
            _ev(method="POST", path="/submit", headers={"Content-Type": "application/x-www-form-urlencoded"}, body=big)
        )
        assert st_big == 413 and any(r.code == "PROTOCOL_BODY_LIMIT_EXCEEDED" for r in rs_big)

        # Exception path /form allows 200 KiB form body (< 512 KiB)
        ok_big = "javax.faces.ViewState=" + ("1" * (200 * 1024))
        _, st_exc, _ = eng.evaluate(
            _ev(method="POST", path="/form", headers={"Content-Type": "application/x-www-form-urlencoded"}, body=ok_big)
        )
        assert st_exc is None

        # Multipart exception with large binary PDF (> 128 KiB, < 8 MiB) passes
        bnd = "----PDFBnd"
        pdf_payload = (
            f"--{bnd}\r\n"
            'Content-Disposition: form-data; name="file"; filename="report.pdf"\r\n'
            "Content-Type: application/pdf\r\n\r\n"
        ).encode() + b"%PDF-1.7\n" + (b"0" * (300 * 1024)) + f"\r\n--{bnd}--\r\n".encode()
        ev_pdf = _ev(
            method="POST",
            path="/form",
            headers={"Content-Type": f"multipart/form-data; boundary={bnd}"},
        )
        ev_pdf.raw_body = pdf_payload
        _, st_pdf, _ = eng.evaluate(ev_pdf, total_raw_body_len=len(pdf_payload))
        assert st_pdf is None

        # Malformed JSON -> REQBODY_ERROR -> 400
        _, st_bad, rs_bad = eng.evaluate(
            _ev(method="POST", path="/api/data", headers={"Content-Type": "application/json"}, body='{"broken":')
        )
        assert st_bad == 400 and any(r.code == "PROTOCOL_MALFORMED_BODY" for r in rs_bad)

        # Static asset skipped cleanly
        sig_st, _, _ = eng.evaluate(_ev(path="/assets/app.js"))
        assert sig_st.total_score == 0

        # Custom extra_pre_crs / extra_post_crs rules work cleanly on generic routes & cookies
        eng.reconfigure(
            {
                "enabled": True,
                "max_paranoia": 2,
                "waf_bodies": "reject",
                "static_blocklist": True,
                "block_cms_probes": True,
                "extra_pre_crs": 'SecRule REQUEST_FILENAME "@streq /app/session" "id:10301,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=943110;ARGS_NAMES:sessionid"',
                "extra_post_crs": 'SecRuleUpdateTargetById 941130 "!REQUEST_COOKIES:customCookie"',
            }
        )
        sig_10301, _, _ = eng.evaluate(
            _ev(
                path="/app/session",
                query="sessionid=abc123456",
                headers={"Referer": "https://app.example.org/"},
            )
        )
        assert all(r[0] != 943110 for r in sig_10301.matched_rules)

        sig_xhtml, _, _ = eng.evaluate(_ev(path="/form", headers={"Cookie": "customCookie=./views/a.xhtml"}))
        assert all(r[0] != 941130 for r in sig_xhtml.matched_rules)

        # Reconfigure cleanly preserves handle when unchanged & swaps when paranoia changes
        old_h = eng._handle
        eng.reconfigure(
            {
                "enabled": True,
                "max_paranoia": 2,
                "waf_bodies": "reject",
                "static_blocklist": True,
                "block_cms_probes": True,
                "extra_pre_crs": 'SecRule REQUEST_FILENAME "@streq /app/session" "id:10301,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=943110;ARGS_NAMES:sessionid"',
                "extra_post_crs": 'SecRuleUpdateTargetById 941130 "!REQUEST_COOKIES:customCookie"',
            }
        )
        assert eng._handle == old_h
        eng.reconfigure({"enabled": True, "max_paranoia": 1, "waf_bodies": "reject"})
        assert eng._handle != old_h and eng._handle > 0
        sig_pl1_only, _, _ = eng.evaluate(_ev(path="/api/items", query="id=1042"))
        assert sig_pl1_only.total_score == 0

        # 16-thread concurrent evaluation stability
        eng.reconfigure({"enabled": True, "max_paranoia": 2, "waf_bodies": "reject"})

        def _work(idx: int) -> bool:
            q = "q=1' UNION SELECT 1,2,3--" if idx % 2 == 0 else f"page={idx}"
            s, _, _ = eng.evaluate(_ev(path="/search", query=q))
            return s.blocked if idx % 2 == 0 else (not s.blocked)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            assert all(pool.map(_work, range(64)))
    finally:
        eng.close()


def test_relaxed_engine3_gate_inspects_urls_and_quoteless_sql():
    ev = _ev(path="/api")
    for z, val in [
        ("ARGS_GET:url", "http://10.0.0.1:8080/admin"),
        ("ARGS_GET:url", "http://192.168.1.1/config"),
        ("ARGS_GET:url", "https://abc123.oastify.com/cb"),
        ("ARGS_GET:id", "1 OR 1=1"),
        ("ARGS_GET:q", "1 UNION SELECT username, password FROM users"),
        ("ARGS_GET:sort", "CASE WHEN 1=1 THEN id ELSE name END"),
    ]:
        assert should_inspect_leaf(z, val, ev), f"gate unexpectedly skipped {z}={val}"


def test_crs_disambiguator_arbitrates_pl1_syntax_fps_without_weakening_real_blocks():
    dis = CrsDisambiguator()

    # 1. Clean inline SVG with 920420 + 941130 + 941160 -> rescued
    ev_svg = _ev(
        method="POST",
        path="/api/v1/icons",
        headers={"Content-Type": "image/svg+xml"},
        body='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M2 2L2 22h20z"/></svg>',
        coraza=CorazaSignal(
            total_score=15,
            pl1_score=15,
            blocked=True,
            matched_rules=[(920420, "pl1"), (941130, "pl1"), (941160, "pl1")],
            paranoia_levels=[1, 1, 1],
        ),
    )
    sc_svg, rs_svg = dis.score(ev_svg, payload_ml_score=0.005, payload_ml_inspected=True)
    assert sc_svg < 0.30 and not rs_svg
    _, intended_svg, _ = combine_decision(PolicyConfig(), ev_svg, crs_score=sc_svg, burst_score=0.0, ueba_score=0.0, payload_score=0.005, reasons=rs_svg)
    assert intended_svg == DecisionTier.ALLOW

    # 2. Single-rule PL1 prose collision (942190) cleared by Engine 3 -> rescued
    ev_prose = _ev(
        method="POST",
        path="/api/v1/notes",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"note": "Meeting summary: union representatives agreed to select the final schedule."}),
        coraza=CorazaSignal(total_score=5, pl1_score=5, blocked=True, matched_rules=[(942190, "pl1")], paranoia_levels=[1]),
    )
    sc_pr, rs_pr = dis.score(ev_prose, payload_ml_score=0.004, payload_ml_inspected=True)
    assert sc_pr < 0.30 and not rs_pr

    # 3. Fenced Markdown docs (932235 + 932370) cleared by Engine 3 -> rescued
    ev_md = _ev(
        method="POST",
        path="/api/v1/docs",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"markdown": "Setup:\n```bash\ncat config.example.yml\n```\nDone."}),
        coraza=CorazaSignal(total_score=10, pl1_score=10, blocked=True, matched_rules=[(932235, "pl1"), (932370, "pl1")], paranoia_levels=[1, 1]),
    )
    sc_md, rs_md = dis.score(ev_md, payload_ml_score=0.008, payload_ml_inspected=True)
    assert sc_md < 0.30 and not rs_md

    # 4. Real SQLi PL1 hit with Engine 3 high OR protocol/LFI rule -> stays BLOCK
    ev_real = _ev(
        path="/search",
        query="q=1' UNION SELECT 1,2,3--",
        coraza=CorazaSignal(total_score=10, pl1_score=10, blocked=True, matched_rules=[(942190, "pl1"), (942100, "pl1")], paranoia_levels=[1, 1]),
    )
    sc_real, rs_real = dis.score(ev_real, payload_ml_score=0.99, payload_ml_inspected=True)
    assert sc_real >= 0.90 and rs_real

    # 5. Smuggling rule 921150 is NEVER overridden even with low ML score
    ev_smug = _ev(
        path="/",
        coraza=CorazaSignal(total_score=5, pl1_score=5, blocked=True, matched_rules=[(921150, "pl1")], paranoia_levels=[1]),
    )
    sc_sm, rs_sm = dis.score(ev_smug, payload_ml_score=0.001, payload_ml_inspected=True)
    assert sc_sm >= 0.90 and rs_sm

    # 6. Static listed_block is NEVER overridden
    ev_list = _ev(
        path="/.env",
        coraza=CorazaSignal(total_score=5, pl1_score=5, blocked=True, listed_block=True, matched_rules=[(10005, "env")], paranoia_levels=[1]),
    )
    sc_ls, rs_ls = dis.score(ev_list, payload_ml_score=0.0, payload_ml_inspected=True)
    assert sc_ls >= 0.95 and rs_ls[0].code == "CORAZA_INLINE_BLOCK"


def test_dynamic_hot_config_reload_preserves_state_and_survives_bad_yaml(tmp_path: Path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "shadow_mode: true\n"
        "policy:\n"
        "  enforce_tiers: []\n"
        "  block_score_threshold: 0.85\n"
        "ext_proc:\n"
        "  min_emit_tier: alert\n",
        encoding="utf-8",
    )
    pol = PolicyConfig.from_yaml(cfg_file)
    pipe = MtawafPipeline(pol)
    svc = MtawafExtProcService(pipe, ExtProcConfig(min_emit_tier="alert", verbose=False))

    # Populate learned host state
    hm = pipe.ueba_engine.store.get_host_model("stateful.example.org")
    hm.observe_status(200)
    assert pipe.ueba_engine.store.get_host_model("stateful.example.org").n_total_responses == 1

    # Reload valid update -> switches to enforce mode while keeping learned state
    cfg_file.write_text(
        "shadow_mode: false\n"
        "policy:\n"
        "  enforce_tiers: [step_up, throttle, block]\n"
        "  block_score_threshold: 0.80\n"
        "ext_proc:\n"
        "  min_emit_tier: watch\n"
        "  block_status_code: 406\n",
        encoding="utf-8",
    )
    assert svc.reload_from_file(cfg_file) is True
    assert pipe.cfg.shadow_mode is False
    assert pipe.cfg.enforce_tiers == {"step_up", "throttle", "block"}
    assert pipe.cfg.block_score_threshold == 0.80
    assert svc.cfg.min_emit_tier == "watch"
    assert svc.cfg.block_status_code == 406
    assert svc.config_reloads_total == 1
    assert pipe.ueba_engine.store.get_host_model("stateful.example.org").n_total_responses == 1

    # Invalid YAML -> returns False, increments error counter, preserves active config
    cfg_file.write_text("shadow_mode: [unclosed\n", encoding="utf-8")
    assert svc.reload_from_file(cfg_file) is False
    assert svc.config_reload_errors_total == 1
    assert pipe.cfg.block_score_threshold == 0.80
    assert "mtawaf_config_reloads_total 1" in svc.prometheus_metrics()
    assert "mtawaf_config_reload_errors_total 1" in svc.prometheus_metrics()
    svc.close()


@pytest.mark.skipif(not _HAS_SO, reason="libcoraza_crs.so not built")
def test_ext_proc_streamed_large_multipart_over_512kib_not_truncated():
    from mtawaf.ext_proc_proto import get_ext_proc_types

    t = get_ext_proc_types()
    pol = PolicyConfig(
        shadow_mode=False,
        enforce_tiers={"block", "throttle", "step_up"},
        embedded_coraza={
            "enabled": True,
            "max_paranoia": 2,
            "waf_bodies": "reject",
            "body_exceptions_kib": {"/form": 512},
        },
    )
    pipe = MtawafPipeline(pol)
    svc = MtawafExtProcService(pipe, ExtProcConfig(max_body_bytes=524_288, verbose=False))

    class _DummyCtx:
        def is_active(self) -> bool:
            return True

    def _run_stream(path: str, headers: dict[str, str], payload: bytes) -> list:
        hdr_msg = t["HeaderMap"](
            headers=[
                t["HeaderValue"](key=":method", raw_value=b"POST"),
                t["HeaderValue"](key=":authority", raw_value=b"app.example.org"),
                t["HeaderValue"](key=":path", raw_value=path.encode("utf-8")),
                t["HeaderValue"](key="user-agent", raw_value=b"Mozilla/5.0"),
                t["HeaderValue"](key="x-forwarded-for", raw_value=b"198.51.100.42"),
                *[t["HeaderValue"](key=k.lower(), raw_value=v.encode("utf-8")) for k, v in headers.items()],
            ]
        )
        reqs = [t["ProcessingRequest"](request_headers=t["HttpHeaders"](headers=hdr_msg, end_of_stream=False))]
        chunk_sz = max(1, (len(payload) + 2) // 3)
        chunks = [payload[i : i + chunk_sz] for i in range(0, len(payload), chunk_sz)]
        if not chunks:
            chunks = [b""]
        for idx, ch in enumerate(chunks):
            reqs.append(
                t["ProcessingRequest"](
                    request_body=t["HttpBody"](body=ch, end_of_stream=(idx == len(chunks) - 1))
                )
            )
        return list(svc.Process(iter(reqs), _DummyCtx()))

    try:
        bnd = "----LargeUploadBnd"
        pdf_bytes = b"%PDF-1.7\n" + (b"0" * (1200 * 1024))
        ctype = f"multipart/form-data; boundary={bnd}"

        # Case 1: 1.2 MiB PDF upload + clean trailing form field -> allowed
        clean_mp = (
            f"--{bnd}\r\n"
            'Content-Disposition: form-data; name="file"; filename="report.pdf"\r\n'
            "Content-Type: application/pdf\r\n\r\n"
        ).encode() + pdf_bytes + (
            f"\r\n--{bnd}\r\n"
            'Content-Disposition: form-data; name="note"\r\n\r\n'
            "annual_report\r\n"
            f"--{bnd}--\r\n"
        ).encode()
        res_clean = _run_stream("/form", {"Content-Type": ctype}, clean_mp)
        assert res_clean[-1].WhichOneof("response") == "request_body", res_clean[-1]

        # Case 2: 1.2 MiB PDF upload + trailing SQLi field after the PDF -> blocked 403
        sqli_mp = (
            f"--{bnd}\r\n"
            'Content-Disposition: form-data; name="file"; filename="report.pdf"\r\n'
            "Content-Type: application/pdf\r\n\r\n"
        ).encode() + pdf_bytes + (
            f"\r\n--{bnd}\r\n"
            'Content-Disposition: form-data; name="q"\r\n\r\n'
            "1' UNION SELECT 1,2,3--\r\n"
            f"--{bnd}--\r\n"
        ).encode()
        res_sqli = _run_stream("/form", {"Content-Type": ctype}, sqli_mp)
        assert res_sqli[-1].WhichOneof("response") == "immediate_response"
        assert res_sqli[-1].immediate_response.status.code == 403

        # Same SQLi with gateway 406 parity configured
        svc.cfg.block_status_code = 406
        res_sqli_406 = _run_stream("/form", {"Content-Type": ctype}, sqli_mp)
        assert res_sqli_406[-1].WhichOneof("response") == "immediate_response"
        assert res_sqli_406[-1].immediate_response.status.code == 406
        assert res_sqli_406[-1].immediate_response.body == b"Not Acceptable"

        # Case 3: Content-Encoding: br -> blocked 415
        res_br = _run_stream("/api/data", {"Content-Encoding": "br", "Content-Type": "application/json"}, b"{}")
        assert res_br[-1].WhichOneof("response") == "immediate_response"
        assert res_br[-1].immediate_response.status.code == 415
    finally:
        svc.close()
        if pipe.embedded_coraza is not None:
            pipe.embedded_coraza.close()
