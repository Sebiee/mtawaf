"""Tests for narrow YAML exceptions, gzip VictoriaLogs streaming, and CorazaCorrelator."""

from __future__ import annotations

import gzip
import io
from pathlib import Path

from mtawaf.adapters.coraza import CorazaCorrelator, group_coraza_lines
from mtawaf.adapters.victorialogs import VictoriaLogsClient
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, DecisionTier, RequestEvent


def test_narrow_yaml_exception_suppresses_workflow_jump_but_still_blocks_sqli(tmp_path: Path) -> None:
    cfg_p = tmp_path / "cfg.yaml"
    cfg_p.write_text(
        """
shadow_mode: false
exceptions:
  - name: "job-listener-zip-download"
    hosts: ["docs.example.org"]
    prev_routes: ["/api/v1/jobs"]
    routes: ["/api/v1/export-bundle"]
    cidrs: ["198.51.100.14/32"]
    reason_codes: ["WORKFLOW_SENSITIVE_JUMP"]
    action: "suppress_reasons"
    expires: "2099-12-31"
  - name: "expired-rule"
    hosts: ["docs.example.org"]
    routes: ["/admin*"]
    reason_codes: ["WORKFLOW_SENSITIVE_JUMP"]
    action: "allow"
    expires: "2020-01-01"
""",
        encoding="utf-8",
    )
    cfg = PolicyConfig.from_yaml(cfg_p)
    pipe = MtawafPipeline(cfg)

    # Warm up actor on /api/v1/jobs for >= 25 events
    for i in range(26):
        pipe.process_event(
            RequestEvent(
                ts=1700000000.0 + i * 2.0,
                client_ip="198.51.100.14",
                client_kind="internal",
                host="docs.example.org",
                method="GET",
                path="/api/v1/jobs",
                status=200,
            )
        )

    # 1. Expected /api/v1/jobs -> /api/v1/export-bundle transition is suppressed to ALLOW
    legit_zip = RequestEvent(
        ts=1700000100.0,
        client_ip="198.51.100.14",
        client_kind="internal",
        host="docs.example.org",
        method="GET",
        path="/api/v1/export-bundle",
        status=200,
    )
    dec_legit = pipe.process_event(legit_zip)
    assert dec_legit.intended_tier == DecisionTier.ALLOW
    assert dec_legit.reasons == []
    assert pipe.suppressed_by_exception.get("job-listener-zip-download") == 1

    # 2. Same IP + host + route with an actual SQLi Coraza block MUST STILL BLOCK
    sqli_ev = RequestEvent(
        ts=1700000105.0,
        client_ip="198.51.100.14",
        client_kind="internal",
        host="docs.example.org",
        method="GET",
        path="/api/v1/export-bundle",
        query="id=1' UNION SELECT 1,2--",
        coraza=CorazaSignal(total_score=10, blocked=True, matched_rules=[(942100, "ARGS:id")]),
        status=406,
    )
    dec_sqli = pipe.process_event(sqli_ev)
    assert dec_sqli.intended_tier == DecisionTier.BLOCK

    # 3. Expired rule does NOT suppress /admin
    expired_ev = RequestEvent(
        ts=1700000110.0,
        client_ip="198.51.100.14",
        client_kind="internal",
        host="docs.example.org",
        method="GET",
        path="/admin/panel",
        status=200,
    )
    dec_exp = pipe.process_event(expired_ev)
    assert dec_exp.intended_tier != DecisionTier.ALLOW


def test_victorialogs_gzip_streaming_and_coraza_correlator_fast_path(monkeypatch) -> None:
    payload = b'{"_time":"2026-12-24T12:00:00Z","client.address":"203.0.113.5"}\n'
    gz_bytes = gzip.compress(payload)

    class _FakeResp(io.BytesIO):
        headers = {"Content-Encoding": "gzip"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=120.0: _FakeResp(gz_bytes))
    with VictoriaLogsClient(url="http://127.0.0.1:9428", verbose=False) as cl:
        rows = cl.query(1, "_time:1h")
    assert len(rows) == 1 and rows[0]["client.address"] == "203.0.113.5"

    # CorazaCorrelator fast-skip + unmatched diagnostics
    lines = [
        (1700000000.0, "pod-1", '[client "203.0.113.5"] Coraza: Warning. [id "942100"] [uri "/search"] [unique_id "u1"]'),
        (1700000001.0, "pod-1", '[client "203.0.113.99"] Coraza: Warning. [id "942100"] [uri "/missing"] [unique_id "u2"]'),
    ]
    grouped = group_coraza_lines(lines)
    evs = [
        RequestEvent(ts=1700000000.0, client_ip="198.51.100.1", host="a.example", method="GET", path="/ok"),
        RequestEvent(ts=1700000000.0, client_ip="203.0.113.5", host="a.example", method="GET", path="/search", request_id="u1"),
    ]
    stats = CorazaCorrelator(grouped).attach_with_stats(evs)
    assert stats["attached"] == 1
    assert stats["unmatched_no_ip"] == 1
    assert evs[1].coraza.total_score == 5
