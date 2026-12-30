"""Unit tests for the repeatable offline multi-step HackerOne blind benchmark (`bench-h1`)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from mtawaf.eval.h1_bench import (
    extract_report_chain,
    format_h1_benchmark_report,
    run_h1_benchmark,
)


class _DummyPayloadModel:
    alert_threshold = 0.90
    block_threshold = 0.96

    def predict_proba(self, text: str) -> float:
        return 0.99 if "__EVIL_BYPASS__" in text else 0.01

    def score_leaves(self, leaves: list[tuple[str, str]]) -> tuple[float, str, str]:
        for z, v in leaves:
            if "__EVIL_BYPASS__" in v:
                return 0.99, z, v[:80]
        return 0.01, "", ""


def test_extract_report_chain_raw_http_curl_python_and_noise():
    doc = {
        "vulnerability_information": (
            "Ref: https://hackerone.com/reports/1 and https://github.com/org/repo\n\n"
            "Step 1:\n```http\n"
            "POST /api/transfer HTTP/1.1\n"
            "Host: bank.example\n"
            "Content-Length: 5\n"
            "Transfer-Encoding: chunked\n\n"
            "0\r\n\r\n"
            "HTTP/1.1 200 OK\n"
            "Content-Type: application/json\n\n"
            '{"ok":true}\n```\n\n'
            "Step 2:\n```bash\n"
            "curl -X GET 'https://bank.example/api/items?q=hello' -H 'Authorization: Bearer tok-alice-1234567890'\n```\n\n"
            "Step 3:\n```python\n"
            "import requests\n"
            "requests.delete('https://bank.example/api/items/42', headers={'X-API-Key': 'key-bob-999999999999'})\n"
            "```"
        )
    }
    chain = extract_report_chain(doc)
    assert len(chain) == 3
    assert [c["extractor"] for c in chain] == ["raw_http", "curl", "python_requests"]
    assert chain[0]["has_smuggling_headers"] is True
    assert chain[0]["resp_status"] == 200
    assert chain[0]["resp_body"].strip() == '{"ok":true}'
    assert chain[1]["query"] == "q=hello"
    assert chain[2]["method"] == "DELETE"
    assert chain[2]["path"] == "/api/items/42"


def test_run_h1_benchmark_multistep_smuggling_and_payload_bypass(tmp_path: Path):
    chains = [
        # Report 101: CL.TE request smuggling caught by Engine 0 (Coraza PL1 missed)
        {
            "req_id": "101:0",
            "report_id": 101,
            "program": "demo",
            "title": "CL.TE smuggling",
            "vuln_type": "HTTP Request Smuggling",
            "stratum": "crlf_smuggling",
            "step_index": 0,
            "extractor": "raw_http",
            "method": "POST",
            "host": "smug.example",
            "path": "/submit",
            "query": "",
            "headers": [["Host", "smug.example"], ["Content-Length", "4"], ["Transfer-Encoding", "chunked"]],
            "body": "0\n\n",
            "has_smuggling_headers": True,
            "resp_status": 200,
            "resp_headers": [],
            "resp_body": "",
        },
        # Report 102: 2-step payload bypass caught by mocked Payload ML
        {
            "req_id": "102:0",
            "report_id": 102,
            "program": "demo",
            "title": "Bypass",
            "vuln_type": "SQL Injection",
            "stratum": "sqli",
            "step_index": 0,
            "extractor": "curl",
            "method": "GET",
            "host": "sqli.example",
            "path": "/search",
            "query": "q=normal",
            "headers": [["Host", "sqli.example"]],
            "body": "",
            "has_smuggling_headers": False,
            "resp_status": 200,
            "resp_headers": [],
            "resp_body": "",
        },
        {
            "req_id": "102:1",
            "report_id": 102,
            "program": "demo",
            "title": "Bypass",
            "vuln_type": "SQL Injection",
            "stratum": "sqli",
            "step_index": 1,
            "extractor": "curl",
            "method": "GET",
            "host": "sqli.example",
            "path": "/search",
            "query": "q=__EVIL_BYPASS__'",
            "headers": [["Host", "sqli.example"]],
            "body": "",
            "has_smuggling_headers": False,
            "resp_status": 500,
            "resp_headers": [],
            "resp_body": "",
        },
    ]
    scored = [
        {"req_id": "101:0", "pl1_blocked": False, "pl2_blocked_sim": False, "pl2_score": 0, "pl2_rules": []},
        {"req_id": "102:0", "pl1_blocked": False, "pl2_blocked_sim": False, "pl2_score": 0, "pl2_rules": []},
        {"req_id": "102:1", "pl1_blocked": False, "pl2_blocked_sim": False, "pl2_score": 0, "pl2_rules": []},
    ]
    (tmp_path / "extracted_chains.jsonl").write_text("\n".join(json.dumps(x) for x in chains) + "\n", encoding="utf-8")
    (tmp_path / "coraza_scored.jsonl").write_text("\n".join(json.dumps(x) for x in scored) + "\n", encoding="utf-8")

    with patch("mtawaf.eval.h1_bench.OnnxBytePayloadModel", return_value=_DummyPayloadModel()):
        rep = run_h1_benchmark(tmp_path, payload_model_path="dummy")

    sub = rep["denominators"]["substantive_poc"]
    assert sub["total"] == 2
    assert sub["coraza_pl1"] == 0
    assert sub["combo_alert"] == 2
    assert sub["new_over_pl1"] == 2
    assert rep["multi_step_reports"] == 1
    assert "mtawaf HackerOne Blind Benchmark" in format_h1_benchmark_report(rep)


def test_h1_extractor_sqlmap_url_pairing_oob_noise_and_benign_control(tmp_path: Path):
    from mtawaf.eval.h1_bench import write_benign_control_jsonl

    doc = {
        "vulnerability_information": (
            "Endpoint: `https://api.target.example/v1/probe`\n\n"
            '```json\n{"data":{"url":"https://127.0.0.1:80"}}\n```\n\n'
            "```http\nGET / HTTP/1.1\nHost: abc123.oastify.com\n\n```\n"
        )
    }
    chain = extract_report_chain(doc)
    assert any(s["extractor"] == "url_paired_body" and "127.0.0.1" in s["body"] for s in chain)
    assert all("oastify.com" not in s["host"] for s in chain)

    doc_sql = {
        "vulnerability_information": (
            "```http\nGET /search.php?q=test&page=1 HTTP/1.1\nHost: shop.target.example\n\n```\n\n"
            "```text\nParameter: q (GET)\n    Payload: q=0' AND SLEEP(5)--&page=1\n```\n"
        )
    }
    chain_sql = extract_report_chain(doc_sql)
    assert any("SLEEP(5)" in s["query"] for s in chain_sql)

    b_info = write_benign_control_jsonl(tmp_path / "benign_control.jsonl", per_family=5)
    assert b_info["total"] == 50
    b_rows = [json.loads(ln) for ln in (tmp_path / "benign_control.jsonl").read_text(encoding="utf-8").splitlines()]
    b_cz = [
        {
            "req_id": r["req_id"],
            "pl1_blocked": False,
            "pl2_blocked_sim": r["family"] in ("rest_id_lookup", "oauth_same_site_redirect"),
            "pl2_score": 5 if r["family"] in ("rest_id_lookup", "oauth_same_site_redirect") else 0,
            "pl2_rules": (
                [{"id": 932236, "paranoia": 2}]
                if r["family"] == "rest_id_lookup"
                else ([{"id": 931130, "paranoia": 2}] if r["family"] == "oauth_same_site_redirect" else [])
            ),
            "pl2_matched_vars": ["ARGS_NAMES:id"] if r["family"] == "rest_id_lookup" else [],
            "pl2_matched_data": [],
        }
        for r in b_rows
    ]
    (tmp_path / "benign_control_coraza.jsonl").write_text("\n".join(json.dumps(x) for x in b_cz) + "\n", encoding="utf-8")
    (tmp_path / "extracted_chains.jsonl").write_text(
        json.dumps(
            {
                "req_id": "201:0",
                "report_id": 201,
                "program": "demo",
                "title": "Bypass",
                "vuln_type": "SQL Injection",
                "stratum": "sqli",
                "step_index": 0,
                "extractor": "curl",
                "method": "GET",
                "host": "shop.target.example",
                "path": "/search",
                "query": "q=__EVIL_BYPASS__",
                "headers": [["Host", "shop.target.example"]],
                "body": "",
                "has_smuggling_headers": False,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "coraza_scored.jsonl").write_text(
        json.dumps({"req_id": "201:0", "pl1_blocked": False, "pl2_blocked_sim": False, "pl2_score": 0, "pl2_rules": []}) + "\n",
        encoding="utf-8",
    )
    with patch("mtawaf.eval.h1_bench.OnnxBytePayloadModel", return_value=_DummyPayloadModel()):
        rep = run_h1_benchmark(tmp_path, payload_model_path="dummy")
    bc = rep["benign_control"]
    assert bc["total"] == 50
    assert bc["coraza_pl2_sim_fp"] == 10
    assert bc["combo_alert_fp"] == 0
    assert rep["net_metrics_substantive"]["combo_alert"]["informedness"] > rep["net_metrics_substantive"]["coraza_pl2_sim"]["informedness"]
    assert "Paired Benign Control Set" in format_h1_benchmark_report(rep)
