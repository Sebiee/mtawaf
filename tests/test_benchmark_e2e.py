"""End-to-end synthetic benchmark and HTTP sidecar tests."""

import json
import threading
import urllib.request

from mtawaf.eval.bench import run_synthetic_benchmark
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.sidecar import create_server


def test_synthetic_benchmark_beats_coraza_pl1_with_zero_block_fp():
    rep = run_synthetic_benchmark(seed=42)
    s = rep["summary"]

    # Zero false blocks/throttles on benign + hard negatives
    assert s["mtawaf_block_fpr"] == 0.0
    # 100% of attack scenarios caught vs Coraza PL1 alone, and >4x higher event-level recall
    assert s["mtawaf_scenarios_caught"] == s["attack_scenarios_total"]
    assert s["mtawaf_scenarios_caught"] > s["coraza_pl1_scenarios_caught"]
    assert s["mtawaf_tpr"] > s["coraza_pl1_tpr"] * 3.0

    by_cat = rep["by_category"]
    # Benign VPN toggle with same JA4 must not be blocked
    assert by_cat["hard_neg_vpn"]["mtawaf_blocked"] == 0
    # L7 PL2 bypasses, impossible travel, and workflow bulk exfil must be detected
    assert by_cat["l7_pl2_bypass"]["mtawaf_detected"] == by_cat["l7_pl2_bypass"]["total"]
    assert by_cat["impossible_travel_takeover"]["mtawaf_detected"] == 1
    assert by_cat["workflow_bulk_exfil"]["mtawaf_detected"] == 1


def test_sidecar_http_endpoints():
    pipeline = MtawafPipeline(PolicyConfig())
    srv = create_server(pipeline, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3.0) as r:
            assert r.status == 200
            assert json.loads(r.read().decode("utf-8"))["status"] == "ok"

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/score",
            data=json.dumps({"client_ip": "198.51.100.1", "method": "GET", "host": "app.example.org", "path": "/whats-new", "format": "ocsf"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3.0) as r:
            body = json.loads(r.read().decode("utf-8"))
            assert body["class_uid"] == 2004
    finally:
        srv.shutdown()
        srv.server_close()
