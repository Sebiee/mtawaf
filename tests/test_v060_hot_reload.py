"""Tests for v0.6.0: relaxed Engine 3 gate and hot config reload."""

from __future__ import annotations

from pathlib import Path

from mtawaf.engines.payload_ml import should_inspect_leaf
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import RequestEvent


def _ev(
    method: str = "GET",
    host: str = "app.example.org",
    path: str = "/",
    query: str = "",
    headers: dict[str, str] | None = None,
    body: str = "",
    user_agent: str = "Mozilla/5.0",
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
        client_kind="other",
    )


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
