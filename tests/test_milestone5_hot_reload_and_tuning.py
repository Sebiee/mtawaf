"""Tests for Milestone 5: overrides.d, ..data hot-reload, PolicyProfile, dry-run, mtawaf tune, and observability."""

from __future__ import annotations

import json
import os
import threading
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from mtawaf.backtest import DecisionSnapshot, TrafficPredicate
from mtawaf.cli import main as cli_main
from mtawaf.engines.active_defense import ActiveDefenseEngine
from mtawaf.engines.payload_ml import PayloadMlEngine, prepare_payload_model_reload
from mtawaf.ext_proc import ExtProcConfig, MtawafExtProcService, _config_watch_token
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig, load_merged_config_dict
from mtawaf.schema import CorazaSignal, DecisionTier, RequestEvent
from mtawaf.sidecar import create_server


def _ev(**kw) -> RequestEvent:
    defaults = dict(
        ts=1700000000.0,
        client_ip="198.51.100.10",
        client_kind="other",
        host="app.example.org",
        method="GET",
        path="/api/v1/items",
        status=200,
    )
    defaults.update(kw)
    return RequestEvent(**defaults)


def test_overrides_dir_merge_precedence_sha256_and_validation(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    ov = tmp_path / "overrides.d"
    ov.mkdir()
    cfg.write_text(
        "shadow_mode: true\n"
        "policy:\n"
        "  block_score_threshold: 0.85\n"
        "exceptions:\n"
        "  - name: shared-exc\n"
        "    hosts: ['a.example.org']\n"
        "    action: downgrade_to_watch\n"
        "    rationale: base rule\n",
        encoding="utf-8",
    )
    (ov / "01-first.yaml").write_text(
        "policy:\n"
        "  block_score_threshold: 0.82\n"
        "  step_up_score_threshold: 0.50\n"
        "exceptions:\n"
        "  - name: exc-one\n"
        "    hosts: ['one.example.org']\n"
        "    action: suppress_reasons\n"
        "    reason_codes: ['WORKFLOW_SENSITIVE_JUMP']\n"
        "    rationale: first override\n",
        encoding="utf-8",
    )
    (ov / "02-second.yaml").write_text(
        "shadow_mode: false\n"
        "policy:\n"
        "  block_score_threshold: 0.79\n"
        "exceptions:\n"
        "  - name: shared-exc\n"
        "    hosts: ['b.example.org']\n"
        "    action: allow\n"
        "    rationale: overridden by 02-second\n",
        encoding="utf-8",
    )
    # Hidden file (like Kubernetes ..data) must be ignored
    (ov / ".hidden.yaml").write_text("not: [valid\n", encoding="utf-8")

    pol = PolicyConfig.from_yaml(cfg, strict=True)
    assert pol.shadow_mode is False
    assert pol.block_score_threshold == 0.79
    assert pol.step_up_score_threshold == 0.50
    assert pol.overrides_count == 2
    assert len(pol.config_sha256) == 64

    by_name = {e.name: e for e in pol.exceptions}
    assert set(by_name) == {"shared-exc", "exc-one"}
    assert by_name["shared-exc"].hosts == ("b.example.org",)
    assert by_name["shared-exc"].action == "allow"
    assert by_name["shared-exc"].rationale == "overridden by 02-second"
    assert by_name["exc-one"].source.endswith("01-first.yaml")

    # Changing an override changes the canonical bundle SHA-256
    old_sha = pol.config_sha256
    (ov / "02-second.yaml").write_text(
        "shadow_mode: false\npolicy:\n  block_score_threshold: 0.77\n", encoding="utf-8"
    )
    pol2 = PolicyConfig.from_yaml(cfg, strict=True)
    assert pol2.config_sha256 != old_sha

    # Unknown top-level key rejected in strict mode
    (ov / "03-bad.yaml").write_text("bogus_section: 123\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown top-level"):
        load_merged_config_dict(cfg, strict=True)
    (ov / "03-bad.yaml").unlink()

    # Non-monotonic thresholds rejected
    (ov / "04-bad-thr.yaml").write_text(
        "policy:\n  alert_score_threshold: 0.90\n  block_score_threshold: 0.80\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="thresholds ordering"):
        PolicyConfig.from_yaml(cfg, strict=True)


def test_k8s_dotdot_data_symlink_watch_and_stateful_reload(tmp_path: Path) -> None:
    mount = tmp_path / "etc-mtawaf"
    mount.mkdir()
    v1 = mount / "..v1"
    v2 = mount / "..v2"
    v1.mkdir()
    v2.mkdir()
    (v1 / "config.yaml").write_text(
        "shadow_mode: true\npolicy:\n  block_score_threshold: 0.85\n", encoding="utf-8"
    )
    (v2 / "config.yaml").write_text(
        "shadow_mode: false\npolicy:\n  block_score_threshold: 0.80\n", encoding="utf-8"
    )
    data_link = mount / "..data"
    data_link.symlink_to("..v1")
    cfg_link = mount / "config.yaml"
    cfg_link.symlink_to("..data/config.yaml")

    tok1 = _config_watch_token(cfg_link)
    assert tok1[0] == "..v1"

    pol = PolicyConfig.from_yaml(cfg_link, strict=True)
    pipe = MtawafPipeline(pol)
    svc = MtawafExtProcService(pipe, ExtProcConfig(verbose=False))
    hm = pipe.ueba_engine.store.get_host_model("app.example.org")
    hm.observe_status(200)
    pipe.backtest_gate.buffer.record_event(_ev(client_kind="regular"), is_benign=True)

    # Flip Kubernetes ConfigMap ..data symlink atomically
    tmp_link = mount / "..data_tmp"
    tmp_link.symlink_to("..v2")
    os.replace(tmp_link, data_link)

    tok2 = _config_watch_token(cfg_link)
    assert tok2[0] == "..v2"
    assert tok2 != tok1

    assert svc.reload_from_file(cfg_link) is True
    assert pipe.cfg.shadow_mode is False
    assert pipe.cfg.block_score_threshold == 0.80
    assert svc.config_sha256 == pipe.cfg.config_sha256
    assert pipe.ueba_engine.store.get_host_model("app.example.org").n_total_responses == 1
    assert pipe.backtest_gate.buffer.host_count("app.example.org") == 1


def test_active_defense_reconfigure_preserves_runtime_state() -> None:
    ad = ActiveDefenseEngine({"secret_key": "initial-secret", "pow_difficulty": 14, "quarantine_scope": "entity"})
    ad._quarantine_actor("ip:198.51.100.5", "198.51.100.5", 100.0, "trap")
    ad._used_nonces["n1"] = 999.0
    pred = TrafficPredicate(host="app.example.org", tls_ja4="t13d1516h2_abc_def")
    ad.activate_cohort_mitigation(pred, action="step_up", now_ts=100.0, ttl_sec=600)

    ad.reconfigure({"secret_key": "initial-secret", "pow_difficulty": 18, "pow_enabled": True, "quarantine_scope": "entity"})
    assert ad.pow_difficulty == 18
    assert ad.pow_enabled is True
    assert ad.is_quarantined("ip:198.51.100.5", "198.51.100.5", 110.0)[0] is True
    assert "n1" in ad._used_nonces
    assert ad.cohort_mitigations_activated_total == 1

    # Invalid quarantine_scope raises without mutating live settings
    with pytest.raises(ValueError, match="quarantine_scope"):
        ad.reconfigure({"quarantine_scope": "invalid", "pow_difficulty": 20})
    assert ad.pow_difficulty == 18
    assert ad.quarantine_scope == "entity"


def test_payload_ml_threshold_reload_preserves_warm_model_and_cache() -> None:
    fake_model = SimpleNamespace(inferences=5, cache_hits=12, alert_threshold=0.60, block_threshold=0.85, model_sha256="abc123")
    eng = PayloadMlEngine({"enabled": True, "alert_threshold": 0.60, "block_threshold": 0.85}, model=fake_model)

    changed, prep_m, meta_p, meta_s = prepare_payload_model_reload(
        eng, {"enabled": True, "alert_threshold": 0.55, "block_threshold": 0.90}
    )
    assert changed is False
    eng.reconfigure({"enabled": True, "alert_threshold": 0.55, "block_threshold": 0.90}, new_model=prep_m, new_path=meta_p, new_sig=meta_s)
    assert eng.model is fake_model
    assert eng.model.cache_hits == 12
    assert eng.alert_thr == 0.55
    assert eng.block_thr == 0.90


def test_policy_profiles_specificity_modes_and_exception_rationale() -> None:
    cfg = PolicyConfig.from_dict(
        {
            "shadow_mode": True,
            "policy": {
                "profiles": [
                    {
                        "name": "global-api-route",
                        "routes": ["/api/*"],
                        "mode": "step_up",
                    },
                    {
                        "name": "host-only",
                        "hosts": ["app.example.org"],
                        "mode": "shadow",
                    },
                    {
                        "name": "exact-host-glob-route",
                        "hosts": ["app.example.org"],
                        "routes": ["/api/*"],
                        "mode": "step_up",
                    },
                    {
                        "name": "exact-host-exact-route",
                        "hosts": ["app.example.org"],
                        "routes": ["/api/v1/admin"],
                        "mode": "enforce",
                    },
                    {
                        "name": "glob-host-exact-route",
                        "hosts": ["*.example.org"],
                        "routes": ["/api/v1/admin"],
                        "mode": "shadow",
                    },
                ]
            },
            "exceptions": [
                {
                    "name": "docs-exc",
                    "hosts": ["app.example.org"],
                    "routes": ["/api/v1/admin"],
                    "reason_codes": ["CORAZA_INLINE_BLOCK"],
                    "action": "downgrade_to_watch",
                    "rationale": "Temporary maintenance window",
                }
            ],
        }
    )
    pipe = MtawafPipeline(cfg)

    # Global shadow still applies to unmatched host
    d_unmatched = pipe.evaluate_request(
        _ev(
            host="other.example.net",
            path="/login",
            coraza=CorazaSignal(total_score=10, blocked=True, listed_block=True, matched_rules=[(10005, "env")]),
        )
    )
    assert d_unmatched.intended_tier == DecisionTier.BLOCK
    assert d_unmatched.tier == DecisionTier.ALLOW
    assert d_unmatched.shadow_mode is True

    # exact host + glob route -> mode="step_up" caps BLOCK to STEP_UP
    d_step = pipe.evaluate_request(
        _ev(
            host="app.example.org",
            path="/api/v1/orders",
            coraza=CorazaSignal(total_score=10, blocked=True, listed_block=True, matched_rules=[(10005, "env")]),
        )
    )
    assert d_step.intended_tier == DecisionTier.BLOCK
    assert d_step.tier == DecisionTier.STEP_UP
    assert d_step.explain.get("profile") == "exact-host-glob-route"
    assert d_step.shadow_mode is False

    # exact host + exact route beats glob host + exact route -> mode="enforce"
    # and exception rationale appears in explain["exceptions"]
    d_exc = pipe.evaluate_request(
        _ev(
            host="app.example.org",
            path="/api/v1/admin",
            coraza=CorazaSignal(total_score=10, blocked=True, listed_block=True, matched_rules=[(10005, "env")]),
        )
    )
    assert d_exc.explain.get("profile") == "exact-host-exact-route"
    assert d_exc.intended_tier == DecisionTier.WATCH
    assert d_exc.explain["exceptions"][0]["rationale"] == "Temporary maintenance window"

    # Without exception match (different host matching glob-host-exact-route -> shadow)
    d_glob = pipe.evaluate_request(
        _ev(
            host="sub.example.org",
            path="/api/v1/admin",
            coraza=CorazaSignal(total_score=10, blocked=True, listed_block=True, matched_rules=[(10005, "env")]),
        )
    )
    assert d_glob.explain.get("profile") == "glob-host-exact-route"
    assert d_glob.intended_tier == DecisionTier.BLOCK
    assert d_glob.tier == DecisionTier.ALLOW

    # Profile metrics recorded
    mtxt = pipe.prometheus_metrics()
    assert 'mtawaf_profile_decisions_total{profile="exact-host-glob-route",tier="step_up"} 1' in mtxt
    assert 'mtawaf_exceptions_suppressed_total{rule="docs-exc"} 1' in mtxt


def test_inline_reload_dry_run_log_and_enforce_modes(tmp_path: Path) -> None:
    cfg_p = tmp_path / "config.yaml"
    cfg_p.write_text(
        "shadow_mode: false\n"
        "policy:\n"
        "  block_score_threshold: 0.90\n"
        "  throttle_score_threshold: 0.75\n"
        "  step_up_score_threshold: 0.65\n"
        "  alert_score_threshold: 0.40\n"
        "  watch_score_threshold: 0.20\n"
        "ext_proc:\n"
        "  reload_dry_run_mode: enforce\n"
        "  reload_max_benign_escalations: 0\n",
        encoding="utf-8",
    )
    pol = PolicyConfig.from_yaml(cfg_p, strict=True)
    pipe = MtawafPipeline(pol)
    svc = MtawafExtProcService(
        pipe,
        ExtProcConfig(reload_dry_run_mode="enforce", reload_max_benign_escalations=0, verbose=False),
    )

    # Seed a benign snapshot with moderate soft score (0.45 -> ALERT under old, STEP_UP under new 0.40)
    pipe.decision_history.record(
        DecisionSnapshot(
            ts=1700000000.0,
            host="app.example.org",
            method="GET",
            path="/home",
            route_template="/home",
            client_ip="198.51.100.1",
            client_kind="regular",
            actor_id="alice",
            prev_route="/",
            coraza_total_score=0,
            coraza_blocked=False,
            coraza_listed_block=False,
            crs_score=0.0,
            burst_score=0.0,
            ueba_score=0.45,
            payload_score=0.0,
            protocol_score=0.0,
            soft_protocol_score=0.0,
            capability_score=0.0,
            active_defense_score=0.0,
            soft_active_defense_score=0.0,
            cohort_score=0.0,
            soft_cohort_score=0.0,
            waf_body_score=0.0,
            reasons=(("ueba", "UEBA_SOFT", 0.45),),
            is_benign=True,
            enforced_tier="alert",
            intended_tier="alert",
        )
    )

    # Candidate lowers step_up threshold to 0.40 -> escalates benign snapshot to STEP_UP
    cfg_p.write_text(
        "shadow_mode: false\n"
        "policy:\n"
        "  block_score_threshold: 0.90\n"
        "  throttle_score_threshold: 0.75\n"
        "  step_up_score_threshold: 0.40\n"
        "  alert_score_threshold: 0.30\n"
        "  watch_score_threshold: 0.20\n"
        "ext_proc:\n"
        "  reload_dry_run_mode: enforce\n"
        "  reload_max_benign_escalations: 0\n",
        encoding="utf-8",
    )
    assert svc.reload_from_file(cfg_p) is False
    assert svc.config_reload_dry_run_rejected_total == 1
    assert pipe.cfg.step_up_score_threshold == 0.65
    assert "mtawaf_config_reload_dry_run_rejected_total 1" in svc.prometheus_metrics()

    # In "log" mode, the same reload succeeds while keeping observability counters accurate
    svc.cfg.reload_dry_run_mode = "log"
    assert svc.reload_from_file(cfg_p) is True
    assert pipe.cfg.step_up_score_threshold == 0.40
    assert svc.config_reloads_total == 1


def test_mtawaf_tune_cli_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / "config.yaml"
    cand = tmp_path / "candidate.yaml"
    log_p = tmp_path / "access.jsonl"
    cfg.write_text(
        "shadow_mode: false\n"
        "policy:\n"
        "  block_score_threshold: 0.90\n"
        "  throttle_score_threshold: 0.75\n"
        "  step_up_score_threshold: 0.65\n"
        "  alert_score_threshold: 0.40\n"
        "  watch_score_threshold: 0.20\n",
        encoding="utf-8",
    )
    cand.write_text(
        "shadow_mode: false\n"
        "policy:\n"
        "  block_score_threshold: 0.50\n"
        "  throttle_score_threshold: 0.45\n"
        "  step_up_score_threshold: 0.40\n"
        "  alert_score_threshold: 0.30\n"
        "  watch_score_threshold: 0.20\n",
        encoding="utf-8",
    )
    # Create a benign request that scores alert via CRS or protocol deviation, here just a clean + flagged JSONL
    log_p.write_text(
        json.dumps(
            {
                "ts": 1700000000.0,
                "client_ip": "198.51.100.20",
                "host": "api.example.org",
                "method": "GET",
                "path": "/v1/items",
                "status": 200,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # 1. validate
    assert cli_main(["tune", "validate", "--config", str(cfg), "--json"]) == 0
    vout = json.loads(capsys.readouterr().out)
    assert vout["valid"] is True and len(vout["config_sha256"]) == 64

    # 2. add-exception (writes overrides.d/exc-allow-health.yaml)
    assert (
        cli_main(
            [
                "tune",
                "add-exception",
                "--config",
                str(cfg),
                "--name",
                "allow-health",
                "--host",
                "api.example.org",
                "--route",
                "/healthz",
                "--reason-code",
                "WORKFLOW_SENSITIVE_JUMP",
                "--action",
                "suppress_reasons",
                "--expires",
                "2099-12-31",
                "--rationale",
                "k8s probe",
                "--dry-run-log",
                str(log_p),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (tmp_path / "overrides.d" / "exc-allow-health.yaml").is_file()

    # 3. list-exceptions
    assert cli_main(["tune", "list-exceptions", "--config", str(cfg), "--json"]) == 0
    items = json.loads(capsys.readouterr().out)
    assert len(items) == 1 and items[0]["name"] == "allow-health" and items[0]["rationale"] == "k8s probe"

    # 4. expire-exception -> excluded from default list, visible with --include-expired
    assert cli_main(["tune", "expire-exception", "--config", str(cfg), "--name", "allow-health"]) == 0
    capsys.readouterr()
    assert cli_main(["tune", "list-exceptions", "--config", str(cfg), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli_main(["tune", "list-exceptions", "--config", str(cfg), "--include-expired", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 1

    # 5. prune-expired removes file cleanly
    assert cli_main(["tune", "prune-expired", "--config", str(cfg)]) == 0
    assert "Pruned 1" in capsys.readouterr().out
    assert not (tmp_path / "overrides.d" / "exc-allow-health.yaml").exists()

    # 6. dry-run CLI JSON output
    assert (
        cli_main(
            ["tune", "dry-run", "--config", str(cfg), "--candidate", str(cand), "--access-log", str(log_p), "--json"]
        )
        == 0
    )
    dout = json.loads(capsys.readouterr().out)
    assert dout["total_checked"] == 1


def test_metrics_and_healthz_expose_config_sha256(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text("shadow_mode: false\npolicy:\n  preset: balanced\n", encoding="utf-8")
    pol = PolicyConfig.from_yaml(cfg, strict=True)
    pipe = MtawafPipeline(pol)
    svc = MtawafExtProcService(pipe, ExtProcConfig(verbose=False))
    srv = create_server(pipe, host="127.0.0.1", port=0, extra_metrics_fn=svc.prometheus_metrics)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        hz = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3).read().decode("utf-8"))
        assert hz["config_sha256"] == pol.config_sha256
        assert hz["overrides_count"] == 0

        metrics = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3).read().decode("utf-8")
        assert f'mtawaf_config_info{{sha256="{pol.config_sha256}",preset="balanced",overrides="0"}} 1' in metrics
        assert metrics.count("# HELP mtawaf_config_info ") == 1
        assert "mtawaf_config_reloads_total 0" in metrics
        assert "mtawaf_config_reload_errors_total 0" in metrics
        assert "mtawaf_config_reload_dry_run_rejected_total 0" in metrics
        assert "mtawaf_config_last_reload_timestamp_seconds " in metrics
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)
