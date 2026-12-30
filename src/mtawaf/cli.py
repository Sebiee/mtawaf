"""Command-line interface for mtawaf."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

import yaml

from mtawaf.adapters.envoy_jsonl import load_jsonl_events
from mtawaf.adapters.victorialogs import VictoriaLogsClient, fetch_victorialogs_events
from mtawaf.backtest import HistoricalBacktestGate, TrafficPredicate, TrafficSummary, dry_run_policy_change
from mtawaf.eval.bench import format_benchmark_table, run_synthetic_benchmark
from mtawaf.eval.bola_bench import format_bola_benchmark_report, run_bola_benchmark
from mtawaf.eval.cohort_bench import format_cohort_benchmark, run_cohort_benchmark
from mtawaf.eval.cve_bench import format_cve_benchmark_report, run_cve_benchmark
from mtawaf.eval.h1_bench import format_h1_benchmark_report, run_h1_benchmark
from mtawaf.eval.public_bench import (
    evaluate_onnx_zero_shot,
    format_public_benchmark_report,
    load_owasp_crs_regression_samples,
)
from mtawaf.eval.replay import format_replay_report, run_jsonl_replay, run_nginx_replay, run_victorialogs_replay
from mtawaf.eval.stacks_bench import format_multi_stack_report, run_multi_stack_benchmark
from mtawaf.geo import download_dbip_lite
from mtawaf.ext_proc import ExtProcConfig, run_ext_proc_server
_DEFAULT_RUN_EXT_PROC_SERVER = run_ext_proc_server
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import ExceptionRule, PolicyConfig, load_merged_config_dict
from mtawaf.shadow import ShadowConfig, ShadowPoller
from mtawaf.sidecar import create_server
from mtawaf.training.train_gbdt import format_crs_training_report, train_crs_gbdt_local
from mtawaf.tuning import (
    add_exception,
    dry_run_configs,
    expire_exception,
    list_exceptions,
    prune_expired_exceptions,
    validate_config_bundle,
)


def _resolve_vl_connection(
    *,
    cli_url: str | None,
    cli_kubeconfig: str | None,
    cfg_url: str | None,
) -> tuple[str | None, str | None]:
    """Ensure explicit --url or --kubeconfig overrides YAML config cleanly."""
    if cli_url:
        return cli_url, None
    if cli_kubeconfig:
        return None, cli_kubeconfig
    return cfg_url, None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mtawaf", description="mtawaf — More Than A WAF")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bench = sub.add_parser("bench-synthetic", help="Run head-to-head synthetic red-team benchmark")
    p_bench.add_argument("--seed", type=int, default=42)
    p_bench.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_bench.add_argument("--crs-model", default=None, help="Path to Engine 1 GBDT bundle directory")
    p_bench.add_argument("--json", action="store_true", help="Print raw JSON output")

    p_stacks = sub.add_parser("bench-stacks", help="Run blind benchmark across 3 unrelated tech stacks")
    p_stacks.add_argument("--seed", type=int, default=42)
    p_stacks.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_stacks.add_argument("--json", action="store_true")

    p_cves = sub.add_parser("bench-cves", help="Run blind Day-0 CVE & benign-twin holdout benchmark")
    p_cves.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_cves.add_argument("--json", action="store_true")

    p_bola = sub.add_parser("bench-bola", help="Run L7 BOLA/IDOR & Active-Defense benchmark")
    p_bola.add_argument("--json", action="store_true")

    p_coh = sub.add_parser("bench-cohort", help="Run cross-IP cohort campaign & historical backtest benchmark")
    p_coh.add_argument("--json", action="store_true")

    p_btr = sub.add_parser("backtest-rule", help="Backtest a candidate TrafficPredicate rule against historical JSONL logs")
    p_btr.add_argument("--access-log", required=True)
    p_btr.add_argument("--coraza-log", default=None)
    p_btr.add_argument("--host", default=None)
    p_btr.add_argument("--ja4", default=None)
    p_btr.add_argument("--asn", type=int, default=None)
    p_btr.add_argument("--country", default=None)
    p_btr.add_argument("--method", default=None)
    p_btr.add_argument("--path-prefix", default=None)
    p_btr.add_argument("--route", default=None)
    p_btr.add_argument("--header", default=None)
    p_btr.add_argument("--crs-rule", type=int, default=None)
    p_btr.add_argument("--desired-action", choices=["block", "step_up"], default="block")
    p_btr.add_argument("--json", action="store_true")

    p_pub = sub.add_parser("bench-public", help="Zero-shot eval against official OWASP CRS v4 regression tests")
    p_pub.add_argument("--crs-dir", default="data/benchmarks/coreruleset", help="Path to cloned coreruleset repo")
    p_pub.add_argument("--payload-model", default="models/payload_v1", help="Path to ONNX bundle")
    p_pub.add_argument("--max-per-family", type=int, default=400)
    p_pub.add_argument("--json", action="store_true")

    p_h1 = sub.add_parser("bench-h1", help="Run repeatable multi-step HackerOne disclosed-report blind benchmark")
    p_h1.add_argument("--h1-dir", default="data/benchmarks/h1_blind", help="Directory with extracted_chains.jsonl & coraza_scored.jsonl")
    p_h1.add_argument("--payload-model", default=None, help="Path to ONNX bundle directory")
    p_h1.add_argument("--reqs-file", default=None, help="Override extracted JSONL path")
    p_h1.add_argument("--coraza-file", default=None, help="Override Coraza scored JSONL path")
    p_h1.add_argument("--benign-reqs-file", default=None, help="Override benign control JSONL path")
    p_h1.add_argument("--benign-coraza-file", default=None, help="Override benign control Coraza scored JSONL path")
    p_h1.add_argument("--json", action="store_true")

    p_jsonl = sub.add_parser("replay-jsonl", help="Replay local Envoy JSONL + Coraza log files")
    p_jsonl.add_argument("--access-log", required=True)
    p_jsonl.add_argument("--coraza-log", default=None)
    p_jsonl.add_argument("--config", default=None)
    p_jsonl.add_argument("--warmup-frac", type=float, default=0.25, help="Fraction of earliest events for warmup (default 0.25)")
    p_jsonl.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_jsonl.add_argument("--crs-model", default=None, help="Path to Engine 1 GBDT bundle directory")
    p_jsonl.add_argument("--geo-city", default=None, help="Path to MaxMind/DB-IP City .mmdb")
    p_jsonl.add_argument("--geo-asn", default=None, help="Path to MaxMind/DB-IP ASN .mmdb")
    p_jsonl.add_argument("--dump-findings", default=None, help="Write non-ALLOW findings to JSONL")
    p_jsonl.add_argument("--internal-cidr", action="append", default=[], help="Additional internal CIDR (repeatable)")
    p_jsonl.add_argument("--engine", choices=["auto", "rust", "python"], default=os.environ.get("MTAWAF_ENGINE", "auto"), help="Execution engine (default: auto / $MTAWAF_ENGINE)")
    p_jsonl.add_argument("--quiet", action="store_true", help="Suppress stderr progress")

    p_ngx = sub.add_parser("replay-nginx", help="Replay Nginx access logs (logfmt or combined, plain or .gz)")
    p_ngx.add_argument("--log", action="append", required=True, help="Nginx log file, directory, or glob (repeatable)")
    p_ngx.add_argument("--host", default=None, help="Filter by host")
    p_ngx.add_argument("--config", default=None)
    p_ngx.add_argument("--warmup-frac", type=float, default=0.25, help="Fraction of earliest events for warmup (default 0.25)")
    p_ngx.add_argument("--limit", type=int, default=0, help="Max events to load (0 = unlimited)")
    p_ngx.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_ngx.add_argument("--crs-model", default=None, help="Path to Engine 1 GBDT bundle directory")
    p_ngx.add_argument("--geo-city", default=None, help="Path to MaxMind/DB-IP City .mmdb")
    p_ngx.add_argument("--geo-asn", default=None, help="Path to MaxMind/DB-IP ASN .mmdb")
    p_ngx.add_argument("--dump-findings", default=None, help="Write non-ALLOW findings to JSONL")
    p_ngx.add_argument("--internal-cidr", action="append", default=[], help="Additional internal CIDR (repeatable)")
    p_ngx.add_argument("--engine", choices=["auto", "rust", "python"], default=os.environ.get("MTAWAF_ENGINE", "auto"), help="Execution engine (default: auto / $MTAWAF_ENGINE)")
    p_ngx.add_argument("--quiet", action="store_true", help="Suppress stderr progress")

    p_vl = sub.add_parser("replay-victorialogs", help="Read-only replay from VictoriaLogs")
    p_vl.add_argument("--config", default=None)
    p_vl.add_argument("--url", default=None, help="Direct VictoriaLogs URL (overrides config url)")
    p_vl.add_argument("--kubeconfig", default=None, help="Kubeconfig for kubectl port-forward (overrides config url)")
    p_vl.add_argument("--hours", type=int, default=None, help="Lookback window in hours (e.g. --hours 1)")
    p_vl.add_argument("--days", type=int, default=None, help="Lookback window in days (overrides --hours)")
    p_vl.add_argument("--limit", type=int, default=None, help="Max access/Coraza rows per query (0 = unlimited)")
    p_vl.add_argument("--public-only", action="store_true", default=None, help="Only replay public gateway pods")
    p_vl.add_argument("--host", default=None, help="Filter by server.address hostname")
    p_vl.add_argument("--warmup-frac", type=float, default=None, help="Fraction of earliest events for warmup (default 0.25)")
    p_vl.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_vl.add_argument("--crs-model", default=None, help="Path to Engine 1 GBDT bundle directory")
    p_vl.add_argument("--geo-city", default=None, help="Path to MaxMind/DB-IP City .mmdb")
    p_vl.add_argument("--geo-asn", default=None, help="Path to MaxMind/DB-IP ASN .mmdb")
    p_vl.add_argument("--dump-findings", default=None, help="Write non-ALLOW findings to JSONL")
    p_vl.add_argument("--internal-cidr", action="append", default=[], help="Additional internal CIDR (repeatable)")
    p_vl.add_argument("--engine", choices=["auto", "rust", "python"], default=os.environ.get("MTAWAF_ENGINE", "auto"), help="Execution engine (default: auto / $MTAWAF_ENGINE)")
    p_vl.add_argument("--quiet", action="store_true", help="Suppress stderr progress")

    p_geo = sub.add_parser("fetch-geoip", help="Download free CC-BY DB-IP Lite City + ASN MMDBs")
    p_geo.add_argument("--out-dir", default="data/geoip", help="Destination directory (default data/geoip)")
    p_geo.add_argument("--quiet", action="store_true")

    p_trn = sub.add_parser("train-crs-local", help="Train Engine 1 GBDT locally & check Coraza PL2 shadow readiness")
    p_trn.add_argument("--config", default=None)
    p_trn.add_argument("--access-log", default=None, help="Local Envoy JSONL access log")
    p_trn.add_argument("--coraza-log", default=None, help="Local Coraza log")
    p_trn.add_argument("--url", default=None)
    p_trn.add_argument("--kubeconfig", default=None)
    p_trn.add_argument("--hours", type=int, default=None)
    p_trn.add_argument("--days", type=int, default=None)
    p_trn.add_argument("--limit", type=int, default=None)
    p_trn.add_argument("--public-only", action="store_true", default=None)
    p_trn.add_argument("--internal-cidr", action="append", default=[])
    p_trn.add_argument("--payload-model", default=None, help="Optional Engine 3 ONNX bundle for cleaner labels")
    p_trn.add_argument("--out-dir", default="models/crs_gbdt_v1", help="Output bundle directory")
    p_trn.add_argument("--no-synthetic-pl2", action="store_true", help="Disable synthetic PL2-PL4 augmentation")
    p_trn.add_argument("--quiet", action="store_true")

    p_srv = sub.add_parser("serve", help="Run HTTP scoring & Envoy ext_authz sidecar")
    p_srv.add_argument("--config", default=None)
    p_srv.add_argument("--host", default="0.0.0.0")
    p_srv.add_argument("--port", type=int, default=8085)
    p_srv.add_argument("--engine", choices=["auto", "rust", "python"], default=os.environ.get("MTAWAF_ENGINE", "auto"), help="Execution engine (default: auto / $MTAWAF_ENGINE)")

    p_shd = sub.add_parser("shadow", help="Run continuous read-only VictoriaLogs shadow poller")
    p_shd.add_argument("--config", default=None)
    p_shd.add_argument("--url", default=None, help="Direct VictoriaLogs URL (overrides config url)")
    p_shd.add_argument("--kubeconfig", default=None, help="Kubeconfig for kubectl port-forward (overrides config url)")
    p_shd.add_argument("--public-only", action="store_true", default=None, help="Only poll public gateway pods")
    p_shd.add_argument("--host", default=None, help="Filter by server.address hostname")
    p_shd.add_argument("--internal-cidr", action="append", default=[], help="Additional internal CIDR (repeatable)")
    p_shd.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_shd.add_argument("--crs-model", default=None, help="Path to Engine 1 GBDT bundle directory")
    p_shd.add_argument("--geo-city", default=None, help="Path to MaxMind/DB-IP City .mmdb")
    p_shd.add_argument("--geo-asn", default=None, help="Path to MaxMind/DB-IP ASN .mmdb")
    p_shd.add_argument("--state-db", default=None, help="SQLite state DB path (overrides config state_db_path)")
    p_shd.add_argument("--checkpoint-file", default=None, help="JSON checkpoint file for poll watermark")
    p_shd.add_argument("--poll-interval", type=float, default=None, help="Seconds between polls (default 10)")
    p_shd.add_argument("--lag-sec", type=float, default=None, help="Seconds behind wall clock to query (default 5)")
    p_shd.add_argument("--overlap-sec", type=float, default=None, help="Overlap seconds across poll windows (default 5)")
    p_shd.add_argument("--warmup-minutes", type=int, default=None, help="Warmup lookback minutes (default 30)")
    p_shd.add_argument("--min-tier", default=None, help="Minimum intended tier to emit (allow|watch|alert|step_up|throttle|block)")
    p_shd.add_argument("--output-format", choices=["ocsf", "json"], default=None, help="Emitted finding format (default ocsf)")
    p_shd.add_argument("--findings-file", default=None, help="Optional JSONL file to append findings")
    p_shd.add_argument("--no-stdout", action="store_true", help="Do not write findings to stdout")
    p_shd.add_argument("--metrics-host", default=None, help="Bind host for /metrics, /healthz, /readyz (default 127.0.0.1)")
    p_shd.add_argument("--metrics-port", type=int, default=None, help="Port for /metrics, /healthz, /readyz (0 disables)")
    p_shd.add_argument("--max-polls", type=int, default=None, help="Stop cleanly after N polls (0 = unlimited)")
    p_shd.add_argument("--quiet", action="store_true", help="Suppress stderr progress")

    p_ep = sub.add_parser("ext-proc", help="Run Envoy External Processor (ext_proc v3) gRPC server")
    p_ep.add_argument("--config", default=None)
    p_ep.add_argument("--grpc-host", default=None, help="gRPC bind host (default 0.0.0.0)")
    p_ep.add_argument("--grpc-port", type=int, default=None, help="gRPC bind port (default 9090)")
    p_ep.add_argument("--metrics-host", default=None, help="Metrics/health HTTP bind host (default 127.0.0.1)")
    p_ep.add_argument("--metrics-port", type=int, default=None, help="Metrics/health HTTP port (default 8085, 0 disables)")
    p_ep.add_argument("--payload-model", default=None, help="Path to ONNX file or bundle directory")
    p_ep.add_argument("--crs-model", default=None, help="Path to Engine 1 GBDT bundle directory")
    p_ep.add_argument("--geo-city", default=None, help="Path to MaxMind/DB-IP City .mmdb")
    p_ep.add_argument("--geo-asn", default=None, help="Path to MaxMind/DB-IP ASN .mmdb")
    p_ep.add_argument("--state-db", default=None, help="SQLite state DB path (overrides config state_db_path)")
    p_ep.add_argument("--internal-cidr", action="append", default=[], help="Additional internal CIDR (repeatable)")
    p_ep.add_argument("--enforce-tier", action="append", default=[], help="Tier to enforce (repeatable, e.g. step_up)")
    p_ep.add_argument("--step-up-redirect-url", default=None, help="Optional 302 redirect URL on STEP_UP")
    p_ep.add_argument("--min-tier", default=None, help="Minimum intended tier to emit (allow|watch|alert|step_up|throttle|block)")
    p_ep.add_argument("--output-format", choices=["ocsf", "json"], default=None, help="Emitted finding format (default ocsf)")
    p_ep.add_argument("--findings-file", default=None, help="Optional JSONL file to append findings")
    p_ep.add_argument("--no-stdout", action="store_true", help="Do not write findings to stdout")
    p_ep.add_argument("--coraza-victorialogs-url", default=None, help="Optional Coraza-only VictoriaLogs URL (Option B)")
    p_ep.add_argument("--engine", choices=["auto", "rust", "python"], default=os.environ.get("MTAWAF_ENGINE", "auto"), help="Execution engine (default: auto / $MTAWAF_ENGINE)")
    p_ep.add_argument("--quiet", action="store_true", help="Suppress stderr progress")

    p_tune = sub.add_parser("tune", help="Validate configs, manage overrides.d exceptions, and dry-run policy changes")
    tune_sub = p_tune.add_subparsers(dest="tune_cmd", required=True)

    pt_val = tune_sub.add_parser("validate", help="Strictly validate base YAML + overrides.d + profiles + exceptions")
    pt_val.add_argument("--config", required=True)
    pt_val.add_argument("--overrides-dir", default=None)
    pt_val.add_argument("--json", action="store_true")

    pt_list = tune_sub.add_parser("list-exceptions", help="List active (or all) exception rules")
    pt_list.add_argument("--config", required=True)
    pt_list.add_argument("--overrides-dir", default=None)
    pt_list.add_argument("--include-expired", action="store_true")
    pt_list.add_argument("--json", action="store_true")

    pt_add = tune_sub.add_parser("add-exception", help="Add or update a narrow auditable exception in overrides.d/")
    pt_add.add_argument("--config", required=True)
    pt_add.add_argument("--overrides-dir", default=None)
    pt_add.add_argument("--out-file", default=None)
    pt_add.add_argument("--name", required=True)
    pt_add.add_argument("--host", action="append", default=[])
    pt_add.add_argument("--route", action="append", default=[])
    pt_add.add_argument("--prev-route", action="append", default=[])
    pt_add.add_argument("--cidr", action="append", default=[])
    pt_add.add_argument("--client-kind", action="append", default=[])
    pt_add.add_argument("--actor", action="append", default=[])
    pt_add.add_argument("--reason-code", action="append", default=[])
    pt_add.add_argument("--action", choices=["suppress_reasons", "downgrade_to_watch", "allow"], default="suppress_reasons")
    pt_add.add_argument("--expires", default=None, help="ISO date/timestamp (e.g. 2027-01-31)")
    pt_add.add_argument("--rationale", required=True, help="Why this exception is needed")
    pt_add.add_argument("--dry-run-log", default=None, help="Optional JSONL access log to dry-run after writing")
    pt_add.add_argument("--coraza-log", default=None)

    pt_exp = tune_sub.add_parser("expire-exception", help="Expire (or prune) a named exception")
    pt_exp.add_argument("--config", required=True)
    pt_exp.add_argument("--overrides-dir", default=None)
    pt_exp.add_argument("--name", required=True)
    pt_exp.add_argument("--prune", action="store_true")

    pt_prune = tune_sub.add_parser("prune-expired", help="Remove all expired exception rules")
    pt_prune.add_argument("--config", required=True)
    pt_prune.add_argument("--overrides-dir", default=None)

    pt_dr = tune_sub.add_parser("dry-run", help="Compare current vs candidate config on historical JSONL logs")
    pt_dr.add_argument("--config", required=True)
    pt_dr.add_argument("--candidate", required=True)
    pt_dr.add_argument("--overrides-dir", default=None)
    pt_dr.add_argument("--candidate-overrides-dir", default=None)
    pt_dr.add_argument("--access-log", required=True)
    pt_dr.add_argument("--coraza-log", default=None)
    pt_dr.add_argument("--fail-on-benign-regression", action="store_true")
    pt_dr.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "bench-synthetic":
        rep = run_synthetic_benchmark(seed=args.seed, payload_model_path=args.payload_model, crs_model_path=args.crs_model)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_benchmark_table(rep))
        return 0

    if args.cmd == "bench-stacks":
        rep = run_multi_stack_benchmark(seed=args.seed, payload_model_path=args.payload_model)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_multi_stack_report(rep))
        return 0

    if args.cmd == "bench-cves":
        rep = run_cve_benchmark(payload_model_path=args.payload_model)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_cve_benchmark_report(rep))
        return 0

    if args.cmd == "bench-bola":
        rep = run_bola_benchmark()
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_bola_benchmark_report(rep))
        return 0

    if args.cmd == "bench-cohort":
        rep = run_cohort_benchmark()
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_cohort_benchmark(rep))
        return 0

    if args.cmd == "bench-h1":
        rep = run_h1_benchmark(
            args.h1_dir,
            payload_model_path=args.payload_model,
            reqs_file=args.reqs_file,
            coraza_file=args.coraza_file,
            benign_reqs_file=args.benign_reqs_file,
            benign_coraza_file=args.benign_coraza_file,
        )
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_h1_benchmark_report(rep))
        return 0

    if args.cmd == "backtest-rule":
        events = load_jsonl_events(args.access_log, coraza_path=args.coraza_log)
        summaries = [
            TrafficSummary.from_event(
                ev,
                is_benign=(ev.status < 400 and not ev.coraza.blocked and ev.coraza.total_score == 0),
            )
            for ev in events
        ]
        pred = TrafficPredicate(
            host=args.host,
            tls_ja4=args.ja4,
            asn=args.asn,
            country=args.country,
            method=args.method,
            path_prefix=args.path_prefix,
            route_template=args.route,
            header_name=args.header,
            coraza_rule_id=args.crs_rule,
        )
        rep = HistoricalBacktestGate().evaluate(pred, samples=summaries, desired_action=args.desired_action)
        out = {
            "predicate": pred.key(),
            "total_benign_checked": rep.total_benign_checked,
            "benign_matches": rep.benign_matches,
            "regular_internal_matches": rep.regular_internal_matches,
            "other_benign_matches": rep.other_benign_matches,
            "attack_matches": rep.attack_matches,
            "total_attacks_checked": rep.total_attacks_checked,
            "benign_fpr": round(rep.benign_fpr, 6),
            "recommended_action": rep.recommended_action,
            "reason": rep.reason,
        }
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(
                f"Rule {out['predicate']} -> action={out['recommended_action']} ({out['reason']}) | "
                f"benign={out['benign_matches']}/{out['total_benign_checked']} (FPR={out['benign_fpr']:.4%}) | "
                f"attacks={out['attack_matches']}/{out['total_attacks_checked']}"
            )
        return 0

    if args.cmd == "bench-public":
        samples = load_owasp_crs_regression_samples(args.crs_dir, max_per_family=args.max_per_family)
        rep = evaluate_onnx_zero_shot(samples, args.payload_model)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_public_benchmark_report(rep))
        return 0

    if args.cmd == "replay-jsonl":
        rep = run_jsonl_replay(
            args.access_log,
            coraza_log=args.coraza_log,
            config_path=args.config,
            warmup_frac=args.warmup_frac,
            extra_internal_cidrs=args.internal_cidr,
            payload_model_path=args.payload_model,
            crs_model_path=args.crs_model,
            geo_city=args.geo_city,
            geo_asn=args.geo_asn,
            dump_findings_path=args.dump_findings,
            verbose=not args.quiet,
            engine=args.engine,
        )
        print(format_replay_report(rep))
        return 0

    if args.cmd == "replay-nginx":
        rep = run_nginx_replay(
            args.log,
            host=args.host,
            config_path=args.config,
            warmup_frac=args.warmup_frac,
            limit=args.limit,
            extra_internal_cidrs=args.internal_cidr,
            payload_model_path=args.payload_model,
            crs_model_path=args.crs_model,
            geo_city=args.geo_city,
            geo_asn=args.geo_asn,
            dump_findings_path=args.dump_findings,
            verbose=not args.quiet,
            engine=args.engine,
        )
        print(format_replay_report(rep))
        return 0

    if args.cmd == "replay-victorialogs":
        raw_cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) if args.config else {}
        vl = raw_cfg.get("victorialogs", {})
        url, kubeconfig = _resolve_vl_connection(
            cli_url=args.url,
            cli_kubeconfig=args.kubeconfig,
            cfg_url=vl.get("url"),
        )
        hours = None if args.days is not None else (args.hours if args.hours is not None else vl.get("hours"))
        days = args.days if args.days is not None else (None if hours is not None else int(vl.get("days", 7)))
        limit = args.limit if args.limit is not None else int(vl.get("limit", 50000))
        public_only = args.public_only if args.public_only is not None else bool(vl.get("public_only", False))
        warmup_frac = args.warmup_frac if args.warmup_frac is not None else float(vl.get("warmup_frac", 0.25))

        rep = run_victorialogs_replay(
            url=url,
            kubeconfig=kubeconfig,
            namespace=str(vl.get("namespace", "cluster-monitoring")),
            service=str(vl.get("service", "svc/victorialogs")),
            port=int(vl.get("port", 9428)),
            hours=hours,
            days=days,
            limit=limit,
            public_only=public_only,
            access_tenants=list(vl.get("access_tenants", [0, 1])),
            coraza_tenant=int(vl.get("coraza_tenant", 0)),
            host=args.host,
            regular_min_ok=int(vl.get("regular_min_ok", 5)),
            ingress_query=vl.get("ingress_query"),
            public_pod_filter=vl.get("public_pod_filter"),
            coraza_query=vl.get("coraza_query"),
            coraza_public_pod_filter=vl.get("coraza_public_pod_filter"),
            warmup_frac=warmup_frac,
            extra_internal_cidrs=args.internal_cidr,
            payload_model_path=args.payload_model,
            crs_model_path=args.crs_model,
            geo_city=args.geo_city,
            geo_asn=args.geo_asn,
            dump_findings_path=args.dump_findings,
            config_path=args.config,
            verbose=not args.quiet,
            engine=args.engine,
        )
        print(format_replay_report(rep))
        return 0

    if args.cmd == "replay-nginx":
        rep = run_nginx_replay(
            args.log,
            host=args.host,
            config_path=args.config,
            warmup_frac=args.warmup_frac,
            limit=args.limit,
            extra_internal_cidrs=args.internal_cidr,
            payload_model_path=args.payload_model,
            crs_model_path=args.crs_model,
            geo_city=args.geo_city,
            geo_asn=args.geo_asn,
            dump_findings_path=args.dump_findings,
            verbose=not args.quiet,
        )
        print(format_replay_report(rep))
        return 0

    if args.cmd == "fetch-geoip":
        paths = download_dbip_lite(args.out_dir, verbose=not args.quiet)
        print(f"Downloaded DB-IP Lite MMDBs: city={paths['city']} asn={paths['asn']}")
        return 0

    if args.cmd == "train-crs-local":
        raw_cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) if args.config else {}
        cfg = PolicyConfig.from_yaml(args.config) if args.config else PolicyConfig(shadow_mode=True)
        if args.internal_cidr:
            cfg.internal_cidrs.extend(args.internal_cidr)
        if args.access_log:
            events = load_jsonl_events(args.access_log, coraza_path=args.coraza_log)
        else:
            vl = raw_cfg.get("victorialogs", {})
            url, kubeconfig = _resolve_vl_connection(
                cli_url=args.url,
                cli_kubeconfig=args.kubeconfig,
                cfg_url=vl.get("url"),
            )
            hours = None if args.days is not None else (args.hours if args.hours is not None else vl.get("hours"))
            days = args.days if args.days is not None else (None if hours is not None else int(vl.get("days", 7)))
            limit = args.limit if args.limit is not None else int(vl.get("limit", 50000))
            public_only = args.public_only if args.public_only is not None else bool(vl.get("public_only", False))
            with VictoriaLogsClient(
                url=url,
                kubeconfig=kubeconfig,
                namespace=str(vl.get("namespace", "cluster-monitoring")),
                service=str(vl.get("service", "svc/victorialogs")),
                port=int(vl.get("port", 9428)),
                verbose=not args.quiet,
            ) as client:
                events = fetch_victorialogs_events(
                    client,
                    hours=hours,
                    days=days,
                    limit=limit,
                    public_only=public_only,
                    access_tenants=list(vl.get("access_tenants", [0, 1])),
                    coraza_tenant=int(vl.get("coraza_tenant", 0)),
                    internal_cidrs=cfg.internal_cidrs,
                    regular_min_ok=int(vl.get("regular_min_ok", 5)),
                    ingress_query=str(vl.get("ingress_query") or "gateway.ingress:=true"),
                    public_pod_filter=str(vl.get("public_pod_filter") or "gateway.pod:public*"),
                    coraza_query=str(vl.get("coraza_query") or 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"'),
                    coraza_public_pod_filter=str(vl.get("coraza_public_pod_filter") or "k8s.pod.name:public*"),
                    verbose=not args.quiet,
                )
        rep = train_crs_gbdt_local(
            events,
            Path(args.out_dir),
            payload_model_path=args.payload_model,
            include_synthetic_pl2=not args.no_synthetic_pl2,
            verbose=not args.quiet,
        )
        print(format_crs_training_report(rep))
        return 0

    if args.cmd == "serve":
        engine = (args.engine or "auto").lower()
        if engine in {"auto", "rust"}:
            from mtawaf.native_engine import find_native_binary

            rs_bin = find_native_binary()
            if rs_bin is not None:
                exec_args = [str(rs_bin), "serve", "--host", args.host, "--port", str(args.port)]
                if args.config:
                    exec_args.extend(["--config", args.config])
                os.execv(str(rs_bin), exec_args)
            elif engine == "rust":
                print("ERROR: --engine rust requested but mtawaf-rs binary was not found", file=sys.stderr)
                return 2
        cfg = PolicyConfig.from_yaml(args.config) if args.config else PolicyConfig()
        pipeline = MtawafPipeline(cfg)
        srv = create_server(pipeline, host=args.host, port=args.port)
        print(f"mtawaf sidecar listening on http://{args.host}:{args.port} (shadow_mode={cfg.shadow_mode})")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
        return 0

    if args.cmd == "shadow":
        raw_cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) if args.config else {}
        cfg = PolicyConfig.from_yaml(args.config) if args.config else PolicyConfig(shadow_mode=True)
        cfg.shadow_mode = True
        if args.internal_cidr:
            cfg.internal_cidrs.extend(args.internal_cidr)
        if args.payload_model:
            cfg.payload_ml["onnx_model_path"] = args.payload_model
        if args.crs_model:
            cfg.crs_abuse["model_dir"] = args.crs_model
        if args.geo_city:
            cfg.geo["city_mmdb"] = args.geo_city
        if args.geo_asn:
            cfg.geo["asn_mmdb"] = args.geo_asn
        if args.state_db:
            cfg.state_db_path = args.state_db

        vl = raw_cfg.get("victorialogs", {})
        sh = raw_cfg.get("shadow", {})
        url, kubeconfig = _resolve_vl_connection(
            cli_url=args.url,
            cli_kubeconfig=args.kubeconfig,
            cfg_url=vl.get("url"),
        )
        public_only = args.public_only if args.public_only is not None else bool(vl.get("public_only", False))
        shadow_cfg = ShadowConfig(
            poll_interval_sec=float(args.poll_interval if args.poll_interval is not None else sh.get("poll_interval_sec", 10.0)),
            lag_sec=float(args.lag_sec if args.lag_sec is not None else sh.get("lag_sec", 5.0)),
            overlap_sec=float(args.overlap_sec if args.overlap_sec is not None else sh.get("overlap_sec", 5.0)),
            max_window_sec=float(sh.get("max_window_sec", 300.0)),
            warmup_minutes=int(args.warmup_minutes if args.warmup_minutes is not None else sh.get("warmup_minutes", 30)),
            warmup_limit=int(sh.get("warmup_limit", 100_000)),
            regular_refresh_sec=float(sh.get("regular_refresh_sec", 900.0)),
            coraza_pad_sec=float(sh.get("coraza_pad_sec", 3.0)),
            min_emit_tier=str(args.min_tier if args.min_tier is not None else sh.get("min_emit_tier", "alert")),
            output_format=str(args.output_format if args.output_format is not None else sh.get("output_format", "ocsf")),
            findings_file=args.findings_file if args.findings_file is not None else sh.get("findings_file"),
            emit_stdout=False if args.no_stdout else bool(sh.get("emit_stdout", True)),
            metrics_host=str(args.metrics_host if args.metrics_host is not None else sh.get("metrics_host", "127.0.0.1")),
            metrics_port=int(args.metrics_port if args.metrics_port is not None else sh.get("metrics_port", 8085)),
            max_consecutive_errors_ready=int(sh.get("max_consecutive_errors_ready", 3)),
            heartbeat_polls=int(sh.get("heartbeat_polls", 6)),
            checkpoint_file=args.checkpoint_file if args.checkpoint_file is not None else sh.get("checkpoint_file"),
            wal_checkpoint_polls=int(sh.get("wal_checkpoint_polls", 30)),
            max_polls=int(args.max_polls if args.max_polls is not None else sh.get("max_polls", 0)),
            verbose=not args.quiet,
            access_tenants=tuple(int(t) for t in vl.get("access_tenants", [0, 1])),
            coraza_tenant=int(vl.get("coraza_tenant", 0)),
            public_only=public_only,
            host=args.host,
            limit=int(vl.get("shadow_limit", 0)),
            regular_min_ok=int(vl.get("regular_min_ok", 5)),
            ingress_query=str(vl.get("ingress_query") or "gateway.ingress:=true"),
            public_pod_filter=str(vl.get("public_pod_filter") or "gateway.pod:public*"),
            coraza_query=str(vl.get("coraza_query") or 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"'),
            coraza_public_pod_filter=str(vl.get("coraza_public_pod_filter") or "k8s.pod.name:public*"),
        )
        pipeline = MtawafPipeline(cfg)
        client = VictoriaLogsClient(
            url=url,
            kubeconfig=kubeconfig,
            namespace=str(vl.get("namespace", "cluster-monitoring")),
            service=str(vl.get("service", "svc/victorialogs")),
            port=int(vl.get("port", 9428)),
            verbose=not args.quiet,
        )
        poller = ShadowPoller(pipeline, client, shadow_cfg)
        return poller.run()

    if args.cmd == "ext-proc":
        engine = (args.engine or "auto").lower()
        if (
            engine in {"auto", "rust"}
            and not args.coraza_victorialogs_url
            and (engine == "rust" or run_ext_proc_server is _DEFAULT_RUN_EXT_PROC_SERVER)
        ):
            from mtawaf.native_engine import find_native_binary

            rs_bin = find_native_binary()
            if rs_bin is not None:
                exec_args = [str(rs_bin), "ext-proc"]
                if args.config:
                    exec_args.extend(["--config", args.config])
                if args.grpc_host:
                    exec_args.extend(["--grpc-host", args.grpc_host])
                if args.grpc_port is not None:
                    exec_args.extend(["--grpc-port", str(args.grpc_port)])
                if args.metrics_host:
                    exec_args.extend(["--metrics-host", args.metrics_host])
                if args.metrics_port is not None:
                    exec_args.extend(["--metrics-port", str(args.metrics_port)])
                if args.payload_model:
                    exec_args.extend(["--payload-model", args.payload_model])
                if args.crs_model:
                    exec_args.extend(["--crs-model", args.crs_model])
                if args.geo_city:
                    exec_args.extend(["--geo-city", args.geo_city])
                if args.geo_asn:
                    exec_args.extend(["--geo-asn", args.geo_asn])
                if args.state_db:
                    exec_args.extend(["--state-db", args.state_db])
                for cidr in args.internal_cidr:
                    exec_args.extend(["--internal-cidr", cidr])
                for et in args.enforce_tier:
                    exec_args.extend(["--enforce-tier", et])
                if args.step_up_redirect_url:
                    exec_args.extend(["--step-up-redirect-url", args.step_up_redirect_url])
                if args.min_tier:
                    exec_args.extend(["--min-tier", args.min_tier])
                if args.output_format:
                    exec_args.extend(["--output-format", args.output_format])
                if args.findings_file:
                    exec_args.extend(["--findings-file", args.findings_file])
                if args.no_stdout:
                    exec_args.append("--no-stdout")
                if args.quiet:
                    exec_args.append("--quiet")
                os.execv(str(rs_bin), exec_args)
            elif engine == "rust":
                print("ERROR: --engine rust requested but mtawaf-rs binary was not found", file=sys.stderr)
                return 2
        if args.config:
            raw_cfg, cfg_sha, ov_files = load_merged_config_dict(args.config, strict=False)
            cfg = PolicyConfig.from_dict(raw_cfg, config_sha256=cfg_sha, overrides_count=len(ov_files))
        else:
            raw_cfg = {}
            cfg = PolicyConfig()
        if args.internal_cidr:
            cfg.internal_cidrs.extend(args.internal_cidr)
        if args.enforce_tier:
            cfg.enforce_tiers = {t.lower() for t in args.enforce_tier}
        if args.payload_model:
            cfg.payload_ml["onnx_model_path"] = args.payload_model
        if args.crs_model:
            cfg.crs_abuse["model_dir"] = args.crs_model
        if args.geo_city:
            cfg.geo["city_mmdb"] = args.geo_city
        if args.geo_asn:
            cfg.geo["asn_mmdb"] = args.geo_asn
        if args.state_db:
            cfg.state_db_path = args.state_db

        # The config file's ext_proc: section sets every ExtProcConfig field; a flag given
        # on the command line wins over it.
        ep_cfg = ExtProcConfig.from_mapping(raw_cfg.get("ext_proc") or {})
        overrides = {
            "grpc_host": args.grpc_host,
            "grpc_port": args.grpc_port,
            "metrics_host": args.metrics_host,
            "metrics_port": args.metrics_port,
            "step_up_redirect_url": args.step_up_redirect_url,
            "min_emit_tier": args.min_tier,
            "output_format": args.output_format,
            "findings_file": args.findings_file,
            "coraza_vl_url": args.coraza_victorialogs_url,
        }
        ep_cfg = replace(ep_cfg, **{k: v for k, v in overrides.items() if v is not None})
        if args.no_stdout:
            ep_cfg.emit_stdout = False
        if args.quiet:
            ep_cfg.verbose = False
        pipeline = MtawafPipeline(cfg)
        return run_ext_proc_server(pipeline, ep_cfg, config_path=args.config)

    if args.cmd == "tune":
        if args.tune_cmd == "validate":
            try:
                rep = validate_config_bundle(args.config, overrides_dir=args.overrides_dir)
            except Exception as exc:
                if args.json:
                    print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
                else:
                    print(f"INVALID: {exc}")
                return 1
            if args.json:
                print(json.dumps(rep, indent=2))
            else:
                print(
                    f"VALID: sha256={rep['config_sha256'][:16]} overrides={rep['overrides_count']} "
                    f"profiles={rep['profiles_count']} exceptions={rep['exceptions_count']} "
                    f"shadow={rep['shadow_mode']} preset={rep['preset'] or 'none'}"
                )
                if rep["expired_exceptions"]:
                    print(f"WARNING: expired exception(s): {', '.join(rep['expired_exceptions'])}")
            return 0

        if args.tune_cmd == "list-exceptions":
            items = list_exceptions(args.config, overrides_dir=args.overrides_dir, include_expired=args.include_expired)
            if args.json:
                print(json.dumps(items, indent=2))
            elif not items:
                print("No exceptions found.")
            else:
                for it in items:
                    status = "EXPIRED" if it.get("expired") else "ACTIVE"
                    exp = it.get("expires") or "never"
                    rat = f" | rationale={it['rationale']}" if it.get("rationale") else ""
                    print(
                        f"[{status}] {it['name']} action={it['action']} expires={exp} "
                        f"hosts={it.get('hosts', [])} routes={it.get('routes', [])} "
                        f"reasons={it.get('reason_codes', [])}{rat} ({it.get('source', '')})"
                    )
            return 0

        if args.tune_cmd == "add-exception":
            rule_d: dict[str, object] = {
                "name": args.name,
                "hosts": args.host,
                "routes": args.route,
                "prev_routes": args.prev_route,
                "cidrs": args.cidr,
                "client_kinds": args.client_kind,
                "actors": args.actor,
                "reason_codes": args.reason_code,
                "action": args.action,
                "rationale": args.rationale,
            }
            if args.expires:
                rule_d["expires"] = args.expires
            if args.dry_run_log:
                pre_cfg = PolicyConfig.from_yaml(args.config, overrides_dir=args.overrides_dir, strict=False)
                pre_cfg.state_db_path = ":memory:"
                cand_cfg = PolicyConfig.from_yaml(args.config, overrides_dir=args.overrides_dir, strict=False)
                new_rule = ExceptionRule.from_dict(rule_d, strict=True)
                cand_cfg.exceptions = [e for e in cand_cfg.exceptions if e.name != new_rule.name] + [new_rule]
                ev_list = load_jsonl_events(args.dry_run_log, coraza_path=args.coraza_log)
                pre_pipe = MtawafPipeline(pre_cfg)
                for ev in ev_list:
                    pre_pipe.process_event(ev)
                dr = dry_run_policy_change(pre_cfg, cand_cfg, pre_pipe.decision_history.snapshot())
                print(
                    f"Dry-run: transitions={dr.tier_transitions} "
                    f"benign_escalations={dr.benign_escalations}/{dr.benign_checked} "
                    f"attack_relaxations={dr.attack_relaxations}"
                )
            target = add_exception(args.config, rule_d, overrides_dir=args.overrides_dir, out_file=args.out_file)
            print(f"Wrote exception {args.name!r} to {target}")
            return 0

        if args.tune_cmd == "expire-exception":
            touched = expire_exception(args.config, args.name, overrides_dir=args.overrides_dir, prune=args.prune)
            if not touched:
                print(f"Exception {args.name!r} not found.")
                return 1
            verb = "Pruned" if args.prune else "Expired"
            print(f"{verb} exception {args.name!r} in: {', '.join(touched)}")
            return 0

        if args.tune_cmd == "prune-expired":
            pruned = prune_expired_exceptions(args.config, overrides_dir=args.overrides_dir)
            print(f"Pruned {len(pruned)} expired exception(s)" + (f": {', '.join(pruned)}" if pruned else "."))
            return 0

        if args.tune_cmd == "dry-run":
            dr = dry_run_configs(
                args.config,
                args.candidate,
                args.access_log,
                coraza_log=args.coraza_log,
                overrides_dir=args.overrides_dir,
                candidate_overrides_dir=args.candidate_overrides_dir,
            )
            if args.json:
                print(json.dumps(dr.to_dict(), indent=2))
            else:
                print(
                    f"Dry-run: checked={dr.total_checked} benign={dr.benign_checked} "
                    f"benign_escalations={dr.benign_escalations} benign_relaxations={dr.benign_relaxations} "
                    f"attack_relaxations={dr.attack_relaxations} transitions={dr.tier_transitions}"
                )
                for s in dr.sample_changes[:10]:
                    print(f"  - [{s['kind']}] {s['method']} {s['host']}{s['route']} ({s['transition']})")
            if args.fail_on_benign_regression and dr.benign_escalations > 0:
                return 2
            return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
