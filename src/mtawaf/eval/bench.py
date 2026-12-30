"""Head-to-head benchmark: Coraza PL1 vs Coraza PL1+PL2 Raw vs Coraza + mtawaf."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from mtawaf.engines.crs_abuse import CrsDisambiguator, RouteBaselineStore
from mtawaf.engines.payload_ml import OnnxBytePayloadModel, PayloadMlEngine
from mtawaf.eval.synthetic import build_synthetic_streams
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier
from mtawaf.training.train_gbdt import train_local_models

_DETECTED_TIERS = {DecisionTier.ALERT, DecisionTier.STEP_UP, DecisionTier.THROTTLE, DecisionTier.BLOCK}
_BLOCKING_TIERS = {DecisionTier.THROTTLE, DecisionTier.BLOCK}


def run_synthetic_benchmark(
    seed: int = 42,
    payload_model_path: str | None = None,
    crs_model_path: str | None = None,
) -> dict[str, Any]:
    geo, train_events, test_events = build_synthetic_streams(seed=seed)

    # Fit baselines & models strictly on TRAIN stream
    if crs_model_path:
        crs_disambig = CrsDisambiguator.load_bundle(crs_model_path)
        _, local_payload_model = train_local_models(train_events, crs_disambig.route_baselines)
    else:
        route_baselines = RouteBaselineStore()
        for ev in train_events:
            if ev.label == "benign":
                route_baselines.observe_benign(ev)
        crs_disambig, local_payload_model = train_local_models(train_events, route_baselines)

    cfg = PolicyConfig()
    if payload_model_path:
        onnx_model = OnnxBytePayloadModel(payload_model_path)
        payload_engine = PayloadMlEngine({"onnx_model_path": payload_model_path}, model=onnx_model)
        engine3_backend = f"ONNX BytePayloadNet ({payload_model_path})"
    else:
        payload_engine = PayloadMlEngine(cfg.payload_ml, model=local_payload_model)
        engine3_backend = "PureNumPy Char"

    pipeline = MtawafPipeline(
        cfg,
        geo=geo,
        crs_disambiguator=crs_disambig,
        payload_engine=payload_engine,
    )

    # Warm up UEBA on benign train actors' history
    pipeline.calibrate_benign([e for e in train_events if e.label == "benign"])

    # Evaluate on held-out TEST stream
    by_cat: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "pl1_hit": 0, "pl2_raw_hit": 0, "mtawaf_detected": 0, "mtawaf_blocked": 0}
    )
    latencies: list[float] = []

    benign_total = 0
    benign_pl1_fp = 0
    benign_pl2_raw_fp = 0
    benign_mtawaf_block_fp = 0
    benign_mtawaf_alert_fp = 0

    attack_total = 0
    attack_pl1_tp = 0
    attack_pl2_raw_tp = 0
    attack_mtawaf_tp = 0

    for ev in test_events:
        dec = pipeline.process_event(ev)
        latencies.append(dec.latency_ms)

        pl1_hit = ev.coraza.blocked or ev.coraza.listed_block
        pl2_raw_hit = ev.coraza.total_score >= 3 or pl1_hit
        mt_detected = dec.intended_tier in _DETECTED_TIERS
        mt_blocked = dec.intended_tier in _BLOCKING_TIERS

        cat = ev.attack_type or ("benign_regular" if ev.label == "benign" else "unknown")
        st = by_cat[cat]
        st["total"] += 1
        st["pl1_hit"] += int(pl1_hit)
        st["pl2_raw_hit"] += int(pl2_raw_hit)
        st["mtawaf_detected"] += int(mt_detected)
        st["mtawaf_blocked"] += int(mt_blocked)

        if ev.label == "benign":
            benign_total += 1
            benign_pl1_fp += int(pl1_hit)
            benign_pl2_raw_fp += int(pl2_raw_hit)
            benign_mtawaf_block_fp += int(mt_blocked)
            benign_mtawaf_alert_fp += int(mt_detected)
        else:
            attack_total += 1
            attack_pl1_tp += int(pl1_hit)
            attack_pl2_raw_tp += int(pl2_raw_hit)
            attack_mtawaf_tp += int(mt_detected)

    lats = sorted(latencies)
    p50 = lats[len(lats) // 2] if lats else 0.0
    p99 = lats[min(len(lats) - 1, int(len(lats) * 0.99))] if lats else 0.0

    attack_scenarios = {k: v for k, v in by_cat.items() if not k.startswith("benign") and not k.startswith("hard_neg")}
    pl1_scenarios_caught = sum(1 for v in attack_scenarios.values() if v["pl1_hit"] > 0)
    mtawaf_scenarios_caught = sum(1 for v in attack_scenarios.values() if v["mtawaf_detected"] > 0)

    return {
        "summary": {
            "engine3_backend": engine3_backend,
            "test_events": len(test_events),
            "benign_total": benign_total,
            "attack_total": attack_total,
            "attack_scenarios_total": len(attack_scenarios),
            "coraza_pl1_scenarios_caught": pl1_scenarios_caught,
            "mtawaf_scenarios_caught": mtawaf_scenarios_caught,
            "coraza_pl1_tpr": attack_pl1_tp / max(1, attack_total),
            "coraza_pl1_fpr": benign_pl1_fp / max(1, benign_total),
            "coraza_pl2_raw_tpr": attack_pl2_raw_tp / max(1, attack_total),
            "coraza_pl2_raw_fpr": benign_pl2_raw_fp / max(1, benign_total),
            "mtawaf_tpr": attack_mtawaf_tp / max(1, attack_total),
            "mtawaf_block_fpr": benign_mtawaf_block_fp / max(1, benign_total),
            "mtawaf_alert_fpr": benign_mtawaf_alert_fp / max(1, benign_total),
            "p50_latency_ms": round(p50, 3),
            "p99_latency_ms": round(p99, 3),
        },
        "by_category": {k: dict(v) for k, v in sorted(by_cat.items())},
    }


def format_benchmark_table(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    lines = [
        "\n=== mtawaf Synthetic Red-Team Benchmark (Held-Out Test Stream) ===",
        f"Engine 3: {s.get('engine3_backend', 'PureNumPy Char')} | "
        f"Events: {s['test_events']} ({s['benign_total']} benign, {s['attack_total']} attack) | "
        f"Scenarios Caught: Coraza PL1 {s['coraza_pl1_scenarios_caught']}/{s['attack_scenarios_total']} vs "
        f"Coraza+mtawaf {s['mtawaf_scenarios_caught']}/{s['attack_scenarios_total']} | "
        f"CPU Latency: p50={s['p50_latency_ms']:.3f}ms, p99={s['p99_latency_ms']:.3f}ms\n",
        f"  {'System':28s} {'Attack Recall (TPR)':>20s} {'Block/Throttle FPR':>20s} {'Alert FPR':>12s}",
        f"  {'-'*28} {'-'*20} {'-'*20} {'-'*12}",
        f"  {'Coraza PL1 alone':28s} {s['coraza_pl1_tpr']*100:>19.1f}% {s['coraza_pl1_fpr']*100:>19.2f}% {'-':>12s}",
        f"  {'Coraza PL1+PL2 (raw)':28s} {s['coraza_pl2_raw_tpr']*100:>19.1f}% {s['coraza_pl2_raw_fpr']*100:>19.2f}% {'-':>12s}",
        f"  {'Coraza + mtawaf':28s} {s['mtawaf_tpr']*100:>19.1f}% {s['mtawaf_block_fpr']*100:>19.2f}% {s['mtawaf_alert_fpr']*100:>11.2f}%",
        "\nBreakdown by Scenario:",
        f"  {'Scenario':28s} {'Total':>6s} {'PL1':>6s} {'PL2 Raw':>8s} {'mtawaf Det':>11s} {'mtawaf Blk':>11s}",
        f"  {'-'*28} {'-'*6} {'-'*6} {'-'*8} {'-'*11} {'-'*11}",
    ]
    for cat, st in rep["by_category"].items():
        lines.append(
            f"  {cat:28s} {st['total']:>6d} {st['pl1_hit']:>6d} {st['pl2_raw_hit']:>8d} "
            f"{st['mtawaf_detected']:>11d} {st['mtawaf_blocked']:>11d}"
        )
    return "\n".join(lines)
