"""Offline replay evaluation against real JSONL or VictoriaLogs streams."""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from mtawaf.adapters.envoy_jsonl import load_jsonl_events
from mtawaf.adapters.nginx import load_nginx_events
from mtawaf.adapters.victorialogs import VictoriaLogsClient, fetch_victorialogs_events_with_stats
from mtawaf.native_engine import NativeMtawafPipeline, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import DecisionTier, RequestEvent


def _policy_to_native_dict(cfg: PolicyConfig) -> dict[str, Any]:
    pol: dict[str, Any] = {
        "block_score_threshold": cfg.block_score_threshold,
        "throttle_score_threshold": cfg.throttle_score_threshold,
        "step_up_score_threshold": cfg.step_up_score_threshold,
        "alert_score_threshold": cfg.alert_score_threshold,
        "watch_score_threshold": cfg.watch_score_threshold,
        "allow_single_ueba_block": cfg.allow_single_ueba_block,
    }
    if cfg.preset is not None:
        pol["preset"] = cfg.preset
    if cfg.capabilities:
        pol["capabilities"] = dict(cfg.capabilities)
    if cfg.enforce_tiers is not None:
        pol["enforce_tiers"] = sorted(cfg.enforce_tiers)
    d: dict[str, Any] = {
        "shadow_mode": cfg.shadow_mode,
        "state_db_path": cfg.state_db_path,
        "internal_cidrs": list(cfg.internal_cidrs),
        "geo": dict(cfg.geo),
        "crs_abuse": dict(cfg.crs_abuse),
        "ueba": dict(cfg.ueba),
        "payload_ml": dict(cfg.payload_ml),
        "protocol": dict(cfg.protocol),
        "embedded_coraza": dict(cfg.embedded_coraza),
        "capability": dict(cfg.capability),
        "active_defense": dict(cfg.active_defense),
        "cohort": dict(cfg.cohort),
        "backtest": dict(cfg.backtest),
        "summarizer": dict(cfg.summarizer),
        "policy": pol,
    }
    if cfg.exceptions:
        d["exceptions"] = [e.to_dict() for e in cfg.exceptions]
    if cfg.profiles:
        pol["profiles"] = [p.to_dict() for p in cfg.profiles]
    return d


def _parse_prom_counter(metrics_text: str, name: str) -> int:
    prefix = f"{name} "
    for line in metrics_text.splitlines():
        if line.startswith(prefix):
            try:
                return int(float(line[len(prefix) :].strip()))
            except ValueError:
                return 0
    return 0


def _evaluate_events(
    events: list[RequestEvent],
    cfg: PolicyConfig,
    *,
    warmup_frac: float = 0.25,
    dump_findings_path: str | None = None,
    verbose: bool = True,
    engine: str = "auto",
) -> dict[str, Any]:
    use_rust = engine == "rust" or (engine == "auto" and find_native_library() is not None)
    if engine == "rust" and find_native_library() is None:
        raise FileNotFoundError("Requested engine='rust' but libmtawaf_rs.so was not found")
    native_pipe: NativeMtawafPipeline | None = None
    py_pipe: MtawafPipeline | None = None
    if use_rust:
        native_pipe = NativeMtawafPipeline(_policy_to_native_dict(cfg))
    else:
        py_pipe = MtawafPipeline(cfg)
    split_idx = int(len(events) * max(0.0, min(0.8, warmup_frac))) if len(events) >= 20 else 0
    warmup_evs = events[:split_idx]
    eval_evs = events[split_idx:]

    if warmup_evs:
        w_2xx: Counter[tuple[str, str]] = Counter()
        w_404: Counter[tuple[str, str]] = Counter()
        w_bad: Counter[tuple[str, str]] = Counter()
        for ev in warmup_evs:
            k = (ev.client_ip, ev.host.lower())
            if 200 <= ev.status < 300:
                w_2xx[k] += 1
            elif ev.status == 404:
                w_404[k] += 1
            if ev.status in (401, 422) or ev.coraza.blocked or ev.coraza.listed_block:
                w_bad[k] += 1
        warmup_regular_set = {
            k for k, n_ok in w_2xx.items() if n_ok >= 5 and w_404.get(k, 0) <= n_ok and w_bad.get(k, 0) < 3
        }
        for ev in events:
            if ev.client_kind != "internal":
                ev.client_kind = "regular" if (ev.client_ip, ev.host.lower()) in warmup_regular_set else "other"

        clean_warmup = [
            ev
            for ev in warmup_evs
            if ev.client_kind in {"internal", "regular"}
            and ev.status < 400
            and not (ev.coraza.blocked or ev.coraza.listed_block)
        ]
        if verbose:
            print(
                f"[mtawaf] Warming up baselines on {len(clean_warmup)}/{len(warmup_evs)} clean regular/internal events...",
                file=sys.stderr,
                flush=True,
            )
        if native_pipe is not None:
            native_pipe.calibrate_benign(clean_warmup)
        else:
            assert py_pipe is not None
            py_pipe.calibrate_benign(clean_warmup)

    tier_by_kind: dict[str, Counter[str]] = {
        "internal": Counter(),
        "regular": Counter(),
        "other": Counter(),
    }
    reason_counts: Counter[str] = Counter()
    regular_patterns: Counter[tuple[str, str, tuple[str, ...]]] = Counter()
    grouped_other: dict[tuple[str, str, str, tuple[str, ...]], dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "paths": []}
    )
    country_counts: Counter[str] = Counter()
    vpn_dc_events = 0
    unique_actors: set[str] = set()
    unique_sessions: set[str] = set()
    ueba_findings: list[dict[str, Any]] = []
    new_findings_count = 0
    regular_fp_count = 0

    dump_fh = None
    if dump_findings_path:
        dp = Path(dump_findings_path)
        dp.parent.mkdir(parents=True, exist_ok=True)
        dump_fh = dp.open("w", encoding="utf-8")

    total = len(eval_evs)
    if verbose:
        print(f"[mtawaf] Scoring {total} held-out events through Engines 1-3...", file=sys.stderr, flush=True)

    try:
        if native_pipe is not None:
            for idx, (ev, rec_d) in enumerate(
                zip(eval_evs, native_pipe.process_batch(eval_evs, min_full_tier="alert", chunk_size=1024)),
                1,
            ):
                intended_val = str(rec_d.get("intended_tier", "allow"))
                reasons_raw = rec_d.get("reasons") or []
                route_tmpl = str(rec_d.get("route_template") or ev.route_template)
                rs_kind = (rec_d.get("explain") or {}).get("client_kind") or rec_d.get("client_kind")
                if rs_kind:
                    ev.client_kind = str(rs_kind)

                kind = ev.client_kind if ev.client_kind in tier_by_kind else "other"
                tier_by_kind[kind][intended_val] += 1
                for r in reasons_raw:
                    reason_counts[str(r["code"])] += 1

                if ev.actor_id:
                    unique_actors.add(ev.actor_id)
                if ev.session_id:
                    unique_sessions.add(ev.session_id)
                if ev.geo is not None:
                    if ev.geo.country:
                        country_counts[ev.geo.country] += 1
                    if ev.geo.is_vpn_or_dc:
                        vpn_dc_events += 1

                codes = tuple(sorted({str(r["code"]) for r in reasons_raw}))
                if intended_val in {"alert", "step_up", "throttle", "block"}:
                    if dump_fh is not None:
                        rec = rec_d
                        rec["client_kind"] = kind
                        rec["status"] = ev.status
                        rec["bytes_sent"] = ev.bytes_sent
                        rec["path"] = ev.path[:512]
                        rec["tls_ja4"] = ev.tls_ja4
                        rec["session_id"] = ev.session_id
                        if ev.geo is not None:
                            rec["geo"] = {
                                "country": ev.geo.country,
                                "city": ev.geo.city,
                                "asn": ev.geo.asn,
                                "org": ev.geo.org,
                                "is_vpn_or_dc": ev.geo.is_vpn_or_dc,
                            }
                        dump_fh.write(json.dumps(rec) + "\n")

                    if any(r["engine"] == "ueba" for r in reasons_raw) and len(ueba_findings) < 10:
                        ueba_r = next(r for r in reasons_raw if r["engine"] == "ueba")
                        ueba_findings.append(
                            {
                                "tier": intended_val,
                                "client_ip": ev.client_ip,
                                "entity_key": ev.entity_key,
                                "host": ev.host,
                                "route": route_tmpl,
                                "country": ev.geo.country if ev.geo else "",
                                "code": str(ueba_r["code"]),
                                "detail": str(ueba_r.get("detail", "")),
                            }
                        )

                    if kind in {"internal", "regular"}:
                        regular_fp_count += 1
                        regular_patterns[(ev.host, route_tmpl, codes)] += 1
                    elif not (ev.coraza.blocked or ev.coraza.listed_block):
                        new_findings_count += 1
                        gkey = (intended_val, ev.client_ip, ev.host, codes)
                        g = grouped_other[gkey]
                        g["count"] += 1
                        if len(g["paths"]) < 3 and ev.path not in g["paths"]:
                            g["paths"].append(ev.path)

                if verbose and idx % 10000 == 0:
                    print(f"[mtawaf]   scored {idx}/{total} events...", file=sys.stderr, flush=True)
        else:
            assert py_pipe is not None
            for idx, ev in enumerate(eval_evs, 1):
                dec = py_pipe.process_event(ev)
                intended_val = dec.intended_tier.value
                reasons_raw = [
                    {"engine": r.engine, "code": r.code, "score": r.score, "detail": r.detail}
                    for r in dec.reasons
                ]
                route_tmpl = dec.route_template

                kind = ev.client_kind if ev.client_kind in tier_by_kind else "other"
                tier_by_kind[kind][intended_val] += 1
                for r in reasons_raw:
                    reason_counts[str(r["code"])] += 1

                if ev.actor_id:
                    unique_actors.add(ev.actor_id)
                if ev.session_id:
                    unique_sessions.add(ev.session_id)
                if ev.geo is not None:
                    if ev.geo.country:
                        country_counts[ev.geo.country] += 1
                    if ev.geo.is_vpn_or_dc:
                        vpn_dc_events += 1

                codes = tuple(sorted({str(r["code"]) for r in reasons_raw}))
                if intended_val in {"alert", "step_up", "throttle", "block"}:
                    if dump_fh is not None:
                        rec = dec.to_dict()
                        rec["client_kind"] = kind
                        rec["status"] = ev.status
                        rec["bytes_sent"] = ev.bytes_sent
                        rec["path"] = ev.path[:512]
                        rec["tls_ja4"] = ev.tls_ja4
                        rec["session_id"] = ev.session_id
                        if ev.geo is not None:
                            rec["geo"] = {
                                "country": ev.geo.country,
                                "city": ev.geo.city,
                                "asn": ev.geo.asn,
                                "org": ev.geo.org,
                                "is_vpn_or_dc": ev.geo.is_vpn_or_dc,
                            }
                        dump_fh.write(json.dumps(rec) + "\n")

                    if any(r["engine"] == "ueba" for r in reasons_raw) and len(ueba_findings) < 10:
                        ueba_r = next(r for r in reasons_raw if r["engine"] == "ueba")
                        ueba_findings.append(
                            {
                                "tier": intended_val,
                                "client_ip": ev.client_ip,
                                "entity_key": ev.entity_key,
                                "host": ev.host,
                                "route": route_tmpl,
                                "country": ev.geo.country if ev.geo else "",
                                "code": str(ueba_r["code"]),
                                "detail": str(ueba_r.get("detail", "")),
                            }
                        )

                    if kind in {"internal", "regular"}:
                        regular_fp_count += 1
                        regular_patterns[(ev.host, route_tmpl, codes)] += 1
                    elif not (ev.coraza.blocked or ev.coraza.listed_block):
                        new_findings_count += 1
                        gkey = (intended_val, ev.client_ip, ev.host, codes)
                        g = grouped_other[gkey]
                        g["count"] += 1
                        if len(g["paths"]) < 3 and ev.path not in g["paths"]:
                            g["paths"].append(ev.path)

                if verbose and idx % 10000 == 0:
                    print(f"[mtawaf]   scored {idx}/{total} events...", file=sys.stderr, flush=True)
    finally:
        if dump_fh is not None:
            dump_fh.close()

    top_regular = [
        {"host": h, "route": rt, "reasons": list(cs), "count": cnt}
        for (h, rt, cs), cnt in regular_patterns.most_common(10)
    ]
    top_new_grouped = [
        {
            "tier": tier,
            "client_ip": ip,
            "host": h,
            "reasons": list(cs),
            "count": info["count"],
            "sample_paths": info["paths"],
        }
        for (tier, ip, h, cs), info in sorted(grouped_other.items(), key=lambda kv: -kv[1]["count"])[:10]
    ]

    if native_pipe is not None:
        mtxt = native_pipe.prometheus_metrics()
        payload_ml_stats = {
            "events_inspected": _parse_prom_counter(mtxt, "mtawaf_payload_ml_inspected_total"),
            "leaves_scored": 0,
            "onnx_inferences": _parse_prom_counter(mtxt, "mtawaf_payload_ml_onnx_inferences_total"),
            "cache_hits": _parse_prom_counter(mtxt, "mtawaf_payload_ml_cache_hits_total"),
        }
        cohort_backtest_stats = {
            "campaigns_detected": _parse_prom_counter(mtxt, "mtawaf_cohort_campaigns_detected_total"),
            "mitigations_activated": _parse_prom_counter(mtxt, "mtawaf_cohort_mitigations_activated_total"),
            "mitigations_hits": _parse_prom_counter(mtxt, "mtawaf_cohort_mitigations_hits_total"),
            "backtest_evals": _parse_prom_counter(mtxt, "mtawaf_backtest_evals_total"),
            "backtest_narrowed": _parse_prom_counter(mtxt, "mtawaf_backtest_narrowed_total"),
            "backtest_rejected": _parse_prom_counter(mtxt, "mtawaf_backtest_rejected_total"),
            "briefs_emitted": _parse_prom_counter(mtxt, "mtawaf_summarizer_briefs_total"),
        }
        geo_enabled = bool(cfg.geo.get("city_mmdb") or cfg.geo.get("asn_mmdb"))
        suppressed_exc: dict[str, int] = {}
        native_pipe.close()
    else:
        assert py_pipe is not None
        pe = py_pipe.payload_engine
        pm = pe.model
        payload_ml_stats = {
            "events_inspected": getattr(pe, "events_inspected", 0),
            "leaves_scored": getattr(pe, "leaves_scored", 0),
            "onnx_inferences": getattr(pm, "inferences", 0),
            "cache_hits": getattr(pm, "cache_hits", 0),
        }
        cohort_backtest_stats = {
            "campaigns_detected": py_pipe.cohort_engine.campaigns_detected_total,
            "mitigations_activated": py_pipe.active_defense.cohort_mitigations_activated_total,
            "mitigations_hits": py_pipe.active_defense.cohort_mitigations_hits_total,
            "backtest_evals": py_pipe.backtest_gate.evals_total,
            "backtest_narrowed": py_pipe.backtest_gate.narrowed_total,
            "backtest_rejected": py_pipe.backtest_gate.rejected_total,
            "briefs_emitted": py_pipe.summarizer.briefs_total,
        }
        geo_enabled = bool(getattr(py_pipe.geo, "is_loaded", False))
        suppressed_exc = dict(py_pipe.suppressed_by_exception)
    ueba_geo_summary = {
        "geo_enabled": geo_enabled,
        "unique_countries": len(country_counts),
        "top_countries": country_counts.most_common(8),
        "vpn_dc_events": vpn_dc_events,
        "unique_actors": len(unique_actors),
        "unique_sessions": len(unique_sessions),
        "ueba_findings": ueba_findings,
    }

    return {
        "engine": "rust" if use_rust else "python",
        "total_events": len(events),
        "warmup_events": len(warmup_evs),
        "evaluated_events": total,
        "tier_by_client_kind": {k: dict(v) for k, v in tier_by_kind.items()},
        "top_reason_codes": reason_counts.most_common(10),
        "new_detections_beyond_coraza_pl1": new_findings_count,
        "regular_or_internal_flagged": regular_fp_count,
        "top_regular_flagged": top_regular,
        "top_new_findings_grouped": top_new_grouped,
        "payload_ml_stats": payload_ml_stats,
        "cohort_backtest_stats": cohort_backtest_stats,
        "ueba_geo_summary": ueba_geo_summary,
        "suppressed_by_exception": suppressed_exc,
        "dump_findings_path": dump_findings_path,
    }


def run_jsonl_replay(
    access_log: str,
    coraza_log: str | None = None,
    config_path: str | None = None,
    *,
    warmup_frac: float = 0.25,
    extra_internal_cidrs: list[str] | None = None,
    payload_model_path: str | None = None,
    crs_model_path: str | None = None,
    geo_city: str | None = None,
    geo_asn: str | None = None,
    dump_findings_path: str | None = None,
    verbose: bool = True,
    engine: str = "auto",
) -> dict[str, Any]:
    cfg = PolicyConfig.from_yaml(config_path) if config_path else PolicyConfig(shadow_mode=True)
    if extra_internal_cidrs:
        cfg.internal_cidrs.extend(extra_internal_cidrs)
    if payload_model_path:
        cfg.payload_ml["onnx_model_path"] = payload_model_path
    if crs_model_path:
        cfg.crs_abuse["model_dir"] = crs_model_path
    if geo_city:
        cfg.geo["city_mmdb"] = geo_city
    if geo_asn:
        cfg.geo["asn_mmdb"] = geo_asn
    events = load_jsonl_events(access_log, coraza_path=coraza_log)
    return _evaluate_events(events, cfg, warmup_frac=warmup_frac, dump_findings_path=dump_findings_path, verbose=verbose, engine=engine)


def run_nginx_replay(
    log_paths: list[str],
    *,
    host: str | None = None,
    config_path: str | None = None,
    warmup_frac: float = 0.25,
    limit: int = 0,
    extra_internal_cidrs: list[str] | None = None,
    payload_model_path: str | None = None,
    crs_model_path: str | None = None,
    geo_city: str | None = None,
    geo_asn: str | None = None,
    dump_findings_path: str | None = None,
    verbose: bool = True,
    engine: str = "auto",
) -> dict[str, Any]:
    cfg = PolicyConfig.from_yaml(config_path) if config_path else PolicyConfig(shadow_mode=True)
    if extra_internal_cidrs:
        cfg.internal_cidrs.extend(extra_internal_cidrs)
    if payload_model_path:
        cfg.payload_ml["onnx_model_path"] = payload_model_path
    if crs_model_path:
        cfg.crs_abuse["model_dir"] = crs_model_path
    if geo_city:
        cfg.geo["city_mmdb"] = geo_city
    if geo_asn:
        cfg.geo["asn_mmdb"] = geo_asn
    events = load_nginx_events(
        log_paths,
        host=host,
        internal_cidrs=cfg.internal_cidrs,
        classify_regular=False,
        limit=limit,
        verbose=verbose,
    )
    return _evaluate_events(events, cfg, warmup_frac=warmup_frac, dump_findings_path=dump_findings_path, verbose=verbose, engine=engine)


def run_victorialogs_replay(
    *,
    url: str | None = None,
    kubeconfig: str | None = None,
    namespace: str = "cluster-monitoring",
    service: str = "svc/victorialogs",
    port: int = 9428,
    hours: int | None = None,
    days: int | None = None,
    limit: int | None = 50000,
    public_only: bool = False,
    access_tenants: list[int] | None = None,
    coraza_tenant: int = 0,
    host: str | None = None,
    regular_min_ok: int = 5,
    ingress_query: str | None = None,
    public_pod_filter: str | None = None,
    coraza_query: str | None = None,
    coraza_public_pod_filter: str | None = None,
    warmup_frac: float = 0.25,
    extra_internal_cidrs: list[str] | None = None,
    payload_model_path: str | None = None,
    crs_model_path: str | None = None,
    geo_city: str | None = None,
    geo_asn: str | None = None,
    dump_findings_path: str | None = None,
    config_path: str | None = None,
    verbose: bool = True,
    engine: str = "auto",
) -> dict[str, Any]:
    cfg = PolicyConfig.from_yaml(config_path) if config_path else PolicyConfig(shadow_mode=True)
    if extra_internal_cidrs:
        cfg.internal_cidrs.extend(extra_internal_cidrs)
    if payload_model_path:
        cfg.payload_ml["onnx_model_path"] = payload_model_path
    if crs_model_path:
        cfg.crs_abuse["model_dir"] = crs_model_path
    if geo_city:
        cfg.geo["city_mmdb"] = geo_city
    if geo_asn:
        cfg.geo["asn_mmdb"] = geo_asn
    with VictoriaLogsClient(url=url, kubeconfig=kubeconfig, namespace=namespace, service=service, port=port, verbose=verbose) as client:
        events, corr_stats = fetch_victorialogs_events_with_stats(
            client,
            hours=hours,
            days=days,
            limit=limit,
            public_only=public_only,
            access_tenants=access_tenants or [0, 1],
            coraza_tenant=coraza_tenant,
            host=host,
            internal_cidrs=cfg.internal_cidrs,
            regular_min_ok=regular_min_ok,
            ingress_query=ingress_query or "gateway.ingress:=true",
            public_pod_filter=public_pod_filter or "gateway.pod:public*",
            coraza_query=coraza_query or 'k8s.namespace.name:=gateway k8s.container.name:=envoy "Coraza:"',
            coraza_public_pod_filter=coraza_public_pod_filter or "k8s.pod.name:public*",
            verbose=verbose,
        )
    rep = _evaluate_events(events, cfg, warmup_frac=warmup_frac, dump_findings_path=dump_findings_path, verbose=verbose, engine=engine)
    rep["coraza_correlation"] = corr_stats
    return rep


def _trunc(s: str, limit: int = 120) -> str:
    return s if len(s) <= limit else s[: limit - 3] + "..."


def format_replay_report(rep: dict[str, Any]) -> str:
    lines = [
        "\n=== mtawaf Offline Replay Report ===",
        f"Events: {rep['total_events']} total ({rep['warmup_events']} warmup, {rep['evaluated_events']} evaluated)",
        f"New detections beyond Coraza PL1 (other clients): {rep['new_detections_beyond_coraza_pl1']}",
        f"Flagged internal/regular requests (check for FPs): {rep['regular_or_internal_flagged']}",
        "\nIntended Tiers by Client Kind:",
    ]
    for kind, counts in rep["tier_by_client_kind"].items():
        lines.append(f"  {kind:10s}: {counts}")
    if rep.get("top_reason_codes"):
        lines.append("\nTop Reason Codes:")
        for code, cnt in rep["top_reason_codes"]:
            lines.append(f"  {code:30s}: {cnt}")
    if rep.get("top_regular_flagged"):
        lines.append("\nTop Flagged Regular/Internal Patterns (FP candidates):")
        for row in rep["top_regular_flagged"]:
            pat = _trunc(f"{row['host']}{row['route']}", 140)
            lines.append(f"  - x{row['count']:<5d} {pat} reasons={row['reasons']}")
    if rep.get("top_new_findings_grouped"):
        lines.append("\nTop New Findings (other clients, grouped):")
        for f in rep["top_new_findings_grouped"]:
            paths = [_trunc(p, 100) for p in f["sample_paths"]]
            lines.append(
                f"  - [{f['tier']}] x{f['count']:<4d} {f['client_ip']} {f['host']} "
                f"reasons={f['reasons']} paths={paths}"
            )
    pms = rep.get("payload_ml_stats")
    if pms and (pms.get("events_inspected") or pms.get("onnx_inferences")):
        pct = (pms["events_inspected"] / max(1, rep["evaluated_events"])) * 100.0
        lines.append(
            f"Engine 3 Payload ML: inspected {pms['events_inspected']}/{rep['evaluated_events']} events ({pct:.2f}%), "
            f"onnx_inferences={pms['onnx_inferences']}, cache_hits={pms['cache_hits']}"
        )
    cbs = rep.get("cohort_backtest_stats")
    if cbs:
        lines.append(
            f"Milestone 4 Cohort / Backtest: campaigns={cbs['campaigns_detected']}, "
            f"activated={cbs['mitigations_activated']}, hits={cbs['mitigations_hits']}, "
            f"backtest_evals={cbs['backtest_evals']} (narrowed={cbs['backtest_narrowed']}, "
            f"rejected={cbs['backtest_rejected']}), briefs={cbs['briefs_emitted']}"
        )
    ugs = rep.get("ueba_geo_summary")
    if ugs:
        lines.append(
            f"Engine 2 UEBA / GeoIP: geo_enabled={ugs['geo_enabled']}, countries={ugs['unique_countries']}, "
            f"vpn_dc_events={ugs['vpn_dc_events']}, actors={ugs['unique_actors']}, sessions={ugs['unique_sessions']}"
        )
        if ugs.get("top_countries"):
            lines.append(f"  Top Countries: {ugs['top_countries']}")
        for uf in ugs.get("ueba_findings", []):
            lines.append(
                f"  - [{uf['tier']}] {uf['code']} {uf['entity_key']} ({uf['country'] or '?'}) "
                f"{uf['host']}{uf['route']}: {uf['detail']}"
            )
    if rep.get("suppressed_by_exception"):
        lines.append(f"Suppressed by YAML exceptions: {rep['suppressed_by_exception']}")
    if rep.get("dump_findings_path"):
        lines.append(f"Findings JSONL written to: {rep['dump_findings_path']}")
    if rep.get("coraza_correlation"):
        cc = rep["coraza_correlation"]
        lines.append(
            f"\nCoraza Correlation: {cc['attached']}/{cc['total_coraza']} attached "
            f"(no_ip={cc['unmatched_no_ip']}, no_path={cc['unmatched_no_path']}, dt_or_host={cc['unmatched_dt_or_host']})"
        )
        if cc["total_coraza"] > 0 and cc["attached"] * 2 < cc["total_coraza"] and cc.get("sample_unmatched"):
            lines.append("Sample Unmatched Coraza Records:")
            for u in cc["sample_unmatched"]:
                lines.append(f"  - client={u['client']} host={u['host']} uri={u['uri']} rules={u['rules']} blocked={u['blocked']}")
    return "\n".join(lines)
