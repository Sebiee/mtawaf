"""End-to-end mtawaf scoring pipeline with metrics and OCSF support."""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import OrderedDict, deque
from typing import Any

from mtawaf.backtest import DecisionSnapshot, HistoricalBacktestGate
from mtawaf.engines.active_defense import ActiveDefenseEngine
from mtawaf.engines.capability import CapabilityTracker
from mtawaf.engines.cohort import CohortCampaignEngine
from mtawaf.engines.crs_abuse import CORAZA_HIT_SCORE, BurstAbuseTracker, CrsDisambiguator, RouteBaselineStore
from mtawaf.engines.embedded_coraza import EmbeddedCorazaEngine
from mtawaf.engines.payload_ml import _UNSET as _PAYLOAD_MODEL_UNSET, PayloadMlEngine
from mtawaf.engines.protocol import ProtocolEnvelopeEngine
from mtawaf.engines.ueba import UebaEngine, UebaStore
from mtawaf.geo import DEFAULT_VPN_DC_ASNS, GeoResolver, MaxMindGeoResolver, StaticGeoResolver
from mtawaf.normalizer import decompress_bounded, extract_bearer_principal, is_static_asset, normalize_route
from mtawaf.policy import PolicyConfig, apply_exceptions, combine_decision, reason_capability_key
from mtawaf.schema import CorazaSignal, Decision, DecisionTier, Reason, RequestEvent
from mtawaf.summarizer import AsyncCampaignSummarizer, CampaignBrief


_RECON_PROBE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:admin|actuator|debug|internal|swagger|openapi|api-docs|graphql|graphiql|console|server-status|server-info|phpinfo|metrics|config|backup|dump|export|\.well-known/(?:security|openid)|v1/admin|manage)(?:/|$|\.)"
)


class MtawafPipeline:
    """Orchestrates normalization, Engines 1-3, tiered policy, and metrics."""

    def __init__(
        self,
        cfg: PolicyConfig | None = None,
        *,
        geo: GeoResolver | None = None,
        crs_disambiguator: CrsDisambiguator | None = None,
        payload_engine: PayloadMlEngine | None = None,
        ueba_engine: UebaEngine | None = None,
    ) -> None:
        self.cfg = cfg or PolicyConfig()
        self._internal_nets = [ipaddress.ip_network(c, strict=False) for c in self.cfg.internal_cidrs]

        if geo is not None:
            self.geo = geo
        elif self.cfg.geo.get("city_mmdb") or self.cfg.geo.get("asn_mmdb"):
            self.geo = MaxMindGeoResolver(
                city_mmdb=self.cfg.geo.get("city_mmdb"),
                asn_mmdb=self.cfg.geo.get("asn_mmdb"),
                vpn_asns=self.cfg.geo.get("vpn_datacenter_asns") or DEFAULT_VPN_DC_ASNS,
            )
        else:
            self.geo = StaticGeoResolver()

        if crs_disambiguator is not None:
            self.crs_disambiguator = crs_disambiguator
            self.route_baselines = crs_disambiguator.route_baselines
            self._crs_model_dir: str = str(self.cfg.crs_abuse.get("model_dir") or self.cfg.crs_abuse.get("gbdt_model_path") or "").strip()
        elif self.cfg.crs_abuse.get("model_dir") or self.cfg.crs_abuse.get("gbdt_model_path"):
            m_dir = str(self.cfg.crs_abuse.get("model_dir") or self.cfg.crs_abuse.get("gbdt_model_path")).strip()
            self.crs_disambiguator = CrsDisambiguator.load_bundle(m_dir)
            self.route_baselines = self.crs_disambiguator.route_baselines
            self._crs_model_dir = m_dir
        else:
            self.route_baselines = RouteBaselineStore()
            self.crs_disambiguator = CrsDisambiguator(self.route_baselines)
            self._crs_model_dir = ""
        self.capability_tracker = CapabilityTracker(self.cfg.capability)
        self.burst_tracker = BurstAbuseTracker(
            self.cfg.crs_abuse,
            route_baselines=self.route_baselines,
            is_granted_id=self.capability_tracker.has_granted_capability,
            has_family_cap=self.capability_tracker.has_any_family_capability,
        )
        self.payload_engine = payload_engine or PayloadMlEngine(self.cfg.payload_ml)
        self.ueba_engine = ueba_engine or UebaEngine(UebaStore(self.cfg.state_db_path), self.cfg.ueba)
        self.ueba_engine.store.attach_route_baselines(self.route_baselines, load=True)
        self.protocol_engine = ProtocolEnvelopeEngine(self.cfg.protocol)
        self.embedded_coraza: EmbeddedCorazaEngine | None = (
            EmbeddedCorazaEngine(self.cfg.embedded_coraza) if self.cfg.embedded_coraza.get("enabled") else None
        )
        self.active_defense = ActiveDefenseEngine(self.cfg.active_defense, kv=self.ueba_engine.store)
        self.backtest_gate = HistoricalBacktestGate(self.cfg.backtest)
        self.burst_tracker.backtest_gate = self.backtest_gate
        self.cohort_engine = CohortCampaignEngine(self.cfg.cohort)
        self.summarizer = AsyncCampaignSummarizer(self.cfg.summarizer)
        self._earned_regular: OrderedDict[tuple[str, str], list[int]] = OrderedDict()
        if not self.ueba_engine.store._is_memory:
            raw_ring = self.ueba_engine.store.get_kv("backtest_ring_v1")
            if raw_ring:
                try:
                    self.backtest_gate.buffer.load_snapshot(json.loads(raw_ring))
                except Exception:
                    pass
            raw_cohorts = self.ueba_engine.store.get_kv("cohort_mitigations_v1")
            if raw_cohorts:
                try:
                    self.active_defense.load_active_cohorts(json.loads(raw_cohorts))
                except Exception:
                    pass
            raw_trust = self.ueba_engine.store.get_kv("earned_regular_v1")
            if raw_trust:
                try:
                    loaded_trust = json.loads(raw_trust)
                    for row in loaded_trust:
                        if isinstance(row, list) and len(row) >= 4:
                            ip_v, host_v, c_common, bad_v = str(row[0]), str(row[1]).lower(), int(row[2]), int(row[3])
                            c_rare = int(row[4]) if len(row) >= 5 else 0
                            if ip_v and host_v and bad_v == 0 and (c_common >= 10 or c_rare >= 25):
                                self._earned_regular[(ip_v, host_v)] = [c_common, bad_v, c_rare]
                except Exception:
                    pass

        self.total_events = 0
        self.upstream_blocked_total = 0
        self.tier_counts: dict[str, int] = {t.value: 0 for t in DecisionTier}
        self.intended_counts: dict[str, int] = {t.value: 0 for t in DecisionTier}
        self.reason_counts: dict[str, int] = {}
        self.suppressed_by_exception: dict[str, int] = {}
        self.profile_decisions: dict[tuple[str, str], int] = {}
        self.decision_history = self.backtest_gate.decision_history
        self._latencies_ms: deque[float] = deque(maxlen=2048)
        self._internal_ip_cache: dict[str, bool] = {}
        self._req_had_env_dev: OrderedDict[str, bool] = OrderedDict()
        self._req_eff_crs: OrderedDict[str, int] = OrderedDict()

    def _is_internal_ip(self, ip: str) -> bool:
        cached = self._internal_ip_cache.get(ip)
        if cached is not None:
            return cached
        try:
            addr = ipaddress.ip_address(ip)
            res = any(addr in net for net in self._internal_nets)
        except ValueError:
            res = False
        if len(self._internal_ip_cache) >= 32768:
            self._internal_ip_cache.clear()
        self._internal_ip_cache[ip] = res
        return res

    def _enrich_event(self, event: RequestEvent) -> None:
        if not event.route_template:
            rt, rid = normalize_route(event.path)
            event.route_template = rt
            if not event.extracted_resource_id:
                event.extracted_resource_id = rid
        if not event.bearer_principal and (event.headers or event.query):
            event.bearer_principal = extract_bearer_principal(event.headers, event.query)
        if event.geo is None:
            event.geo = self.geo.resolve(event.client_ip)
        if event.client_kind == "other":
            if self._internal_nets and self._is_internal_ip(event.client_ip):
                event.client_kind = "internal"
            else:
                trust = self._earned_regular.get((event.client_ip, event.host.lower()))
                if trust is not None and trust[1] == 0 and (trust[0] >= 10 or (len(trust) >= 3 and trust[2] >= 25)):
                    event.client_kind = "regular"

    def _update_earned_trust(
        self,
        event: RequestEvent,
        intended: DecisionTier,
        effective_crs_score: int | None = None,
    ) -> None:
        if event.client_kind == "internal" or is_static_asset(event.method, event.path, event.query):
            return
        k = (event.client_ip, event.host.lower())
        rec = self._earned_regular.get(k)
        if rec is None:
            if len(self._earned_regular) >= 50_000:
                self._earned_regular.popitem(last=False)
            rec = [0, 0, 0]
            self._earned_regular[k] = rec
        else:
            if len(rec) < 3:
                rec.append(0)
            self._earned_regular.move_to_end(k)

        crs_val = event.coraza.total_score if effective_crs_score is None else int(effective_crs_score)
        is_param_404 = (
            event.status == 404
            and bool(event.extracted_resource_id)
            and crs_val == 0
            and intended == DecisionTier.ALLOW
            and (
                self.burst_tracker.has_route_creation(event.client_ip, event.route_template, event.ts)
                or self.capability_tracker.has_any_family_capability(event)
            )
        )
        if (event.status in (401, 403, 404, 422) and not is_param_404) or crs_val > 0 or intended != DecisionTier.ALLOW:
            rec[1] += 1
            if rec[0] < 10 and rec[1] >= 2:
                rec[0] = 0
                rec[2] = 0
        elif 200 <= event.status < 300:
            if (
                event.extracted_resource_id
                and event.status != 201
                and not self.capability_tracker.has_granted_capability(event, event.extracted_resource_id)
                and self.burst_tracker.distinct_route_ids(event.client_ip, event.route_template, event.ts) >= 5
            ):
                return
            hm = self.ueba_engine.store.get_host_model(event.host)
            if hm.n_events < 200 or hm.route_surprisal(event.method, event.route_template) < 7.0:
                rec[0] += 1
            elif rec[1] == 0:
                rec[2] += 1

    def calibrate_benign(self, events: list[RequestEvent]) -> None:
        """Fit per-route baselines (including ID cardinality) & UEBA baselines on clean shadow traffic."""
        id_windows: dict[tuple[str, str, str], set[str]] = {}
        for ev in events:
            self._enrich_event(ev)
            self.route_baselines.observe_benign(ev)
            if ev.extracted_resource_id:
                k = (ev.entity_key, ev.host.lower(), ev.route_template)
                s = id_windows.setdefault(k, set())
                s.add(ev.extracted_resource_id)
            self.ueba_engine.score_and_update(ev, persist=True, is_baseline=True)
            hm = self.ueba_engine.store.get_host_model(ev.host)
            hm.observe_status(ev.status)
            if ev.headers and ev.status < 400:
                hm.observe_envelope(ev.method, ev.route_template, ev.headers, len(ev.body))
            if (
                ev.status < 400
                and not (ev.coraza.blocked or ev.coraza.listed_block)
                and not is_static_asset(ev.method, ev.path, ev.query)
            ):
                self.backtest_gate.record_benign(ev)
        for (_, host, route), ids in id_windows.items():
            self.route_baselines.observe_actor_route_ids(host, route, len(ids))

    def _finalize_decision(
        self,
        event: RequestEvent,
        *,
        prev_route: str,
        crs_score: float,
        burst_score: float,
        ueba_score: float,
        payload_score: float,
        reasons: list[Reason],
        protocol_score: float = 0.0,
        soft_protocol_score: float = 0.0,
        capability_score: float = 0.0,
        active_defense_score: float = 0.0,
        soft_active_defense_score: float = 0.0,
        cohort_score: float = 0.0,
        soft_cohort_score: float = 0.0,
        waf_body_score: float = 0.0,
    ) -> tuple[DecisionTier, DecisionTier, float, list[Reason], dict[str, Any]]:
        eff_cfg = self.cfg.effective_for(event) if self.cfg.profiles else self.cfg
        if eff_cfg.capabilities:
            reasons = [r for r in reasons if eff_cfg.capabilities.get(reason_capability_key(r), "enforce") != "off"]
        explain: dict[str, Any] = {}
        enforced, intended, risk_score = combine_decision(
            eff_cfg,
            event,
            explain=explain,
            crs_score=crs_score,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=payload_score,
            reasons=reasons,
            protocol_score=protocol_score,
            soft_protocol_score=soft_protocol_score,
            capability_score=capability_score,
            active_defense_score=active_defense_score,
            soft_active_defense_score=soft_active_defense_score,
            cohort_score=cohort_score,
            soft_cohort_score=soft_cohort_score,
            waf_body_score=waf_body_score,
        )
        if eff_cfg.exceptions and intended != DecisionTier.ALLOW:
            enforced, intended, risk_score, reasons, matched_exc = apply_exceptions(
                eff_cfg,
                event,
                prev_route=prev_route,
                crs_score=crs_score,
                burst_score=burst_score,
                ueba_score=ueba_score,
                payload_score=payload_score,
                reasons=reasons,
                enforced=enforced,
                intended=intended,
                risk_score=risk_score,
                protocol_score=protocol_score,
                soft_protocol_score=soft_protocol_score,
                capability_score=capability_score,
                active_defense_score=active_defense_score,
                soft_active_defense_score=soft_active_defense_score,
                cohort_score=cohort_score,
                soft_cohort_score=soft_cohort_score,
                waf_body_score=waf_body_score,
                explain=explain,
            )
            for name in matched_exc:
                self.suppressed_by_exception[name] = self.suppressed_by_exception.get(name, 0) + 1
        if eff_cfg.active_profile_name:
            pk = (eff_cfg.active_profile_name, enforced.value)
            self.profile_decisions[pk] = self.profile_decisions.get(pk, 0) + 1
        return enforced, intended, risk_score, reasons, explain

    @staticmethod
    def _split_embedded_reasons(emb_rs: list[Reason]) -> tuple[float, float]:
        waf_body_sc = 0.0
        static_sc = 0.0
        for r in emb_rs:
            sc = float(r.score)
            if r.code in {"PROTOCOL_BODY_LIMIT_EXCEEDED", "PROTOCOL_MALFORMED_BODY"} and sc >= 0.90:
                waf_body_sc = max(waf_body_sc, sc)
            else:
                static_sc = max(static_sc, sc)
        return waf_body_sc, static_sc

    def _compute_effective_crs(
        self,
        event: RequestEvent,
        *,
        crs_score: float,
        payload_score: float,
        hard_p: float = 0.0,
        soft_p: float = 0.0,
        had_env_dev: bool = False,
    ) -> int:
        raw = int(event.coraza.total_score)
        if raw <= 0:
            if event.client_kind not in ("internal", "regular"):
                nat = max(payload_score, hard_p, soft_p)
                if nat >= self.cfg.alert_score_threshold:
                    return 5
                if nat >= self.cfg.watch_score_threshold:
                    return 4
                if payload_score >= 0.17 or soft_p >= self.cfg.watch_score_threshold:
                    return 3
            return 0
        if event.coraza.blocked or event.coraza.listed_block:
            return raw
        if not (crs_score > 0.20 or payload_score >= 0.25):
            return 0
        st = self.route_baselines.get(event.host, event.route_template)
        fp_prior = st.known_fp_ratio([r[0] for r in event.coraza.matched_rules]) if st is not None else 0.0
        weighted = int(round(raw * (1.0 - 0.85 * fp_prior)))
        floor = 1 if crs_score >= self.cfg.alert_score_threshold else 0
        return max(floor, weighted)

    def reload_config(
        self,
        new_cfg: PolicyConfig,
        *,
        prepared_payload_model: Any = _PAYLOAD_MODEL_UNSET,
        prepared_payload_meta: tuple[str, str] = ("", ""),
        prepared_crs_disambiguator: CrsDisambiguator | None = None,
        prepared_crs_dir: str | None = None,
    ) -> None:
        """Apply updated policy/profiles/exceptions/engines/models without dropping learned state."""
        new_cfg._profile_cache.clear()
        self.cfg = new_cfg
        self._internal_nets = [ipaddress.ip_network(c, strict=False) for c in new_cfg.internal_cidrs]
        self._internal_ip_cache.clear()
        if new_cfg.embedded_coraza.get("enabled"):
            if self.embedded_coraza is None:
                self.embedded_coraza = EmbeddedCorazaEngine(new_cfg.embedded_coraza)
            else:
                self.embedded_coraza.reconfigure(new_cfg.embedded_coraza)
        elif self.embedded_coraza is not None:
            self.embedded_coraza.reconfigure({"enabled": False})
        self.active_defense.reconfigure(new_cfg.active_defense, kv=self.ueba_engine.store)
        self.payload_engine.reconfigure(
            new_cfg.payload_ml,
            new_model=prepared_payload_model,
            new_path=prepared_payload_meta[0],
            new_sig=prepared_payload_meta[1],
        )
        if prepared_crs_disambiguator is not None:
            self.crs_disambiguator = prepared_crs_disambiguator
            self.crs_disambiguator.route_baselines = self.route_baselines
            if prepared_crs_dir is not None:
                self._crs_model_dir = prepared_crs_dir
        self.cohort_engine.reconfigure(new_cfg.cohort)
        self.backtest_gate.reconfigure(new_cfg.backtest)

    def precompute_request_signals(
        self,
        event: RequestEvent,
        *,
        total_raw_body_len: int | None = None,
    ) -> tuple[str | None, bool, float, list[Reason], bool, int | None, list[Reason]]:
        """Thread-safe decompression + embedded Coraza + Engine 3 scoring (runs outside ext_proc lock)."""
        decompressed_body, dec_ok = self.protocol_engine.try_decompress_body(event)
        emb_status: int | None = None
        emb_reasons: list[Reason] = []
        if (
            self.embedded_coraza is not None
            and self.embedded_coraza.enabled
            and not (
                event.coraza.evaluated
                or event.coraza.total_score > 0
                or event.coraza.matched_rules
                or event.coraza.blocked
                or event.coraza.listed_block
            )
        ):
            cz_sig, emb_status, emb_reasons = self.embedded_coraza.evaluate(
                event,
                total_raw_body_len=total_raw_body_len,
                decompressed_body=decompressed_body,
            )
            event.coraza = cz_sig
        payload_score, payload_reasons, payload_inspected = self.payload_engine.score_detailed(
            event,
            body_override=decompressed_body,
        )
        return decompressed_body, dec_ok, payload_score, payload_reasons, payload_inspected, emb_status, emb_reasons

    def precompute_request_payload(
        self,
        event: RequestEvent,
    ) -> tuple[str | None, bool, float, list[Reason], bool]:
        """Backwards-compatible 5-tuple payload decompression + Engine 3 scoring helper."""
        decompressed_body, dec_ok, payload_score, payload_reasons, payload_inspected, _, _ = (
            self.precompute_request_signals(event)
        )
        return decompressed_body, dec_ok, payload_score, payload_reasons, payload_inspected

    def evaluate_request(
        self,
        event: RequestEvent,
        *,
        precomputed_payload: tuple[str | None, bool, float, list[Reason], bool] | None = None,
        embedded_reasons: list[Reason] | None = None,
        precompute_ms: float = 0.0,
    ) -> Decision:
        """Request-phase scoring for Envoy ext_proc (before upstream status/bytes are known)."""
        t0 = time.perf_counter()
        self._enrich_event(event)

        prev_route = ""
        if self.cfg.exceptions:
            prev_prof = self.ueba_engine.store._cache.get(event.entity_key)
            if prev_prof is not None:
                prev_route = prev_prof.last_route

        host_model = self.ueba_engine.store.get_host_model(event.host)
        recent_4xx_rate, recent_crs_hits = self.burst_tracker.peek_stats(event.client_ip, event.ts)
        emb_rs = list(embedded_reasons) if embedded_reasons else []
        if precomputed_payload is not None:
            _, dec_ok, payload_score, payload_reasons, payload_inspected = precomputed_payload
        else:
            _, dec_ok, payload_score, payload_reasons, payload_inspected, _, emb_rs = self.precompute_request_signals(event)
        crs_score, crs_reasons = self.crs_disambiguator.score(
            event,
            recent_4xx_rate=recent_4xx_rate,
            recent_crs_hits=recent_crs_hits,
            payload_ml_score=payload_score,
            payload_ml_inspected=payload_inspected,
        )
        burst_score, burst_reasons = self.burst_tracker.peek_burst_score(
            event,
            host_5xx_rate=host_model.baseline_5xx_rate(),
        )
        ueba_score, ueba_reasons = self.ueba_engine.score_and_update(event, persist=False)
        hard_p, soft_p, proto_reasons, had_env_dev = self.protocol_engine.score_request(
            event,
            host_model,
            payload_score=payload_score,
            crs_score=crs_score,
            decompressed_ok=dec_ok,
        )
        waf_body_sc = 0.0
        if emb_rs:
            proto_reasons = proto_reasons + emb_rs
            waf_body_sc, emb_static_sc = self._split_embedded_reasons(emb_rs)
            hard_p = max(hard_p, emb_static_sc)
        req_key = event.request_id or str(id(event))
        self._req_had_env_dev[req_key] = bool(had_env_dev)
        if len(self._req_had_env_dev) > 4096:
            self._req_had_env_dev.popitem(last=False)
        self._req_eff_crs[req_key] = self._compute_effective_crs(
            event,
            crs_score=crs_score,
            payload_score=payload_score,
            hard_p=hard_p,
            soft_p=soft_p,
            had_env_dev=bool(had_env_dev),
        )
        if len(self._req_eff_crs) > 4096:
            self._req_eff_crs.popitem(last=False)
        q_score, q_reasons = self.active_defense.check_quarantine(event)
        c_score, c_reasons = self.active_defense.check_canary_request(event)
        cm_hard, cm_soft, cm_reasons = self.active_defense.check_cohort_mitigation(event)
        ad_score = max(q_score, c_score)
        cap_score, cap_reasons = self.capability_tracker.score_request(event)

        reasons = (
            crs_reasons
            + burst_reasons
            + payload_reasons
            + ueba_reasons
            + proto_reasons
            + q_reasons
            + c_reasons
            + cm_reasons
            + cap_reasons
        )
        enforced, intended, risk_score, reasons, explain = self._finalize_decision(
            event,
            prev_route=prev_route,
            crs_score=crs_score,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=payload_score,
            reasons=reasons,
            protocol_score=hard_p,
            soft_protocol_score=soft_p,
            capability_score=cap_score,
            active_defense_score=ad_score,
            cohort_score=cm_hard,
            soft_cohort_score=cm_soft,
            waf_body_score=waf_body_sc,
        )
        eff_cfg = self.cfg.effective_for(event) if self.cfg.profiles else self.cfg
        if (
            intended == DecisionTier.STEP_UP
            and max(crs_score, payload_score, hard_p, waf_body_sc, cap_score, ad_score, cm_hard) < eff_cfg.alert_score_threshold
            and self.active_defense.has_valid_clearance(event)
        ):
            explain["override"] = f"{intended.value} lifted to allow: valid step-up clearance"
            intended = DecisionTier.ALLOW
            enforced = DecisionTier.ALLOW

        self.decision_history.record(
            DecisionSnapshot(
                ts=float(event.ts),
                host=event.host.lower(),
                method=event.method.upper(),
                path=event.path,
                route_template=event.route_template,
                client_ip=event.client_ip,
                client_kind=event.client_kind,
                actor_id=event.actor_id,
                prev_route=prev_route,
                coraza_total_score=int(event.coraza.total_score),
                coraza_blocked=bool(event.coraza.blocked),
                coraza_listed_block=bool(event.coraza.listed_block),
                crs_score=crs_score,
                burst_score=burst_score,
                ueba_score=ueba_score,
                payload_score=payload_score,
                protocol_score=hard_p,
                soft_protocol_score=soft_p,
                capability_score=cap_score,
                active_defense_score=ad_score,
                soft_active_defense_score=0.0,
                cohort_score=cm_hard,
                soft_cohort_score=cm_soft,
                waf_body_score=waf_body_sc,
                reasons=tuple((r.engine, r.code, float(r.score)) for r in reasons) if reasons else (),
                is_benign=(
                    not (event.coraza.blocked or event.coraza.listed_block)
                    and event.client_kind in ("internal", "regular")
                    and intended == DecisionTier.ALLOW
                ),
                enforced_tier=enforced.value,
                intended_tier=intended.value,
            )
        )

        latency_ms = precompute_ms + (time.perf_counter() - t0) * 1000.0
        self.total_events += 1
        self.tier_counts[enforced.value] = self.tier_counts.get(enforced.value, 0) + 1
        self.intended_counts[intended.value] = self.intended_counts.get(intended.value, 0) + 1
        if intended != DecisionTier.ALLOW:
            for r in reasons:
                self.reason_counts[r.code] = self.reason_counts.get(r.code, 0) + 1
        self._latencies_ms.append(latency_ms)

        return Decision(
            explain=explain,
            tier=enforced,
            intended_tier=intended,
            risk_score=risk_score,
            crs_score=crs_score,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=payload_score,
            entity_key=event.entity_key,
            host=event.host,
            route_template=event.route_template,
            reasons=reasons,
            shadow_mode=eff_cfg.shadow_mode,
            latency_ms=latency_ms,
            event_ts=event.ts,
            client_ip=event.client_ip,
            actor_id=event.actor_id,
            request_id=event.request_id,
            protocol_score=max(hard_p, soft_p, waf_body_sc),
            geo=event.geo,
            method=event.method,
            user_agent=event.user_agent,
            client_kind=event.client_kind,
            trace_id=event.trace_id,
            raw_path=event.path,
            raw_query=event.query,
            coraza_rules=[r[0] for r in event.coraza.matched_rules],
            coraza_matched_data=event.coraza.matched_data[0] if event.coraza.matched_data else "",
            capability_score=cap_score,
            active_defense_score=max(ad_score, cm_hard),
        )

    def observe_response(
        self,
        event: RequestEvent,
        status: int,
        bytes_sent: int,
        *,
        response_headers: dict[str, str] | None = None,
    ) -> Decision:
        """Response-phase state update & anomaly check for Envoy ext_proc."""
        t0 = time.perf_counter()
        self._enrich_event(event)
        event.status = int(status)
        event.bytes_sent = max(0, int(bytes_sent))
        self.capability_tracker.observe_response(event, response_headers=response_headers)

        prev_route = ""
        if self.cfg.exceptions:
            prev_prof = self.ueba_engine.store._cache.get(event.entity_key)
            if prev_prof is not None:
                prev_route = prev_prof.last_route

        host_model = self.ueba_engine.store.get_host_model(event.host)
        req_key = event.request_id or str(id(event))
        had_env_dev = self._req_had_env_dev.pop(req_key, False)
        eff_crs = self._req_eff_crs.pop(req_key, None)
        if (
            (eff_crs or 0) == 0
            and event.client_kind not in ("internal", "regular")
            and event.status in (401, 403, 404)
            and _RECON_PROBE_PATH_RE.search(event.path)
        ):
            eff_crs = 4
        host_model.observe_status(event.status)
        if event.status < 400 and event.headers:
            host_model.observe_envelope(event.method, event.route_template, event.headers, len(event.body))
        self.ueba_engine.store.mark_host_dirty(event.host)

        burst_score, burst_reasons = self.burst_tracker.score_and_update(
            event,
            effective_crs_score=eff_crs,
            host_5xx_rate=host_model.baseline_5xx_rate(),
        )
        ueba_score, ueba_reasons = self.ueba_engine.score_response_exfil(event, persist=True)
        hard_p, soft_p, proto_reasons = self.protocol_engine.score_response(
            event,
            host_model,
            had_envelope_deviations=had_env_dev,
        )

        had_bad = bool(
            event.coraza.blocked
            or event.coraza.listed_block
            or (eff_crs if eff_crs is not None else event.coraza.total_score) >= 4
            or burst_score >= self.cfg.alert_score_threshold
            or hard_p >= self.cfg.alert_score_threshold
        )
        coh_hard, coh_soft, coh_reasons = self._handle_cohort_observation(
            event,
            host_model=host_model,
            had_bad_signal=had_bad,
        )

        reasons = burst_reasons + ueba_reasons + proto_reasons + coh_reasons
        enforced, intended, risk_score, reasons, explain = self._finalize_decision(
            event,
            prev_route=prev_route,
            crs_score=0.0,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=0.0,
            reasons=reasons,
            protocol_score=hard_p,
            soft_protocol_score=soft_p,
            cohort_score=coh_hard,
            soft_cohort_score=coh_soft,
        )

        if intended == DecisionTier.ALLOW and event.status < 400:
            self.route_baselines.observe_benign(event)
            if (eff_crs or 0) == 0 and not is_static_asset(event.method, event.path, event.query):
                self.backtest_gate.record_benign(event)
            if event.client_kind in ("internal", "regular") and event.extracted_resource_id:
                n_ids = self.burst_tracker.distinct_route_ids(event.client_ip, event.route_template, event.ts)
                if n_ids > 0:
                    self.route_baselines.observe_actor_route_ids(event.host, event.route_template, n_ids)
        elif intended != DecisionTier.ALLOW:
            for r in reasons:
                self.reason_counts[r.code] = self.reason_counts.get(r.code, 0) + 1
        self._update_earned_trust(event, intended, effective_crs_score=eff_crs)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        self._latencies_ms.append(latency_ms)

        return Decision(
            explain=explain,
            tier=enforced,
            intended_tier=intended,
            risk_score=risk_score,
            crs_score=0.0,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=0.0,
            entity_key=event.entity_key,
            host=event.host,
            route_template=event.route_template,
            reasons=reasons,
            shadow_mode=self.cfg.shadow_mode,
            latency_ms=latency_ms,
            event_ts=event.ts,
            client_ip=event.client_ip,
            actor_id=event.actor_id,
            request_id=event.request_id,
            protocol_score=max(hard_p, soft_p),
            geo=event.geo,
            method=event.method,
            user_agent=event.user_agent,
            client_kind=event.client_kind,
            trace_id=event.trace_id,
            raw_path=event.path,
            raw_query=event.query,
            coraza_rules=[r[0] for r in event.coraza.matched_rules],
            coraza_matched_data=event.coraza.matched_data[0] if event.coraza.matched_data else "",
        )

    def observe_upstream_block(self, event: RequestEvent, status: int) -> None:
        """Record a request the WAF in front of mtawaf (Coraza) answered itself.

        mtawaf never scored it, but its client did send it: it counts as a CRS hit in the
        client's burst window (so repeated blocked probing raises REPEATED_CRS_PROBING on
        the client's next requests) and ends any trust the client had earned. No decision
        is returned: the request was already denied, and Coraza logs that.
        """
        self._enrich_event(event)
        event.status = int(status)
        if not (event.coraza.blocked or event.coraza.listed_block):
            event.coraza = CorazaSignal(blocked=True)
        self.burst_tracker.score_and_update(event, effective_crs_score=CORAZA_HIT_SCORE)
        host_model = self.ueba_engine.store.get_host_model(event.host)
        self._handle_cohort_observation(event, host_model=host_model, had_bad_signal=True)
        self._update_earned_trust(event, DecisionTier.BLOCK, effective_crs_score=CORAZA_HIT_SCORE)
        self.upstream_blocked_total += 1

    def observe_response_body(
        self,
        event: RequestEvent,
        response_body: str | bytes,
        *,
        content_type: str = "",
        content_encoding: str = "",
    ) -> Decision:
        """Response-body inspection for outbound secret/OS artifact leaks in ext_proc."""
        t0 = time.perf_counter()
        self._enrich_event(event)
        if isinstance(response_body, bytes):
            raw_b = response_body
            if content_encoding:
                dec_b, ok = decompress_bounded(raw_b, content_encoding)
                if ok and dec_b is not None:
                    raw_b = dec_b
            resp_str = raw_b.decode("utf-8", errors="replace")
        else:
            if content_encoding and content_encoding.lower() not in {"", "identity"}:
                dec_b, ok = decompress_bounded(
                    response_body.encode("latin-1", errors="ignore"),
                    content_encoding,
                )
                resp_str = dec_b.decode("utf-8", errors="replace") if (ok and dec_b is not None) else response_body
            else:
                resp_str = response_body
        event.response_body = resp_str
        self.capability_tracker.observe_response(
            event,
            response_body=resp_str,
            content_type=content_type,
        )
        host_model = self.ueba_engine.store.get_host_model(event.host)
        hard_p, soft_p, proto_reasons = self.protocol_engine.score_response(
            event,
            host_model,
            had_envelope_deviations=False,
        )
        enforced, intended, risk_score, reasons, explain = self._finalize_decision(
            event,
            prev_route="",
            crs_score=0.0,
            burst_score=0.0,
            ueba_score=0.0,
            payload_score=0.0,
            reasons=proto_reasons,
            protocol_score=hard_p,
            soft_protocol_score=soft_p,
        )
        if intended != DecisionTier.ALLOW:
            for r in reasons:
                self.reason_counts[r.code] = self.reason_counts.get(r.code, 0) + 1
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return Decision(
            explain=explain,
            tier=enforced,
            intended_tier=intended,
            risk_score=risk_score,
            crs_score=0.0,
            burst_score=0.0,
            ueba_score=0.0,
            payload_score=0.0,
            entity_key=event.entity_key,
            host=event.host,
            route_template=event.route_template,
            reasons=reasons,
            shadow_mode=self.cfg.shadow_mode,
            latency_ms=latency_ms,
            event_ts=event.ts,
            client_ip=event.client_ip,
            actor_id=event.actor_id,
            request_id=event.request_id,
            protocol_score=max(hard_p, soft_p),
            geo=event.geo,
            method=event.method,
            user_agent=event.user_agent,
            client_kind=event.client_kind,
            trace_id=event.trace_id,
            raw_path=event.path,
            raw_query=event.query,
            coraza_rules=[r[0] for r in event.coraza.matched_rules],
            coraza_matched_data=event.coraza.matched_data[0] if event.coraza.matched_data else "",
        )

    def process_event(self, event: RequestEvent) -> Decision:
        t0 = time.perf_counter()
        self._enrich_event(event)

        prev_route = ""
        if self.cfg.exceptions:
            prev_prof = self.ueba_engine.store._cache.get(event.entity_key)
            if prev_prof is not None:
                prev_route = prev_prof.last_route

        host_model = self.ueba_engine.store.get_host_model(event.host)
        recent_4xx_rate, recent_crs_hits = self.burst_tracker.peek_stats(event.client_ip, event.ts)
        decompressed_body, dec_ok = self.protocol_engine.try_decompress_body(event)
        emb_rs: list[Reason] = []
        if (
            self.embedded_coraza is not None
            and self.embedded_coraza.enabled
            and not (
                event.coraza.evaluated
                or event.coraza.total_score > 0
                or event.coraza.matched_rules
                or event.coraza.blocked
                or event.coraza.listed_block
            )
        ):
            cz_sig, _emb_status, emb_rs = self.embedded_coraza.evaluate(
                event,
                decompressed_body=decompressed_body,
            )
            event.coraza = cz_sig
        payload_score, payload_reasons, payload_inspected = self.payload_engine.score_detailed(
            event,
            body_override=decompressed_body,
        )
        crs_score, crs_reasons = self.crs_disambiguator.score(
            event,
            recent_4xx_rate=recent_4xx_rate,
            recent_crs_hits=recent_crs_hits,
            payload_ml_score=payload_score,
            payload_ml_inspected=payload_inspected,
        )
        hard_p_req, soft_p_req, proto_req_reasons, had_env_dev_proc = self.protocol_engine.score_request(
            event,
            host_model,
            payload_score=payload_score,
            crs_score=crs_score,
            decompressed_ok=dec_ok,
        )
        waf_body_sc = 0.0
        if emb_rs:
            proto_req_reasons = proto_req_reasons + emb_rs
            waf_body_sc, emb_static_sc = self._split_embedded_reasons(emb_rs)
            hard_p_req = max(hard_p_req, emb_static_sc)
        eff_crs = self._compute_effective_crs(
            event,
            crs_score=crs_score,
            payload_score=payload_score,
            hard_p=hard_p_req,
            soft_p=soft_p_req,
            had_env_dev=bool(had_env_dev_proc),
        )
        if (
            eff_crs == 0
            and event.client_kind not in ("internal", "regular")
            and event.status in (401, 403, 404)
            and _RECON_PROBE_PATH_RE.search(event.path)
        ):
            eff_crs = 4
        burst_score, burst_reasons = self.burst_tracker.score_and_update(
            event,
            effective_crs_score=eff_crs,
            host_5xx_rate=host_model.baseline_5xx_rate(),
        )
        ueba_score, ueba_reasons = self.ueba_engine.score_and_update(event, persist=True)
        hard_p_resp, soft_p_resp, proto_resp_reasons = self.protocol_engine.score_response(
            event,
            host_model,
            had_envelope_deviations=False,
        )
        hard_p = max(hard_p_req, hard_p_resp)
        soft_p = max(soft_p_req, soft_p_resp)
        q_score, q_reasons = self.active_defense.check_quarantine(event)
        c_score, c_reasons = self.active_defense.check_canary_request(event)
        cm_hard, cm_soft, cm_reasons = self.active_defense.check_cohort_mitigation(event)
        had_bad = bool(
            event.coraza.blocked
            or event.coraza.listed_block
            or crs_score >= self.cfg.alert_score_threshold
            or payload_score >= self.cfg.alert_score_threshold
            or burst_score >= self.cfg.alert_score_threshold
            or hard_p >= self.cfg.alert_score_threshold
        )
        obs_hard, obs_soft, coh_reasons = self._handle_cohort_observation(
            event,
            host_model=host_model,
            had_bad_signal=had_bad,
        )
        coh_hard = max(cm_hard, obs_hard)
        coh_soft = max(cm_soft, obs_soft)

        ad_score = max(q_score, c_score)
        cap_score, cap_reasons = self.capability_tracker.score_request(event)

        reasons = (
            crs_reasons
            + burst_reasons
            + payload_reasons
            + ueba_reasons
            + proto_req_reasons
            + proto_resp_reasons
            + q_reasons
            + c_reasons
            + cm_reasons
            + coh_reasons
            + cap_reasons
        )
        enforced, intended, risk_score, reasons, explain = self._finalize_decision(
            event,
            prev_route=prev_route,
            crs_score=crs_score,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=payload_score,
            reasons=reasons,
            protocol_score=hard_p,
            soft_protocol_score=soft_p,
            capability_score=cap_score,
            active_defense_score=ad_score,
            cohort_score=coh_hard,
            soft_cohort_score=coh_soft,
            waf_body_score=waf_body_sc,
        )

        eff_cfg = self.cfg.effective_for(event) if self.cfg.profiles else self.cfg
        if (
            intended == DecisionTier.STEP_UP
            and max(crs_score, payload_score, hard_p, waf_body_sc, cap_score, ad_score, coh_hard) < eff_cfg.alert_score_threshold
            and self.active_defense.has_valid_clearance(event)
        ):
            explain["override"] = f"{intended.value} lifted to allow: valid step-up clearance"
            intended = DecisionTier.ALLOW
            enforced = DecisionTier.ALLOW

        self.decision_history.record(
            DecisionSnapshot(
                ts=float(event.ts),
                host=event.host.lower(),
                method=event.method.upper(),
                path=event.path,
                route_template=event.route_template,
                client_ip=event.client_ip,
                client_kind=event.client_kind,
                actor_id=event.actor_id,
                prev_route=prev_route,
                coraza_total_score=int(event.coraza.total_score),
                coraza_blocked=bool(event.coraza.blocked),
                coraza_listed_block=bool(event.coraza.listed_block),
                crs_score=crs_score,
                burst_score=burst_score,
                ueba_score=ueba_score,
                payload_score=payload_score,
                protocol_score=hard_p,
                soft_protocol_score=soft_p,
                capability_score=cap_score,
                active_defense_score=ad_score,
                soft_active_defense_score=0.0,
                cohort_score=coh_hard,
                soft_cohort_score=coh_soft,
                waf_body_score=waf_body_sc,
                reasons=tuple((r.engine, r.code, float(r.score)) for r in reasons) if reasons else (),
                is_benign=(
                    event.status < 400
                    and not (event.coraza.blocked or event.coraza.listed_block)
                    and intended == DecisionTier.ALLOW
                ),
                enforced_tier=enforced.value,
                intended_tier=intended.value,
            )
        )

        self.capability_tracker.observe_response(event, response_body=event.response_body)

        # Learn benign route shapes online when clearly clean
        if intended == DecisionTier.ALLOW and event.status < 400:
            self.route_baselines.observe_benign(event)
            if eff_crs == 0 and not is_static_asset(event.method, event.path, event.query):
                self.backtest_gate.record_benign(event)
            if event.client_kind in ("internal", "regular") and event.extracted_resource_id:
                n_ids = self.burst_tracker.distinct_route_ids(event.client_ip, event.route_template, event.ts)
                if n_ids > 0:
                    self.route_baselines.observe_actor_route_ids(event.host, event.route_template, n_ids)
        self._update_earned_trust(event, intended, effective_crs_score=eff_crs)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        self.total_events += 1
        self.tier_counts[enforced.value] = self.tier_counts.get(enforced.value, 0) + 1
        self.intended_counts[intended.value] = self.intended_counts.get(intended.value, 0) + 1
        if intended != DecisionTier.ALLOW:
            for r in reasons:
                self.reason_counts[r.code] = self.reason_counts.get(r.code, 0) + 1
        self._latencies_ms.append(latency_ms)

        return Decision(
            explain=explain,
            tier=enforced,
            intended_tier=intended,
            risk_score=risk_score,
            crs_score=crs_score,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=payload_score,
            entity_key=event.entity_key,
            host=event.host,
            route_template=event.route_template,
            reasons=reasons,
            shadow_mode=eff_cfg.shadow_mode,
            latency_ms=latency_ms,
            event_ts=event.ts,
            client_ip=event.client_ip,
            actor_id=event.actor_id,
            request_id=event.request_id,
            protocol_score=max(hard_p, soft_p, waf_body_sc),
            geo=event.geo,
            method=event.method,
            user_agent=event.user_agent,
            client_kind=event.client_kind,
            trace_id=event.trace_id,
            raw_path=event.path,
            raw_query=event.query,
            coraza_rules=[r[0] for r in event.coraza.matched_rules],
            coraza_matched_data=event.coraza.matched_data[0] if event.coraza.matched_data else "",
            capability_score=cap_score,
            active_defense_score=max(ad_score, coh_hard),
        )

    def _handle_cohort_observation(
        self,
        event: RequestEvent,
        *,
        host_model: object,
        had_bad_signal: bool,
    ) -> tuple[float, float, list[Reason]]:
        coh_score, coh_reasons, coh_pred, coh_act, snap = self.cohort_engine.observe_and_score(
            event,
            host_model=host_model,  # type: ignore[arg-type]
            had_bad_signal=had_bad_signal,
        )
        if coh_pred is None:
            return 0.0, 0.0, coh_reasons
        dom_ref = (
            snap.to_ref_summary(
                event.host,
                event.ts,
                country=(event.geo.country if event.geo else ""),
                is_dc=bool(event.geo and event.geo.is_vpn_or_dc),
            )
            if snap is not None
            else event
        )
        bt = self.backtest_gate.gate_mitigation(coh_pred, ref_event=dom_ref, desired_action=coh_act)
        if coh_reasons:
            coh_reasons[0].detail += (
                f" [backtest={bt.benign_matches}/{bt.total_benign_checked} benign, "
                f"narrowed={bt.narrowed}, action={bt.recommended_action}]"
            )
        if snap is not None:
            self.summarizer.submit(
                CampaignBrief(
                    ts=float(event.ts),
                    host=event.host.lower(),
                    cohort_label=snap.cohort_label,
                    trigger_reason=snap.trigger_reason,
                    distinct_ips=snap.distinct_ips,
                    total_events=snap.total_events,
                    err_4xx=snap.err_4xx,
                    err_5xx=snap.err_5xx,
                    bad_signals=snap.bad_signals,
                    dominant_path_prefix=snap.dominant_path_prefix,
                    dominant_method=snap.dominant_method,
                    predicate=bt.predicate.to_dict(),
                    backtest_benign_matches=bt.benign_matches,
                    backtest_benign_total=bt.total_benign_checked,
                    backtest_narrowed=bt.narrowed,
                    recommended_action=bt.recommended_action,
                )
            )
        if bt.recommended_action == "block":
            self.active_defense.activate_cohort_mitigation(
                bt.predicate, action="block", now_ts=event.ts, detail=bt.reason
            )
            return coh_score, 0.0, coh_reasons
        if bt.recommended_action == "step_up":
            self.active_defense.activate_cohort_mitigation(
                bt.predicate, action="step_up", now_ts=event.ts, detail=bt.reason
            )
            return 0.0, min(coh_score, 0.64), coh_reasons
        return 0.0, min(coh_score, 0.42), coh_reasons

    def persist_state_snapshots(self, now_ts: float | None = None) -> None:
        if not self.ueba_engine.store._is_memory:
            snap = self.backtest_gate.buffer.snapshot_dict(max_per_host=256)
            self.ueba_engine.store.set_kv("backtest_ring_v1", json.dumps(snap), commit=False)
            cohorts = self.active_defense.export_active_cohorts(now_ts=now_ts)
            self.ueba_engine.store.set_kv("cohort_mitigations_v1", json.dumps(cohorts), commit=False)
            promoted = [
                [ip_v, host_v, rec[0], rec[1], rec[2] if len(rec) >= 3 else 0]
                for (ip_v, host_v), rec in self._earned_regular.items()
                if rec[1] == 0 and (rec[0] >= 10 or (len(rec) >= 3 and rec[2] >= 25))
            ][-10_000:]
            self.ueba_engine.store.set_kv("earned_regular_v1", json.dumps(promoted), commit=True)

    def persist_backtest_ring(self) -> None:
        self.persist_state_snapshots()

    def checkpoint(self, now_ts: float | None = None) -> None:
        self.persist_state_snapshots(now_ts=now_ts)
        self.ueba_engine.store.checkpoint_wal()

    def close(self) -> None:
        self.checkpoint()
        self.summarizer.close()
        self.ueba_engine.store.close()

    def prometheus_metrics(self) -> str:
        lats = sorted(self._latencies_ms)
        p50 = lats[len(lats) // 2] if lats else 0.0
        p99 = lats[min(len(lats) - 1, int(len(lats) * 0.99))] if lats else 0.0
        lines = [
            "# HELP mtawaf_events_total Total HTTP/WAF events processed",
            "# TYPE mtawaf_events_total counter",
            f"mtawaf_events_total {self.total_events}",
            "# HELP mtawaf_latency_p50_ms Median processing latency in ms",
            "# TYPE mtawaf_latency_p50_ms gauge",
            f"mtawaf_latency_p50_ms {p50:.3f}",
            "# HELP mtawaf_latency_p99_ms p99 processing latency in ms",
            "# TYPE mtawaf_latency_p99_ms gauge",
            f"mtawaf_latency_p99_ms {p99:.3f}",
        ]
        for tier, cnt in self.intended_counts.items():
            lines.append(f'mtawaf_intended_decisions_total{{tier="{tier}"}} {cnt}')
        if self.reason_counts:
            lines.append("# HELP mtawaf_reason_code_total Non-allow detection reason counts")
            lines.append("# TYPE mtawaf_reason_code_total counter")
            for code in sorted(self.reason_counts):
                lines.append(f'mtawaf_reason_code_total{{code="{code}"}} {self.reason_counts[code]}')
        def _esc_lbl(val: str) -> str:
            return val.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')

        if self.suppressed_by_exception:
            lines.append("# HELP mtawaf_exceptions_suppressed_total Findings suppressed or downgraded by exception rules")
            lines.append("# TYPE mtawaf_exceptions_suppressed_total counter")
            for rule_name in sorted(self.suppressed_by_exception):
                lines.append(f'mtawaf_exceptions_suppressed_total{{rule="{_esc_lbl(rule_name)}"}} {self.suppressed_by_exception[rule_name]}')
        if self.profile_decisions:
            lines.append("# HELP mtawaf_profile_decisions_total Decisions evaluated under a matching PolicyProfile")
            lines.append("# TYPE mtawaf_profile_decisions_total counter")
            for prof_name, tier in sorted(self.profile_decisions):
                lines.append(
                    f'mtawaf_profile_decisions_total{{profile="{_esc_lbl(prof_name)}",tier="{_esc_lbl(tier)}"}} '
                    f"{self.profile_decisions[(prof_name, tier)]}"
                )
        lines.extend([
            "# HELP mtawaf_config_info Active configuration bundle metadata",
            "# TYPE mtawaf_config_info gauge",
            f'mtawaf_config_info{{sha256="{_esc_lbl(self.cfg.config_sha256)}",preset="{_esc_lbl(self.cfg.preset or "none")}",overrides="{self.cfg.overrides_count}"}} 1',
        ])
        inspected = int(getattr(self.payload_engine, "events_inspected", 0))
        budget_exceeded = int(getattr(self.payload_engine, "budget_exceeded_requests", 0))
        onnx_infs = int(getattr(getattr(self.payload_engine, "model", None), "inferences", 0))
        onnx_hits = int(getattr(getattr(self.payload_engine, "model", None), "cache_hits", 0))
        lines.extend([
            "# HELP mtawaf_payload_ml_inspected_total Events inspected by Engine 3 Payload ML",
            "# TYPE mtawaf_payload_ml_inspected_total counter",
            f"mtawaf_payload_ml_inspected_total {inspected}",
            "# HELP mtawaf_payload_ml_budget_exceeded_total Requests where Engine 3 hit per-request inference budget",
            "# TYPE mtawaf_payload_ml_budget_exceeded_total counter",
            f"mtawaf_payload_ml_budget_exceeded_total {budget_exceeded}",
            "# HELP mtawaf_payload_ml_onnx_inferences_total Raw ONNX inferences executed",
            "# TYPE mtawaf_payload_ml_onnx_inferences_total counter",
            f"mtawaf_payload_ml_onnx_inferences_total {onnx_infs}",
            "# HELP mtawaf_payload_ml_cache_hits_total Payload ML LRU cache hits",
            "# TYPE mtawaf_payload_ml_cache_hits_total counter",
            f"mtawaf_payload_ml_cache_hits_total {onnx_hits}",
            f"mtawaf_capability_granted_total {self.capability_tracker.capabilities_granted_total}",
            f"mtawaf_capability_bola_total {self.capability_tracker.bola_detections_total}",
            f"mtawaf_active_defense_canary_hits_total {self.active_defense.canary_hits_total}",
            f"mtawaf_active_defense_pow_issued_total {self.active_defense.pow_issued_total}",
            f"mtawaf_active_defense_pow_passed_total {self.active_defense.pow_passed_total}",
            f"mtawaf_cohort_campaigns_detected_total {self.cohort_engine.campaigns_detected_total}",
            f"mtawaf_cohort_mitigations_activated_total {self.active_defense.cohort_mitigations_activated_total}",
            f"mtawaf_cohort_mitigations_hits_total {self.active_defense.cohort_mitigations_hits_total}",
            f"mtawaf_backtest_evals_total {self.backtest_gate.evals_total}",
            f"mtawaf_backtest_narrowed_total {self.backtest_gate.narrowed_total}",
            f"mtawaf_backtest_rejected_total {self.backtest_gate.rejected_total}",
            f"mtawaf_summarizer_briefs_total {self.summarizer.briefs_total}",
        ])
        return "\n".join(lines) + "\n"
