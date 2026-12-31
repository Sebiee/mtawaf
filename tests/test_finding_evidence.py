"""Every finding says exactly why: evidence on each reason, and how the tier was chosen."""

from __future__ import annotations

import ast
import json
import threading
import time
from collections import OrderedDict
from pathlib import Path

from mtawaf.engines.payload_ml import OnnxBytePayloadModel, PayloadMlEngine
from mtawaf.policy import PolicyConfig, combine_decision
from mtawaf.schema import DecisionTier, RequestEvent

SRC = Path(__file__).resolve().parents[1] / "src" / "mtawaf"


def test_every_reason_in_the_source_carries_evidence():
    missing = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Reason":
                if not any(kw.arg == "evidence" for kw in node.keywords):
                    missing.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert not missing, f"Reason(...) without evidence=: {missing}"


class _WindowModel(OnnxBytePayloadModel):
    """The ONNX model's windowing with a stand-in scorer (no ONNX file)."""

    def __init__(self) -> None:  # noqa: D107 - skip loading a model
        self.max_bytes = 512
        self.model_sha256 = "0123456789abcdef"
        self.alert_threshold = None
        self.block_threshold = None
        self._cache_lock = threading.Lock()
        self._cache_size = 0
        self._cache = OrderedDict()
        self.inferences = 0
        self.cache_hits = 0

    def _score_window_counted(self, key: str) -> tuple[float, bool]:
        self.inferences += 1
        return (0.99 if "<script>" in key else 0.02), True


def test_payload_window_is_the_one_that_scored_not_the_leaf_start():
    m = _WindowModel()
    text = "a" * 1500 + "<script>alert(document.cookie)</script>" + "b" * 1500
    r = m.score_windows(text)
    assert r["best"] == 0.99
    assert r["best_offset"] > 0
    assert "<script>" in r["best_window"]
    assert len(r["best_window"].encode()) <= 512
    assert [w[0] for w in r["windows"]][:2] == [0, len(text) - 512]


def test_payload_reason_evidence_names_zone_offset_and_window():
    eng = PayloadMlEngine({"enabled": True, "alert_threshold": 0.6, "block_threshold": 0.9}, model=_WindowModel())
    body = json.dumps({"comment": "a" * 1500 + "<script>alert(document.cookie)</script>" + "b" * 1500})
    ev = RequestEvent(ts=time.time(), client_ip="198.51.100.9", method="POST", host="app.example.org",
                      path="/api/notes", headers={"content-type": "application/json"}, body=body)
    score, reasons = eng.score(ev)
    assert reasons, "the script tag deep in the body should be found"
    e = reasons[0].evidence
    assert "<script>" in e["window"]
    assert e["window_offset"] > 0 and e["leaf_len"] > 512
    assert e["raw_prob"] == 0.99 and e["alert_threshold"] == 0.6
    assert e["zone"] and e["leaves"][0]["zone"] == e["zone"]
    assert "<script>" in reasons[0].sample
    assert reasons[0].to_dict()["evidence"]["window_offset"] == e["window_offset"]


def _ev(kind: str = "other") -> RequestEvent:
    return RequestEvent(ts=time.time(), client_ip="203.0.113.5", method="GET", host="app.example.org",
                        path="/x", client_kind=kind)


def test_explain_names_the_rule_driver_and_threshold():
    cfg = PolicyConfig(shadow_mode=True)
    ex: dict = {}
    enforced, intended, _ = combine_decision(cfg, _ev(), burst_score=0.75, ueba_score=0.3,
                                             payload_score=0.1, reasons=[], explain=ex)
    assert intended == DecisionTier.THROTTLE and enforced == DecisionTier.ALLOW
    assert ex["rule"] == "burst_ge_throttle" and ex["driver"] == "burst_abuse"
    assert ex["value"] == 0.75 and ex["threshold"] == cfg.throttle_score_threshold
    assert ex["not_enforced"] == "shadow_mode"
    assert ex["scores"] == {"burst_abuse": 0.75, "ueba": 0.3, "payload_ml": 0.1}


def test_explain_records_the_internal_cap():
    cfg = PolicyConfig(shadow_mode=False)
    ex: dict = {}
    _, intended, _ = combine_decision(cfg, _ev("internal"), burst_score=0.75, ueba_score=0.0,
                                      payload_score=0.0, reasons=[], explain=ex)
    assert intended == DecisionTier.ALERT
    assert ex["rule"] == "burst_ge_throttle" and ex["driver"] == "burst_abuse" and ex["rule_tier"] == "throttle"
    assert ex["cap"] == "internal_capped_at_alert"


def test_internal_client_is_blocked_on_attack_evidence():
    cfg = PolicyConfig(shadow_mode=False)
    ex: dict = {}
    _, intended, _ = combine_decision(cfg, _ev("internal"), burst_score=0.0, ueba_score=0.0,
                                      payload_score=0.95, reasons=[], explain=ex)
    assert intended == DecisionTier.BLOCK
    assert ex["rule"] == "exploit_ge_block" and ex["driver"] == "payload_ml" and not ex.get("cap")
    # Below the block threshold the evidence is not strong enough: capped as before.
    ex2: dict = {}
    _, intended2, _ = combine_decision(cfg, _ev("internal"), burst_score=0.0, ueba_score=0.0,
                                       payload_score=0.75, reasons=[], explain=ex2)
    assert intended2 == DecisionTier.ALERT and ex2["cap"] == "internal_capped_at_alert"
