"""Zero-shot evaluation of mtawaf Engine 3 ONNX against third-party OWASP CRS v4 regression tests."""

from __future__ import annotations

import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import yaml

from mtawaf.engines.payload_ml import OnnxBytePayloadModel
from mtawaf.training.train_gbdt import _recall_at_fpr_numpy, _roc_auc_numpy

_TARGET_FAMILIES: dict[str, str] = {
    "930": "LFI / Path Traversal",
    "931": "RFI / SSRF",
    "932": "RCE / Command Injection",
    "933": "PHP Injection",
    "934": "Node / SSTI / Generic",
    "941": "XSS",
    "942": "SQLi",
    "944": "Java / Log4Shell",
}

_BORING_HEADERS = {"host", "accept", "content-type", "content-length", "connection", "user-agent"}


def _extract_crs_stage_text(inp: dict[str, Any]) -> str:
    uri = str(inp.get("uri") or "")
    data = inp.get("data")
    body = ""
    if isinstance(data, list):
        body = "&".join(str(x) for x in data)
    elif data is not None:
        body = str(data)

    candidates: list[str] = []
    if "?" in uri:
        q = uri.split("?", 1)[1]
        if q:
            candidates.append(urllib.parse.unquote_plus(q))
    elif uri and uri != "/":
        candidates.append(urllib.parse.unquote_plus(uri))
    if body:
        candidates.append(urllib.parse.unquote_plus(body))

    headers = inp.get("headers") or {}
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            if str(hk).lower() not in _BORING_HEADERS and hv:
                candidates.append(str(hv))

    # Pick longest non-trivial candidate
    best = max(candidates, key=len, default="").strip()
    return best


def load_owasp_crs_regression_samples(crs_dir: str | Path, max_per_family: int = 400) -> list[dict[str, Any]]:
    """Parse official OWASP CRS v4 YAML regression tests into labeled (text, label, family) samples."""
    root = Path(crs_dir) / "tests" / "regression" / "tests"
    if not root.exists():
        raise FileNotFoundError(f"OWASP CRS regression test directory not found: {root}")

    samples: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    fam_counts: dict[str, int] = defaultdict(int)

    for yml_path in sorted(root.rglob("9*.yaml")):
        stem = yml_path.name
        fam = stem[:3]
        if fam not in _TARGET_FAMILIES:
            continue
        try:
            doc = yaml.safe_load(yml_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue

        for test in doc.get("tests") or []:
            if fam_counts[fam] >= max_per_family:
                break
            for st_wrap in test.get("stages") or []:
                stage = st_wrap.get("stage", st_wrap) if isinstance(st_wrap, dict) else {}
                inp = stage.get("input") or {}
                out = stage.get("output") or {}
                if not isinstance(inp, dict) or not isinstance(out, dict):
                    continue

                log_blk = out.get("log") or {}
                expect_ids = log_blk.get("expect_ids") or []
                no_expect_ids = log_blk.get("no_expect_ids") or []
                log_contains = out.get("log_contains")
                no_log_contains = out.get("no_log_contains")
                status = out.get("status")

                if expect_ids or log_contains or status == 403:
                    label = 1
                elif no_expect_ids or no_log_contains:
                    label = 0
                else:
                    continue

                text = _extract_crs_stage_text(inp)
                if len(text) < 4:
                    continue
                key = (fam, text[:512], label)
                if key in seen:
                    continue
                seen.add(key)
                fam_counts[fam] += 1
                samples.append(
                    {
                        "family": fam,
                        "family_name": _TARGET_FAMILIES[fam],
                        "label": label,
                        "text": text[:1024],
                        "source": str(yml_path.relative_to(root)),
                    }
                )
    return samples


def evaluate_onnx_zero_shot(samples: list[dict[str, Any]], payload_model_path: str | Path) -> dict[str, Any]:
    """Score third-party samples zero-shot using an already-trained ONNX bundle."""
    model = OnnxBytePayloadModel(payload_model_path, cache_size=0)
    cal_thr = float(model.alert_threshold or 0.96772)

    y_true = np.asarray([s["label"] for s in samples], dtype=np.int64)
    probs = np.asarray([model.predict_proba(s["text"]) for s in samples], dtype=np.float64)

    auc = _roc_auc_numpy(y_true, probs)
    rec_1pct = _recall_at_fpr_numpy(y_true, probs, target_fpr=0.01)
    rec_01pct = _recall_at_fpr_numpy(y_true, probs, target_fpr=0.001)

    atk_mask = y_true == 1
    ben_mask = y_true == 0
    rec_at_cal = float((probs[atk_mask] >= cal_thr).mean()) if atk_mask.any() else 0.0
    fpr_at_cal = float((probs[ben_mask] >= cal_thr).mean()) if ben_mask.any() else 0.0
    rec_at_05 = float((probs[atk_mask] >= 0.50).mean()) if atk_mask.any() else 0.0
    fpr_at_05 = float((probs[ben_mask] >= 0.50).mean()) if ben_mask.any() else 0.0

    by_family: dict[str, dict[str, Any]] = {}
    for fam, fname in _TARGET_FAMILIES.items():
        idxs = [i for i, s in enumerate(samples) if s["family"] == fam]
        if not idxs:
            continue
        fy = y_true[idxs]
        fp = probs[idxs]
        fa = fy == 1
        fb = fy == 0
        by_family[f"{fam} ({fname})"] = {
            "total": len(idxs),
            "attacks": int(fa.sum()),
            "benign": int(fb.sum()),
            "recall_at_05": round(float((fp[fa] >= 0.50).mean()), 4) if fa.any() else None,
            "recall_at_cal": round(float((fp[fa] >= cal_thr).mean()), 4) if fa.any() else None,
            "benign_fpr_at_cal": round(float((fp[fb] >= cal_thr).mean()), 4) if fb.any() else None,
        }

    missed = [
        {"family": s["family"], "prob": round(float(p), 4), "text": s["text"][:100]}
        for s, p in sorted(zip(samples, probs), key=lambda sp: sp[1])
        if s["label"] == 1 and p < 0.50
    ][:6]
    fps = [
        {"family": s["family"], "prob": round(float(p), 4), "text": s["text"][:100]}
        for s, p in sorted(zip(samples, probs), key=lambda sp: -sp[1])
        if s["label"] == 0 and p >= cal_thr
    ][:6]

    return {
        "total_samples": len(samples),
        "attacks": int(atk_mask.sum()),
        "benign": int(ben_mask.sum()),
        "calibrated_threshold": cal_thr,
        "roc_auc": round(auc, 5),
        "recall_at_1pct_fpr": round(rec_1pct, 4),
        "recall_at_0_1pct_fpr": round(rec_01pct, 4),
        "recall_at_cal_thr": round(rec_at_cal, 4),
        "benign_fpr_at_cal_thr": round(fpr_at_cal, 4),
        "recall_at_0_50": round(rec_at_05, 4),
        "benign_fpr_at_0_50": round(fpr_at_05, 4),
        "by_family": by_family,
        "sample_missed_attacks": missed,
        "sample_benign_fps": fps,
    }


def format_public_benchmark_report(rep: dict[str, Any]) -> str:
    lines = [
        "\n=== mtawaf Zero-Shot Benchmark on Official OWASP CRS v4 Regression Suite ===",
        f"Samples: {rep['total_samples']} ({rep['attacks']} attacks, {rep['benign']} benign FP tests)",
        f"Zero-Shot ROC-AUC: {rep['roc_auc']:.5f} | Recall@1%FPR: {rep['recall_at_1pct_fpr']*100:.2f}% | Recall@0.1%FPR: {rep['recall_at_0_1pct_fpr']*100:.2f}%",
        f"At Calibrated Thr ({rep['calibrated_threshold']:.5f}): Attack Recall={rep['recall_at_cal_thr']*100:.2f}% | Benign FPR={rep['benign_fpr_at_cal_thr']*100:.2f}%",
        f"At Raw Thr (0.50000):               Attack Recall={rep['recall_at_0_50']*100:.2f}% | Benign FPR={rep['benign_fpr_at_0_50']*100:.2f}%",
        "\nPer-Family Breakdown:",
    ]
    for fam, st in rep["by_family"].items():
        r05 = f"{st['recall_at_05']*100:5.1f}%" if st["recall_at_05"] is not None else "  n/a "
        rcal = f"{st['recall_at_cal']*100:5.1f}%" if st["recall_at_cal"] is not None else "  n/a "
        bfpr = f"{st['benign_fpr_at_cal']*100:5.2f}%" if st["benign_fpr_at_cal"] is not None else "  n/a  "
        lines.append(
            f"  - {fam:32s} atk={st['attacks']:3d} ben={st['benign']:3d} | Rec@0.5={r05} | Rec@Cal={rcal} | BenFPR@Cal={bfpr}"
        )
    if rep.get("sample_missed_attacks"):
        lines.append("\nSample Zero-Shot Misses (blind spots to learn from):")
        for m in rep["sample_missed_attacks"]:
            lines.append(f"  - [{m['family']}] p={m['prob']:.4f} {m['text']}")
    if rep.get("sample_benign_fps"):
        lines.append("\nSample Benign FPs at Calibrated Threshold:")
        for fp in rep["sample_benign_fps"]:
            lines.append(f"  - [{fp['family']}] p={fp['prob']:.4f} {fp['text']}")
    return "\n".join(lines)
