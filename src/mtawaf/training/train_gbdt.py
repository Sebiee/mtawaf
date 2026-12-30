"""Local CPU trainer for the payload model, plus pure-NumPy ROC metrics."""

from __future__ import annotations

import numpy as np

from mtawaf.engines.payload_ml import PureNumpyCharPayloadModel
from mtawaf.normalizer import extract_payload_leaves
from mtawaf.schema import RequestEvent


def _roc_auc_numpy(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Exact Mann-Whitney U ROC-AUC in pure NumPy (zero sklearn dependency)."""
    pos = scores[y_true == 1]
    neg = scores[y_true == 0]
    if len(pos) == 0 or len(neg) == 0:
        return 0.5
    # Vectorized pairwise comparison with 0.5 for ties
    diff = pos[:, None] - neg[None, :]
    return float(((diff > 0).sum() + 0.5 * (diff == 0).sum()) / (len(pos) * len(neg)))


def _recall_at_fpr_numpy(y_true: np.ndarray, scores: np.ndarray, target_fpr: float = 0.001) -> float:
    neg = np.sort(scores[y_true == 0])
    pos = scores[y_true == 1]
    if len(neg) == 0 or len(pos) == 0:
        return 0.0
    thr = float(np.quantile(neg, max(0.0, min(1.0, 1.0 - target_fpr))))
    return float((pos >= thr).mean())


def train_local_models(train_events: list[RequestEvent]) -> PureNumpyCharPayloadModel:
    """Train the char payload model on extracted leaves of labeled training events."""
    texts: list[str] = []
    labels: list[int] = []
    for ev in train_events:
        if ev.label not in {"benign", "attack"}:
            continue
        is_payload_atk = ev.label == "attack" and ev.attack_type in {"l7_bypass", "l7_pl1", "sqli", "xss", "ssti", "cmdi", "lfi"}
        leaves = extract_payload_leaves(ev, max_leaves=8)
        for zone, val in leaves:
            if "User-Agent" in zone and len(val) < 80:
                continue
            texts.append(val)
            labels.append(1 if is_payload_atk else 0)

    payload_model = PureNumpyCharPayloadModel(hash_dim=512)
    if texts and any(labels) and not all(labels):
        payload_model.fit(texts, labels, epochs=220, lr=0.5, l2=1e-3)
    return payload_model
