"""Small pure-NumPy gradient-boosted tree ensemble used by the offline-trained scorers."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import numpy as np


class PureNumpyBooster:
    """Lightweight pure-NumPy gradient-boosted stump/tree ensemble (binary log-loss)."""

    def __init__(
        self,
        n_estimators: int = 80,
        learning_rate: float = 0.15,
        max_depth: int = 1,
        min_leaf: int = 8,
        l2_reg: float = 1.0,
    ) -> None:
        self.n_estimators = n_estimators
        self.learning_rate = learning_rate
        self.max_depth = max(1, int(max_depth))
        self.min_leaf = max(1, int(min_leaf))
        self.l2_reg = float(l2_reg)
        self.base_logit: float = 0.0
        self.stumps: list[tuple[int, float, float, float]] = []  # (feat_idx, thr, left_val, right_val)
        # Flat list of nodes per tree when max_depth > 1:
        # internal node: (feat_idx, thr, left_node_idx, right_node_idx)
        # leaf node: (-1, leaf_val, -1, -1)
        self.trees: list[list[tuple[int, float, int, int]]] = []

    def _fit_tree(
        self,
        x: np.ndarray,
        grad: np.ndarray,
        hess: np.ndarray,
    ) -> list[tuple[int, float, int, int]]:
        nodes: list[tuple[int, float, int, int]] = []
        n_feats = x.shape[1]
        l2 = self.l2_reg
        min_leaf = self.min_leaf

        def _build(idx: np.ndarray, depth: int) -> int:
            g_sum = float(grad[idx].sum())
            h_sum = float(hess[idx].sum())
            leaf_val = g_sum / (h_sum + l2)
            if depth >= self.max_depth or len(idx) < 2 * min_leaf:
                nid = len(nodes)
                nodes.append((-1, leaf_val, -1, -1))
                return nid

            parent_gain = (g_sum * g_sum) / (h_sum + l2)
            best_gain = parent_gain + 1e-6
            best_split: tuple[int, float, np.ndarray, np.ndarray] | None = None
            x_sub = x[idx]
            g_sub = grad[idx]
            h_sub = hess[idx]

            for j in range(n_feats):
                col = x_sub[:, j]
                c_min = float(col.min())
                c_max = float(col.max())
                if c_max - c_min <= 1e-12:
                    continue
                qs = np.unique(np.quantile(col, np.linspace(0.05, 0.95, 13)))
                for thr in qs:
                    left_mask = col <= thr
                    n_left = int(left_mask.sum())
                    n_right = len(idx) - n_left
                    if n_left < min_leaf or n_right < min_leaf:
                        continue
                    gl = float(g_sub[left_mask].sum())
                    hl = float(h_sub[left_mask].sum())
                    gr = g_sum - gl
                    hr = h_sum - hl
                    gain = (gl * gl) / (hl + l2) + (gr * gr) / (hr + l2)
                    if gain > best_gain:
                        best_gain = gain
                        best_split = (j, float(thr), idx[left_mask], idx[~left_mask])

            if best_split is None:
                nid = len(nodes)
                nodes.append((-1, leaf_val, -1, -1))
                return nid

            j, thr, left_idx, right_idx = best_split
            nid = len(nodes)
            nodes.append((j, thr, -1, -1))
            l_id = _build(left_idx, depth + 1)
            r_id = _build(right_idx, depth + 1)
            nodes[nid] = (j, thr, l_id, r_id)
            return nid

        _build(np.arange(x.shape[0]), 0)
        return nodes

    @staticmethod
    def _eval_tree_vec(tree: list[tuple[int, float, int, int]], x: np.ndarray) -> np.ndarray:
        out = np.empty(x.shape[0], dtype=np.float64)
        for i in range(x.shape[0]):
            nid = 0
            row = x[i]
            while True:
                j, thr, l_id, r_id = tree[nid]
                if j < 0:
                    out[i] = thr
                    break
                nid = l_id if row[j] <= thr else r_id
        return out

    def fit(self, x: np.ndarray, y: np.ndarray) -> "PureNumpyBooster":
        x = np.asarray(x, dtype=np.float64)
        y = np.asarray(y, dtype=np.float64)
        pos_rate = float(np.clip(y.mean(), 1e-4, 1.0 - 1e-4))
        self.base_logit = math.log(pos_rate / (1.0 - pos_rate))
        f = np.full(len(y), self.base_logit, dtype=np.float64)
        self.stumps = []
        self.trees = []

        if self.max_depth > 1:
            for _ in range(self.n_estimators):
                p = 1.0 / (1.0 + np.exp(-np.clip(f, -20.0, 20.0)))
                grad = y - p
                hess = np.maximum(p * (1.0 - p), 1e-4)
                tree = self._fit_tree(x, grad, hess)
                if len(tree) == 1 and tree[0][0] < 0 and abs(tree[0][1]) < 1e-8:
                    break
                self.trees.append(tree)
                f += self.learning_rate * self._eval_tree_vec(tree, x)
            return self

        n_feats = x.shape[1]
        for _ in range(self.n_estimators):
            p = 1.0 / (1.0 + np.exp(-np.clip(f, -20.0, 20.0)))
            grad = y - p
            hess = np.maximum(p * (1.0 - p), 1e-4)

            best_gain = -1.0
            best_stump: tuple[int, float, float, float] | None = None

            for j in range(n_feats):
                col = x[:, j]
                qs = np.unique(np.quantile(col, np.linspace(0.05, 0.95, 11)))
                for thr in qs:
                    left = col <= thr
                    right = ~left
                    if not left.any() or not right.any():
                        continue
                    gl = float(grad[left].sum())
                    hl = float(hess[left].sum()) + self.l2_reg
                    gr = float(grad[right].sum())
                    hr = float(hess[right].sum()) + self.l2_reg
                    gain = (gl * gl) / hl + (gr * gr) / hr
                    if gain > best_gain:
                        best_gain = gain
                        best_stump = (j, float(thr), gl / hl, gr / hr)

            if best_stump is None:
                break
            j, thr, lv, rv = best_stump
            self.stumps.append(best_stump)
            step = np.where(x[:, j] <= thr, lv, rv)
            f += self.learning_rate * step
        return self

    def predict_one(self, feats: Any) -> float:
        """Pure-Python single-row probability prediction (zero NumPy allocation, <5 us)."""
        f = self.base_logit
        lr = self.learning_rate
        if self.trees:
            for tree in self.trees:
                nid = 0
                while True:
                    j, thr, l_id, r_id = tree[nid]
                    if j < 0:
                        f += lr * thr
                        break
                    nid = l_id if feats[j] <= thr else r_id
        else:
            for j, thr, lv, rv in self.stumps:
                f += lr * (lv if feats[j] <= thr else rv)
        if f > 20.0:
            f = 20.0
        elif f < -20.0:
            f = -20.0
        return 1.0 / (1.0 + math.exp(-f))

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        x = np.asarray(x, dtype=np.float64)
        if x.ndim == 1:
            x = x.reshape(1, -1)
        f = np.full(x.shape[0], self.base_logit, dtype=np.float64)
        if self.trees:
            for tree in self.trees:
                f += self.learning_rate * self._eval_tree_vec(tree, x)
        else:
            for j, thr, lv, rv in self.stumps:
                f += self.learning_rate * np.where(x[:, j] <= thr, lv, rv)
        return 1.0 / (1.0 + np.exp(-np.clip(f, -20.0, 20.0)))

    def save(self, path: str | Path) -> None:
        payload: dict[str, Any] = {
            "n_estimators": self.n_estimators,
            "learning_rate": self.learning_rate,
            "base_logit": self.base_logit,
            "stumps": self.stumps,
        }
        if self.max_depth > 1 or self.trees:
            payload["max_depth"] = self.max_depth
            payload["min_leaf"] = self.min_leaf
            payload["l2_reg"] = self.l2_reg
            payload["trees"] = self.trees
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "PureNumpyBooster":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        m = cls(
            n_estimators=d["n_estimators"],
            learning_rate=d["learning_rate"],
            max_depth=int(d.get("max_depth", 1)),
            min_leaf=int(d.get("min_leaf", 8)),
            l2_reg=float(d.get("l2_reg", 1.0)),
        )
        m.base_logit = float(d["base_logit"])
        m.stumps = [(int(j), float(t), float(l), float(r)) for j, t, l, r in d.get("stumps", [])]
        m.trees = [
            [(int(j), float(t), int(l), int(r)) for j, t, l, r in tree]
            for tree in d.get("trees", [])
        ]
        return m
