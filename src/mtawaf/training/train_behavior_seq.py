"""Train SessionSequenceNetV2 (behavior_seq_v2.onnx) — Deep Temporal Agentic-Recon Detector.

Privacy-preserving, domain-agnostic [batch, 16, feat_dim] float32 structural trajectory tensor:
  0: valid_step             (1.0 real step, 0.0 pad)
  1: log_dt_norm            (ln(1 + clamp(dt, 0, 600)) / ln(601))
  2: is_get_or_head
  3: is_write               (POST/PUT/PATCH/DELETE)
  4: status_2xx
  5: status_3xx
  6: status_401_403
  7: status_404_405
  8: status_5xx
  9: route_surprisal_norm   (clamp(surprisal_bits, 0, 14) / 14)
 10: is_novel_in_window     (1.0 if (method, route) not seen earlier in this 16-step window)
 11: prefix_switch          (1.0 if first path segment differs from previous step)
 12: path_depth_norm        (min(depth, 8) / 8)
 13: probe_signal           (min(1.0, (0.65 if recon_or_sensitive_path else 0.0) + min(q_arity, 8) * 0.05))
 14 (v2): was_blocked       (1.0 if step was blocked by WAF / hard exploit signal)
 15 (v2): host_is_warm      (1.0 if host baseline is warm, 0.0 if cold-start)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import time
from pathlib import Path

import numpy as np

SEQ_LEN = 16
FEAT_DIM = 16
_LOG_DT_DENOM = math.log(601.0)


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _fill_step(
    arr: np.ndarray,
    pos: int,
    *,
    dt: float,
    is_write: bool,
    status: int,
    surprisal: float,
    novel: bool,
    pfx_switch: bool,
    depth: int,
    recon_hint: bool,
    q_arity: int,
    was_blocked: bool = False,
    host_is_warm: bool = True,
) -> None:
    arr[pos, 0] = 1.0
    arr[pos, 1] = math.log1p(min(max(dt, 0.0), 600.0)) / _LOG_DT_DENOM
    arr[pos, 2] = 0.0 if is_write else 1.0
    arr[pos, 3] = 1.0 if is_write else 0.0
    arr[pos, 4] = 1.0 if 200 <= status < 300 else 0.0
    arr[pos, 5] = 1.0 if 300 <= status < 400 else 0.0
    arr[pos, 6] = 1.0 if status in (401, 403) else 0.0
    arr[pos, 7] = 1.0 if status in (404, 405) else 0.0
    arr[pos, 8] = 1.0 if 500 <= status < 600 else 0.0
    arr[pos, 9] = min(max(surprisal, 0.0), 14.0) / 14.0
    arr[pos, 10] = 1.0 if novel else 0.0
    arr[pos, 11] = 1.0 if pfx_switch else 0.0
    arr[pos, 12] = min(max(depth, 0), 8) / 8.0
    arr[pos, 13] = min(1.0, (0.65 if recon_hint else 0.0) + min(max(q_arity, 0), 8) * 0.05)
    if arr.shape[1] >= 16:
        arr[pos, 14] = 1.0 if was_blocked else 0.0
        arr[pos, 15] = 1.0 if host_is_warm else 0.0


def _sim_benign_human_web(rng: np.random.Generator) -> np.ndarray:
    x = np.zeros((SEQ_LEN, FEAT_DIM), dtype=np.float32)
    length = int(rng.integers(5, SEQ_LEN + 1))
    start = SEQ_LEN - length
    n_routes = int(rng.integers(2, 6))
    routes = [(int(rng.integers(0, 2)), int(rng.integers(1, 4)), rng.random() < 0.25) for _ in range(n_routes)]
    seen = set()
    prev_pfx = -1
    saw_404 = False
    for i in range(length):
        pos = start + i
        if i == 0:
            dt = 0.0
        elif rng.random() < 0.25:
            dt = float(rng.uniform(0.05, 1.5))  # click + xhr burst
        else:
            dt = float(np.exp(rng.uniform(math.log(2.0), math.log(120.0))))
        ridx = int(rng.integers(0, n_routes))
        pfx, depth, is_w = routes[ridx]
        if rng.random() < 0.65:
            is_w = False
        rkey = (ridx, is_w)
        novel = rkey not in seen
        seen.add(rkey)
        sw = (prev_pfx >= 0 and pfx != prev_pfx)
        prev_pfx = pfx
        u = rng.random()
        if u < 0.88:
            st = 200
        elif u < 0.96:
            st = 302
        elif not saw_404 and u < 0.99:
            st = 404
            saw_404 = True
        else:
            st = 401
        surp = float(rng.uniform(1.2, 6.8 if st == 200 else 8.2))
        _fill_step(x, pos, dt=dt, is_write=is_w, status=st, surprisal=surp, novel=novel,
                   pfx_switch=sw, depth=depth, recon_hint=False, q_arity=int(rng.integers(0, 4)))
    return x


def _sim_benign_spa_graphql(rng: np.random.Generator) -> np.ndarray:
    x = np.zeros((SEQ_LEN, FEAT_DIM), dtype=np.float32)
    length = int(rng.integers(6, SEQ_LEN + 1))
    start = SEQ_LEN - length
    seen = set()
    prev_pfx = -1
    n_eps = int(rng.integers(2, 7))
    did_refresh = False
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(rng.uniform(0.02, 4.0))
        ridx = int(rng.integers(0, n_eps))
        pfx = int(rng.integers(0, 2))  # mostly /api + /graphql
        is_w = bool(rng.random() < 0.35)
        st = 200
        if not did_refresh and i == 1 and rng.random() < 0.15:
            st = 401
            did_refresh = True
        rkey = (ridx, is_w)
        novel = rkey not in seen
        seen.add(rkey)
        sw = (prev_pfx >= 0 and pfx != prev_pfx)
        prev_pfx = pfx
        surp = float(rng.uniform(1.0, 5.8))
        _fill_step(x, pos, dt=dt, is_write=is_w, status=st, surprisal=surp, novel=novel,
                   pfx_switch=sw, depth=int(rng.integers(1, 5)), recon_hint=(rng.random() < 0.04),
                   q_arity=int(rng.integers(0, 5)))
    return x


def _sim_benign_polling_pagination(rng: np.random.Generator) -> np.ndarray:
    x = np.zeros((SEQ_LEN, FEAT_DIM), dtype=np.float32)
    length = int(rng.integers(5, SEQ_LEN + 1))
    start = SEQ_LEN - length
    depth = int(rng.integers(1, 4))
    period = float(rng.uniform(0.3, 45.0))
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else max(0.05, period + float(rng.normal(0.0, period * 0.15)))
        _fill_step(x, pos, dt=dt, is_write=(rng.random() < 0.1), status=200,
                   surprisal=float(rng.uniform(0.5, 4.5)), novel=(i == 0),
                   pfx_switch=False, depth=depth, recon_hint=False, q_arity=int(rng.integers(0, 4)))
    return x


def _sim_benign_cold_host_early_user(rng: np.random.Generator) -> np.ndarray:
    """Hard negative: cold host gives higher surprisal (6-11 bits), but ALL 200 OK & low prefix switching."""
    x = np.zeros((SEQ_LEN, FEAT_DIM), dtype=np.float32)
    length = int(rng.integers(5, SEQ_LEN + 1))
    start = SEQ_LEN - length
    n_routes = int(rng.integers(2, 6))
    seen = set()
    prev_pfx = -1
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(rng.uniform(0.2, 25.0))
        ridx = int(rng.integers(0, n_routes))
        pfx = ridx % 2
        is_w = bool(rng.random() < 0.2)
        novel = (ridx, is_w) not in seen
        seen.add((ridx, is_w))
        sw = (prev_pfx >= 0 and pfx != prev_pfx)
        prev_pfx = pfx
        # Occasionally hits 1 health/robots/docs/sensitive-named benign page, always 200 OK
        hint = bool(rng.random() < 0.06)
        _fill_step(x, pos, dt=dt, is_write=is_w, status=200 if rng.random() < 0.96 else 302,
                   surprisal=float(rng.uniform(6.0, 10.8)), novel=novel,
                   pfx_switch=sw, depth=int(rng.integers(1, 5)), recon_hint=hint, q_arity=int(rng.integers(0, 4)))
    return x


def _sim_benign_ci_crud_and_single_error(rng: np.random.Generator) -> np.ndarray:
    """Hard negative: CI/SDK CRUD lifecycle (404 -> PUT 200 -> GET 200 -> DELETE 200 -> 404) on SAME route."""
    x = np.zeros((SEQ_LEN, FEAT_DIM), dtype=np.float32)
    seq_tmpl = [(False, 404), (True, 200), (False, 200), (True, 200), (False, 404)]
    length = int(rng.integers(5, SEQ_LEN + 1))
    start = SEQ_LEN - length
    depth = int(rng.integers(2, 5))
    seen = set()
    for i in range(length):
        pos = start + i
        is_w, st = seq_tmpl[i % len(seq_tmpl)]
        if i >= 5 and rng.random() < 0.7:
            st = 200
        dt = 0.0 if i == 0 else float(rng.uniform(0.1, 8.0))
        novel = is_w not in seen
        seen.add(is_w)
        _fill_step(x, pos, dt=dt, is_write=is_w, status=st,
                   surprisal=float(rng.uniform(2.5, 8.5)), novel=novel,
                   pfx_switch=False, depth=depth, recon_hint=False, q_arity=int(rng.integers(0, 3)))
    return x


def _sim_benign_admin_user_200(rng: np.random.Generator) -> np.ndarray:
    """Hard negative: real authenticated admin visiting /admin /audit /export /billing all 200 OK."""
    x = np.zeros((SEQ_LEN, FEAT_DIM), dtype=np.float32)
    length = int(rng.integers(5, SEQ_LEN + 1))
    start = SEQ_LEN - length
    n_routes = int(rng.integers(2, 5))
    seen = set()
    prev_pfx = -1
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(np.exp(rng.uniform(math.log(1.5), math.log(90.0))))
        ridx = int(rng.integers(0, n_routes))
        pfx = ridx % 2
        novel = ridx not in seen
        seen.add(ridx)
        sw = (prev_pfx >= 0 and pfx != prev_pfx)
        prev_pfx = pfx
        _fill_step(x, pos, dt=dt, is_write=(rng.random() < 0.3), status=200,
                   surprisal=float(rng.uniform(3.5, 9.5)), novel=novel,
                   pfx_switch=sw, depth=int(rng.integers(1, 4)), recon_hint=(rng.random() < 0.45),
                   q_arity=int(rng.integers(0, 4)))
    return x


def _sim_benign_docs_explorer(rng: np.random.Generator) -> np.ndarray:
    """Hard negative: user clicking through 6-12 distinct pages on a docs/wiki site (all 200 OK, 0 recon hints)."""
    x = np.zeros((SEQ_LEN, FEAT_DIM), dtype=np.float32)
    length = int(rng.integers(5, SEQ_LEN + 1))
    start = SEQ_LEN - length
    prev_pfx = -1
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(np.exp(rng.uniform(math.log(3.0), math.log(180.0))))
        pfx = 0 if rng.random() < 0.75 else 1
        sw = (prev_pfx >= 0 and pfx != prev_pfx)
        prev_pfx = pfx
        _fill_step(x, pos, dt=dt, is_write=False, status=200 if rng.random() < 0.97 else 304,
                   surprisal=float(rng.uniform(2.5, 9.0)), novel=(rng.random() < 0.85),
                   pfx_switch=sw, depth=int(rng.integers(1, 5)), recon_hint=False, q_arity=int(rng.integers(0, 2)))
    return x


def _sim_benign_multi_tab_web(rng: np.random.Generator, feat_dim: int) -> np.ndarray:
    """Hard negative: multi-tab load (4-8 distinct routes, 200 OK, <=1 occasional 404, was_blocked=0)."""
    x = np.zeros((SEQ_LEN, feat_dim), dtype=np.float32)
    length = int(rng.integers(4, SEQ_LEN + 1))
    start = SEQ_LEN - length
    warm = bool(rng.random() < 0.70)
    saw_404 = False
    prev_pfx = -1
    seen = set()
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(rng.uniform(0.05, 8.0))
        pfx = int(rng.integers(0, 3))
        rkey = (i % 8, False)
        novel = rkey not in seen
        seen.add(rkey)
        st = 200
        if not saw_404 and rng.random() < 0.18:
            st = 404
            saw_404 = True
        surp = float(rng.uniform(1.5, 7.2)) if warm else 7.0
        _fill_step(x, pos, dt=dt, is_write=False, status=st, surprisal=surp, novel=novel,
                   pfx_switch=(prev_pfx >= 0 and pfx != prev_pfx), depth=int(rng.integers(1, 5)),
                   recon_hint=False, q_arity=int(rng.integers(0, 4)), was_blocked=False, host_is_warm=warm)
        prev_pfx = pfx
    return x


def _sim_benign_spa_token_refresh(rng: np.random.Generator, feat_dim: int) -> np.ndarray:
    """Hard negative: SPA startup 401 -> POST refresh 200 -> GET /api/me 200 -> GET /api/items 200."""
    x = np.zeros((SEQ_LEN, feat_dim), dtype=np.float32)
    length = int(rng.integers(4, min(10, SEQ_LEN) + 1))
    start = SEQ_LEN - length
    warm = bool(rng.random() < 0.65)
    seq = [(False, 401), (True, 200), (False, 200), (False, 200)]
    for i in range(length):
        pos = start + i
        is_w, st = seq[i] if i < len(seq) else (bool(rng.random() < 0.25), 200)
        dt = 0.0 if i == 0 else float(rng.uniform(0.05, 2.5))
        surp = float(rng.uniform(1.0, 6.2)) if warm else 7.0
        _fill_step(x, pos, dt=dt, is_write=is_w, status=st, surprisal=surp, novel=(i < 4),
                   pfx_switch=(i in (1, 2)), depth=int(rng.integers(2, 4)),
                   recon_hint=False, q_arity=int(rng.integers(0, 3)), was_blocked=False, host_is_warm=warm)
    return x


def _sim_benign_single_accidental_block(rng: np.random.Generator, feat_dim: int) -> np.ndarray:
    """Hard negative: 1 accidental WAF block on step 0 followed by normal 200 OK browsing on 1-2 routes."""
    x = np.zeros((SEQ_LEN, feat_dim), dtype=np.float32)
    length = int(rng.integers(4, SEQ_LEN + 1))
    start = SEQ_LEN - length
    warm = bool(rng.random() < 0.70)
    n_routes = int(rng.integers(1, 3))
    seen = set()
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(rng.uniform(0.5, 45.0))
        is_blk = (i == 0)
        ridx = 0 if is_blk else int(rng.integers(0, n_routes))
        novel = (ridx, is_blk) not in seen
        seen.add((ridx, is_blk))
        st = 403 if is_blk else 200
        surp = (float(rng.uniform(2.0, 7.0)) if not is_blk else float(rng.uniform(4.0, 9.0))) if warm else 7.0
        _fill_step(x, pos, dt=dt, is_write=(False if not is_blk else bool(rng.random() < 0.3)), status=st,
                   surprisal=surp, novel=novel, pfx_switch=(i == 1 and rng.random() < 0.3),
                   depth=int(rng.integers(1, 4)), recon_hint=False, q_arity=int(rng.integers(0, 3)),
                   was_blocked=is_blk, host_is_warm=warm)
    return x


def _sim_attack_agentic_recon(rng: np.random.Generator, feat_dim: int = FEAT_DIM) -> np.ndarray:
    """Polite LLM / agentic recon: mixes 200 OK discovery with blocked probes & 401/403/404 across prefixes."""
    x = np.zeros((SEQ_LEN, feat_dim), dtype=np.float32)
    length = int(rng.integers(4, SEQ_LEN + 1))
    start = SEQ_LEN - length
    warm = bool(rng.random() < 0.70)
    mode = rng.random()
    n_warmup_200 = int(rng.integers(0, min(2, max(1, length - 2))))
    for i in range(length):
        pos = start + i
        if i == 0:
            dt = 0.0
        elif mode >= 0.75:
            dt = float(rng.uniform(2.0, 35.0))
        else:
            dt = float(rng.uniform(0.08, 6.0))
        is_w = bool(rng.random() < (0.28 if i >= n_warmup_200 else 0.05))
        was_blk = False
        if i < n_warmup_200:
            st = 200
            hint = bool(rng.random() < 0.35)
            surp = float(rng.uniform(3.0, 9.5)) if warm else 7.0
        else:
            u = rng.random()
            if feat_dim >= 16 and mode < 0.35:
                # Blocked probe sweep mixed with 200/404 discovery (both warm and cold host)
                if u < 0.48:
                    st = 403
                    was_blk = True
                elif u < 0.75:
                    st = 404
                elif u < 0.90:
                    st = 200
                else:
                    st = 401
            elif mode < 0.65:
                st = 404 if u < 0.42 else (403 if u < 0.65 else (401 if u < 0.80 else (200 if u < 0.96 else 500)))
                was_blk = bool(feat_dim >= 16 and st == 403 and rng.random() < 0.45)
            else:
                st = 404 if u < 0.30 else (403 if u < 0.52 else (401 if u < 0.68 else 200))
                was_blk = bool(feat_dim >= 16 and st == 403 and rng.random() < 0.35)
            hint = bool(rng.random() < (0.68 if st != 200 else 0.45))
            surp = float(rng.uniform(7.2, 13.8)) if warm else 7.0
        novel = bool(i == 0 or rng.random() < 0.92)
        sw = bool(i > 0 and rng.random() < 0.78)
        _fill_step(x, pos, dt=dt, is_write=is_w, status=st, surprisal=surp, novel=novel,
                   pfx_switch=sw, depth=int(rng.integers(1, 6)), recon_hint=hint, q_arity=int(rng.integers(0, 5)),
                   was_blocked=was_blk, host_is_warm=warm)
    return x


def _sim_attack_authz_boundary_map(rng: np.random.Generator, feat_dim: int = FEAT_DIM) -> np.ndarray:
    """Alternating HTTP verbs across unvisited API endpoints probing 401/403/405/404."""
    x = np.zeros((SEQ_LEN, feat_dim), dtype=np.float32)
    length = int(rng.integers(4, SEQ_LEN + 1))
    start = SEQ_LEN - length
    warm = bool(rng.random() < 0.75)
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(rng.uniform(0.05, 8.0))
        is_w = bool(rng.random() < 0.55)
        u = rng.random()
        st = 403 if u < 0.35 else (401 if u < 0.60 else (405 if u < 0.78 else (404 if u < 0.92 else 200)))
        was_blk = bool(feat_dim >= 16 and st == 403 and rng.random() < 0.25)
        _fill_step(x, pos, dt=dt, is_write=is_w, status=st,
                   surprisal=float(rng.uniform(6.5, 13.5)) if warm else 7.0, novel=(rng.random() < 0.85),
                   pfx_switch=(i > 0 and rng.random() < 0.65), depth=int(rng.integers(2, 6)),
                   recon_hint=(rng.random() < 0.55), q_arity=int(rng.integers(0, 4)),
                   was_blocked=was_blk, host_is_warm=warm)
    return x


def _sim_attack_soft_probe_sweep(rng: np.random.Generator, feat_dim: int = FEAT_DIM) -> np.ndarray:
    """High-novelty 404/500/403 fuzzing / schema discovery sweep."""
    x = np.zeros((SEQ_LEN, feat_dim), dtype=np.float32)
    length = int(rng.integers(4, SEQ_LEN + 1))
    start = SEQ_LEN - length
    warm = bool(rng.random() < 0.75)
    for i in range(length):
        pos = start + i
        dt = 0.0 if i == 0 else float(rng.uniform(0.03, 4.5))
        u = rng.random()
        st = 404 if u < 0.58 else (500 if u < 0.72 else (403 if u < 0.92 else 200))
        was_blk = bool(feat_dim >= 16 and st == 403 and rng.random() < 0.55)
        _fill_step(x, pos, dt=dt, is_write=(rng.random() < 0.35), status=st,
                   surprisal=float(rng.uniform(8.0, 14.0)) if warm else 7.0, novel=(rng.random() < 0.95),
                   pfx_switch=(i > 0 and rng.random() < 0.82), depth=int(rng.integers(1, 7)),
                   recon_hint=(rng.random() < 0.50), q_arity=int(rng.integers(0, 6)),
                   was_blocked=was_blk, host_is_warm=warm)
    return x


def _resize_feat(arr: np.ndarray, feat_dim: int) -> np.ndarray:
    if arr.shape[1] == feat_dim:
        return arr
    out = np.zeros((SEQ_LEN, feat_dim), dtype=np.float32)
    c = min(arr.shape[1], feat_dim)
    out[:, :c] = arr[:, :c]
    if feat_dim >= 16:
        out[:, 15] = 1.0  # warm default for v1-style generators
    return out


def generate_dataset(n_total: int, seed: int, feat_dim: int = FEAT_DIM) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    n_ben = int(n_total * 0.62)
    n_atk = n_total - n_ben
    xs = np.empty((n_total, SEQ_LEN, feat_dim), dtype=np.float32)
    ys = np.empty(n_total, dtype=np.float32)

    ben_fns = [
        (lambda r: _resize_feat(_sim_benign_human_web(r), feat_dim), 0.16),
        (lambda r: _resize_feat(_sim_benign_spa_graphql(r), feat_dim), 0.12),
        (lambda r: _resize_feat(_sim_benign_polling_pagination(r), feat_dim), 0.08),
        (lambda r: _resize_feat(_sim_benign_cold_host_early_user(r), feat_dim), 0.12),
        (lambda r: _resize_feat(_sim_benign_ci_crud_and_single_error(r), feat_dim), 0.08),
        (lambda r: _resize_feat(_sim_benign_admin_user_200(r), feat_dim), 0.08),
        (lambda r: _resize_feat(_sim_benign_docs_explorer(r), feat_dim), 0.08),
        (lambda r: _sim_benign_multi_tab_web(r, feat_dim), 0.10),
        (lambda r: _sim_benign_spa_token_refresh(r, feat_dim), 0.08),
        (lambda r: _sim_benign_single_accidental_block(r, feat_dim), 0.10),
    ]
    ben_p = np.array([w for _, w in ben_fns])
    ben_p /= ben_p.sum()
    atk_fns = [
        (lambda r: _sim_attack_agentic_recon(r, feat_dim), 0.58),
        (lambda r: _sim_attack_authz_boundary_map(r, feat_dim), 0.22),
        (lambda r: _sim_attack_soft_probe_sweep(r, feat_dim), 0.20),
    ]
    atk_p = np.array([w for _, w in atk_fns])
    atk_p /= atk_p.sum()

    ben_choices = rng.choice(len(ben_fns), size=n_ben, p=ben_p)
    for i, c in enumerate(ben_choices):
        xs[i] = ben_fns[c][0](rng)
        ys[i] = 0.0
    atk_choices = rng.choice(len(atk_fns), size=n_atk, p=atk_p)
    for i, c in enumerate(atk_choices):
        xs[n_ben + i] = atk_fns[c][0](rng)
        ys[n_ben + i] = 1.0

    perm = rng.permutation(n_total)
    return xs[perm], ys[perm]


def train_and_export(
    out_dir: Path,
    *,
    n_total: int = 450_000,
    epochs: int = 18,
    batch_size: int = 1024,
    seed: int = 2026,
    feat_dim: int = FEAT_DIM,
    schema_version: str | None = None,
) -> dict:
    import onnxruntime as ort
    import torch
    import torch.nn as nn
    from sklearn.metrics import roc_auc_score
    from torch.utils.data import DataLoader, TensorDataset

    torch.manual_seed(seed)
    np.random.seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[behavior_seq] device={device}, feat_dim={feat_dim}, generating {n_total} trajectories...", flush=True)

    t0 = time.time()
    x_all, y_all = generate_dataset(n_total, seed, feat_dim=feat_dim)
    n_tr = int(n_total * 0.80)
    n_va = int(n_total * 0.10)
    x_tr, y_tr = x_all[:n_tr], y_all[:n_tr]
    x_va, y_va = x_all[n_tr : n_tr + n_va], y_all[n_tr : n_tr + n_va]
    x_te, y_te = x_all[n_tr + n_va :], y_all[n_tr + n_va :]
    print(f"[behavior_seq] data ready in {time.time()-t0:.1f}s (train={len(y_tr)}, val={len(y_va)}, test={len(y_te)})", flush=True)

    class SepConvBlock(nn.Module):
        def __init__(self, ch: int, dilation: int) -> None:
            super().__init__()
            self.dw = nn.Conv1d(ch, ch, kernel_size=3, padding=dilation, dilation=dilation, groups=ch, bias=False)
            self.bn1 = nn.BatchNorm1d(ch)
            self.pw = nn.Conv1d(ch, ch, kernel_size=1, bias=False)
            self.bn2 = nn.BatchNorm1d(ch)

        def forward(self, x: torch.Tensor, mask_c: torch.Tensor) -> torch.Tensor:
            h = torch.relu(self.bn1(self.dw(x)))
            h = self.bn2(self.pw(h))
            return torch.relu(x + h) * mask_c

    class SessionSequenceNetV2(nn.Module):
        def __init__(self, in_dim: int = feat_dim, d_model: int = 64) -> None:
            super().__init__()
            self.in_proj = nn.Linear(in_dim, d_model)
            self.convs = nn.ModuleList([SepConvBlock(d_model, d) for d in (1, 2, 4)])
            self.attn_norm = nn.LayerNorm(d_model)
            self.attn = nn.MultiheadAttention(d_model, num_heads=2, dropout=0.1, batch_first=True)
            self.ffn_norm = nn.LayerNorm(d_model)
            self.ffn = nn.Sequential(
                nn.Linear(d_model, d_model * 2),
                nn.GELU(),
                nn.Linear(d_model * 2, d_model),
            )
            self.head = nn.Sequential(
                nn.Linear(d_model * 3, 64),
                nn.ReLU(),
                nn.Dropout(0.15),
                nn.Linear(64, 1),
            )
            self.register_buffer("temperature", torch.tensor(1.0, dtype=torch.float32))

        def forward(self, seq_features: torch.Tensor) -> torch.Tensor:
            mask_f = seq_features[:, :, 0:1]  # [B, L, 1]
            mask_c = mask_f.transpose(1, 2)  # [B, 1, L]
            key_pad = seq_features[:, :, 0] <= 0.0  # [B, L]
            h = torch.relu(self.in_proj(seq_features)) * mask_f
            hc = h.transpose(1, 2)
            for blk in self.convs:
                hc = blk(hc, mask_c)
            h = hc.transpose(1, 2) * mask_f
            hn = self.attn_norm(h)
            attn_out, _ = self.attn(hn, hn, hn, key_padding_mask=key_pad, need_weights=False)
            h = (h + attn_out) * mask_f
            h = (h + self.ffn(self.ffn_norm(h))) * mask_f
            last_h = h[:, -1, :]
            max_h = h.masked_fill(mask_f <= 0.0, -1e4).amax(dim=1)
            mean_h = (h * mask_f).sum(dim=1) / mask_f.sum(dim=1).clamp(min=1.0)
            logit = self.head(torch.cat([last_h, max_h, mean_h], dim=-1)).squeeze(-1)
            return logit / self.temperature

    model = SessionSequenceNetV2(in_dim=feat_dim).to(device)
    n_params = sum(p.numel() for p in model.parameters())
    arch_name = "SessionSequenceNetV2" if feat_dim >= 16 else "SessionSequenceNetV1"
    sv = schema_version or ("mtawaf.behavior_seq.v2" if feat_dim >= 16 else "mtawaf.behavior_seq.v1")
    print(f"[behavior_seq] {arch_name} params={n_params}", flush=True)

    tr_loader = DataLoader(
        TensorDataset(torch.from_numpy(x_tr), torch.from_numpy(y_tr)),
        batch_size=batch_size,
        shuffle=True,
    )
    opt = torch.optim.AdamW(model.parameters(), lr=2.5e-3, weight_decay=2e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    loss_fn = nn.BCEWithLogitsLoss()

    def _predict_logits(arr: np.ndarray) -> np.ndarray:
        model.eval()
        outs = []
        with torch.no_grad():
            for s in range(0, len(arr), 4096):
                bx = torch.from_numpy(arr[s : s + 4096]).to(device)
                outs.append(model(bx).cpu().numpy())
        return np.concatenate(outs).astype(np.float64)

    best_auc = -1.0
    best_state = None
    for ep in range(1, epochs + 1):
        model.train()
        tot_loss = 0.0
        n_steps = 0
        for bx, by in tr_loader:
            bx, by = bx.to(device), by.to(device)
            y_smooth = by * 0.99 + 0.005
            opt.zero_grad(set_to_none=True)
            loss = loss_fn(model(bx), y_smooth)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            opt.step()
            tot_loss += float(loss.item())
            n_steps += 1
        sched.step()
        va_l = _predict_logits(x_va)
        va_p = 1.0 / (1.0 + np.exp(-np.clip(va_l, -25.0, 25.0)))
        va_auc = float(roc_auc_score(y_va, va_p))
        if va_auc > best_auc:
            best_auc = va_auc
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
        if ep == 1 or ep % 4 == 0 or ep == epochs:
            print(f"  ep {ep:02d}/{epochs} loss={tot_loss/max(1,n_steps):.5f} val_auc={va_auc:.6f}", flush=True)

    assert best_state is not None
    model.load_state_dict(best_state)

    # Temperature scaling on validation logits (clamped >= 0.75)
    va_raw_l = _predict_logits(x_va)
    best_t, best_nll = 1.0, 1e9
    for cand_t in np.linspace(0.75, 2.5, 36):
        scaled = np.clip(va_raw_l / cand_t, -25.0, 25.0)
        p = 1.0 / (1.0 + np.exp(-scaled))
        p = np.clip(p, 1e-7, 1.0 - 1e-7)
        nll = float(-(y_va * np.log(p) + (1.0 - y_va) * np.log(1.0 - p)).mean())
        if nll < best_nll:
            best_nll, best_t = nll, float(cand_t)
    model.temperature.fill_(best_t)

    va_l = _predict_logits(x_va)
    va_p = 1.0 / (1.0 + np.exp(-np.clip(va_l, -25.0, 25.0)))
    ben_va = np.sort(va_p[y_va < 0.5])
    alert_thr = max(0.65, min(0.999, float(np.quantile(ben_va, 1.0 - 0.0002))))
    block_thr = min(0.9995, max(0.90, alert_thr + 0.10, float(np.quantile(ben_va, 1.0 - 0.00005))))

    te_l = _predict_logits(x_te)
    te_p = 1.0 / (1.0 + np.exp(-np.clip(te_l, -25.0, 25.0)))
    te_auc = float(roc_auc_score(y_te, te_p))
    te_neg = te_p[y_te < 0.5]
    te_pos = te_p[y_te >= 0.5]
    metrics = {
        "val_auc": round(best_auc, 6),
        "test_auc": round(te_auc, 6),
        "test_tpr_at_alert": round(float((te_pos >= alert_thr).mean()), 5),
        "test_fpr_at_alert": round(float((te_neg >= alert_thr).mean()), 6),
        "test_tpr_at_block": round(float((te_pos >= block_thr).mean()), 5),
        "test_fpr_at_block": round(float((te_neg >= block_thr).mean()), 6),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    onnx_path = out_dir / "behavior_seq.onnx"
    model_cpu = model.cpu().eval()
    dummy = torch.zeros((1, SEQ_LEN, feat_dim), dtype=torch.float32)
    dummy[:, -4:, 0] = 1.0
    try:
        torch.onnx.export(
            model_cpu,
            dummy,
            str(onnx_path),
            input_names=["seq_features"],
            output_names=["logit"],
            dynamic_axes={"seq_features": {0: "batch"}, "logit": {0: "batch"}},
            opset_version=17,
            dynamo=False,
        )
    except TypeError:
        torch.onnx.export(
            model_cpu,
            dummy,
            str(onnx_path),
            input_names=["seq_features"],
            output_names=["logit"],
            dynamic_axes={"seq_features": {0: "batch"}, "logit": {0: "batch"}},
            opset_version=17,
        )

    so = ort.SessionOptions()
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    so.intra_op_num_threads = 1
    sess = ort.InferenceSession(str(onnx_path), sess_options=so, providers=["CPUExecutionProvider"])
    with torch.no_grad():
        pt_out = model_cpu(torch.from_numpy(x_te[:32])).numpy()
    ort_out = sess.run(None, {"seq_features": x_te[:32]})[0].reshape(-1)
    max_diff = float(np.max(np.abs(pt_out - ort_out)))

    for _ in range(20):
        sess.run(None, {"seq_features": x_te[:1]})
    lats = []
    for _ in range(200):
        ts0 = time.perf_counter()
        sess.run(None, {"seq_features": x_te[:1]})
        lats.append((time.perf_counter() - ts0) * 1e6)
    lats.sort()
    metrics["ort_max_abs_diff"] = round(max_diff, 7)
    metrics["cpu_b1_p50_us"] = round(lats[len(lats) // 2], 1)
    metrics["cpu_b1_p99_us"] = round(lats[int(len(lats) * 0.99)], 1)

    manifest = {
        "schema_version": sv,
        "arch": arch_name,
        "seq_len": SEQ_LEN,
        "feat_dim": feat_dim,
        "parameters": n_params,
        "temperature": round(best_t, 5),
        "default_model": "behavior_seq.onnx",
        "alert_threshold": round(alert_thr, 5),
        "block_threshold": round(block_thr, 5),
        "sha256": {"behavior_seq.onnx": _sha256(onnx_path)},
        "metrics": metrics,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2), flush=True)
    return manifest


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="/content/mtawaf_train/behavior_seq_v2")
    ap.add_argument("--n-samples", "--n-total", dest="n_total", type=int, default=450_000)
    ap.add_argument("--epochs", type=int, default=18)
    ap.add_argument("--batch-size", type=int, default=1024)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--feat-dim", type=int, default=FEAT_DIM)
    ap.add_argument("--schema-version", default=None)
    args = ap.parse_args()
    train_and_export(
        Path(args.out_dir),
        n_total=args.n_total,
        epochs=args.epochs,
        batch_size=args.batch_size,
        seed=args.seed,
        feat_dim=args.feat_dim,
        schema_version=args.schema_version,
    )
