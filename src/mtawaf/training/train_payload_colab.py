"""Production-grade PyTorch -> ONNX training script for Google Colab Pro (L4/A100/T4).

PRIVACY GUARANTEE:
  Uses ONLY public & synthetic/adversarially-mutated payload corpora (corpus.py).
  Never upload raw production logs or sensitive/PII data to external GPUs.

Usage in Google Colab Pro:
  python train_payload_colab.py --n-train 100000 --n-val 15000 --n-test 20000 --epochs 12 --out-dir ./mtawaf_bundle
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pickle
import time
import zipfile
from pathlib import Path

import numpy as np

try:
    from mtawaf.training.corpus import (
        PayloadSample,
        build_split_corpus,
        has_exploit_grammar,
        load_csic_2010_split,
        load_external_split,
        load_public_benign_lists,
        load_real_benign_text_split,
    )
except ImportError:
    from corpus import (  # type: ignore
        PayloadSample,
        build_split_corpus,
        has_exploit_grammar,
        load_csic_2010_split,
        load_external_split,
        load_public_benign_lists,
        load_real_benign_text_split,
    )


# Benign categories that look like attacks to a naive model: they set the thresholds.
_HARD_BENIGN_PREFIXES = ("util_", "public_user_agents", "csic_benign", "public_structured")

ATTACK_FAMILIES: tuple[str, ...] = (
    "benign",
    "sqli",
    "xss",
    "cmdi",
    "lfi",
    "ssrf",
    "xxe",
    "ssti_jndi",
    "deser_proto_nosqli",
    "crlf_smuggling",
)
_FAMILY_TO_IDX: dict[str, int] = {name: i for i, name in enumerate(ATTACK_FAMILIES)}


def _infer_attack_family(sample: PayloadSample) -> int:
    """Deterministic 10-class OWASP family mapping for multi-head taxonomy supervision."""
    if sample.label == 0:
        return 0
    cat = (sample.category or "").lower()
    if any(k in cat for k in ("sqli", "sql_")):
        return _FAMILY_TO_IDX["sqli"]
    if "xss" in cat or "script" in cat or "html_event" in cat:
        return _FAMILY_TO_IDX["xss"]
    if any(k in cat for k in ("cmdi", "cmd_", "shell", "rce_arg", "bash")):
        return _FAMILY_TO_IDX["cmdi"]
    if any(k in cat for k in ("lfi", "rfi", "traversal", "path_")):
        return _FAMILY_TO_IDX["lfi"]
    if "ssrf" in cat or "metadata" in cat:
        return _FAMILY_TO_IDX["ssrf"]
    if "xxe" in cat or "xml_entity" in cat:
        return _FAMILY_TO_IDX["xxe"]
    if any(k in cat for k in ("ssti", "jndi", "log4", "template", "el_")):
        return _FAMILY_TO_IDX["ssti_jndi"]
    if any(k in cat for k in ("deser", "proto", "nosql", "ldap", "graphql")):
        return _FAMILY_TO_IDX["deser_proto_nosqli"]
    if any(k in cat for k in ("crlf", "smuggl", "header_inj", "split")):
        return _FAMILY_TO_IDX["crlf_smuggling"]

    tl = sample.text.lower()
    if any(t in tl for t in ("<!entity", "<!doctype", "xsl:", "xi:include")):
        return _FAMILY_TO_IDX["xxe"]
    if any(t in tl for t in ("${jndi:", "{{", "#{", "<%=", "%{", "twig", "jinja")):
        return _FAMILY_TO_IDX["ssti_jndi"]
    if any(t in tl for t in ("%0d%0a", "%250d", "%250a", "transfer-encoding:", "set-cookie:")) or ("\r\n" in tl and ":" in tl and any(h in tl for h in ("location:", "set-cookie:", "content-length:", "transfer-encoding:"))):
        return _FAMILY_TO_IDX["crlf_smuggling"]
    if any(t in tl for t in ("__proto__", "constructor.prototype", "class.module.classloader", "$where", "$ne", "$gt", "$nin", "$not", "$function", "ro0ab", "aced0005", "objectdataprovider", "scriptenginemanager")):
        return _FAMILY_TO_IDX["deser_proto_nosqli"]
    if any(t in tl for t in ("169.254.169.254", "metadata.google.internal", "169.254.170.2", "gopher://", "dict://", "127.0.0.1:", "localhost:", "0x7f000001", "2130706433")):
        return _FAMILY_TO_IDX["ssrf"]
    if any(t in tl for t in ("<script", "<svg", "<img", "<iframe", "onerror=", "onload=", "onfocus=", "onpointer", "onbeforetoggle", "javascript:", "vbscript:", "alert(")):
        return _FAMILY_TO_IDX["xss"]
    if any(t in tl for t in ("union select", "union all select", "case when", "pg_sleep", "waitfor delay", "sleep(", "benchmark(", "extractvalue(", "updatexml(", "randomblob(", "select ", "information_schema", "' or ", "\" or ", "1=1")):
        return _FAMILY_TO_IDX["sqli"]
    has_traversal = any(t in tl for t in ("../", "..\\", "%2e%2e", "..;/"))
    if not has_traversal and any(t in tl for t in (";", "|", "`", "$(", "{cat,", "/dev/tcp/", "/bin/sh", "/bin/bash", "cmd.exe", "powershell", "whoami", "uname -a", "curl ", "wget ", "nc -e")):
        return _FAMILY_TO_IDX["cmdi"]
    if has_traversal or any(t in tl for t in ("/etc/passwd", "/etc/shadow", "win.ini", "boot.ini", "httpd.conf", "nginx.conf", "php://", "web-inf/", ".env", ".git/config", "wp-config")):
        return _FAMILY_TO_IDX["lfi"]
    return _FAMILY_TO_IDX["sqli"]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _path_sig(raw_paths: list[str | Path]) -> list[str]:
    sigs: list[str] = []
    for raw in sorted(str(p) for p in raw_paths):
        p = Path(raw)
        try:
            st = p.stat()
            sigs.append(f"{p.resolve()}:{int(st.st_mtime)}:{st.st_size}")
        except OSError:
            sigs.append(f"{raw}:missing")
    return sigs


def _cached_loader(cache_dir: str | Path | None, name: str, key_parts: object, loader_fn):
    """Cache parsed external splits as pickle files under cache_dir keyed by SHA-256."""
    if not cache_dir:
        return loader_fn()
    cdir = Path(cache_dir)
    cdir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(json.dumps([name, key_parts], sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
    cpath = cdir / f"{name}_{digest}.pkl"
    if cpath.exists():
        try:
            with cpath.open("rb") as fh:
                data = pickle.load(fh)
            print(f"Loaded {name} from cache ({cpath.name})", flush=True)
            return data
        except Exception:
            pass
    data = loader_fn()
    tmp = cpath.with_suffix(".tmp")
    with tmp.open("wb") as fh:
        pickle.dump(data, fh, protocol=pickle.HIGHEST_PROTOCOL)
    tmp.replace(cpath)
    return data


def _recall_at_fpr(y_true: np.ndarray, probs: np.ndarray, target_fpr: float) -> tuple[float, float]:
    ben = np.sort(probs[y_true == 0])
    atk = probs[y_true == 1]
    if len(ben) == 0 or len(atk) == 0:
        return 0.0, 0.5
    q = max(0.0, min(1.0, 1.0 - target_fpr))
    thr = float(np.quantile(ben, q))
    recall = float((atk >= thr).mean())
    return recall, thr


def train_and_export(
    out_dir: Path,
    *,
    n_train: int = 40_000,
    n_val: int = 8_000,
    n_test: int = 10_000,
    epochs: int = 8,
    batch_size: int = 256,
    max_bytes: int = 512,
    seed: int = 42,
    arch: str = "v2",
    max_external_attacks: int = 80_000,
    max_external_benign: int = 100_000,
    extra_attack_files: list[str] | None = None,
    extra_benign_files: list[str] | None = None,
    csic_dir: str | None = None,
    seclists_fuzzing_dir: str | None = None,
    max_public_benign: int = 20_000,
    target_alert_fpr: float = 0.0005,
    target_block_fpr: float = 0.0001,
    nuclei_dir: str | None = None,
    structured_roots: list[str] | None = None,
    max_structured: int = 40_000,
    final: bool = False,
    fixed_thresholds: tuple[float, float] | None = None,
    patience: int = 6,
    lr: float = 1.5e-3,
    cache_dir: str | None = None,
    distill: bool = False,
    teacher_epochs: int = 18,
    cascade: bool = False,
    verifier_epochs: int = 16,
    verifier_max_bytes: int = 1024,
    zone_stage1: bool = False,
    taxonomy_heads: bool = False,
    adversarial_mine: bool = False,
) -> dict:
    import onnxruntime as ort
    import torch
    import torch.nn as nn
    from sklearn.metrics import roc_auc_score
    from torch.utils.data import DataLoader, TensorDataset

    torch.manual_seed(seed)
    np.random.seed(seed)

    class ResConvBlock(nn.Module):
        def __init__(self, channels: int, dilation: int = 1, dropout: float = 0.30) -> None:
            super().__init__()
            self.conv1 = nn.Conv1d(channels, channels, kernel_size=3, padding=dilation, dilation=dilation)
            self.norm1 = nn.GroupNorm(8, channels)
            self.conv2 = nn.Conv1d(channels, channels, kernel_size=3, padding=1)
            self.norm2 = nn.GroupNorm(8, channels)
            self.drop = nn.Dropout(dropout)

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            h = torch.nn.functional.gelu(self.norm1(self.conv1(x)))
            h = self.drop(h)
            h = self.norm2(self.conv2(h))
            return torch.nn.functional.gelu(x + h)

    class BytePayloadNet(nn.Module):
        """~520K-param multi-scale dilated Byte-CNN + attention pooling."""

        def __init__(self, vocab_size: int = 257, emb_dim: int = 64, stem_ch: int = 48) -> None:
            super().__init__()
            self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
            self.stem3 = nn.Conv1d(emb_dim, stem_ch, kernel_size=3, padding=1)
            self.stem5 = nn.Conv1d(emb_dim, stem_ch, kernel_size=5, padding=2)
            self.stem7 = nn.Conv1d(emb_dim, stem_ch, kernel_size=7, padding=3)
            self.stem11 = nn.Conv1d(emb_dim, stem_ch, kernel_size=11, padding=5)
            ch = stem_ch * 4
            self.res1 = ResConvBlock(ch, dilation=1, dropout=0.30)
            self.res2 = ResConvBlock(ch, dilation=2, dropout=0.30)
            self.attn_proj = nn.Linear(ch, 1)
            self.head = nn.Sequential(
                nn.Linear(ch * 2, 160),
                nn.GELU(),
                nn.Dropout(0.30),
                nn.Linear(160, 1),
            )

        def forward(self, byte_ids: torch.Tensor) -> torch.Tensor:
            e = self.emb(byte_ids).transpose(1, 2)
            h = torch.cat(
                [
                    torch.nn.functional.gelu(self.stem3(e)),
                    torch.nn.functional.gelu(self.stem5(e)),
                    torch.nn.functional.gelu(self.stem7(e)),
                    torch.nn.functional.gelu(self.stem11(e)),
                ],
                dim=1,
            )
            h = self.res2(self.res1(h))  # [B, C, L]
            max_pool = h.amax(dim=-1)
            h_t = h.transpose(1, 2)  # [B, L, C]
            pad_mask = (byte_ids == 0).unsqueeze(-1)
            attn_logits = self.attn_proj(h_t).masked_fill(pad_mask, -1e4)
            attn_w = torch.softmax(attn_logits, dim=1)
            attn_pool = (h_t * attn_w).sum(dim=1)
            return self.head(torch.cat([max_pool, attn_pool], dim=-1)).squeeze(-1)

    class SepResSEBlock(nn.Module):
        """Depthwise-separable dilated residual block with Squeeze-and-Excitation."""

        def __init__(self, channels: int, dilation: int = 1, dropout: float = 0.25) -> None:
            super().__init__()
            self.dw = nn.Conv1d(
                channels, channels, kernel_size=3, padding=dilation, dilation=dilation, groups=channels
            )
            self.norm1 = nn.GroupNorm(8, channels)
            self.pw = nn.Conv1d(channels, channels, kernel_size=1)
            self.norm2 = nn.GroupNorm(8, channels)
            self.drop = nn.Dropout(dropout)
            self.se_fc1 = nn.Linear(channels, max(16, channels // 4))
            self.se_fc2 = nn.Linear(max(16, channels // 4), channels)

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            h = torch.nn.functional.gelu(self.norm1(self.dw(x)))
            h = self.drop(self.norm2(self.pw(h)))
            # Global avg pool without AdaptiveAvgPool1d for clean ONNX opset 17 export
            se = h.mean(dim=-1)
            se = torch.sigmoid(self.se_fc2(torch.nn.functional.gelu(self.se_fc1(se)))).unsqueeze(-1)
            return torch.nn.functional.gelu(x + h * se)

    class BytePayloadNetV2(nn.Module):
        """Multi-scale stem + 4 dilated SE-Res blocks + 4-head masked attention + calibrated temp."""

        def __init__(self, vocab_size: int = 257, emb_dim: int = 96, stem_ch: int = 64) -> None:
            super().__init__()
            self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
            self.stem3 = nn.Conv1d(emb_dim, stem_ch, kernel_size=3, padding=1)
            self.stem5 = nn.Conv1d(emb_dim, stem_ch, kernel_size=5, padding=2)
            self.stem7 = nn.Conv1d(emb_dim, stem_ch, kernel_size=7, padding=3)
            self.stem11 = nn.Conv1d(emb_dim, stem_ch, kernel_size=11, padding=5)
            ch = stem_ch * 4
            self.stem_norm = nn.GroupNorm(8, ch)
            self.blocks = nn.ModuleList(
                [SepResSEBlock(ch, dilation=d, dropout=0.25) for d in (1, 2, 4, 8)]
            )
            self.attn_proj = nn.Linear(ch, 4)
            self.head = nn.Sequential(
                nn.Linear(ch * 3, 256),
                nn.GELU(),
                nn.Dropout(0.25),
                nn.Linear(256, 1),
            )
            self.register_buffer("temperature", torch.tensor(1.0, dtype=torch.float32))

        def forward(self, byte_ids: torch.Tensor) -> torch.Tensor:
            e = self.emb(byte_ids).transpose(1, 2)
            h = torch.cat(
                [
                    self.stem3(e),
                    self.stem5(e),
                    self.stem7(e),
                    self.stem11(e),
                ],
                dim=1,
            )
            h = torch.nn.functional.gelu(self.stem_norm(h))
            for blk in self.blocks:
                h = blk(h)

            max_pool = h.amax(dim=-1)
            mask_f = (byte_ids != 0).float().unsqueeze(1)
            mean_pool = (h * mask_f).sum(dim=-1) / mask_f.sum(dim=-1).clamp(min=1.0)

            h_t = h.transpose(1, 2)  # [B, L, C]
            pad_mask = (byte_ids == 0).unsqueeze(-1)
            attn_logits = self.attn_proj(h_t).masked_fill(pad_mask, -1e4)  # [B, L, 4]
            attn_w = torch.softmax(attn_logits, dim=1)
            attn_pool = torch.einsum("blc,blh->bhc", h_t, attn_w).mean(dim=1)  # [B, C]

            raw_logit = self.head(torch.cat([max_pool, mean_pool, attn_pool], dim=-1)).squeeze(-1)
            return raw_logit / self.temperature

    class SepResSEBlockMasked(nn.Module):
        """Depthwise-separable dilated residual block with padding-masked Squeeze-and-Excitation."""

        def __init__(self, channels: int, dilation: int = 1, dropout: float = 0.20) -> None:
            super().__init__()
            self.dw = nn.Conv1d(
                channels, channels, kernel_size=3, padding=dilation, dilation=dilation, groups=channels
            )
            self.norm1 = nn.GroupNorm(8, channels)
            self.pw = nn.Conv1d(channels, channels, kernel_size=1)
            self.norm2 = nn.GroupNorm(8, channels)
            self.drop = nn.Dropout(dropout)
            mid = max(16, channels // 4)
            self.se_fc1 = nn.Linear(channels, mid)
            self.se_fc2 = nn.Linear(mid, channels)

        def forward(self, x: torch.Tensor, mask_f: torch.Tensor) -> torch.Tensor:
            h = torch.nn.functional.gelu(self.norm1(self.dw(x)))
            h = self.drop(self.norm2(self.pw(h)))
            denom = mask_f.sum(dim=-1).clamp(min=1.0)
            se = (h * mask_f).sum(dim=-1) / denom
            se = torch.sigmoid(self.se_fc2(torch.nn.functional.gelu(self.se_fc1(se)))).unsqueeze(-1)
            return torch.nn.functional.gelu(x + h * se) * mask_f

    class BytePayloadNetV3(nn.Module):
        """Masked SE-Res dilated Byte-CNN + local 32-byte span branch + 4-head masked attention."""

        def __init__(self, vocab_size: int = 257, emb_dim: int = 96, stem_ch: int = 64) -> None:
            super().__init__()
            self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
            self.stem3 = nn.Conv1d(emb_dim, stem_ch, kernel_size=3, padding=1)
            self.stem5 = nn.Conv1d(emb_dim, stem_ch, kernel_size=5, padding=2)
            self.stem7 = nn.Conv1d(emb_dim, stem_ch, kernel_size=7, padding=3)
            self.stem11 = nn.Conv1d(emb_dim, stem_ch, kernel_size=11, padding=5)
            ch = stem_ch * 4
            self.stem_norm = nn.GroupNorm(8, ch)
            self.blocks = nn.ModuleList(
                [SepResSEBlockMasked(ch, dilation=d, dropout=0.20) for d in (1, 2, 4, 8, 16)]
            )
            self.span_proj = nn.Sequential(
                nn.Conv1d(ch, ch, kernel_size=1),
                nn.GELU(),
                nn.Dropout(0.25),
            )
            self.attn_proj = nn.Linear(ch, 4)
            self.head = nn.Sequential(
                nn.Linear(ch * 4, 320),
                nn.GELU(),
                nn.Dropout(0.25),
                nn.Linear(320, 1),
            )
            self.register_buffer("temperature", torch.tensor(1.0, dtype=torch.float32))

        def forward(self, byte_ids: torch.Tensor) -> torch.Tensor:
            mask_f = (byte_ids != 0).float().unsqueeze(1)  # [B, 1, L]
            pad_mask_c = byte_ids.unsqueeze(1) == 0  # [B, 1, L]
            e = self.emb(byte_ids).transpose(1, 2)
            h = torch.cat(
                [
                    self.stem3(e),
                    self.stem5(e),
                    self.stem7(e),
                    self.stem11(e),
                ],
                dim=1,
            )
            h = torch.nn.functional.gelu(self.stem_norm(h)) * mask_f
            for blk in self.blocks:
                h = blk(h, mask_f)

            h_neg = h.masked_fill(pad_mask_c, -1e4)
            max_pool = h_neg.amax(dim=-1)
            mean_pool = (h * mask_f).sum(dim=-1) / mask_f.sum(dim=-1).clamp(min=1.0)

            # Local 32-byte span branch (stride 16) preserves short embedded attacks inside 512 B.
            span_raw = torch.nn.functional.max_pool1d(h_neg, kernel_size=32, stride=16)
            span_valid = (torch.nn.functional.max_pool1d(mask_f, kernel_size=32, stride=16) > 0.0).float()
            span_feat = self.span_proj(span_raw * span_valid)
            span_pool = span_feat.masked_fill(span_valid == 0.0, -1e4).amax(dim=-1)

            h_t = h.transpose(1, 2)  # [B, L, C]
            pad_mask_t = (byte_ids == 0).unsqueeze(-1)
            attn_logits = self.attn_proj(h_t).masked_fill(pad_mask_t, -1e4)  # [B, L, 4]
            attn_w = torch.softmax(attn_logits, dim=1)
            attn_pool = torch.einsum("blc,blh->bhc", h_t, attn_w).mean(dim=1)  # [B, C]

            raw_logit = self.head(torch.cat([max_pool, mean_pool, attn_pool, span_pool], dim=-1)).squeeze(-1)
            return raw_logit / self.temperature

    class FastSepResBlock(nn.Module):
        """Conv+BN+ReLU depthwise-separable dilated block (zero GroupNorm/GELU/Einsum)."""

        def __init__(self, channels: int, kernel_size: int = 5, dilation: int = 1, dropout: float = 0.15) -> None:
            super().__init__()
            pad = (kernel_size // 2) * dilation
            self.dw = nn.Conv1d(
                channels, channels, kernel_size=kernel_size, padding=pad, dilation=dilation, groups=channels, bias=False
            )
            self.bn1 = nn.BatchNorm1d(channels)
            self.pw = nn.Conv1d(channels, channels, kernel_size=1, bias=False)
            self.bn2 = nn.BatchNorm1d(channels)
            self.drop = nn.Dropout(dropout)

        def forward(self, x: torch.Tensor, mask_f: torch.Tensor) -> torch.Tensor:
            h = torch.nn.functional.relu(self.bn1(self.dw(x)))
            h = self.drop(self.bn2(self.pw(h)))
            return torch.nn.functional.relu(x + h) * mask_f

    class BytePayloadNetV4(nn.Module):
        """Fast pure-local Conv+BN+ReLU Byte-CNN (v4.4: 1B precision + [s16, s32(max,avg)] MIL)."""

        def __init__(self, vocab_size: int = 257, emb_dim: int = 64, ctx_scale: float = 0.45, kernel_size: int = 5, num_families: int = 0) -> None:
            super().__init__()
            self.ctx_scale = ctx_scale
            self.num_families = num_families
            self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
            self.stem3 = nn.Conv1d(emb_dim, 48, kernel_size=3, padding=1, bias=False)
            self.stem5 = nn.Conv1d(emb_dim, 48, kernel_size=5, padding=2, bias=False)
            self.stem7 = nn.Conv1d(emb_dim, 32, kernel_size=7, padding=3, bias=False)
            self.stem_bn = nn.BatchNorm1d(128)
            # Full-resolution 1-byte precision block before L -> L/2 pooling.
            self.stage1 = FastSepResBlock(128, kernel_size=3, dilation=1, dropout=0.12)
            self.proj1 = nn.Sequential(
                nn.Conv1d(128, 160, kernel_size=1, bias=False),
                nn.BatchNorm1d(160),
                nn.ReLU(),
            )
            self.stage2 = nn.ModuleList(
                [
                    FastSepResBlock(160, kernel_size=kernel_size, dilation=1, dropout=0.15),
                    FastSepResBlock(160, kernel_size=kernel_size, dilation=2, dropout=0.15),
                ]
            )
            self.proj2 = nn.Sequential(
                nn.Conv1d(160, 256, kernel_size=1, bias=False),
                nn.BatchNorm1d(256),
                nn.ReLU(),
            )
            self.stage3 = nn.ModuleList(
                [FastSepResBlock(256, kernel_size=kernel_size, dilation=d, dropout=0.18) for d in (1, 2, 4)]
            )
            self.span16_head = nn.Sequential(
                nn.Conv1d(256, 96, kernel_size=1, bias=False),
                nn.BatchNorm1d(96),
                nn.ReLU(),
                nn.Dropout(0.20),
                nn.Conv1d(96, 1, kernel_size=1),
            )
            self.span32_head = nn.Sequential(
                nn.Conv1d(512, 128, kernel_size=1, bias=False),
                nn.BatchNorm1d(128),
                nn.ReLU(),
                nn.Dropout(0.20),
                nn.Conv1d(128, 1, kernel_size=1),
            )
            if ctx_scale > 0.0:
                self.ctx_head = nn.Sequential(
                    nn.Linear(512, 128),
                    nn.ReLU(),
                    nn.Dropout(0.20),
                    nn.Linear(128, 1),
                )
            else:
                self.ctx_head = None
            if num_families > 0:
                self.family_head = nn.Sequential(
                    nn.Dropout(0.15),
                    nn.Linear(256, num_families),
                )
            else:
                self.family_head = None
            self.register_buffer("temperature", torch.tensor(1.0, dtype=torch.float32))

        def _forward_core(self, byte_ids: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
            mask_f = (byte_ids != 0).float().unsqueeze(1)  # [B, 1, L]
            e = self.emb(byte_ids).transpose(1, 2)
            h = torch.cat([self.stem3(e), self.stem5(e), self.stem7(e)], dim=1)
            h = torch.nn.functional.relu(self.stem_bn(h)) * mask_f
            h = self.stage1(h, mask_f)

            # L -> L/2
            h = torch.nn.functional.max_pool1d(h, kernel_size=2, stride=2)
            m2 = torch.nn.functional.max_pool1d(mask_f, kernel_size=2, stride=2)
            h = self.proj1(h) * m2
            for blk in self.stage2:
                h = blk(h, m2)

            # L/2 -> L/4
            h = torch.nn.functional.max_pool1d(h, kernel_size=2, stride=2)
            m4 = torch.nn.functional.max_pool1d(m2, kernel_size=2, stride=2)
            h = self.proj2(h) * m4
            for blk in self.stage3:
                h = blk(h, m4)

            # Sharp 16B local MIL branch (stride 8B).
            span16_h = torch.nn.functional.max_pool1d(h, kernel_size=4, stride=2)
            span16_valid = torch.nn.functional.max_pool1d(m4, kernel_size=4, stride=2).squeeze(1)
            s16_logits = self.span16_head(span16_h).squeeze(1).masked_fill(span16_valid <= 0.0, -20.0)
            s16_max = s16_logits.amax(dim=-1)

            # Local-neighborhood 32B [max, masked_avg] MIL branch + gentle 0.40 ctx bias.
            span32_max = torch.nn.functional.max_pool1d(h, kernel_size=8, stride=4)
            span32_m_avg = torch.nn.functional.avg_pool1d(m4, kernel_size=8, stride=4)
            span32_avg = torch.nn.functional.avg_pool1d(h * m4, kernel_size=8, stride=4) / span32_m_avg.clamp(min=1e-3)
            span32_valid = (span32_m_avg.squeeze(1) > 0.0).float()
            span32_in = torch.cat([span32_max, span32_avg], dim=1)
            s32_max = self.span32_head(span32_in).squeeze(1).masked_fill(span32_valid <= 0.0, -20.0).amax(dim=-1)

            raw_logit = torch.maximum(s16_max, s32_max)
            if self.ctx_head is not None:
                m4_sum = m4.sum(dim=-1)
                g_max_raw = h.masked_fill(m4 <= 0.0, -1e4).amax(dim=-1)
                g_max = torch.where(m4_sum > 0.0, g_max_raw, torch.zeros_like(g_max_raw))
                g_mean = (h * m4).sum(dim=-1) / m4_sum.clamp(min=1.0)
                raw_logit = raw_logit + self.ctx_scale * torch.tanh(self.ctx_head(torch.cat([g_max, g_mean], dim=-1)).squeeze(-1))
            return raw_logit / self.temperature, h, m4, s16_logits

        def forward(self, byte_ids: torch.Tensor) -> torch.Tensor:
            logit, _, _, _ = self._forward_core(byte_ids)
            return logit

        def forward_with_taxonomy(self, byte_ids: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
            logit, h, m4, s16_logits = self._forward_core(byte_ids)
            m4_sum = m4.sum(dim=-1)
            g_max_raw = h.masked_fill(m4 <= 0.0, -1e4).amax(dim=-1)
            g_max = torch.where(m4_sum > 0.0, g_max_raw, torch.zeros_like(g_max_raw))
            fam_logits = self.family_head(g_max)
            peak_off = s16_logits.argmax(dim=-1) * 8
            return logit, fam_logits, peak_off

    class TaxonomyExportWrapper(nn.Module):
        def __init__(self, inner: nn.Module) -> None:
            super().__init__()
            self.inner = inner

        def forward(self, byte_ids: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
            return self.inner.forward_with_taxonomy(byte_ids)

    class BytePayloadNetV4Teacher(nn.Module):
        """High-capacity GPU-only teacher (~1.1M params) for 2-teacher ensemble distillation."""

        def __init__(self, vocab_size: int = 257, emb_dim: int = 96, use_ctx: bool = True, kernel_size: int = 5) -> None:
            super().__init__()
            self.use_ctx = use_ctx
            self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
            self.stem3 = nn.Conv1d(emb_dim, 48, kernel_size=3, padding=1, bias=False)
            self.stem5 = nn.Conv1d(emb_dim, 48, kernel_size=5, padding=2, bias=False)
            self.stem7 = nn.Conv1d(emb_dim, 32, kernel_size=7, padding=3, bias=False)
            self.stem9 = nn.Conv1d(emb_dim, 32, kernel_size=9, padding=4, bias=False)
            self.stem_bn = nn.BatchNorm1d(160)
            self.stage1 = nn.ModuleList(
                [
                    FastSepResBlock(160, kernel_size=3, dilation=1, dropout=0.18),
                    FastSepResBlock(160, kernel_size=3, dilation=2, dropout=0.18),
                ]
            )
            self.proj1 = nn.Sequential(
                nn.Conv1d(160, 256, kernel_size=1, bias=False),
                nn.BatchNorm1d(256),
                nn.ReLU(),
            )
            self.stage2 = nn.ModuleList(
                [
                    FastSepResBlock(256, kernel_size=kernel_size, dilation=1, dropout=0.22),
                    FastSepResBlock(256, kernel_size=kernel_size, dilation=2, dropout=0.22),
                ]
            )
            self.proj2 = nn.Sequential(
                nn.Conv1d(256, 384, kernel_size=1, bias=False),
                nn.BatchNorm1d(384),
                nn.ReLU(),
            )
            self.stage3 = nn.ModuleList(
                [FastSepResBlock(384, kernel_size=kernel_size, dilation=d, dropout=0.25) for d in (1, 2, 4)]
            )
            self.span16_head = nn.Sequential(
                nn.Conv1d(384, 128, kernel_size=1, bias=False),
                nn.BatchNorm1d(128),
                nn.ReLU(),
                nn.Dropout(0.20),
                nn.Conv1d(128, 1, kernel_size=1),
            )
            self.span32_head = nn.Sequential(
                nn.Conv1d(768, 160, kernel_size=1, bias=False),
                nn.BatchNorm1d(160),
                nn.ReLU(),
                nn.Dropout(0.20),
                nn.Conv1d(160, 1, kernel_size=1),
            )
            if use_ctx:
                self.ctx_head = nn.Sequential(
                    nn.Linear(768, 160),
                    nn.ReLU(),
                    nn.Dropout(0.20),
                    nn.Linear(160, 1),
                )
            else:
                self.ctx_head = None

        def forward(self, byte_ids: torch.Tensor) -> torch.Tensor:
            mask_f = (byte_ids != 0).float().unsqueeze(1)
            e = self.emb(byte_ids).transpose(1, 2)
            h = torch.cat([self.stem3(e), self.stem5(e), self.stem7(e), self.stem9(e)], dim=1)
            h = torch.nn.functional.relu(self.stem_bn(h)) * mask_f
            for blk in self.stage1:
                h = blk(h, mask_f)

            h = torch.nn.functional.max_pool1d(h, kernel_size=2, stride=2)
            m2 = torch.nn.functional.max_pool1d(mask_f, kernel_size=2, stride=2)
            h = self.proj1(h) * m2
            for blk in self.stage2:
                h = blk(h, m2)

            h = torch.nn.functional.max_pool1d(h, kernel_size=2, stride=2)
            m4 = torch.nn.functional.max_pool1d(m2, kernel_size=2, stride=2)
            h = self.proj2(h) * m4
            for blk in self.stage3:
                h = blk(h, m4)

            span16_h = torch.nn.functional.max_pool1d(h, kernel_size=4, stride=2)
            span16_valid = torch.nn.functional.max_pool1d(m4, kernel_size=4, stride=2).squeeze(1)
            s16_max = self.span16_head(span16_h).squeeze(1).masked_fill(span16_valid <= 0.0, -20.0).amax(dim=-1)

            span32_max = torch.nn.functional.max_pool1d(h, kernel_size=8, stride=4)
            span32_m_avg = torch.nn.functional.avg_pool1d(m4, kernel_size=8, stride=4)
            span32_avg = torch.nn.functional.avg_pool1d(h * m4, kernel_size=8, stride=4) / span32_m_avg.clamp(min=1e-3)
            span32_valid = (span32_m_avg.squeeze(1) > 0.0).float()
            s32_max = (
                self.span32_head(torch.cat([span32_max, span32_avg], dim=1))
                .squeeze(1)
                .masked_fill(span32_valid <= 0.0, -20.0)
                .amax(dim=-1)
            )
            raw_logit = torch.maximum(s16_max, s32_max)
            if self.ctx_head is not None:
                m4_sum = m4.sum(dim=-1)
                g_max_raw = h.masked_fill(m4 <= 0.0, -1e4).amax(dim=-1)
                g_max = torch.where(m4_sum > 0.0, g_max_raw, torch.zeros_like(g_max_raw))
                g_mean = (h * m4).sum(dim=-1) / m4_sum.clamp(min=1.0)
                raw_logit = raw_logit + 0.40 * torch.tanh(self.ctx_head(torch.cat([g_max, g_mean], dim=-1)).squeeze(-1))
            return raw_logit

    class ExplicitMHA(nn.Module):
        """ONNX opset-17 friendly Pre-LN Multi-Head Self-Attention (no SDPA/FlashAttention quirks)."""

        def __init__(self, dim: int = 256, n_heads: int = 4, dropout: float = 0.15) -> None:
            super().__init__()
            self.n_heads = n_heads
            self.head_dim = dim // n_heads
            self.scale = self.head_dim ** -0.5
            self.norm = nn.LayerNorm(dim)
            self.qkv = nn.Linear(dim, dim * 3, bias=False)
            self.proj = nn.Linear(dim, dim)
            self.drop = nn.Dropout(dropout)

        def forward(self, x: torch.Tensor, mask_t: torch.Tensor) -> torch.Tensor:
            # x: [B, T, D], mask_t: [B, T] (1.0 valid, 0.0 pad)
            b, t, d = x.shape
            h = self.norm(x)
            qkv = self.qkv(h).view(b, t, 3, self.n_heads, self.head_dim)
            q = qkv[:, :, 0].permute(0, 2, 1, 3)  # [B, H, T, Dh]
            k = qkv[:, :, 1].permute(0, 2, 1, 3)
            v = qkv[:, :, 2].permute(0, 2, 1, 3)
            scores = torch.matmul(q, k.transpose(-2, -1)) * self.scale  # [B, H, T, T]
            pad_bias = (1.0 - mask_t.view(b, 1, 1, t)) * -1e4
            attn = torch.softmax(scores + pad_bias, dim=-1)
            attn = self.drop(attn)
            out = torch.matmul(attn, v).permute(0, 2, 1, 3).contiguous().view(b, t, d)
            return x + self.drop(self.proj(out))

    class PreLNTransformerBlock(nn.Module):
        def __init__(self, dim: int = 256, n_heads: int = 4, ff_dim: int = 512, dropout: float = 0.15) -> None:
            super().__init__()
            self.attn = ExplicitMHA(dim=dim, n_heads=n_heads, dropout=dropout)
            self.ff_norm = nn.LayerNorm(dim)
            self.ff1 = nn.Linear(dim, ff_dim)
            self.ff2 = nn.Linear(ff_dim, dim)
            self.drop = nn.Dropout(dropout)

        def forward(self, x: torch.Tensor, mask_t: torch.Tensor) -> torch.Tensor:
            x = self.attn(x, mask_t)
            h = self.ff_norm(x)
            h = self.drop(torch.nn.functional.relu(self.ff1(h)))
            return x + self.drop(self.ff2(h))

    class BytePayloadVerifierV5(nn.Module):
        """High-capacity Stage 2 Verifier (~2.5M params, L<=1024): Conv stem + 2-layer Pre-LN Transformer at L/8."""

        def __init__(self, vocab_size: int = 272, emb_dim: int = 96, max_tokens_l8: int = 160, num_families: int = 0) -> None:
            super().__init__()
            self.max_tokens_l8 = max_tokens_l8
            self.num_families = num_families
            self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
            self.stem3 = nn.Conv1d(emb_dim, 48, kernel_size=3, padding=1, bias=False)
            self.stem5 = nn.Conv1d(emb_dim, 48, kernel_size=5, padding=2, bias=False)
            self.stem7 = nn.Conv1d(emb_dim, 32, kernel_size=7, padding=3, bias=False)
            self.stem9 = nn.Conv1d(emb_dim, 32, kernel_size=9, padding=4, bias=False)
            self.stem_bn = nn.BatchNorm1d(160)
            self.stage1 = FastSepResBlock(160, kernel_size=3, dilation=1, dropout=0.12)
            self.proj1 = nn.Sequential(
                nn.Conv1d(160, 224, kernel_size=1, bias=False),
                nn.BatchNorm1d(224),
                nn.ReLU(),
            )
            self.stage2 = nn.ModuleList(
                [
                    FastSepResBlock(224, kernel_size=5, dilation=1, dropout=0.15),
                    FastSepResBlock(224, kernel_size=5, dilation=2, dropout=0.15),
                ]
            )
            self.proj2 = nn.Sequential(
                nn.Conv1d(224, 256, kernel_size=1, bias=False),
                nn.BatchNorm1d(256),
                nn.ReLU(),
            )
            self.stage3 = nn.ModuleList(
                [FastSepResBlock(256, kernel_size=5, dilation=d, dropout=0.18) for d in (1, 2, 4)]
            )
            # Local MIL branch at L/4 (before L/8 pooling) preserves sharp 16-32B exploit spikes.
            self.local_head = nn.Sequential(
                nn.Conv1d(256, 96, kernel_size=1, bias=False),
                nn.BatchNorm1d(96),
                nn.ReLU(),
                nn.Dropout(0.18),
                nn.Conv1d(96, 1, kernel_size=1),
            )
            self.pos_emb = nn.Parameter(torch.randn(1, max_tokens_l8, 256) * 0.02)
            self.tr1 = PreLNTransformerBlock(dim=256, n_heads=4, ff_dim=512, dropout=0.15)
            self.tr2 = PreLNTransformerBlock(dim=256, n_heads=4, ff_dim=512, dropout=0.15)
            self.tr_norm = nn.LayerNorm(256)
            self.cls_head = nn.Sequential(
                nn.Linear(512, 160),
                nn.ReLU(),
                nn.Dropout(0.20),
                nn.Linear(160, 1),
            )
            if num_families > 0:
                self.family_head = nn.Sequential(
                    nn.Dropout(0.15),
                    nn.Linear(256, num_families),
                )
            else:
                self.family_head = None
            self.register_buffer("temperature", torch.tensor(1.0, dtype=torch.float32))

        def _forward_core(self, byte_ids: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
            mask_f = (byte_ids != 0).float().unsqueeze(1)
            e = self.emb(byte_ids).transpose(1, 2)
            h = torch.cat([self.stem3(e), self.stem5(e), self.stem7(e), self.stem9(e)], dim=1)
            h = torch.nn.functional.relu(self.stem_bn(h)) * mask_f
            h = self.stage1(h, mask_f)

            h = torch.nn.functional.max_pool1d(h, kernel_size=2, stride=2)
            m2 = torch.nn.functional.max_pool1d(mask_f, kernel_size=2, stride=2)
            h = self.proj1(h) * m2
            for blk in self.stage2:
                h = blk(h, m2)

            h = torch.nn.functional.max_pool1d(h, kernel_size=2, stride=2)
            m4 = torch.nn.functional.max_pool1d(m2, kernel_size=2, stride=2)
            h = self.proj2(h) * m4
            for blk in self.stage3:
                h = blk(h, m4)

            # Local peak branch (stride 8B over input).
            s16_h = torch.nn.functional.max_pool1d(h, kernel_size=4, stride=2)
            s16_m = torch.nn.functional.max_pool1d(m4, kernel_size=4, stride=2).squeeze(1)
            local_max = self.local_head(s16_h).squeeze(1).masked_fill(s16_m <= 0.0, -20.0).amax(dim=-1)

            # L/4 -> L/8 (max 1024/8 = 128 tokens) for fast global Transformer self-attention.
            ht = torch.nn.functional.max_pool1d(h, kernel_size=2, stride=2).transpose(1, 2)  # [B, T, 256]
            mt = torch.nn.functional.max_pool1d(m4, kernel_size=2, stride=2).squeeze(1)  # [B, T]
            t_len = ht.shape[1]
            ht = ht + self.pos_emb[:, :t_len, :]
            ht = self.tr1(ht, mt)
            ht = self.tr2(ht, mt)
            ht = self.tr_norm(ht)

            mt_u = mt.unsqueeze(-1)
            mt_sum = mt_u.sum(dim=1).clamp(min=1.0)
            g_mean = (ht * mt_u).sum(dim=1) / mt_sum
            g_max_raw = ht.masked_fill(mt_u <= 0.0, -1e4).amax(dim=1)
            g_max = torch.where(mt.sum(dim=1, keepdim=True) > 0.0, g_max_raw, torch.zeros_like(g_max_raw))
            global_logit = self.cls_head(torch.cat([g_max, g_mean], dim=-1)).squeeze(-1)

            raw_logit = local_max + 0.65 * global_logit
            return raw_logit / self.temperature, g_max

        def forward(self, byte_ids: torch.Tensor) -> torch.Tensor:
            logit, _ = self._forward_core(byte_ids)
            return logit

        def forward_with_taxonomy(self, byte_ids: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor | None]:
            logit, g_max = self._forward_core(byte_ids)
            fam = self.family_head(g_max) if self.family_head is not None else None
            return logit, fam

    try:
        from mtawaf.normalizer import (
            ZONE_TOKEN_BODY,
            ZONE_TOKEN_COOKIE,
            ZONE_TOKEN_FILENAME,
            ZONE_TOKEN_FORM,
            ZONE_TOKEN_GENERIC,
            ZONE_TOKEN_HEADER,
            ZONE_TOKEN_JSON_KEY,
            ZONE_TOKEN_JSON_VAL,
            ZONE_TOKEN_PATH,
            ZONE_TOKEN_QUERY,
            ZONE_TOKEN_XML,
            ZONE_VOCAB_SIZE,
            canonicalize_leaf,
            redact_pii,
            unescape_carrier_escapes,
            url_decode_twice,
        )
    except ImportError:
        from normalizer import (  # type: ignore
            ZONE_TOKEN_BODY,
            ZONE_TOKEN_COOKIE,
            ZONE_TOKEN_FILENAME,
            ZONE_TOKEN_FORM,
            ZONE_TOKEN_GENERIC,
            ZONE_TOKEN_HEADER,
            ZONE_TOKEN_JSON_KEY,
            ZONE_TOKEN_JSON_VAL,
            ZONE_TOKEN_PATH,
            ZONE_TOKEN_QUERY,
            ZONE_TOKEN_XML,
            ZONE_VOCAB_SIZE,
            canonicalize_leaf,
            redact_pii,
            unescape_carrier_escapes,
            url_decode_twice,
        )

    use_zone_tokens = bool(zone_stage1 and arch == "v4")
    use_verifier_zone_tokens = bool(cascade and arch == "v4")
    v4_vocab = ZONE_VOCAB_SIZE if use_zone_tokens else 257
    v5_vocab = ZONE_VOCAB_SIZE if use_verifier_zone_tokens else 257

    # Strictly class-prior-neutral HTTP carrier distribution across ALL 11 runtime zones (257..267):
    # identical marginal distribution for label=0 and label=1 so P(y=1 | Z=z) == P(y=1) (zero label shortcut).
    _BALANCED_ZONE_POP: tuple[int, ...] = (
        ZONE_TOKEN_QUERY,
        ZONE_TOKEN_JSON_VAL,
        ZONE_TOKEN_PATH,
        ZONE_TOKEN_FORM,
        ZONE_TOKEN_GENERIC,
        ZONE_TOKEN_BODY,
        ZONE_TOKEN_HEADER,
        ZONE_TOKEN_COOKIE,
        ZONE_TOKEN_XML,
        ZONE_TOKEN_JSON_KEY,
        ZONE_TOKEN_FILENAME,
    )
    _BALANCED_ZONE_WEIGHTS: tuple[float, ...] = (0.18, 0.15, 0.14, 0.14, 0.10, 0.07, 0.06, 0.05, 0.05, 0.03, 0.03)

    def _assign_zone_id(_sample: PayloadSample, rng: _random.Random) -> int:
        return rng.choices(_BALANCED_ZONE_POP, weights=_BALANCED_ZONE_WEIGHTS, k=1)[0]

    import html as _html
    import random as _random
    import urllib.parse as _up

    def runtime_view(text: str) -> str:
        """What the engine scores: bounded 2-pass canonicalization + secret redaction."""
        if use_verifier_zone_tokens:
            out = canonicalize_leaf("", text)
        else:
            out = url_decode_twice(text) if ("%" in text or "+" in text) else text
            if "\\u" in out or "\\U" in out or "\\x" in out or "\\X" in out or "&" in out:
                out = unescape_carrier_escapes("", out)
        return redact_pii(out) if len(out) >= 11 else out

    def _carrier_encode(text: str, rng: _random.Random) -> str:
        mode = rng.choice(["html_entities", "json_u", "url", "double_url"])
        if mode == "html_entities":
            return "".join(
                f"&#x{ord(ch):x};" if ch in "<>'\";&()/=" and rng.random() < 0.7 else _html.escape(ch) if ch in "<>&\"'" else ch
                for ch in text
            )
        if mode == "json_u":
            return "".join(
                f"\\u{ord(ch):04x}" if ch in "<>'\";&()=" and rng.random() < 0.7 else ch
                for ch in text
            )
        if mode == "url":
            return _up.quote(text, safe="")
        return _up.quote(_up.quote(text, safe=""), safe="")

    def _augment_split(
        samples: list[PayloadSample],
        split_seed: int,
        embed_prob: float = 0.30,
        compose_prob: float = 0.42,
        atk_enc_prob: float = 0.12,
        ben_enc_prob: float = 0.10,
        multi_pad_attack: bool = False,
    ) -> list[PayloadSample]:
        """Symmetric same-split augmentation: match benign & attack length/separator distributions."""
        rng = _random.Random(split_seed)
        ben_pool = [s.text for s in samples if s.label == 0 and 40 <= len(s.text) <= 450]
        if not ben_pool:
            return samples
        seps = (" ", "\n", "\r\n", " | ", "; ", ", ", "  ")
        out: list[PayloadSample] = []
        n_embed = 0
        n_compose = 0
        n_slice = 0
        n_crlf = 0
        n_enc = 0
        atk_lens: list[int] = []
        ben_lens: list[int] = []
        for s in samples:
            txt = s.text
            if s.label == 1:
                if rng.random() < atk_enc_prob and len(txt) <= 200:
                    txt = _carrier_encode(txt, rng)
                    n_enc += 1
                if rng.random() < embed_prob and len(txt) <= max_bytes - 48:
                    if multi_pad_attack:
                        target_len = rng.randint(240, max_bytes) if rng.random() < 0.55 else rng.randint(96, max_bytes)
                        atk_len = len(txt.encode("utf-8", errors="replace"))
                        pad_budget = max(0, target_len - atk_len - 4)
                        pad_parts: list[str] = []
                        cur_pad = 0
                        for _ in range(rng.randint(1, 5)):
                            if cur_pad >= pad_budget:
                                break
                            chunk = rng.choice(ben_pool)
                            rem = pad_budget - cur_pad
                            if rem < 16:
                                break
                            if len(chunk.encode("utf-8", errors="replace")) > rem:
                                chunk = chunk.encode("utf-8", errors="replace")[:rem].decode("utf-8", errors="ignore")
                            sep_p = rng.choice(seps) if pad_parts else ""
                            pad_parts.append(f"{sep_p}{chunk}")
                            cur_pad += len(chunk.encode("utf-8", errors="replace"))
                        pad = "".join(pad_parts)
                    else:
                        pad = rng.choice(ben_pool)
                        room = max(0, max_bytes - len(txt.encode("utf-8", errors="replace")) - 4)
                        pad = pad.encode("utf-8", errors="replace")[:room].decode("utf-8", errors="ignore") if room >= 32 else ""
                    if len(pad) >= 32:
                        pos = rng.choice(["start", "middle", "end"])
                        sep = rng.choice(seps)
                        if pos == "start":
                            txt = f"{txt}{sep}{pad}"
                        elif pos == "end":
                            txt = f"{pad}{sep}{txt}"
                        else:
                            mid = len(pad) // 2
                            sp = pad.find(" ", mid)
                            cut = sp if sp != -1 else mid
                            txt = f"{pad[:cut]}{sep}{txt}{sep}{pad[cut:]}"
                        n_embed += 1
                atk_lens.append(min(max_bytes, len(txt.encode("utf-8", errors="replace"))))
            else:
                if rng.random() < ben_enc_prob and len(txt) <= 220:
                    txt = _carrier_encode(txt, rng)
                    n_enc += 1
                if rng.random() < compose_prob and len(txt) <= max_bytes - 48:
                    parts = [txt]
                    cur_len = len(txt.encode("utf-8", errors="replace"))
                    target_len = rng.randint(220, max_bytes) if rng.random() < 0.50 else rng.randint(96, max_bytes)
                    for _ in range(rng.randint(1, 5)):
                        if cur_len >= target_len:
                            break
                        sep = rng.choice(seps)
                        extra = rng.choice(ben_pool)
                        cand = f"{sep}{extra}"
                        room = max_bytes - cur_len
                        if room < 16:
                            break
                        if len(cand.encode("utf-8", errors="replace")) > room:
                            cand = cand.encode("utf-8", errors="replace")[:room].decode("utf-8", errors="ignore")
                        parts.append(cand)
                        cur_len += len(cand.encode("utf-8", errors="replace"))
                    if len(parts) > 1:
                        txt = "".join(parts)
                        n_compose += 1
                # Mid-string window slices matching OnnxBytePayloadModel._candidate_windows().
                if len(txt) > 256 and rng.random() < 0.15:
                    off = rng.randint(5, min(80, len(txt) - 180))
                    txt = txt[off:]
                    n_slice += 1
                # Benign CRLF and extra whitespace/tabs (mirrors ws_comment / multi-line docs).
                if "\n" in txt and "\r\n" not in txt and rng.random() < 0.15:
                    txt = txt.replace("\n", "\r\n")
                    n_crlf += 1
                if rng.random() < 0.08:
                    ws = rng.choice(["  ", "\t"])
                    txt = txt.replace(" ", ws, rng.randint(1, 3))
                ben_lens.append(min(max_bytes, len(txt.encode("utf-8", errors="replace"))))
            out.append(PayloadSample(text=txt, label=s.label, category=s.category))

        def _lstat(vals: list[int]) -> str:
            if not vals:
                return "n=0"
            s_v = sorted(vals)
            mean = sum(s_v) / len(s_v)
            p90 = s_v[int(0.90 * (len(s_v) - 1))]
            ge300 = 100.0 * sum(1 for v in s_v if v >= 300) / len(s_v)
            return f"mean={mean:.1f}B p90={p90}B >=300B:{ge300:.1f}%"

        print(
            f"  augment(seed={split_seed}): embedded_attacks={n_embed}, composed_benign={n_compose}, "
            f"sliced_ben={n_slice}, crlf_ben={n_crlf}, carrier_encoded={n_enc}",
            flush=True,
        )
        print(f"    len_parity benign=[{_lstat(ben_lens)}] attack=[{_lstat(atk_lens)}]", flush=True)
        return out

    def encode_samples(
        samples: list[PayloadSample],
        *,
        limit_bytes: int = max_bytes,
        with_zone: bool = False,
        zone_seed: int = 42,
    ) -> tuple[torch.Tensor, torch.Tensor]:
        rng_z = _random.Random(zone_seed)
        arr = np.zeros((len(samples), limit_bytes), dtype=np.int64)
        ys = np.zeros(len(samples), dtype=np.float32)
        byte_cap = max(1, limit_bytes - 1) if with_zone else limit_bytes
        for i, s in enumerate(samples):
            b = runtime_view(s.text).encode("utf-8", errors="replace")[:byte_cap]
            if with_zone:
                arr[i, 0] = _assign_zone_id(s, rng_z)
                if b:
                    arr[i, 1 : 1 + len(b)] = np.frombuffer(b, dtype=np.uint8).astype(np.int64) + 1
            elif b:
                arr[i, : len(b)] = np.frombuffer(b, dtype=np.uint8).astype(np.int64) + 1
            ys[i] = float(s.label)
        return torch.from_numpy(arr), torch.from_numpy(ys)

    print(f"Building split corpus (train={n_train}, val={n_val}, test={n_test})...", flush=True)
    tr_s, va_s, te_s = build_split_corpus(n_train=n_train, n_val=n_val, n_test=n_test, seed=seed, final=final)
    if nuclei_dir:
        try:
            from mtawaf.training.nuclei import load_nuclei_split
        except ImportError:
            from nuclei import load_nuclei_split  # type: ignore
        nu_tr, nu_va, nu_ho = _cached_loader(
            cache_dir,
            "nuclei",
            {"paths": _path_sig([nuclei_dir]), "seed": seed, "final": final},
            lambda: load_nuclei_split(nuclei_dir, seed=seed),
        )
        print(f"Merged nuclei-templates leaves: train={len(nu_tr)}, val={len(nu_va)}, holdout={len(nu_ho)} (final={final})", flush=True)
        # Real attacks are few next to the generated ones: repeat them so they weigh in.
        tr_s.extend(nu_tr * 3)
        va_s.extend(nu_va)
        if final:
            tr_s.extend(nu_ho * 3)
        else:
            te_s.extend(PayloadSample(text=s.text, label=1, category="nuclei_cve_holdout") for s in nu_ho)
    if extra_attack_files:
        ext_tr, ext_va, ext_te = _cached_loader(
            cache_dir,
            "external_attacks",
            {"paths": _path_sig(extra_attack_files), "cap": max_external_attacks, "seed": seed},
            lambda: load_external_split([Path(p) for p in extra_attack_files], seed=seed, max_lines=max_external_attacks),
        )
        if ext_tr:
            print(f"Merged public external payloads: train={len(ext_tr)}, val={len(ext_va)}, test={len(ext_te)}", flush=True)
            tr_s.extend(ext_tr)
            va_s.extend(ext_va)
            te_s.extend(ext_te)
    if extra_benign_files:
        eb_tr, eb_va, eb_te = _cached_loader(
            cache_dir,
            "real_benign",
            {"paths": _path_sig(extra_benign_files), "cap": max_external_benign, "seed": seed},
            lambda: load_real_benign_text_split([Path(p) for p in extra_benign_files], seed=seed, max_lines=max_external_benign),
        )
        if eb_tr:
            print(f"Merged real public benign texts: train={len(eb_tr)}, val={len(eb_va)}, test={len(eb_te)}", flush=True)
            tr_s.extend(eb_tr)
            va_s.extend(eb_va)
            te_s.extend(eb_te)
    if csic_dir:
        cs_tr, cs_va, cs_te = _cached_loader(
            cache_dir,
            "csic",
            {"paths": _path_sig([csic_dir]), "seed": seed},
            lambda: load_csic_2010_split(csic_dir, seed=seed),
        )
        if cs_tr:
            print(f"Merged CSIC 2010 HTTP dataset: train={len(cs_tr)}, val={len(cs_va)}, test={len(cs_te)}", flush=True)
            tr_s.extend(cs_tr)
            va_s.extend(cs_va)
            te_s.extend(cs_te)

    if seclists_fuzzing_dir:
        ua_tr, ua_va, ua_te = _cached_loader(
            cache_dir,
            "user_agents",
            {"paths": _path_sig([seclists_fuzzing_dir]), "cap": max_public_benign, "seed": seed},
            lambda: load_public_benign_lists(seclists_fuzzing_dir, seed=seed, max_lines=max_public_benign),
        )
        if ua_tr:
            print(f"Merged public User-Agents as benign: train={len(ua_tr)}, val={len(ua_va)}, test={len(ua_te)}", flush=True)
            tr_s.extend(ua_tr)
            va_s.extend(ua_va)
            te_s.extend(ua_te)

    if structured_roots:
        try:
            from mtawaf.training.structured_benign import load_structured_benign_split
        except ImportError:
            from structured_benign import load_structured_benign_split  # type: ignore
        sb_tr, sb_va, sb_te = _cached_loader(
            cache_dir,
            "structured_benign",
            {"paths": _path_sig(structured_roots), "cap": max_structured, "seed": seed},
            lambda: load_structured_benign_split(structured_roots, seed=seed, max_samples=max_structured),
        )
        print(f"Merged public structured text as benign: train={len(sb_tr)}, val={len(sb_va)}, test={len(sb_te)}", flush=True)
        tr_s.extend(sb_tr)
        va_s.extend(sb_va)
        te_s.extend(sb_te)


    tr_s_orig = list(tr_s)
    va_s_orig = list(va_s)
    te_s_orig = list(te_s)
    if arch == "v3":
        tr_s = _augment_split(tr_s, split_seed=seed + 101, embed_prob=0.30, compose_prob=0.42, atk_enc_prob=0.12, ben_enc_prob=0.10)
        va_s = _augment_split(va_s, split_seed=seed + 202, embed_prob=0.25, compose_prob=0.35, atk_enc_prob=0.10, ben_enc_prob=0.08)
        te_s = _augment_split(te_s, split_seed=seed + 303, embed_prob=0.25, compose_prob=0.35, atk_enc_prob=0.10, ben_enc_prob=0.08)
    elif arch == "v4":
        tr_s = _augment_split(tr_s, split_seed=seed + 101, embed_prob=0.62, compose_prob=0.48, atk_enc_prob=0.14, ben_enc_prob=0.12, multi_pad_attack=True)
        va_s = _augment_split(va_s, split_seed=seed + 202, embed_prob=0.50, compose_prob=0.40, atk_enc_prob=0.12, ben_enc_prob=0.10, multi_pad_attack=True)
        te_s = _augment_split(te_s, split_seed=seed + 303, embed_prob=0.50, compose_prob=0.40, atk_enc_prob=0.12, ben_enc_prob=0.10, multi_pad_attack=True)

    x_tr, y_tr = encode_samples(tr_s, limit_bytes=max_bytes, with_zone=use_zone_tokens, zone_seed=seed + 401)
    x_va, y_va = encode_samples(va_s, limit_bytes=max_bytes, with_zone=use_zone_tokens, zone_seed=seed + 402)
    x_te, y_te = encode_samples(te_s, limit_bytes=max_bytes, with_zone=use_zone_tokens, zone_seed=seed + 403)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_amp = device.type == "cuda"
    # bfloat16 only where the GPU has it natively (Ampere+, e.g. L4/A100); a T4 emulates it slowly.
    native_bf16 = use_amp and torch.cuda.get_device_capability()[0] >= 8 and torch.cuda.is_bf16_supported()
    amp_dtype = torch.bfloat16 if native_bf16 else torch.float16
    print(f"Training BytePayloadNet({arch}) on {device} (AMP={use_amp}, dtype={amp_dtype})...", flush=True)

    use_taxonomy = bool(taxonomy_heads and arch == "v4")
    base_model: nn.Module = (
        BytePayloadNetV4(
            vocab_size=v4_vocab,
            ctx_scale=(0.0 if cascade else 0.45),
            kernel_size=5,
            num_families=(len(ATTACK_FAMILIES) if use_taxonomy else 0),
        ).to(device)
        if arch == "v4"
        else BytePayloadNetV3().to(device)
        if arch == "v3"
        else BytePayloadNetV2().to(device)
        if arch == "v2"
        else BytePayloadNet().to(device)
    )
    model = base_model
    train_model = base_model
    n_params = sum(p.numel() for p in base_model.parameters())
    print(f"Parameters: {n_params:,}", flush=True)

    opt = torch.optim.AdamW(base_model.parameters(), lr=lr, weight_decay=3e-2)
    warmup_ep = 2 if epochs >= 6 else (1 if epochs >= 4 else 0)
    n_pos = float((y_tr == 1).sum().item())
    n_neg = float((y_tr == 0).sum().item())
    # Capped: payload_v5 weighted attacks up and used a weaker focal term on them, which pushed
    # harmless values with a ';' or a quote to scores of 1.0.
    pw_cap = 1.0 if arch in {"v3", "v4"} else 2.0
    pos_weight = torch.tensor([min(pw_cap, max(0.5, n_neg / max(1.0, n_pos)))], device=device)

    def _asymmetric_focal_bce_per_sample(logits: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
        logits = logits.float()
        targets = targets.float()
        bce = torch.nn.functional.binary_cross_entropy_with_logits(logits, targets, reduction="none")
        if arch not in {"v2", "v3", "v4"}:
            w0 = torch.where(targets > 0.5, pos_weight, 1.0)
            return w0 * bce
        p = torch.sigmoid(logits)
        pt = targets * p + (1.0 - targets) * (1.0 - p)
        gamma = torch.where(targets > 0.5, 1.0, 2.0) if arch in {"v3", "v4"} else 1.0
        w = torch.where(targets > 0.5, pos_weight, 1.0)
        return w * ((1.0 - pt).clamp(min=1e-4) ** gamma) * bce

    def _asymmetric_focal_bce(logits: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
        return _asymmetric_focal_bce_per_sample(logits, targets).mean()

    scaler = torch.amp.GradScaler("cuda", enabled=(use_amp and amp_dtype == torch.float16))
    ema_state = {k: v.detach().clone() for k, v in base_model.state_dict().items()}
    ema_decay = 0.998 if arch != "v4" else 0.995

    is_fast_v4 = arch == "v4"
    bucket_edges = (64, 128, 256, max_bytes)
    te_buckets: list[tuple[int, torch.Tensor]] = []
    if is_fast_v4:
        x_tr_gpu = x_tr.to(dtype=torch.int16, device=device)
        y_tr_gpu = y_tr.to(device=device)
        x_va_gpu = x_va.to(dtype=torch.int16, device=device)
        x_te_gpu = x_te.to(dtype=torch.int16, device=device)
        tr_lens_gpu = (x_tr_gpu != 0).sum(dim=1)
        va_lens_gpu = (x_va_gpu != 0).sum(dim=1)
        te_lens_gpu = (x_te_gpu != 0).sum(dim=1)
        tr_buckets: list[tuple[int, torch.Tensor]] = []
        va_buckets: list[tuple[int, torch.Tensor]] = []
        prev_e = -1
        for edge in bucket_edges:
            tb = torch.nonzero((tr_lens_gpu > prev_e) & (tr_lens_gpu <= edge)).squeeze(1)
            vb = torch.nonzero((va_lens_gpu > prev_e) & (va_lens_gpu <= edge)).squeeze(1)
            eb = torch.nonzero((te_lens_gpu > prev_e) & (te_lens_gpu <= edge)).squeeze(1)
            if tb.numel() > 0:
                tr_buckets.append((edge, tb))
            if vb.numel() > 0:
                va_buckets.append((edge, vb))
            if eb.numel() > 0:
                te_buckets.append((edge, eb))
            prev_e = edge
        n_steps = sum((tb.numel() + batch_size - 1) // batch_size for _, tb in tr_buckets)
        sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(1, epochs - warmup_ep), eta_min=2e-5)
        weights_gpu = torch.ones(len(x_tr), dtype=torch.float32, device=device)
        benign_idx_gpu = torch.nonzero(y_tr_gpu < 0.5).squeeze(1)
        print(f"GPU-resident v4 buckets: {[(e, int(b.numel())) for e, b in tr_buckets]} steps/ep={n_steps}", flush=True)
    else:
        sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(1, epochs - warmup_ep))
        train_ds = TensorDataset(x_tr, y_tr)
        loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, pin_memory=use_amp)
        benign_idx = torch.nonzero(y_tr < 0.5).squeeze(1)

    def _mine_hard_negatives() -> None:
        """From epoch 4 on, draw up to 15% highest-scoring benign samples (>0.5) 2x as often."""
        nonlocal loader
        model.eval()
        if is_fast_v4:
            probs = []
            with torch.no_grad():
                for i in range(0, benign_idx_gpu.numel(), 4096):
                    bi = benign_idx_gpu[i : i + 4096]
                    blen = max(32, min(max_bytes, int(((tr_lens_gpu[bi].max().item() + 15) // 16) * 16)))
                    xb = x_tr_gpu[bi, :blen].long()
                    with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                        probs.append(torch.sigmoid(model(xb).float()))
            p_ben = torch.cat(probs)
            weights_gpu.fill_(1.0)
            over = torch.nonzero(p_ben > 0.45).squeeze(1)
            cap = max(1, int(0.05 * benign_idx_gpu.numel()))
            if over.numel() > cap:
                topk = torch.topk(p_ben[over], k=cap).indices
                over = over[topk]
            hard = benign_idx_gpu[over]
            weights_gpu[hard] = 2.0
            print(f"  hard negatives (GPU): {int(hard.numel())} of {int(benign_idx_gpu.numel())} benign train samples (>0.45) weighted 2x", flush=True)
            model.train()
            return
        probs = []
        with torch.no_grad():
            for i in range(0, len(benign_idx), 2048):
                xb = x_tr[benign_idx[i : i + 2048]].to(device)
                probs.append(torch.sigmoid(model(xb).float()).cpu())
        p_ben = torch.cat(probs)
        weights = torch.ones(len(x_tr))
        over = torch.nonzero(p_ben > 0.5).squeeze(1)
        cap = max(1, int(0.15 * len(benign_idx)))
        if len(over) > cap:
            topk = torch.topk(p_ben[over], k=cap).indices
            over = over[topk]
        hard = benign_idx[over]
        weights[hard] = 2.0
        print(f"  hard negatives: {len(hard)} of {len(benign_idx)} benign train samples weighted 2x", flush=True)
        sampler = torch.utils.data.WeightedRandomSampler(weights, num_samples=len(x_tr), replacement=True)
        loader = DataLoader(train_ds, batch_size=batch_size, sampler=sampler, pin_memory=use_amp)
        model.train()

    best_score = -1.0
    best_auc = -1.0
    best_state = None
    no_improve = 0
    # Model selection on the same data and FPR the thresholds use: for v3/v4 evaluate against ALL
    # validation benign samples so natural_prose, dev_docs, real_public_benign etc. are protected too.
    va_hard = (
        np.ones(len(va_s), dtype=bool)
        if arch in {"v3", "v4"}
        else np.array([s.label == 1 or s.category.startswith(_HARD_BENIGN_PREFIXES) for s in va_s])
    )
    use_mined_weights = False

    distill_meta: dict[str, object] | None = None
    if is_fast_v4:
        def _score_model_logits(net: nn.Module, x_gpu: torch.Tensor, buckets: list[tuple[int, torch.Tensor]], bs: int = 2048) -> torch.Tensor:
            net.eval()
            out_l = torch.empty(x_gpu.shape[0], dtype=torch.float32, device=device)
            with torch.no_grad():
                for b_len, b_idx in buckets:
                    for i in range(0, b_idx.numel(), bs):
                        sel = b_idx[i : i + bs]
                        xb = x_gpu[sel, :b_len].long()
                        with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                            out_l[sel] = net(xb).float()
            return out_l

        def _refresh_bn(net: nn.Module, bs: int = 1024, n_batches: int = 100) -> None:
            bns = [m for m in net.modules() if isinstance(m, nn.BatchNorm1d)]
            saved_moms = [m.momentum for m in bns]
            for m in bns:
                m.reset_running_stats()
                m.momentum = None
            net.train()
            pool_batches: list[tuple[int, torch.Tensor]] = []
            for b_len, b_idx in tr_buckets:
                order = torch.randperm(b_idx.numel(), device=device)
                shuf = b_idx[order]
                for i in range(0, shuf.numel(), bs):
                    sel = shuf[i : i + bs]
                    if sel.numel() >= 2:
                        pool_batches.append((b_len, sel))
            pick = torch.randperm(len(pool_batches), device=device)[:n_batches].tolist()
            with torch.no_grad():
                for bi in pick:
                    b_len, b_sel = pool_batches[bi]
                    xb = x_tr_gpu[b_sel, :b_len].long()
                    with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                        _ = net(xb)
            for m, mom in zip(bns, saved_moms):
                m.momentum = mom
            net.eval()

        def _multi_q_metrics(va_p_np: np.ndarray) -> tuple[float, float, float, float, float]:
            yv = y_va.numpy()
            auc_v = float(roc_auc_score(yv, va_p_np))
            r05, _ = _recall_at_fpr(yv[va_hard], va_p_np[va_hard], 0.0005)
            r02, _ = _recall_at_fpr(yv[va_hard], va_p_np[va_hard], 0.0002)
            r10, _ = _recall_at_fpr(yv[va_hard], va_p_np[va_hard], 0.0010)
            comp_v = 0.40 * r05 + 0.40 * r02 + 0.20 * r10 + 0.50 * auc_v
            return comp_v, auc_v, r05, r02, r10

        def _train_v4_model(
            net: nn.Module,
            label: str,
            n_ep: int,
            run_lr: float,
            run_bs: int,
            run_seed: int,
            swa_last: int,
            z_tr_soft: torch.Tensor | None = None,
            allow_early_stop: bool = True,
            fam_tr_gpu: torch.Tensor | None = None,
        ) -> tuple[float, float, str]:
            torch.manual_seed(run_seed)
            m_opt = torch.optim.AdamW(net.parameters(), lr=run_lr, weight_decay=3e-2)
            m_warm = 2 if n_ep >= 6 else (1 if n_ep >= 4 else 0)
            m_sched = torch.optim.lr_scheduler.CosineAnnealingLR(m_opt, T_max=max(1, n_ep - m_warm), eta_min=2e-5)
            m_scaler = torch.amp.GradScaler("cuda", enabled=(use_amp and amp_dtype == torch.float16))
            m_ema = {k: v.detach().clone() for k, v in net.state_dict().items()}
            m_weights = torch.ones(len(x_tr), dtype=torch.float32, device=device)
            m_mined = False
            m_best_score = -1.0
            m_best_auc = -1.0
            m_best_state: dict[str, torch.Tensor] | None = None
            m_no_imp = 0
            swa_start = max(1, n_ep - swa_last + 1)
            swa_state: dict[str, torch.Tensor] | None = None
            swa_n = 0
            for ep_i in range(1, n_ep + 1):
                t_ep = time.perf_counter()
                if m_warm and ep_i <= m_warm:
                    for pg in m_opt.param_groups:
                        pg["lr"] = run_lr * (ep_i / max(1, m_warm))
                if ep_i >= n_ep - 3 and m_mined:
                    m_weights.fill_(1.0)
                    m_mined = False
                    print(f"  [{label}] cooldown epoch {ep_i}: reset benign sample weights to 1.0", flush=True)
                elif (n_ep <= 12 and ep_i == 6) or (n_ep > 12 and ep_i in (6, 10)):
                    p_ben_l = []
                    net.eval()
                    with torch.no_grad():
                        for i in range(0, benign_idx_gpu.numel(), 4096):
                            bi = benign_idx_gpu[i : i + 4096]
                            blen = max(32, min(max_bytes, int(((tr_lens_gpu[bi].max().item() + 15) // 16) * 16)))
                            xb = x_tr_gpu[bi, :blen].long()
                            with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                                p_ben_l.append(torch.sigmoid(net(xb).float()))
                    p_ben = torch.cat(p_ben_l)
                    m_weights.fill_(1.0)
                    over = torch.nonzero(p_ben > 0.45).squeeze(1)
                    cap = max(1, int(0.05 * benign_idx_gpu.numel()))
                    if over.numel() > cap:
                        over = over[torch.topk(p_ben[over], k=cap).indices]
                    m_weights[benign_idx_gpu[over]] = 2.0
                    m_mined = True
                    print(f"  [{label}] hard negs: {int(over.numel())}/{int(benign_idx_gpu.numel())} (>0.45) @ 2x", flush=True)

                net.train()
                tot_loss = 0.0
                batches: list[tuple[int, torch.Tensor]] = []
                for b_len, b_idx in tr_buckets:
                    if m_mined:
                        order = torch.multinomial(m_weights[b_idx], b_idx.numel(), replacement=True)
                    else:
                        order = torch.randperm(b_idx.numel(), device=device)
                    shuf = b_idx[order]
                    for i in range(0, shuf.numel(), run_bs):
                        batches.append((b_len, shuf[i : i + run_bs]))
                b_perm = torch.randperm(len(batches), device=device).tolist()
                for step_i, bi in enumerate(b_perm, start=1):
                    b_len, b_sel = batches[bi]
                    if b_sel.numel() < 2:
                        continue
                    xb = x_tr_gpu[b_sel, :b_len].long()
                    yb = y_tr_gpu[b_sel]
                    mask = (xb != 0) & (torch.rand(xb.shape, device=device) < 0.05)
                    if use_zone_tokens and xb.shape[1] > 0:
                        mask[:, 0] = False
                        z_drop = torch.rand((xb.shape[0],), device=device) < 0.10
                        if z_drop.any():
                            xb = xb.clone()
                            xb[z_drop, 0] = ZONE_TOKEN_GENERIC
                    xb = xb.masked_fill(mask, 1)
                    y_smooth = yb * 0.998 + 0.001
                    m_opt.zero_grad(set_to_none=True)
                    with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                        if fam_tr_gpu is not None and getattr(net, "family_head", None) is not None:
                            logits, fam_logits, _ = net.forward_with_taxonomy(xb)
                        else:
                            logits = net(xb)
                            fam_logits = None
                        loss_hard = _asymmetric_focal_bce(logits, y_smooth)
                        if z_tr_soft is not None:
                            # Zero-floor binary KL divergence (T_kd=1.5) avoids the ~0.45 BCE entropy
                            # floor so AsymmetricFocalBCE drives full attack recall.
                            p_t = torch.sigmoid(z_tr_soft[b_sel].float() / 1.5).clamp(1e-5, 1.0 - 1e-5)
                            bce_kd = torch.nn.functional.binary_cross_entropy_with_logits(logits.float() / 1.5, p_t)
                            ent_t = -(p_t * torch.log(p_t) + (1.0 - p_t) * torch.log(1.0 - p_t)).mean()
                            kl_kd = (bce_kd - ent_t).clamp(min=0.0)
                            loss = loss_hard + 0.25 * kl_kd
                        else:
                            loss = loss_hard
                        if fam_logits is not None and fam_tr_gpu is not None:
                            loss = loss + 0.15 * torch.nn.functional.cross_entropy(fam_logits.float(), fam_tr_gpu[b_sel])
                    m_scaler.scale(loss).backward()
                    m_scaler.unscale_(m_opt)
                    torch.nn.utils.clip_grad_norm_(net.parameters(), 1.0)
                    m_scaler.step(m_opt)
                    m_scaler.update()
                    tot_loss += float(loss.item()) * yb.numel()
                    if step_i % 4 == 0 or step_i == len(b_perm):
                        with torch.no_grad():
                            for k, v in net.state_dict().items():
                                if v.dtype.is_floating_point:
                                    m_ema[k].mul_(ema_decay).add_(v.detach(), alpha=1.0 - ema_decay)
                                else:
                                    m_ema[k].copy_(v)
                if ep_i > m_warm:
                    m_sched.step()

                if ep_i >= swa_start:
                    with torch.no_grad():
                        if swa_state is None:
                            swa_state = {k: v.detach().float().clone() if v.dtype.is_floating_point else v.detach().clone() for k, v in net.state_dict().items()}
                            swa_n = 1
                        else:
                            swa_n += 1
                            for k, v in net.state_dict().items():
                                if v.dtype.is_floating_point:
                                    swa_state[k].add_(v.detach().float() - swa_state[k], alpha=1.0 / swa_n)
                                else:
                                    swa_state[k].copy_(v)

                va_raw = torch.sigmoid(_score_model_logits(net, x_va_gpu, va_buckets)).cpu().numpy()
                c_raw, a_raw, r05_raw, r02_raw, r10_raw = _multi_q_metrics(va_raw)
                cur_sd = {k: v.detach().clone() for k, v in net.state_dict().items()}
                net.load_state_dict(m_ema)
                va_ema = torch.sigmoid(_score_model_logits(net, x_va_gpu, va_buckets)).cpu().numpy()
                c_ema, a_ema, r05_ema, r02_ema, r10_ema = _multi_q_metrics(va_ema)
                net.load_state_dict(cur_sd)
                use_ema = c_ema >= c_raw
                comp, auc, r05, r02, r10 = (c_ema, a_ema, r05_ema, r02_ema, r10_ema) if use_ema else (c_raw, a_raw, r05_raw, r02_raw, r10_raw)
                print(
                    f"[{label}] ep {ep_i:02d}/{n_ep} ({time.perf_counter()-t_ep:.1f}s) | loss={tot_loss/len(x_tr):.4f} | "
                    f"auc={auc:.5f} | r@0.05={r05*100:.2f}% r@0.02={r02*100:.2f}% r@0.1={r10*100:.2f}% ({'EMA' if use_ema else 'RAW'})",
                    flush=True,
                )
                min_select_ep = 3
                if ep_i >= min_select_ep and comp > m_best_score + 1e-4:
                    m_best_score = comp
                    m_best_auc = auc
                    src_sd = m_ema if use_ema else cur_sd
                    m_best_state = {k: v.detach().cpu().clone() for k, v in src_sd.items()}
                    m_no_imp = 0
                elif ep_i >= min_select_ep:
                    m_no_imp += 1
                    min_ep = max(18, n_ep - 6) if n_ep >= 18 else 1
                    if allow_early_stop and ep_i >= min_ep and m_no_imp >= patience:
                        print(f"[{label}] Early stop at ep {ep_i} (best auc={m_best_auc:.5f}, comp={m_best_score:.5f})", flush=True)
                        break

            picked = "BEST_EP"
            if swa_state is not None and swa_n >= 2:
                cast_swa = {k: v.to(dtype=net.state_dict()[k].dtype) for k, v in swa_state.items()}
                net.load_state_dict(cast_swa)
                _refresh_bn(net, bs=min(run_bs, 1024), n_batches=100)
                va_swa = torch.sigmoid(_score_model_logits(net, x_va_gpu, va_buckets)).cpu().numpy()
                c_swa, a_swa, r05_swa, r02_swa, r10_swa = _multi_q_metrics(va_swa)
                print(
                    f"[{label}] SWA({swa_n}ep) | auc={a_swa:.5f} | r@0.05={r05_swa*100:.2f}% r@0.02={r02_swa*100:.2f}% r@0.1={r10_swa*100:.2f}% comp={c_swa:.5f} vs best={m_best_score:.5f}",
                    flush=True,
                )
                if c_swa >= m_best_score - 0.003:
                    m_best_score = c_swa
                    m_best_auc = a_swa
                    picked = f"SWA({swa_n}ep)"
                elif m_best_state is not None:
                    net.load_state_dict({k: v.to(device) for k, v in m_best_state.items()})
            elif m_best_state is not None:
                net.load_state_dict({k: v.to(device) for k, v in m_best_state.items()})
            net.eval()
            print(f"[{label}] Selected checkpoint: {picked} (auc={m_best_auc:.5f}, comp={m_best_score:.5f})", flush=True)
            return m_best_score, m_best_auc, picked

        z_tr_ens: torch.Tensor | None = None
        adv_meta: dict[str, object] | None = None
        if distill:
            t_bs = batch_size
            t_ctx = 0.0 if cascade else 0.50
            print(f"\n=== 3-Teacher Born-Again Ensemble Distillation (teacher_epochs={teacher_epochs}, teacher_bs={t_bs}, ctx_scale={t_ctx}, vocab={v4_vocab}) ===", flush=True)
            t1 = BytePayloadNetV4(vocab_size=v4_vocab, ctx_scale=t_ctx, kernel_size=5).to(device)
            print(f"Teacher 1 (ctx_scale={t_ctx}, k=5) params: {sum(p.numel() for p in t1.parameters()):,}", flush=True)
            _, t1_auc, t1_pick = _train_v4_model(t1, "T1", teacher_epochs, lr, t_bs, seed, swa_last=4, allow_early_stop=False)
            z_tr_t1 = _score_model_logits(t1, x_tr_gpu, tr_buckets, bs=1024).half()
            z_va_t1 = _score_model_logits(t1, x_va_gpu, va_buckets, bs=1024)
            t1_cpu = {k: v.detach().cpu() for k, v in t1.state_dict().items()} if adversarial_mine else None
            del t1
            torch.cuda.empty_cache()

            t2 = BytePayloadNetV4(vocab_size=v4_vocab, ctx_scale=0.0, kernel_size=3).to(device)
            print(f"Teacher 2 (ctx_scale=0.0, k=3) params: {sum(p.numel() for p in t2.parameters()):,}", flush=True)
            _, t2_auc, t2_pick = _train_v4_model(t2, "T2", teacher_epochs, lr, t_bs, seed + 95, swa_last=4, allow_early_stop=False)
            z_tr_t2 = _score_model_logits(t2, x_tr_gpu, tr_buckets, bs=1024).half()
            z_va_t2 = _score_model_logits(t2, x_va_gpu, va_buckets, bs=1024)
            t2_cpu = {k: v.detach().cpu() for k, v in t2.state_dict().items()} if adversarial_mine else None
            del t2
            torch.cuda.empty_cache()

            t3 = BytePayloadNetV4(vocab_size=v4_vocab, ctx_scale=t_ctx, kernel_size=(5 if cascade else 3)).to(device)
            print(f"Teacher 3 (ctx_scale={t_ctx}, k={5 if cascade else 3}) params: {sum(p.numel() for p in t3.parameters()):,}", flush=True)
            _, t3_auc, t3_pick = _train_v4_model(t3, "T3", teacher_epochs, lr, t_bs, seed + 191, swa_last=4, allow_early_stop=False)
            z_tr_t3 = _score_model_logits(t3, x_tr_gpu, tr_buckets, bs=1024).half()
            z_va_t3 = _score_model_logits(t3, x_va_gpu, va_buckets, bs=1024)
            t3_cpu = {k: v.detach().cpu() for k, v in t3.state_dict().items()} if adversarial_mine else None
            del t3
            torch.cuda.empty_cache()

            z_tr_ens = ((z_tr_t1.float() + z_tr_t2.float() + z_tr_t3.float()) / 3.0).half()
            z_va_ens = (z_va_t1 + z_va_t2 + z_va_t3) / 3.0
            del z_tr_t1, z_tr_t2, z_tr_t3
            _, ens_auc, ens_r05, ens_r02, ens_r10 = _multi_q_metrics(torch.sigmoid(z_va_ens).cpu().numpy())
            print(
                f"[ENSEMBLE] auc={ens_auc:.5f} | r@0.05={ens_r05*100:.2f}% r@0.02={ens_r02*100:.2f}% r@0.1={ens_r10*100:.2f}%",
                flush=True,
            )
            distill_meta = {
                "enabled": True,
                "teacher_epochs": teacher_epochs,
                "teacher1_val_auc": round(t1_auc, 6),
                "teacher1_pick": t1_pick,
                "teacher2_val_auc": round(t2_auc, 6),
                "teacher2_pick": t2_pick,
                "teacher3_val_auc": round(t3_auc, 6),
                "teacher3_pick": t3_pick,
                "ensemble_val_auc": round(ens_auc, 6),
                "ensemble_r_at_0_05pct": round(ens_r05, 4),
                "ensemble_r_at_0_02pct": round(ens_r02, 4),
            }

            if adversarial_mine and t1_cpu is not None and t2_cpu is not None and t3_cpu is not None:
                print("\n=== Closed-Loop GPU Adversarial Mutation & Hard-Benign Mining ===", flush=True)
                t_adv0 = time.perf_counter()
                rng_a = _random.Random(seed + 777)
                oversample_cats = ("lfi", "traversal", "sqli", "crlf", "header", "nosql", "ldap", "proto", "cmdi", "xss")
                atk_pool = [s for s in tr_s_orig if s.label == 1 and 4 <= len(s.text) <= 220]
                atk_hot = [s for s in atk_pool if any(k in (s.category or "").lower() for k in oversample_cats)]
                ben_pool_adv = [s.text for s in tr_s_orig if s.label == 0 and 12 <= len(s.text) <= 240]

                def _mutate_attack(text: str, m_kind: int) -> str:
                    if m_kind == 0:  # SQL/comment obfuscation
                        return text.replace(" ", "/**/", rng_a.randint(1, 3))
                    if m_kind == 1:  # mixed-case + whitespace
                        out_c = [c.upper() if (c.isalpha() and rng_a.random() < 0.45) else c for c in text]
                        return "".join(out_c).replace(" ", rng_a.choice(["\t", "  ", "+"]))
                    if m_kind == 2:  # single URL encode
                        return _up.quote(text, safe=":/?=&")
                    if m_kind == 3:  # double URL encode
                        return _up.quote(_up.quote(text, safe=""), safe="")
                    if m_kind == 4:  # unicode/path dot evasion
                        return text.replace("../", "..;/").replace("/", "%2f", 1) if "/" in text else _carrier_encode(text, rng_a)
                    if m_kind == 5:  # JSON unicode escape
                        return "".join(f"\\u{ord(ch):04x}" if ch in "<>'\"=;()&" else ch for ch in text)
                    if m_kind == 6:  # CRLF / benign prefix embedding
                        pad = rng_a.choice(ben_pool_adv)[:96] if ben_pool_adv else "search=ok"
                        return f"{pad} {text}"
                    if m_kind == 7:  # flattened JSON key / value wrapping
                        if rng_a.random() < 0.5 and len(text) < 160:
                            return f'{{"filter":"{text.replace(chr(34), chr(92)+chr(34))}"}}'
                        return f"order=(CASE WHEN (1=1) THEN id ELSE price END) {text}"[:max_bytes]
                    if m_kind == 8:  # JSON unicode-escaped operators
                        return "".join(f"\\u{ord(ch):04x}" if ch in "$[]{}." and rng_a.random() < 0.7 else ch for ch in text)
                    # HTML entity partial encode
                    return "".join(f"&#x{ord(ch):x};" if ch in "<>'\"()=" and rng_a.random() < 0.6 else ch for ch in text)

                cand_atks: list[PayloadSample] = []
                n_base_atk = min(14_000, len(atk_pool))
                for i in range(n_base_atk):
                    src = rng_a.choice(atk_hot) if (atk_hot and i % 3 != 0) else rng_a.choice(atk_pool)
                    for mk in range(10):
                        mt = _mutate_attack(src.text, mk)
                        if 4 <= len(mt) <= max_bytes:
                            cand_atks.append(PayloadSample(text=mt, label=1, category=src.category))

                cand_bens: list[PayloadSample] = []
                if ben_pool_adv:
                    for _ in range(65_000):
                        a_txt = rng_a.choice(ben_pool_adv)
                        b_txt = rng_a.choice(ben_pool_adv)
                        sep = rng_a.choice([" ", "; ", " | ", " & ", ", ", "\n", " -- ", " / "])
                        comb = f"{a_txt[:100]}{sep}{b_txt[:100]}"[:max_bytes]
                        cand_bens.append(PayloadSample(text=comb, label=0, category="public_structured_hard"))

                all_cands = cand_atks + cand_bens
                x_cand, _ = encode_samples(all_cands, limit_bytes=max_bytes, with_zone=use_zone_tokens, zone_seed=seed + 888)
                x_cand_gpu = x_cand.to(dtype=torch.int16, device=device)
                c_lens = (x_cand_gpu != 0).sum(dim=1)
                c_buckets: list[tuple[int, torch.Tensor]] = []
                pe = -1
                for edge in bucket_edges:
                    cb = torch.nonzero((c_lens > pe) & (c_lens <= edge)).squeeze(1)
                    if cb.numel() > 0:
                        c_buckets.append((edge, cb))
                    pe = edge

                def _score_sd(sd: dict[str, torch.Tensor], ctx_s: float, ks: int) -> torch.Tensor:
                    tn = BytePayloadNetV4(vocab_size=v4_vocab, ctx_scale=ctx_s, kernel_size=ks).to(device)
                    tn.load_state_dict({k: v.to(device) for k, v in sd.items()})
                    z = _score_model_logits(tn, x_cand_gpu, c_buckets, bs=2048).half()
                    del tn
                    return z

                z_c1 = _score_sd(t1_cpu, t_ctx, 5)
                z_c2 = _score_sd(t2_cpu, 0.0, 3)
                z_c3 = _score_sd(t3_cpu, t_ctx, (5 if cascade else 3))
                z_c_ens = ((z_c1.float() + z_c2.float() + z_c3.float()) / 3.0)
                p_c_ens = torch.sigmoid(z_c_ens).cpu().numpy()
                del z_c1, z_c2, z_c3, x_cand_gpu, t1_cpu, t2_cpu, t3_cpu
                torch.cuda.empty_cache()

                n_ca = len(cand_atks)
                hard_atk_idx = [i for i in range(n_ca) if 0.03 <= p_c_ens[i] < 0.95]
                hard_ben_idx = [n_ca + j for j in range(len(cand_bens)) if p_c_ens[n_ca + j] > 0.18]
                rng_a.shuffle(hard_atk_idx)
                rng_a.shuffle(hard_ben_idx)
                hard_atk_idx = hard_atk_idx[:30_000]
                hard_ben_idx = hard_ben_idx[:15_000]
                kept_idx = hard_atk_idx + hard_ben_idx
                if kept_idx:
                    mined_samples = [all_cands[i] for i in kept_idx]
                    mined_z = z_c_ens[kept_idx].half()
                    mined_x, mined_y = encode_samples(mined_samples, limit_bytes=max_bytes, with_zone=use_zone_tokens, zone_seed=seed + 999)
                    tr_s.extend(mined_samples)
                    tr_s_orig.extend(mined_samples)
                    x_tr = torch.cat([x_tr, mined_x], dim=0)
                    y_tr = torch.cat([y_tr, mined_y], dim=0)
                    z_tr_ens = torch.cat([z_tr_ens, mined_z], dim=0)
                    x_tr_gpu = x_tr.to(dtype=torch.int16, device=device)
                    y_tr_gpu = y_tr.to(device=device)
                    tr_lens_gpu = (x_tr_gpu != 0).sum(dim=1)
                    tr_buckets = []
                    prev_e = -1
                    for edge in bucket_edges:
                        tb = torch.nonzero((tr_lens_gpu > prev_e) & (tr_lens_gpu <= edge)).squeeze(1)
                        if tb.numel() > 0:
                            tr_buckets.append((edge, tb))
                        prev_e = edge
                    benign_idx_gpu = torch.nonzero(y_tr_gpu < 0.5).squeeze(1)
                    adv_meta = {
                        "enabled": True,
                        "cand_attacks": n_ca,
                        "cand_benign": len(cand_bens),
                        "kept_hard_attacks": len(hard_atk_idx),
                        "kept_hard_benign": len(hard_ben_idx),
                        "elapsed_sec": round(time.perf_counter() - t_adv0, 1),
                    }
                    print(f"[ADV-MINE] {adv_meta}", flush=True)

        fam_tr_gpu: torch.Tensor | None = None
        if use_taxonomy:
            fam_ids = np.array([_infer_attack_family(s) for s in tr_s], dtype=np.int64)
            fam_tr_gpu = torch.from_numpy(fam_ids).to(device=device)
            counts = {ATTACK_FAMILIES[i]: int((fam_ids == i).sum()) for i in range(len(ATTACK_FAMILIES))}
            print(f"[TAXONOMY] Train family distribution: {counts}", flush=True)

        _, _, stu_pick = _train_v4_model(
            base_model,
            "STU",
            epochs,
            lr,
            batch_size,
            seed + 287,
            swa_last=4,
            z_tr_soft=z_tr_ens,
            allow_early_stop=not distill,
            fam_tr_gpu=fam_tr_gpu,
        )
        if distill_meta is not None:
            distill_meta["student_pick"] = stu_pick
        z_tr_ens_s2: torch.Tensor | None = z_tr_ens if (cascade and is_fast_v4) else None
        fam_tr_s2: torch.Tensor | None = fam_tr_gpu if (cascade and is_fast_v4) else None
        del z_tr_ens, fam_tr_gpu
        torch.cuda.empty_cache()
        base_model.eval().to(device)
        model = base_model
    else:
        z_tr_ens_s2 = None
        fam_tr_s2 = None
        for ep in range(1, epochs + 1):
            t_ep = time.perf_counter()
            if warmup_ep and ep <= warmup_ep:
                for pg in opt.param_groups:
                    pg["lr"] = lr * (ep / max(1, warmup_ep))
            if ep >= 4:
                _mine_hard_negatives()
                use_mined_weights = True
            model.train()
            train_model.train()
            tot_loss = 0.0
            for xb, yb in loader:
                xb, yb = xb.to(device, non_blocking=True), yb.to(device, non_blocking=True)
                # 5% random byte masking on non-pad positions for regularization
                if model.training:
                    mask = (xb != 0) & (torch.rand_like(xb.float()) < 0.05)
                    xb = xb.masked_fill(mask, 1)
                # Tiny 0.2% smoothing preserves headroom above 0.99 for calibrated alert/block thresholds.
                y_smooth = yb * 0.998 + 0.001
                opt.zero_grad(set_to_none=True)
                with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                    logits = model(xb)
                    loss = _asymmetric_focal_bce(logits, y_smooth)
                scaler.scale(loss).backward()
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(opt)
                scaler.update()
                tot_loss += float(loss.item()) * len(yb)
                with torch.no_grad():
                    for k, v in model.state_dict().items():
                        if v.dtype.is_floating_point:
                            ema_state[k].mul_(ema_decay).add_(v.detach(), alpha=1.0 - ema_decay)
                        else:
                            ema_state[k].copy_(v)
            if ep > warmup_ep:
                sched.step()

            # Evaluate raw vs EMA on validation set
            def _eval_val(state_dict: dict | None = None) -> tuple[float, float]:
                if state_dict is not None:
                    cur = {k: v.detach().clone() for k, v in base_model.state_dict().items()}
                    base_model.load_state_dict(state_dict)
                base_model.eval()
                va_probs = []
                with torch.no_grad():
                    for i in range(0, len(x_va), 512):
                        xb = x_va[i : i + 512].to(device)
                        va_probs.append(torch.sigmoid(base_model(xb)).cpu().numpy())
                va_p = np.concatenate(va_probs)
                auc_v = float(roc_auc_score(y_va.numpy(), va_p))
                r01_v, _ = _recall_at_fpr(y_va.numpy()[va_hard], va_p[va_hard], target_alert_fpr)
                if state_dict is not None:
                    base_model.load_state_dict(cur)
                return auc_v, r01_v

            auc_raw, r01_raw = _eval_val(None)
            auc_ema, r01_ema = _eval_val(ema_state)
            use_ema = (r01_ema + 0.5 * auc_ema) >= (r01_raw + 0.5 * auc_raw)
            auc = auc_ema if use_ema else auc_raw
            r01 = r01_ema if use_ema else r01_raw
            comp = r01 + 0.5 * auc
            print(
                f"epoch {ep:02d}/{epochs} ({time.perf_counter()-t_ep:.1f}s) | loss={tot_loss/len(x_tr):.4f} | val_auc={auc:.5f} | "
                f"val_recall@{target_alert_fpr*100:g}%FPR(hard)={r01*100:.2f}% ({'EMA' if use_ema else 'RAW'})",
                flush=True,
            )
            if comp > best_score + 1e-4:
                best_score = comp
                best_auc = auc
                src_sd = ema_state if use_ema else base_model.state_dict()
                best_state = {k: v.detach().cpu().clone() for k, v in src_sd.items()}
                no_improve = 0
            else:
                no_improve += 1
                if no_improve >= patience:
                    print(f"Early stopping at epoch {ep} (best val_auc={best_auc:.5f}, comp={best_score:.5f})", flush=True)
                    break

        if best_state is not None:
            base_model.load_state_dict(best_state)
        base_model.eval().to(device)
        model = base_model

    def _score_bucketed_logits(x_gpu: torch.Tensor, buckets: list[tuple[int, torch.Tensor]], bs: int = 2048) -> torch.Tensor:
        out_l = torch.empty(x_gpu.shape[0], dtype=torch.float32, device=device)
        with torch.no_grad():
            for b_len, b_idx in buckets:
                for i in range(0, b_idx.numel(), bs):
                    sel = b_idx[i : i + bs]
                    xb = x_gpu[sel, :b_len].long()
                    with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                        out_l[sel] = model(xb).float()
        return out_l.cpu()

    # Post-training L-BFGS Temperature Scaling on validation logits
    calibrated_temp = 1.0
    if arch in {"v2", "v3", "v4"} and hasattr(model, "temperature"):
        if is_fast_v4:
            raw_l = _score_bucketed_logits(x_va_gpu, va_buckets)
        else:
            va_raw_logits = []
            with torch.no_grad():
                for i in range(0, len(x_va), 512):
                    xb = x_va[i : i + 512].to(device)
                    va_raw_logits.append(model(xb).detach().cpu())
            raw_l = torch.cat(va_raw_logits)
        log_t = torch.nn.Parameter(torch.zeros(1))
        t_opt = torch.optim.LBFGS([log_t], lr=0.1, max_iter=50)

        def _t_closure() -> torch.Tensor:
            t_opt.zero_grad()
            t_val = torch.exp(log_t).clamp(0.5, 5.0)
            loss_t = torch.nn.functional.binary_cross_entropy_with_logits(raw_l / t_val, y_va)
            loss_t.backward()
            return loss_t

        t_opt.step(_t_closure)
        calibrated_temp = float(torch.exp(log_t).clamp(0.5, 5.0).item())
        model.temperature.fill_(calibrated_temp)
        print(f"Calibrated temperature T={calibrated_temp:.4f}", flush=True)

    # Calibrate thresholds on validation set using batched GPU inference (dynamic buckets for v4).
    if is_fast_v4:
        va_p = torch.sigmoid(_score_bucketed_logits(x_va_gpu, va_buckets)).numpy()
        te_logits = _score_bucketed_logits(x_te_gpu, te_buckets).numpy()
    else:
        va_probs_list = []
        te_logits_list = []
        with torch.no_grad():
            for i in range(0, len(x_va), 512):
                xb = x_va[i : i + 512].to(device)
                va_probs_list.append(torch.sigmoid(model(xb)).cpu().numpy())
            for i in range(0, len(x_te), 512):
                xb = x_te[i : i + 512].to(device)
                te_logits_list.append(model(xb).cpu().numpy())
        va_p = np.concatenate(va_probs_list)
        te_logits = np.concatenate(te_logits_list)
    te_p = 1.0 / (1.0 + np.exp(-np.clip(te_logits, -20.0, 20.0)))

    model.cpu()

    # Optional Stage 2 high-capacity wide-context verifier (BytePayloadVerifierV5, L<=verifier_max_bytes).
    out_dir.mkdir(parents=True, exist_ok=True)
    cascade_meta: dict[str, object] | None = None
    verifier_path: Path | None = None
    stage1_gate_thr: float | None = None
    cascade_s1_weight: float = 0.35

    def _logit_np(p: np.ndarray) -> np.ndarray:
        q = np.clip(p, 1e-6, 1.0 - 1e-6)
        return np.log(q / (1.0 - q))

    def _sigmoid_np(x: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-np.clip(x, -20.0, 20.0)))

    if cascade and is_fast_v4:
        model.to(device).eval()
        tr_s1_logits = _score_bucketed_logits(x_tr_gpu, tr_buckets, bs=2048).numpy()
        tr_s1_p = _sigmoid_np(tr_s1_logits)
        va_s1_p = va_p.copy()
        te_s1_p = te_p.copy()
        model.cpu()

        ben_va_dedup_idx: list[int] = []
        _seen_va_ben: set[str] = set()
        for _vi, _vs in enumerate(va_s):
            if _vs.label != 0:
                continue
            if (_vs.category or "").startswith("util_"):
                _core = _vs.text.split("=", 1)[1] if ("=" in _vs.text[:24] and _vs.text.split("=", 1)[0].isidentifier()) else _vs.text
                _key = f"{_vs.category}::{_core}"
                if _key in _seen_va_ben:
                    continue
                _seen_va_ben.add(_key)
            ben_va_dedup_idx.append(_vi)
        ben_va_s1 = va_s1_p[ben_va_dedup_idx] if ben_va_dedup_idx else va_s1_p[y_va.numpy() == 0]
        if len(ben_va_s1) > 0:
            _gk = min(len(ben_va_s1) - 1, max(0, int(np.floor(0.005 * len(ben_va_s1)))))
            gate_raw = float(np.sort(ben_va_s1)[::-1][_gk])
        else:
            gate_raw = 0.35
        stage1_gate_thr = float(max(0.18, min(0.25, gate_raw)))
        va_esc_rate = float((ben_va_s1 >= stage1_gate_thr).mean()) if len(ben_va_s1) > 0 else 0.0
        print(
            f"\n=== Stage 2 Cascade Verifier (BytePayloadVerifierV5, max_bytes={verifier_max_bytes}, epochs={verifier_epochs}) ===",
            flush=True,
        )
        print(f"Stage 1 gate_thr={stage1_gate_thr:.5f} (val benign escalation={va_esc_rate*100:.3f}%)", flush=True)

        # Build wide-context (up to verifier_max_bytes) augmentation views from the same splits (zero leakage).
        def _augment_wide(samples: list[PayloadSample], split_seed: int) -> list[PayloadSample]:
            rng_w = _random.Random(split_seed)
            ben_pool = [s.text for s in samples if s.label == 0 and 40 <= len(s.text) <= 450]
            if not ben_pool:
                return samples
            seps = (" ", "\n", "\r\n", " | ", "; ", ", ")
            out_w: list[PayloadSample] = []
            for s in samples:
                txt = s.text
                if len(txt) < verifier_max_bytes - 96 and rng_w.random() < (0.65 if s.label == 1 else 0.55):
                    target = rng_w.randint(min(320, verifier_max_bytes), verifier_max_bytes - 16)
                    parts: list[str] = []
                    cur = len(txt.encode("utf-8", errors="replace"))
                    for _ in range(rng_w.randint(1, 6)):
                        if cur >= target:
                            break
                        chunk = rng_w.choice(ben_pool)
                        rem = target - cur
                        if rem < 24:
                            break
                        cb = chunk.encode("utf-8", errors="replace")[:rem].decode("utf-8", errors="ignore")
                        parts.append(cb)
                        cur += len(cb.encode("utf-8", errors="replace"))
                    if parts:
                        pad = rng_w.choice(seps).join(parts)
                        pos = rng_w.choice(["start", "middle", "end"])
                        sep = rng_w.choice(seps)
                        if pos == "start":
                            txt = f"{txt}{sep}{pad}"
                        elif pos == "end":
                            txt = f"{pad}{sep}{txt}"
                        else:
                            cut = len(pad) // 2
                            txt = f"{pad[:cut]}{sep}{txt}{sep}{pad[cut:]}"
                out_w.append(PayloadSample(text=txt, label=s.label, category=s.category))
            return out_w

        tr_w = _augment_wide(tr_s_orig, seed + 501)
        va_w = _augment_wide(va_s_orig, seed + 502)
        te_w = _augment_wide(te_s_orig, seed + 503)
        xw_tr, yw_tr = encode_samples(tr_w, limit_bytes=verifier_max_bytes, with_zone=use_verifier_zone_tokens, zone_seed=seed + 601)
        xw_va, yw_va = encode_samples(va_w, limit_bytes=verifier_max_bytes, with_zone=use_verifier_zone_tokens, zone_seed=seed + 602)
        xw_te, yw_te = encode_samples(te_w, limit_bytes=verifier_max_bytes, with_zone=use_verifier_zone_tokens, zone_seed=seed + 603)
        # Note: keep exact alignment with Stage 1 validation/test samples for cascade threshold calibration.
        xw_va_s1, _ = encode_samples(va_s, limit_bytes=verifier_max_bytes, with_zone=use_verifier_zone_tokens, zone_seed=seed + 402)
        xw_te_s1, _ = encode_samples(te_s, limit_bytes=verifier_max_bytes, with_zone=use_verifier_zone_tokens, zone_seed=seed + 403)

        v_num_fam = len(ATTACK_FAMILIES) if (use_taxonomy and fam_tr_s2 is not None) else 0
        v_model = BytePayloadVerifierV5(
            vocab_size=v5_vocab,
            max_tokens_l8=(verifier_max_bytes // 8) + 32,
            num_families=v_num_fam,
        ).to(device)
        v_params = sum(p.numel() for p in v_model.parameters() if p not in set(v_model.family_head.parameters() if v_model.family_head is not None else ()))
        print(f"Stage 2 BytePayloadVerifierV5 params: {v_params:,} (taxonomy_aux={v_num_fam}, kd={z_tr_ens_s2 is not None})", flush=True)

        xw_tr_gpu = xw_tr.to(dtype=torch.int16, device=device)
        yw_tr_gpu = yw_tr.to(device=device)
        xw_va_gpu = xw_va.to(dtype=torch.int16, device=device)
        xw_va_s1_gpu = xw_va_s1.to(dtype=torch.int16, device=device)
        xw_te_s1_gpu = xw_te_s1.to(dtype=torch.int16, device=device)

        def _make_buckets(x_g: torch.Tensor) -> list[tuple[int, torch.Tensor]]:
            lens_g = (x_g != 0).sum(dim=1)
            edges = (128, 256, 512, verifier_max_bytes)
            bks: list[tuple[int, torch.Tensor]] = []
            prev = -1
            for edge in edges:
                idx = torch.nonzero((lens_g > prev) & (lens_g <= edge)).squeeze(1)
                if idx.numel() > 0:
                    bks.append((edge, idx))
                prev = edge
            return bks

        v_tr_bk = _make_buckets(xw_tr_gpu)
        v_va_bk = _make_buckets(xw_va_gpu)
        v_va_s1_bk = _make_buckets(xw_va_s1_gpu)
        v_te_s1_bk = _make_buckets(xw_te_s1_gpu)

        # Balanced per-sample Stage 1 hard-example loss weights (no with-replacement 36.8% sample dropout),
        # cooling down gently in the final 4 SWA epochs while retaining 1.5x Stage-1 FP veto emphasis.
        v_sample_w = torch.ones(len(xw_tr), dtype=torch.float32, device=device)
        v_hard_neg_mask = torch.zeros(len(xw_tr), dtype=torch.bool, device=device)
        if len(tr_s1_p) == len(xw_tr):
            tr_p_t = torch.from_numpy(tr_s1_p).to(device=device)
            v_hard_neg_mask = (yw_tr_gpu < 0.5) & (tr_p_t >= 0.08)
            v_sample_w = torch.where(v_hard_neg_mask, torch.full_like(v_sample_w, 3.0), v_sample_w)
            v_sample_w = torch.where((yw_tr_gpu > 0.5) & (tr_p_t <= 0.92), torch.full_like(v_sample_w, 2.2), v_sample_w)
            print(
                f"Stage 2 hard-example weights: neg_3.0x={int(v_hard_neg_mask.sum().item())}, "
                f"pos_2.2x={int(((yw_tr_gpu > 0.5) & (v_sample_w > 1.5)).sum().item())}",
                flush=True,
            )
        v_soft_z = z_tr_ens_s2 if (z_tr_ens_s2 is not None and len(z_tr_ens_s2) == len(xw_tr)) else None
        v_fam_y = fam_tr_s2 if (fam_tr_s2 is not None and len(fam_tr_s2) == len(xw_tr)) else None

        v_bs = 512
        v_lr = 1.2e-3
        v_opt = torch.optim.AdamW(v_model.parameters(), lr=v_lr, weight_decay=3e-2)
        v_warm = 2 if verifier_epochs >= 6 else 1
        v_sched = torch.optim.lr_scheduler.CosineAnnealingLR(v_opt, T_max=max(1, verifier_epochs - v_warm), eta_min=2e-5)
        v_scaler = torch.amp.GradScaler("cuda", enabled=(use_amp and amp_dtype == torch.float16))
        v_best_score = -1.0
        v_best_auc = -1.0
        v_best_state: dict[str, torch.Tensor] | None = None
        v_ema_decay = 0.996
        v_ema: dict[str, torch.Tensor] = {k: v.detach().clone() for k, v in v_model.state_dict().items()}
        v_swa_start = max(1, verifier_epochs - 3)
        v_swa_state: dict[str, torch.Tensor] | None = None
        v_swa_n = 0

        def _score_v(net: nn.Module, xg: torch.Tensor, bks: list[tuple[int, torch.Tensor]], bs: int = 512) -> torch.Tensor:
            net.eval()
            out_l = torch.empty(xg.shape[0], dtype=torch.float32, device=device)
            with torch.no_grad():
                for b_len, b_idx in bks:
                    for i in range(0, b_idx.numel(), bs):
                        sel = b_idx[i : i + bs]
                        xb = xg[sel, :b_len].long()
                        with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                            out_l[sel] = net(xb).float()
            return out_l.cpu()

        v_weights_reset = False
        for ep_i in range(1, verifier_epochs + 1):
            t_ep = time.perf_counter()
            if ep_i <= v_warm:
                for pg in v_opt.param_groups:
                    pg["lr"] = v_lr * (ep_i / max(1, v_warm))
            if verifier_epochs >= 8 and ep_i >= verifier_epochs - 3 and not v_weights_reset:
                v_sample_w.fill_(1.0)
                if v_hard_neg_mask.any():
                    v_sample_w = torch.where(v_hard_neg_mask, torch.full_like(v_sample_w, 1.5), v_sample_w)
                v_weights_reset = True
                print(f"  [S2] cooldown epoch {ep_i}: relaxed hard-example weights (neg=1.5x, pos=1.0x)", flush=True)
            v_model.train()
            tot_loss = 0.0
            batches: list[tuple[int, torch.Tensor]] = []
            for b_len, b_idx in v_tr_bk:
                order = torch.randperm(b_idx.numel(), device=device)
                shuf = b_idx[order]
                for i in range(0, shuf.numel(), v_bs):
                    batches.append((b_len, shuf[i : i + v_bs]))
            b_perm = torch.randperm(len(batches), device=device).tolist()
            for v_step, bi in enumerate(b_perm, start=1):
                b_len, b_sel = batches[bi]
                if b_sel.numel() < 2:
                    continue
                xb = xw_tr_gpu[b_sel, :b_len].long()
                yb = yw_tr_gpu[b_sel]
                wb = v_sample_w[b_sel]
                mask = (xb != 0) & (xb < 257) & (torch.rand(xb.shape, device=device) < 0.04)
                if use_verifier_zone_tokens and xb.shape[1] > 0:
                    mask[:, 0] = False
                    vz_drop = torch.rand((xb.shape[0],), device=device) < 0.10
                    if vz_drop.any():
                        xb = xb.clone()
                        xb[vz_drop, 0] = ZONE_TOKEN_GENERIC
                xb = xb.masked_fill(mask, 1)
                y_sm = yb * 0.998 + 0.001
                v_opt.zero_grad(set_to_none=True)
                with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                    if v_fam_y is not None and v_model.family_head is not None:
                        logits, v_fam_logits = v_model.forward_with_taxonomy(xb)
                    else:
                        logits = v_model(xb)
                        v_fam_logits = None
                    per_focal = _asymmetric_focal_bce_per_sample(logits, y_sm)
                    loss_hard_v = (per_focal * wb).sum() / wb.sum().clamp(min=1.0)
                    if v_soft_z is not None:
                        vp_t = torch.sigmoid(v_soft_z[b_sel].float() / 1.5).clamp(1e-5, 1.0 - 1e-5)
                        vbce_kd = torch.nn.functional.binary_cross_entropy_with_logits(logits.float() / 1.5, vp_t)
                        vent_t = -(vp_t * torch.log(vp_t) + (1.0 - vp_t) * torch.log(1.0 - vp_t)).mean()
                        vkl_kd = (vbce_kd - vent_t).clamp(min=0.0)
                        loss = loss_hard_v + 0.25 * vkl_kd
                    else:
                        loss = loss_hard_v
                    if v_fam_logits is not None and v_fam_y is not None:
                        loss = loss + 0.12 * torch.nn.functional.cross_entropy(v_fam_logits.float(), v_fam_y[b_sel])
                v_scaler.scale(loss).backward()
                v_scaler.unscale_(v_opt)
                torch.nn.utils.clip_grad_norm_(v_model.parameters(), 1.0)
                v_scaler.step(v_opt)
                v_scaler.update()
                tot_loss += float(loss.item()) * yb.numel()
                if v_step % 4 == 0 or v_step == len(b_perm):
                    with torch.no_grad():
                        for k, v in v_model.state_dict().items():
                            if v.dtype.is_floating_point:
                                v_ema[k].mul_(v_ema_decay).add_(v.detach(), alpha=1.0 - v_ema_decay)
                            else:
                                v_ema[k].copy_(v)
            if ep_i > v_warm:
                v_sched.step()

            if ep_i >= v_swa_start:
                with torch.no_grad():
                    if v_swa_state is None:
                        v_swa_state = {k: v.detach().float().clone() if v.dtype.is_floating_point else v.detach().clone() for k, v in v_model.state_dict().items()}
                        v_swa_n = 1
                    else:
                        v_swa_n += 1
                        for k, v in v_model.state_dict().items():
                            if v.dtype.is_floating_point:
                                v_swa_state[k].add_(v.detach().float() - v_swa_state[k], alpha=1.0 / v_swa_n)
                            else:
                                v_swa_state[k].copy_(v)

            vy = yw_va.numpy()
            vp_raw = torch.sigmoid(_score_v(v_model, xw_va_gpu, v_va_bk)).numpy()
            va_raw_auc = float(roc_auc_score(vy, vp_raw))
            vr05_raw, _ = _recall_at_fpr(vy, vp_raw, 0.0005)
            vr02_raw, _ = _recall_at_fpr(vy, vp_raw, 0.0002)
            vc_raw = 0.45 * vr05_raw + 0.45 * vr02_raw + 0.50 * va_raw_auc

            v_cur_sd = {k: v.detach().clone() for k, v in v_model.state_dict().items()}
            v_model.load_state_dict(v_ema)
            vp_ema = torch.sigmoid(_score_v(v_model, xw_va_gpu, v_va_bk)).numpy()
            v_model.load_state_dict(v_cur_sd)
            va_ema_auc = float(roc_auc_score(vy, vp_ema))
            vr05_ema, _ = _recall_at_fpr(vy, vp_ema, 0.0005)
            vr02_ema, _ = _recall_at_fpr(vy, vp_ema, 0.0002)
            vc_ema = 0.45 * vr05_ema + 0.45 * vr02_ema + 0.50 * va_ema_auc

            use_v_ema = vc_ema >= vc_raw
            v_comp, v_auc, v_r05, v_r02 = (vc_ema, va_ema_auc, vr05_ema, vr02_ema) if use_v_ema else (vc_raw, va_raw_auc, vr05_raw, vr02_raw)
            print(
                f"[S2] ep {ep_i:02d}/{verifier_epochs} ({time.perf_counter()-t_ep:.1f}s) | loss={tot_loss/len(xw_tr):.4f} | "
                f"auc={v_auc:.5f} | r@0.05={v_r05*100:.2f}% r@0.02={v_r02*100:.2f}% ({'EMA' if use_v_ema else 'RAW'})",
                flush=True,
            )
            if ep_i >= 3 and v_comp > v_best_score + 1e-4:
                v_best_score = v_comp
                v_best_auc = v_auc
                v_src = v_ema if use_v_ema else v_cur_sd
                v_best_state = {k: v.detach().cpu().clone() for k, v in v_src.items()}

        v_pick = "BEST_EP"
        if v_swa_state is not None and v_swa_n >= 2:
            v_model.load_state_dict({k: v.to(dtype=v_model.state_dict()[k].dtype) for k, v in v_swa_state.items()})
            # Refresh BN stats on Stage 2 buckets
            vbns = [m for m in v_model.modules() if isinstance(m, nn.BatchNorm1d)]
            smoms = [m.momentum for m in vbns]
            for m in vbns:
                m.reset_running_stats()
                m.momentum = None
            v_model.train()
            pool_v = [(bl, bi[i : i + 512]) for bl, bi in v_tr_bk for i in range(0, bi.numel(), 512) if bi[i : i + 512].numel() >= 2]
            with torch.no_grad():
                for idx_b in torch.randperm(len(pool_v), device=device)[:80].tolist():
                    bl, bsel = pool_v[idx_b]
                    with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=use_amp):
                        _ = v_model(xw_tr_gpu[bsel, :bl].long())
            for m, mom in zip(vbns, smoms):
                m.momentum = mom
            v_model.eval()
            vp_s = torch.sigmoid(_score_v(v_model, xw_va_gpu, v_va_bk)).numpy()
            vy = yw_va.numpy()
            sa = float(roc_auc_score(vy, vp_s))
            sr05, _ = _recall_at_fpr(vy, vp_s, 0.0005)
            sr02, _ = _recall_at_fpr(vy, vp_s, 0.0002)
            s_comp = 0.45 * sr05 + 0.45 * sr02 + 0.50 * sa
            print(f"[S2] SWA({v_swa_n}ep) | auc={sa:.5f} | r@0.05={sr05*100:.2f}% r@0.02={sr02*100:.2f}% comp={s_comp:.5f} vs best={v_best_score:.5f}", flush=True)
            if s_comp >= v_best_score - 0.003:
                v_best_auc = sa
                v_pick = f"SWA({v_swa_n}ep)"
            elif v_best_state is not None:
                v_model.load_state_dict({k: v.to(device) for k, v in v_best_state.items()})
        elif v_best_state is not None:
            v_model.load_state_dict({k: v.to(device) for k, v in v_best_state.items()})

        # Temperature-scale Stage 2 on va_s1 logits.
        v_raw_va = _score_v(v_model, xw_va_s1_gpu, v_va_s1_bk)
        vlog_t = torch.nn.Parameter(torch.zeros(1))
        vt_opt = torch.optim.LBFGS([vlog_t], lr=0.1, max_iter=50)

        def _vt_closure() -> torch.Tensor:
            vt_opt.zero_grad()
            tv = torch.exp(vlog_t).clamp(0.5, 5.0)
            lt = torch.nn.functional.binary_cross_entropy_with_logits(v_raw_va / tv, y_va)
            lt.backward()
            return lt

        vt_opt.step(_vt_closure)
        v_temp = float(torch.exp(vlog_t).clamp(0.5, 5.0).item())
        v_model.temperature.fill_(v_temp)
        print(f"[S2] Pick={v_pick}, Calibrated T={v_temp:.4f}, wide_val_auc={v_best_auc:.5f}", flush=True)

        va_s2_p = _sigmoid_np(_score_v(v_model, xw_va_s1_gpu, v_va_s1_bk).numpy())
        te_s2_p = _sigmoid_np(_score_v(v_model, xw_te_s1_gpu, v_te_s1_bk).numpy())

        # Grid-search optimal cascade logit weight w1 on validation set.
        vy_np = y_va.numpy()
        best_c_score = -1.0
        for cand_w1 in (0.20, 0.30, 0.40, 0.50):
            fused = np.where(
                va_s1_p >= stage1_gate_thr,
                _sigmoid_np(cand_w1 * _logit_np(va_s1_p) + (1.0 - cand_w1) * _logit_np(va_s2_p)),
                va_s1_p,
            )
            r02_c, _ = _recall_at_fpr(vy_np, fused, 0.0002)
            r05_c, _ = _recall_at_fpr(vy_np, fused, 0.0005)
            auc_c = float(roc_auc_score(vy_np, fused))
            sc_c = 0.50 * r02_c + 0.50 * r05_c + 0.25 * auc_c
            print(f"[CASCADE] w1={cand_w1:.2f} | auc={auc_c:.5f} r@0.05={r05_c*100:.2f}% r@0.02={r02_c*100:.2f}%", flush=True)
            if sc_c > best_c_score:
                best_c_score = sc_c
                cascade_s1_weight = cand_w1

        va_p = np.where(
            va_s1_p >= stage1_gate_thr,
            _sigmoid_np(cascade_s1_weight * _logit_np(va_s1_p) + (1.0 - cascade_s1_weight) * _logit_np(va_s2_p)),
            va_s1_p,
        )
        te_p = np.where(
            te_s1_p >= stage1_gate_thr,
            _sigmoid_np(cascade_s1_weight * _logit_np(te_s1_p) + (1.0 - cascade_s1_weight) * _logit_np(te_s2_p)),
            te_s1_p,
        )
        te_logits = _logit_np(te_p)

        # Export Stage 2 verifier ONNX (dynamic batch & seq up to verifier_max_bytes).
        v_model.cpu().eval()
        verifier_path = out_dir / "payload_verifier.onnx"
        v_dummy = torch.ones((1, 256), dtype=torch.long)
        torch.onnx.export(
            v_model,
            v_dummy,
            str(verifier_path),
            input_names=["byte_ids"],
            output_names=["logit"],
            dynamic_axes={"byte_ids": {0: "batch", 1: "seq"}, "logit": {0: "batch"}},
            opset_version=17,
            dynamo=False,
        )
        vso = ort.SessionOptions()
        vso.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        vso.intra_op_num_threads = 2
        vso.inter_op_num_threads = 1
        vsess = ort.InferenceSession(str(verifier_path), sess_options=vso, providers=["CPUExecutionProvider"])
        with torch.no_grad():
            pt_v512 = v_model(xw_te[:4, :512]).numpy()
            pt_v1024 = v_model(xw_te[:4, :verifier_max_bytes]).numpy()
        ort_v512 = vsess.run(None, {"byte_ids": xw_te[:4, :512].numpy()})[0].reshape(-1)
        ort_v1024 = vsess.run(None, {"byte_ids": xw_te[:4, :verifier_max_bytes].numpy()})[0].reshape(-1)
        v_diff = float(max(np.max(np.abs(pt_v512 - ort_v512)), np.max(np.abs(pt_v1024 - ort_v1024))))

        def _bench_v(arr: np.ndarray) -> tuple[float, float]:
            for _ in range(10):
                vsess.run(None, {"byte_ids": arr})
            lats = []
            for _ in range(60):
                t0 = time.perf_counter()
                vsess.run(None, {"byte_ids": arr})
                lats.append((time.perf_counter() - t0) * 1000.0)
            lats.sort()
            return lats[len(lats) // 2], lats[int(len(lats) * 0.99)]

        v512_p50, v512_p99 = _bench_v(xw_te[:1, :512].numpy())
        v1024_p50, v1024_p99 = _bench_v(xw_te[:1, :verifier_max_bytes].numpy())
        print(
            f"[S2 ONNX] max_diff={v_diff:.6f} | L=512 p50={v512_p50:.2f}ms p99={v512_p99:.2f}ms | "
            f"L={verifier_max_bytes} p50={v1024_p50:.2f}ms p99={v1024_p99:.2f}ms",
            flush=True,
        )
        cascade_meta = {
            "enabled": True,
            "verifier_params": v_params,
            "verifier_epochs": verifier_epochs,
            "verifier_pick": v_pick,
            "verifier_temperature": round(v_temp, 5),
            "verifier_wide_val_auc": round(v_best_auc, 6),
            "stage1_gate_threshold": round(stage1_gate_thr, 5),
            "val_benign_escalation_rate": round(va_esc_rate, 5),
            "cascade_s1_weight": cascade_s1_weight,
            "verifier_ort_max_abs_diff": round(v_diff, 6),
            "verifier_cpu_b1_l512_p50_ms": round(v512_p50, 3),
            "verifier_cpu_b1_l1024_p50_ms": round(v1024_p50, 3),
            "verifier_cpu_b1_l1024_p99_ms": round(v1024_p99, 3),
        }
        del v_model, xw_tr_gpu, xw_va_gpu, xw_va_s1_gpu, xw_te_s1_gpu, z_tr_ens_s2, fam_tr_s2
        torch.cuda.empty_cache()

    # For v3/v4 calibrate thresholds on ALL unseen validation benign samples so every benign family
    # (utility, natural_prose, dev_docs, real_public_benign, csic_benign, structured, UAs) meets
    # target_alert_fpr and target_block_fpr.
    hard_ben_va = (
        np.array([s.label == 0 for s in va_s])
        if arch in {"v3", "v4"}
        else np.array([s.label == 0 and s.category.startswith(_HARD_BENIGN_PREFIXES) for s in va_s])
    )
    calib = va_p[hard_ben_va]

    def _thr_at_fpr(scores: np.ndarray, fpr: float) -> float:
        if len(scores) == 0:
            return 0.99
        k = int(np.floor(fpr * len(scores)))  # benign values allowed at or above the threshold
        top = np.sort(scores)[::-1]
        return float(np.nextafter(np.float32(top[k]), np.float32(1.0))) if k < len(top) else 0.5

    if fixed_thresholds:
        alert_thr, block_thr = fixed_thresholds
        print(f"Thresholds fixed by caller: alert={alert_thr}, block={block_thr}", flush=True)
    else:
        alert_thr = max(0.50, min(0.9995, _thr_at_fpr(calib, target_alert_fpr)))
        block_thr = max(min(0.9998, alert_thr + 0.002), min(0.9999, _thr_at_fpr(calib, target_block_fpr)))
        print(f"Thresholds from {len(calib)} unseen val hard benign values: alert={alert_thr:.5f}, block={block_thr:.5f}", flush=True)

    te_y = y_te.numpy()
    te_auc = float(roc_auc_score(te_y, te_p))
    rec_01, _ = _recall_at_fpr(te_y, te_p, 0.001)
    rec_001, _ = _recall_at_fpr(te_y, te_p, 0.0001)
    rec_0001, _ = _recall_at_fpr(te_y, te_p, 0.00001)

    # Benign FP breakdown per category on the test set (unseen patterns) at both thresholds
    ben_fp_by_cat: dict[str, str] = {}
    for cat in sorted({s.category for s in te_s if s.label == 0}):
        idxs = [i for i, s in enumerate(te_s) if s.label == 0 and s.category == cat]
        fa = int((te_p[idxs] >= alert_thr).sum())
        fb = int((te_p[idxs] >= block_thr).sum())
        ben_fp_by_cat[cat] = f"alert {fa}/{len(idxs)}, block {fb}/{len(idxs)}"
    atk_recall_by_cat: dict[str, str] = {}
    for cat in sorted({s.category for s in te_s if s.label == 1}):
        idxs = [i for i, s in enumerate(te_s) if s.label == 1 and s.category == cat]
        hit = int((te_p[idxs] >= alert_thr).sum())
        atk_recall_by_cat[cat] = f"{hit}/{len(idxs)} ({hit/max(1,len(idxs))*100:.1f}%)"
    hard_te = np.array([s.label == 0 and s.category.startswith(_HARD_BENIGN_PREFIXES) for s in te_s])
    hard_fpr_alert = float((te_p[hard_te] >= alert_thr).mean()) if hard_te.any() else 0.0
    hard_fpr_block = float((te_p[hard_te] >= block_thr).mean()) if hard_te.any() else 0.0
    atk_te = te_y == 1
    recall_alert = float((te_p[atk_te] >= alert_thr).mean())
    recall_block = float((te_p[atk_te] >= block_thr).mean())

    out_dir.mkdir(parents=True, exist_ok=True)
    fp32_path = out_dir / "payload_encoder.onnx"
    is_dynamic_seq = arch == "v4"
    dummy = torch.ones((1, 128 if is_dynamic_seq else max_bytes), dtype=torch.long)
    export_mod = TaxonomyExportWrapper(model).eval() if use_taxonomy else model.eval()
    out_names = ["logit", "family_logits", "peak_offset"] if use_taxonomy else ["logit"]
    dyn_axes = (
        (
            {"byte_ids": {0: "batch", 1: "seq"}, "logit": {0: "batch"}, "family_logits": {0: "batch"}, "peak_offset": {0: "batch"}}
            if use_taxonomy
            else {"byte_ids": {0: "batch", 1: "seq"}, "logit": {0: "batch"}}
        )
        if is_dynamic_seq
        else {"byte_ids": {0: "batch"}, "logit": {0: "batch"}}
    )
    try:
        torch.onnx.export(
            export_mod,
            dummy,
            str(fp32_path),
            input_names=["byte_ids"],
            output_names=out_names,
            dynamic_axes=dyn_axes,
            opset_version=17,
            dynamo=False,
        )
    except TypeError:
        torch.onnx.export(
            export_mod,
            dummy,
            str(fp32_path),
            input_names=["byte_ids"],
            output_names=out_names,
            dynamic_axes=dyn_axes,
            opset_version=17,
        )

    # Optional INT8 dynamic quantization
    int8_path = out_dir / "payload_encoder_int8.onnx"
    has_int8 = False
    try:
        from onnxruntime.quantization import QuantType, quantize_dynamic

        quantize_dynamic(str(fp32_path), str(int8_path), weight_type=QuantType.QInt8)
        has_int8 = int8_path.exists()
    except Exception as exc:
        print(f"INT8 quantization skipped: {exc}")

    # Parity & CPU latency check (dual-length for dynamic-seq v4)
    model.eval()
    so = ort.SessionOptions()
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    so.intra_op_num_threads = 2
    so.inter_op_num_threads = 1
    sess = ort.InferenceSession(str(fp32_path), sess_options=so, providers=["CPUExecutionProvider"])
    sample_np = x_te[:16].numpy()
    ort_logits = sess.run(None, {"byte_ids": sample_np})[0].reshape(-1)
    max_diff = float(np.max(np.abs(te_logits[:16] - ort_logits)))
    ort_diff_l64 = None
    if is_dynamic_seq:
        with torch.no_grad():
            pt_l64 = model(x_te[:16, :64]).numpy()
            pt_l512 = model(x_te[:16, :max_bytes]).numpy()
        ort_l64 = sess.run(None, {"byte_ids": x_te[:16, :64].numpy()})[0].reshape(-1)
        ort_l512 = sess.run(None, {"byte_ids": x_te[:16, :max_bytes].numpy()})[0].reshape(-1)
        ort_diff_l64 = float(np.max(np.abs(pt_l64 - ort_l64)))
        max_diff = max(ort_diff_l64, float(np.max(np.abs(pt_l512 - ort_l512))))

    def _bench_cpu(arr: np.ndarray) -> tuple[float, float]:
        for _ in range(10):
            sess.run(None, {"byte_ids": arr})
        lats = []
        for _ in range(100):
            t0 = time.perf_counter()
            sess.run(None, {"byte_ids": arr})
            lats.append((time.perf_counter() - t0) * 1000.0)
        lats.sort()
        return lats[len(lats) // 2], lats[int(len(lats) * 0.99)]

    l512_p50_ms, l512_p99_ms = _bench_cpu(x_te[:1].numpy())
    if is_dynamic_seq:
        l64_p50_ms, l64_p99_ms = _bench_cpu(x_te[:1, :64].numpy())
    else:
        l64_p50_ms, l64_p99_ms = l512_p50_ms, l512_p99_ms
    p50_ms, p99_ms = l512_p50_ms, l512_p99_ms

    sha_map = {"payload_encoder.onnx": _sha256(fp32_path)}
    if has_int8:
        sha_map["payload_encoder_int8.onnx"] = _sha256(int8_path)
    if verifier_path is not None and verifier_path.exists():
        sha_map["payload_verifier.onnx"] = _sha256(verifier_path)

    report = {
        "schema_version": "mtawaf.payload.v3" if use_taxonomy else ("mtawaf.payload.v2" if cascade_meta else "mtawaf.payload.v1"),
        "arch": arch,
        "max_bytes": max_bytes,
        "zone_conditioned": use_zone_tokens,
        "verifier_zone_conditioned": use_verifier_zone_tokens if cascade_meta else False,
        "has_taxonomy_heads": use_taxonomy,
        "attack_families": list(ATTACK_FAMILIES) if use_taxonomy else None,
        "parameters": n_params,
        "temperature": round(float(calibrated_temp), 5),
        "dataset_sizes": {"train": len(tr_s), "val": len(va_s), "test": len(te_s)},
        "final_fit": final,
        "default_model": "payload_encoder.onnx",
        "int8_model": "payload_encoder_int8.onnx" if has_int8 else None,
        "verifier_model": "payload_verifier.onnx" if (verifier_path is not None and verifier_path.exists()) else None,
        "verifier_max_bytes": verifier_max_bytes if cascade_meta else None,
        "stage1_gate_threshold": round(stage1_gate_thr, 5) if stage1_gate_thr is not None else None,
        "cascade_s1_weight": cascade_s1_weight if cascade_meta else None,
        "alert_threshold": round(float(alert_thr), 5),
        "block_threshold": round(float(block_thr), 5),
        "sha256": sha_map,
        "metrics": {
            "test_roc_auc": round(te_auc, 6),
            "test_recall_at_0_1pct_fpr": round(rec_01, 4),
            "test_recall_at_0_01pct_fpr": round(rec_001, 4),
            "test_recall_at_0_001pct_fpr": round(rec_0001, 4),
            "test_recall_at_alert_thr": round(recall_alert, 4),
            "test_recall_at_block_thr": round(recall_block, 4),
            "hard_benign_fpr_at_alert_thr": round(hard_fpr_alert, 5),
            "hard_benign_fpr_at_block_thr": round(hard_fpr_block, 5),
            "target_fpr": {"alert": target_alert_fpr, "block": target_block_fpr},
            "benign_fps_by_category": ben_fp_by_cat,
            "attack_recall_by_category_at_alert_thr": atk_recall_by_cat,
            "ort_max_abs_diff": round(max_diff, 6),
            "ort_max_abs_diff_l64": round(ort_diff_l64, 6) if ort_diff_l64 is not None else None,
            "dynamic_seq": is_dynamic_seq,
            "cpu_b1_l64_p50_ms": round(l64_p50_ms, 3),
            "cpu_b1_l64_p99_ms": round(l64_p99_ms, 3),
            "cpu_b1_l512_p50_ms": round(l512_p50_ms, 3),
            "cpu_b1_l512_p99_ms": round(l512_p99_ms, 3),
            "cpu_b1_p50_ms": round(p50_ms, 3),
            "cpu_b1_p99_ms": round(p99_ms, 3),
            "distill": distill_meta,
            "adversarial_mining": adv_meta if is_fast_v4 else None,
            "cascade": cascade_meta,
        },
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    zip_path = out_dir / "mtawaf-payload-bundle.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(fp32_path, arcname="payload_encoder.onnx")
        if verifier_path is not None and verifier_path.exists():
            zf.write(verifier_path, arcname="payload_verifier.onnx")
        if has_int8:
            zf.write(int8_path, arcname="payload_encoder_int8.onnx")
        zf.write(manifest_path, arcname="manifest.json")

    print("\n=== Test Metrics (Unseen Template Families) ===")
    print(json.dumps(report["metrics"], indent=2))
    print(f"\nBundle written to: {zip_path}")
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out-dir", default="./mtawaf_bundle")
    p.add_argument("--n-train", type=int, default=40_000)
    p.add_argument("--n-val", type=int, default=8_000)
    p.add_argument("--n-test", type=int, default=10_000)
    p.add_argument("--epochs", type=int, default=8)
    p.add_argument("--batch-size", type=int, default=256)
    p.add_argument("--arch", choices=["v1", "v2", "v3", "v4"], default="v2")
    p.add_argument("--max-external-attacks", type=int, default=80_000)
    p.add_argument("--max-external-benign", type=int, default=100_000)
    p.add_argument("--extra-attacks", nargs="*", default=None)
    p.add_argument("--extra-benign", nargs="*", default=None)
    p.add_argument("--csic-dir", default=None)
    p.add_argument("--seclists-fuzzing-dir", default=None, help="SecLists Fuzzing dir: its User-Agents become benign samples")
    p.add_argument("--max-public-benign", type=int, default=20_000)
    p.add_argument("--target-alert-fpr", type=float, default=0.0005)
    p.add_argument("--target-block-fpr", type=float, default=0.0001)
    p.add_argument("--fixed-thresholds", type=float, nargs=2, default=None, metavar=("ALERT", "BLOCK"),
                   help="final runs: the thresholds the measuring run found")
    p.add_argument("--nuclei-dir", default=None, help="nuclei-templates checkout: real-world attack leaves")
    p.add_argument("--structured-roots", nargs="*", default=None, help="dirs of public package files: structured benign text")
    p.add_argument("--max-structured", type=int, default=40_000)
    p.add_argument("--final", action="store_true", help="train on the test patterns and nuclei holdout too")
    p.add_argument("--patience", type=int, default=6)
    p.add_argument("--lr", type=float, default=1.5e-3)
    p.add_argument("--cache-dir", default=None, help="cache parsed external dataset splits across runs")
    p.add_argument("--distill", action="store_true", help="3-teacher pure-local Born-Again ensemble distillation")
    p.add_argument("--teacher-epochs", type=int, default=18)
    p.add_argument("--cascade", action="store_true", help="Train v11 zone-conditioned two-stage cascade (+BytePayloadVerifierV5)")
    p.add_argument("--verifier-epochs", type=int, default=16)
    p.add_argument("--verifier-max-bytes", type=int, default=1024)
    p.add_argument("--zone-stage1", action="store_true", help="Enable zone-token conditioning in Stage 1 BytePayloadNetV4")
    p.add_argument("--taxonomy-heads", action="store_true", help="Export 10-class attack_family + peak_offset heads (v14)")
    p.add_argument("--adversarial-mine", action="store_true", help="Closed-loop GPU adversarial mutation & hard-benign mining (v14)")
    args = p.parse_args()
    train_and_export(
        Path(args.out_dir),
        n_train=args.n_train,
        n_val=args.n_val,
        n_test=args.n_test,
        epochs=args.epochs,
        batch_size=args.batch_size,
        arch=args.arch,
        max_external_attacks=args.max_external_attacks,
        max_external_benign=args.max_external_benign,
        extra_attack_files=args.extra_attacks,
        extra_benign_files=args.extra_benign,
        csic_dir=args.csic_dir,
        seclists_fuzzing_dir=args.seclists_fuzzing_dir,
        max_public_benign=args.max_public_benign,
        target_alert_fpr=args.target_alert_fpr,
        target_block_fpr=args.target_block_fpr,
        nuclei_dir=args.nuclei_dir,
        structured_roots=args.structured_roots,
        max_structured=args.max_structured,
        final=args.final,
        fixed_thresholds=tuple(args.fixed_thresholds) if args.fixed_thresholds else None,
        patience=args.patience,
        lr=args.lr,
        cache_dir=args.cache_dir,
        distill=args.distill,
        teacher_epochs=args.teacher_epochs,
        cascade=args.cascade,
        verifier_epochs=args.verifier_epochs,
        verifier_max_bytes=args.verifier_max_bytes,
        zone_stage1=args.zone_stage1,
        taxonomy_heads=args.taxonomy_heads,
        adversarial_mine=args.adversarial_mine,
    )
