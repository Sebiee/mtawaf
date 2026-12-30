"""Live tuning, modular overrides.d management, and offline policy dry-run utilities (Milestone 5)."""

from __future__ import annotations

import datetime
import os
import re
from pathlib import Path
from typing import Any

import yaml

from mtawaf.adapters.envoy_jsonl import load_jsonl_events
from mtawaf.backtest import PolicyDryRunReport, dry_run_policy_change
from mtawaf.engines.active_defense import ActiveDefenseEngine
from mtawaf.ext_proc import VALID_RELOAD_DRY_RUN_MODES, ExtProcConfig
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import (
    ExceptionRule,
    PolicyConfig,
    list_override_files,
    load_merged_config_dict,
    resolve_overrides_dir,
)
from mtawaf.shadow import TIER_ORDER

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _atomic_write_yaml(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _safe_filename(name: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("-", name.strip()).strip(".-")
    return f"exc-{cleaned or 'rule'}.yaml"


def validate_config_bundle(
    config_path: str | Path,
    *,
    overrides_dir: str | Path | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Strictly validate base YAML + overrides.d/*.yaml + profiles + exceptions + engine settings."""
    merged, sha, ov_files = load_merged_config_dict(
        config_path, overrides_dir=overrides_dir, strict=True
    )
    pol = PolicyConfig.from_dict(merged, config_sha256=sha, overrides_count=len(ov_files), strict=True)
    ep = ExtProcConfig.from_mapping(merged.get("ext_proc") or {})
    if ep.min_emit_tier.lower() not in TIER_ORDER:
        raise ValueError(f"ext_proc.min_emit_tier invalid: {ep.min_emit_tier!r}")
    if ep.reload_dry_run_mode.strip().lower() not in VALID_RELOAD_DRY_RUN_MODES:
        raise ValueError(
            f"ext_proc.reload_dry_run_mode invalid: {ep.reload_dry_run_mode!r}; "
            f"expected one of {sorted(VALID_RELOAD_DRY_RUN_MODES)}"
        )
    ActiveDefenseEngine.validate_config(pol.active_defense, kv=None)
    expired = [ex.name for ex in pol.exceptions if ex.is_expired(now_ts)]
    return {
        "valid": True,
        "config": str(config_path),
        "config_sha256": sha,
        "overrides_count": len(ov_files),
        "override_files": [str(f) for f in ov_files],
        "shadow_mode": pol.shadow_mode,
        "preset": pol.preset,
        "profiles_count": len(pol.profiles),
        "exceptions_count": len(pol.exceptions),
        "expired_exceptions": expired,
    }


def list_exceptions(
    config_path: str | Path,
    *,
    overrides_dir: str | Path | None = None,
    include_expired: bool = False,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Return structured list of active (and optionally expired) exception rules."""
    pol = PolicyConfig.from_yaml(config_path, overrides_dir=overrides_dir, strict=False)
    out: list[dict[str, Any]] = []
    for ex in pol.exceptions:
        expired = ex.is_expired(now_ts)
        if expired and not include_expired:
            continue
        entry = ex.to_dict()
        entry["expired"] = expired
        entry["source"] = ex.source
        out.append(entry)
    return out


def add_exception(
    config_path: str | Path,
    rule_dict: dict[str, Any],
    *,
    overrides_dir: str | Path | None = None,
    out_file: str | Path | None = None,
) -> Path:
    """Validate and atomically write an ExceptionRule into overrides.d/ (or out_file)."""
    rule = ExceptionRule.from_dict(rule_dict, strict=True)
    if not rule.name or rule.name == "unnamed-exception":
        raise ValueError("Exception rule requires a non-empty name")
    cfg_p = Path(config_path)
    raw_base = yaml.safe_load(cfg_p.read_text(encoding="utf-8")) or {}
    if out_file is not None:
        target = Path(out_file)
    else:
        od = resolve_overrides_dir(cfg_p, raw_base if isinstance(raw_base, dict) else {}, overrides_dir)
        if od is None:
            od = cfg_p.parent / "overrides.d"
        target = od / _safe_filename(rule.name)

    existing: dict[str, Any] = {}
    if target.is_file():
        loaded = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{target}: expected YAML mapping")
        existing = loaded
    ex_list = list(existing.get("exceptions") or [])
    new_entry = rule.to_dict()
    replaced = False
    for idx, item in enumerate(ex_list):
        if isinstance(item, dict) and str(item.get("name") or "").strip() == rule.name:
            ex_list[idx] = new_entry
            replaced = True
            break
    if not replaced:
        ex_list.append(new_entry)
    existing["exceptions"] = ex_list

    _atomic_write_yaml(target, existing)
    # Re-validate full merged bundle so a bad interaction fails loudly
    try:
        validate_config_bundle(cfg_p, overrides_dir=overrides_dir or target.parent)
    except Exception:
        if not replaced and len(ex_list) == 1 and not (set(existing.keys()) - {"exceptions"}):
            try:
                target.unlink()
            except OSError:
                pass
        raise
    return target


def _candidate_config_files(config_path: str | Path, overrides_dir: str | Path | None) -> list[Path]:
    cfg_p = Path(config_path)
    raw_base = yaml.safe_load(cfg_p.read_text(encoding="utf-8")) or {}
    od = resolve_overrides_dir(cfg_p, raw_base if isinstance(raw_base, dict) else {}, overrides_dir)
    return list_override_files(od) + [cfg_p]


def expire_exception(
    config_path: str | Path,
    name: str,
    *,
    overrides_dir: str | Path | None = None,
    prune: bool = False,
    now_ts: float | None = None,
) -> list[str]:
    """Expire (or delete with prune=True) the named exception across overrides.d/ and base config."""
    ts = datetime.datetime.now(tz=datetime.timezone.utc).timestamp() if now_ts is None else float(now_ts)
    exp_iso = datetime.datetime.fromtimestamp(ts - 1.0, tz=datetime.timezone.utc).isoformat()
    touched: list[str] = []
    for fp in _candidate_config_files(config_path, overrides_dir):
        data = yaml.safe_load(fp.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("exceptions"), list):
            continue
        changed = False
        new_list: list[Any] = []
        for item in data["exceptions"]:
            if isinstance(item, dict) and str(item.get("name") or "").strip() == name:
                changed = True
                if not prune:
                    upd = dict(item)
                    upd["expires"] = exp_iso
                    new_list.append(upd)
            else:
                new_list.append(item)
        if changed:
            if new_list:
                data["exceptions"] = new_list
                _atomic_write_yaml(fp, data)
            elif fp != Path(config_path) and set(data.keys()) == {"exceptions"}:
                fp.unlink()
            else:
                data.pop("exceptions", None)
                _atomic_write_yaml(fp, data)
            touched.append(str(fp))
    return touched


def prune_expired_exceptions(
    config_path: str | Path,
    *,
    overrides_dir: str | Path | None = None,
    now_ts: float | None = None,
) -> list[str]:
    """Remove all already-expired exception rules from overrides.d/ and base config."""
    ts = datetime.datetime.now(tz=datetime.timezone.utc).timestamp() if now_ts is None else float(now_ts)
    pruned: list[str] = []
    for fp in _candidate_config_files(config_path, overrides_dir):
        data = yaml.safe_load(fp.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("exceptions"), list):
            continue
        kept: list[Any] = []
        changed = False
        for item in data["exceptions"]:
            if not isinstance(item, dict):
                kept.append(item)
                continue
            rule = ExceptionRule.from_dict(item, strict=False)
            if rule.is_expired(ts):
                pruned.append(rule.name)
                changed = True
            else:
                kept.append(item)
        if changed:
            if kept:
                data["exceptions"] = kept
                _atomic_write_yaml(fp, data)
            elif fp != Path(config_path) and set(data.keys()) == {"exceptions"}:
                fp.unlink()
            else:
                data.pop("exceptions", None)
                _atomic_write_yaml(fp, data)
    return pruned


def dry_run_configs(
    current_config: str | Path,
    candidate_config: str | Path,
    access_log: str | Path,
    *,
    coraza_log: str | Path | None = None,
    overrides_dir: str | Path | None = None,
    candidate_overrides_dir: str | Path | None = None,
) -> PolicyDryRunReport:
    """Replay historical JSONL logs once and compare decisions under current vs candidate PolicyConfig."""
    cur_cfg = PolicyConfig.from_yaml(current_config, overrides_dir=overrides_dir, strict=False)
    cand_cfg = PolicyConfig.from_yaml(candidate_config, overrides_dir=candidate_overrides_dir, strict=False)
    # Keep dry-run stateless in memory so it never mutates production SQLite state
    cur_cfg.state_db_path = ":memory:"
    events = load_jsonl_events(access_log, coraza_path=coraza_log)
    pipe = MtawafPipeline(cur_cfg)
    for ev in events:
        pipe.process_event(ev)
    return dry_run_policy_change(cur_cfg, cand_cfg, pipe.decision_history.snapshot())
