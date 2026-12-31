"""Tiered decision policy combining burst abuse, payload ML, protocol, UEBA, and narrow exceptions."""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import ipaddress
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from mtawaf.schema import DecisionTier, Reason, RequestEvent


KNOWN_TOP_LEVEL_KEYS: frozenset[str] = frozenset({
    "shadow_mode",
    "state_db_path",
    "internal_cidrs",
    "overrides_dir",
    "policy",
    "ext_proc",
    "shadow",
    "victorialogs",
    "geo",
    "burst_abuse",
    "ueba",
    "payload_ml",
    "protocol",
    "body_limits",
    "capability",
    "active_defense",
    "cohort",
    "backtest",
    "summarizer",
    "exceptions",
    "profiles",
})
VALID_EXCEPTION_ACTIONS: frozenset[str] = frozenset({"suppress_reasons", "downgrade_to_watch", "allow"})
VALID_PROFILE_MODES: frozenset[str] = frozenset({"shadow", "step_up", "enforce"})
VALID_TIERS: frozenset[str] = frozenset({t.value for t in DecisionTier})
_PROFILE_CACHE_MAX = 4096


def _parse_expiry_ts(val: str | None) -> float | None:
    if not val:
        return None
    s = str(val).strip()
    if not s:
        return None
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        s = s + "T23:59:59+00:00"
    elif s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.datetime.fromisoformat(s).timestamp()


def _match_any_glob(val: str, patterns: tuple[str, ...]) -> bool:
    for p in patterns:
        if "*" in p or "?" in p:
            if fnmatch.fnmatchcase(val, p):
                return True
        elif val == p:
            return True
    return False


@dataclass(slots=True)
class ExceptionRule:
    """Narrow, auditable exception rule (never disables unrelated protections)."""

    name: str
    hosts: tuple[str, ...] = ()
    routes: tuple[str, ...] = ()
    prev_routes: tuple[str, ...] = ()
    cidrs: tuple[ipaddress._BaseNetwork, ...] = ()
    client_kinds: tuple[str, ...] = ()
    actors: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    attack_families: tuple[str, ...] = ()
    action: str = "suppress_reasons"  # "suppress_reasons" | "downgrade_to_watch" | "allow"
    expires_ts: float | None = None
    expires_raw: str = ""
    rationale: str = ""
    source: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, source: str = "", strict: bool = False) -> "ExceptionRule":
        hosts = tuple(str(h).lower() for h in raw.get("hosts", []) if h)
        routes = tuple(str(r) for r in raw.get("routes", []) if r)
        prev_routes = tuple(str(r) for r in raw.get("prev_routes", []) if r)
        cidrs = tuple(ipaddress.ip_network(str(c), strict=False) for c in raw.get("cidrs", []) if c)
        client_kinds = tuple(str(k).lower() for k in raw.get("client_kinds", []) if k)
        actors = tuple(str(a).lower() for a in raw.get("actors", []) if a)
        reason_codes = tuple(str(rc) for rc in raw.get("reason_codes", []) if rc)
        attack_families = tuple(str(af).strip().lower() for af in raw.get("attack_families", []) if af)
        action = str(raw.get("action", "suppress_reasons")).lower()
        if action not in VALID_EXCEPTION_ACTIONS:
            if strict:
                raise ValueError(f"Exception {raw.get('name')!r}: invalid action {action!r}; expected one of {sorted(VALID_EXCEPTION_ACTIONS)}")
            action = "suppress_reasons"
        expires_raw = str(raw.get("expires") or "").strip()
        expires_ts = _parse_expiry_ts(expires_raw or None)
        return cls(
            name=str(raw.get("name") or "unnamed-exception"),
            hosts=hosts,
            routes=routes,
            prev_routes=prev_routes,
            cidrs=cidrs,
            client_kinds=client_kinds,
            actors=actors,
            reason_codes=reason_codes,
            attack_families=attack_families,
            action=action,
            expires_ts=expires_ts,
            expires_raw=expires_raw,
            rationale=str(raw.get("rationale") or "").strip(),
            source=source,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name}
        if self.hosts:
            out["hosts"] = list(self.hosts)
        if self.routes:
            out["routes"] = list(self.routes)
        if self.prev_routes:
            out["prev_routes"] = list(self.prev_routes)
        if self.cidrs:
            out["cidrs"] = [str(c) for c in self.cidrs]
        if self.client_kinds:
            out["client_kinds"] = list(self.client_kinds)
        if self.actors:
            out["actors"] = list(self.actors)
        if self.reason_codes:
            out["reason_codes"] = list(self.reason_codes)
        if self.attack_families:
            out["attack_families"] = list(self.attack_families)
        out["action"] = self.action
        if self.expires_raw:
            out["expires"] = self.expires_raw
        elif self.expires_ts is not None:
            out["expires"] = datetime.datetime.fromtimestamp(self.expires_ts, tz=datetime.timezone.utc).isoformat()
        if self.rationale:
            out["rationale"] = self.rationale
        return out

    def is_expired(self, now_ts: float | None = None) -> bool:
        if self.expires_ts is None:
            return False
        now = datetime.datetime.now(tz=datetime.timezone.utc).timestamp() if now_ts is None else float(now_ts)
        return now > self.expires_ts

    def matches(self, event: RequestEvent, prev_route: str = "", now_ts: float = 0.0) -> bool:
        if self.expires_ts is not None and now_ts > self.expires_ts:
            return False
        if self.hosts and not _match_any_glob(event.host.lower(), self.hosts):
            return False
        if self.routes and not _match_any_glob(event.route_template, self.routes):
            return False
        if self.prev_routes and not _match_any_glob(prev_route, self.prev_routes):
            return False
        if self.client_kinds and event.client_kind.lower() not in self.client_kinds:
            return False
        if self.actors:
            act = (event.actor_id or "").lower()
            if not act or not _match_any_glob(act, self.actors):
                return False
        if self.cidrs:
            try:
                addr = ipaddress.ip_address(event.client_ip)
                if not any(addr in net for net in self.cidrs):
                    return False
            except ValueError:
                return False
        return True


def _is_exact_pattern(p: str) -> bool:
    return "*" not in p and "?" not in p


def _pattern_rank(patterns: tuple[str, ...]) -> int:
    if not patterns:
        return 0
    return 2 if any(_is_exact_pattern(p) for p in patterns) else 1


@dataclass(slots=True)
class PolicyProfile:
    """Per-host / per-route / per-method policy override profile."""

    name: str
    hosts: tuple[str, ...] = ()
    routes: tuple[str, ...] = ()
    methods: tuple[str, ...] = ()
    priority: int = 0
    mode: str | None = None  # "shadow" | "step_up" | "enforce"
    preset: str | None = None
    capabilities: dict[str, str] = field(default_factory=dict)
    enforce_tiers: set[str] | None = None
    block_score_threshold: float | None = None
    throttle_score_threshold: float | None = None
    step_up_score_threshold: float | None = None
    alert_score_threshold: float | None = None
    watch_score_threshold: float | None = None
    allow_single_ueba_block: bool | None = None
    source: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, source: str = "") -> "PolicyProfile":
        name = str(raw.get("name") or "").strip()
        if not name:
            raise ValueError("PolicyProfile requires a non-empty 'name'")
        hosts = tuple(str(h).lower() for h in (raw.get("hosts") or []) if h)
        routes = tuple(str(r) for r in (raw.get("routes") or []) if r)
        methods = tuple(str(m).upper() for m in (raw.get("methods") or []) if m)
        if not (hosts or routes or methods):
            raise ValueError(f"PolicyProfile {name!r} must specify at least one of hosts, routes, or methods")
        raw_mode = raw.get("mode")
        mode: str | None = None
        if raw_mode is not None and str(raw_mode).strip():
            mode = str(raw_mode).strip().lower()
            if mode not in VALID_PROFILE_MODES:
                raise ValueError(f"PolicyProfile {name!r}: invalid mode {raw_mode!r}; expected one of {sorted(VALID_PROFILE_MODES)}")
        raw_preset = raw.get("preset")
        preset: str | None = None
        if raw_preset is not None and str(raw_preset).strip():
            preset = str(raw_preset).strip().lower()
            if preset not in PRESET_DEFINITIONS:
                raise ValueError(f"PolicyProfile {name!r}: unknown preset {raw_preset!r}; expected one of {sorted(PRESET_DEFINITIONS)}")
        raw_caps = raw.get("capabilities")
        caps: dict[str, str] = {}
        if raw_caps is not None:
            if not isinstance(raw_caps, dict):
                raise ValueError(f"PolicyProfile {name!r}: capabilities must be a mapping")
            for k, v in raw_caps.items():
                key = str(k).strip().lower()
                if key not in CAPABILITY_KEYS:
                    raise ValueError(f"PolicyProfile {name!r}: unknown capability {k!r}")
                cm = str(v).strip().lower()
                if cm not in CAPABILITY_MODES:
                    raise ValueError(f"PolicyProfile {name!r}: invalid mode {v!r} for capability {key!r}")
                caps[key] = cm
        raw_enf = raw.get("enforce_tiers")
        enforce_tiers: set[str] | None = None
        if raw_enf is not None:
            if not isinstance(raw_enf, (list, tuple, set)):
                raise ValueError(f"PolicyProfile {name!r}: enforce_tiers must be a list")
            enforce_tiers = set()
            for t in raw_enf:
                if not t:
                    continue
                tv = str(t).strip().lower()
                if tv not in VALID_TIERS:
                    raise ValueError(f"PolicyProfile {name!r}: invalid enforce_tiers entry {t!r}")
                enforce_tiers.add(tv)

        def _opt_float(key: str) -> float | None:
            if key not in raw or raw[key] is None:
                return None
            return float(raw[key])

        return cls(
            name=name,
            hosts=hosts,
            routes=routes,
            methods=methods,
            priority=int(raw.get("priority", 0)),
            mode=mode,
            preset=preset,
            capabilities=caps,
            enforce_tiers=enforce_tiers,
            block_score_threshold=_opt_float("block_score_threshold"),
            throttle_score_threshold=_opt_float("throttle_score_threshold"),
            step_up_score_threshold=_opt_float("step_up_score_threshold"),
            alert_score_threshold=_opt_float("alert_score_threshold"),
            watch_score_threshold=_opt_float("watch_score_threshold"),
            allow_single_ueba_block=bool(raw["allow_single_ueba_block"]) if "allow_single_ueba_block" in raw and raw["allow_single_ueba_block"] is not None else None,
            source=source,
        )

    def matches(self, host: str, route_template: str, method: str) -> bool:
        if self.hosts and not _match_any_glob(host.lower(), self.hosts):
            return False
        if self.routes and not _match_any_glob(route_template, self.routes):
            return False
        if self.methods and method.upper() not in self.methods:
            return False
        return True

    def specificity_key(self) -> tuple[int, int, int, int]:
        return (_pattern_rank(self.hosts), _pattern_rank(self.routes), 1 if self.methods else 0, self.priority)


def _deep_merge_dict(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge_dict(out[k], v)
        else:
            out[k] = v
    return out


def _merge_named_list(base: list[Any], override: list[Any], source: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    idx_by_name: dict[str, int] = {}
    for item in base:
        if not isinstance(item, dict):
            continue
        entry = dict(item)
        name = str(entry.get("name") or "").strip()
        if name and name in idx_by_name:
            result[idx_by_name[name]] = entry
        else:
            if name:
                idx_by_name[name] = len(result)
            result.append(entry)
    for item in override:
        if not isinstance(item, dict):
            raise ValueError(f"Expected mapping entry in list in {source}")
        entry = dict(item)
        entry.setdefault("_source", source)
        name = str(entry.get("name") or "").strip()
        if name and name in idx_by_name:
            result[idx_by_name[name]] = entry
        else:
            if name:
                idx_by_name[name] = len(result)
            result.append(entry)
    return result


def resolve_overrides_dir(
    config_path: str | Path,
    raw_base: dict[str, Any] | None = None,
    explicit_dir: str | Path | None = None,
) -> Path | None:
    """Resolve overrides.d directory from CLI arg, YAML overrides_dir, or sibling overrides.d/."""
    cfg_p = Path(config_path)
    if explicit_dir is not None:
        od = Path(explicit_dir)
        if not od.is_absolute() and not od.exists() and (cfg_p.parent / od).exists():
            od = cfg_p.parent / od
        return od
    yaml_dir = (raw_base or {}).get("overrides_dir")
    if yaml_dir:
        od = Path(str(yaml_dir))
        if not od.is_absolute():
            od = cfg_p.parent / od
        return od
    sibling = cfg_p.parent / "overrides.d"
    if sibling.is_dir():
        return sibling
    return None


def list_override_files(overrides_dir: Path | None) -> list[Path]:
    if overrides_dir is None or not overrides_dir.is_dir():
        return []
    files = [
        p
        for p in overrides_dir.iterdir()
        if p.is_file()
        and not p.name.startswith(".")
        and p.suffix.lower() in {".yaml", ".yml"}
    ]
    return sorted(files, key=lambda p: p.name)


def compute_bundle_sha256(config_path: str | Path, override_files: list[Path]) -> str:
    h = hashlib.sha256()
    h.update(b"BASE\0")
    h.update(Path(config_path).read_bytes())
    for fp in override_files:
        h.update(b"\0FILE:")
        h.update(fp.name.encode("utf-8"))
        h.update(b"\0")
        h.update(fp.read_bytes())
    return h.hexdigest()


def load_merged_config_dict(
    config_path: str | Path,
    *,
    overrides_dir: str | Path | None = None,
    strict: bool = False,
) -> tuple[dict[str, Any], str, list[Path]]:
    """Load base YAML + sorted overrides.d/*.yaml, returning (merged_dict, bundle_sha256, override_files).

    Unknown top-level sections are ignored (a retired section must never stop a reload)."""
    cfg_p = Path(config_path)
    base_bytes = cfg_p.read_bytes()
    raw_base = yaml.safe_load(base_bytes.decode("utf-8"))
    if raw_base is None:
        raw_base = {}
    if not isinstance(raw_base, dict):
        raise ValueError(f"{cfg_p}: top-level YAML must be a mapping")

    od = resolve_overrides_dir(cfg_p, raw_base, overrides_dir)
    if overrides_dir is not None and (od is None or not od.is_dir()):
        raise ValueError(f"overrides_dir does not exist or is not a directory: {overrides_dir}")
    override_files = list_override_files(od)

    merged: dict[str, Any] = dict(raw_base)
    if isinstance(merged.get("exceptions"), list):
        merged["exceptions"] = [
            {**item, "_source": item.get("_source", str(cfg_p))}
            for item in merged["exceptions"]
            if isinstance(item, dict)
        ]
    base_pol = dict(merged.get("policy") or {}) if isinstance(merged.get("policy"), dict) else {}
    if "profiles" in merged and isinstance(merged.get("profiles"), list):
        base_pol["profiles"] = _merge_named_list(
            base_pol.get("profiles") if isinstance(base_pol.get("profiles"), list) else [],
            merged.pop("profiles"),
            str(cfg_p),
        )
    elif isinstance(base_pol.get("profiles"), list):
        base_pol["profiles"] = [
            {**item, "_source": item.get("_source", str(cfg_p))}
            for item in base_pol["profiles"]
            if isinstance(item, dict)
        ]
    if base_pol or "policy" in merged:
        merged["policy"] = base_pol

    h = hashlib.sha256()
    h.update(b"BASE\0")
    h.update(base_bytes)

    for fp in override_files:
        f_bytes = fp.read_bytes()
        h.update(b"\0FILE:")
        h.update(fp.name.encode("utf-8"))
        h.update(b"\0")
        h.update(f_bytes)
        ov = yaml.safe_load(f_bytes.decode("utf-8"))
        if ov is None:
            continue
        if not isinstance(ov, dict):
            raise ValueError(f"{fp}: override YAML must be a mapping")
        ov_copy = dict(ov)
        if "exceptions" in ov_copy:
            if not isinstance(ov_copy["exceptions"], list):
                raise ValueError(f"{fp}: exceptions must be a list")
            cur_exc = merged.get("exceptions") if isinstance(merged.get("exceptions"), list) else []
            merged["exceptions"] = _merge_named_list(cur_exc, ov_copy.pop("exceptions"), str(fp))
        if "profiles" in ov_copy:
            if not isinstance(ov_copy["profiles"], list):
                raise ValueError(f"{fp}: profiles must be a list")
            cur_pol = dict(merged.get("policy") or {})
            cur_prof = cur_pol.get("profiles") if isinstance(cur_pol.get("profiles"), list) else []
            cur_pol["profiles"] = _merge_named_list(cur_prof, ov_copy.pop("profiles"), str(fp))
            merged["policy"] = cur_pol
        if "policy" in ov_copy:
            ov_pol = ov_copy.pop("policy")
            if not isinstance(ov_pol, dict):
                raise ValueError(f"{fp}: policy must be a mapping")
            ov_pol_copy = dict(ov_pol)
            cur_pol = dict(merged.get("policy") or {})
            if "profiles" in ov_pol_copy:
                if not isinstance(ov_pol_copy["profiles"], list):
                    raise ValueError(f"{fp}: policy.profiles must be a list")
                cur_prof = cur_pol.get("profiles") if isinstance(cur_pol.get("profiles"), list) else []
                cur_pol["profiles"] = _merge_named_list(cur_prof, ov_pol_copy.pop("profiles"), str(fp))
            merged["policy"] = _deep_merge_dict(cur_pol, ov_pol_copy)
        merged = _deep_merge_dict(merged, ov_copy)

    return merged, h.hexdigest(), override_files


CAPABILITY_MODES: frozenset[str] = frozenset({"off", "shadow", "step_up", "enforce"})
CAPABILITY_KEYS: tuple[str, ...] = (
    "static_rules",
    "burst_abuse",
    "protocol",
    "payload_ml",
    "capability_bola",
    "cohort",
    "active_defense",
    "ueba",
)
_DEFAULT_THRESHOLDS: dict[str, float] = {
    "block_score_threshold": 0.85,
    "throttle_score_threshold": 0.68,
    "step_up_score_threshold": 0.52,
    "alert_score_threshold": 0.38,
    "watch_score_threshold": 0.22,
}
PRESET_DEFINITIONS: dict[str, dict[str, Any]] = {
    "permissive": {
        "capabilities": {
            "static_rules": "enforce",
            "burst_abuse": "shadow",
            "protocol": "shadow",
            "payload_ml": "shadow",
            "capability_bola": "shadow",
            "cohort": "shadow",
            "active_defense": "shadow",
            "ueba": "shadow",
        },
        "thresholds": {
            "block_score_threshold": 0.90,
            "throttle_score_threshold": 0.75,
            "step_up_score_threshold": 0.58,
            "alert_score_threshold": 0.38,
            "watch_score_threshold": 0.22,
        },
        "allow_single_ueba_block": False,
    },
    "balanced": {
        "capabilities": {k: "enforce" for k in CAPABILITY_KEYS},
        "thresholds": {
            "block_score_threshold": 0.85,
            "throttle_score_threshold": 0.68,
            "step_up_score_threshold": 0.52,
            "alert_score_threshold": 0.38,
            "watch_score_threshold": 0.22,
        },
        "allow_single_ueba_block": False,
    },
    "strict": {
        "capabilities": {k: "enforce" for k in CAPABILITY_KEYS},
        "thresholds": {
            "block_score_threshold": 0.78,
            "throttle_score_threshold": 0.60,
            "step_up_score_threshold": 0.45,
            "alert_score_threshold": 0.32,
            "watch_score_threshold": 0.18,
        },
        "allow_single_ueba_block": True,
    },
}
_TIER_RANK: dict[DecisionTier, int] = {
    DecisionTier.ALLOW: 0,
    DecisionTier.WATCH: 1,
    DecisionTier.ALERT: 2,
    DecisionTier.STEP_UP: 3,
    DecisionTier.THROTTLE: 4,
    DecisionTier.BLOCK: 5,
}
_WAF_BODY_REASON_CODES: frozenset[str] = frozenset({"PROTOCOL_BODY_LIMIT_EXCEEDED", "PROTOCOL_MALFORMED_BODY"})
_STATIC_REASON_CODES: frozenset[str] = frozenset({
    "STATIC_DISALLOWED_METHOD",
    "STATIC_UNSUPPORTED_ENCODING",
    "STATIC_PROBE_BLOCK",
})


def reason_capability_key(reason: Reason) -> str:
    """Map a Reason emitted by any engine to its policy capability key."""
    if reason.code in _STATIC_REASON_CODES:
        return "static_rules"
    if reason.code in _WAF_BODY_REASON_CODES:
        return "static_rules"
    eng = reason.engine
    if eng == "capability":
        return "capability_bola"
    if eng in CAPABILITY_KEYS:
        return eng
    return eng


@dataclass
class PolicyConfig:
    shadow_mode: bool = False
    state_db_path: str = ":memory:"
    internal_cidrs: list[str] = field(default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    geo: dict[str, Any] = field(default_factory=dict)
    burst_abuse: dict[str, Any] = field(default_factory=dict)
    ueba: dict[str, Any] = field(default_factory=dict)
    payload_ml: dict[str, Any] = field(default_factory=dict)
    protocol: dict[str, Any] = field(default_factory=dict)
    body_limits: dict[str, Any] = field(default_factory=dict)
    capability: dict[str, Any] = field(default_factory=dict)
    active_defense: dict[str, Any] = field(default_factory=dict)
    cohort: dict[str, Any] = field(default_factory=dict)
    backtest: dict[str, Any] = field(default_factory=dict)
    summarizer: dict[str, Any] = field(default_factory=dict)
    exceptions: list[ExceptionRule] = field(default_factory=list)
    profiles: list[PolicyProfile] = field(default_factory=list)
    overrides_dir: str | None = None
    config_sha256: str = ""
    overrides_count: int = 0
    active_profile_name: str = ""
    profile_mode: str | None = None
    enforce_tiers: set[str] | None = None
    preset: str | None = None
    capabilities: dict[str, str] = field(default_factory=dict)
    block_score_threshold: float = 0.85
    throttle_score_threshold: float = 0.68
    step_up_score_threshold: float = 0.52
    alert_score_threshold: float = 0.38
    watch_score_threshold: float = 0.22
    allow_single_ueba_block: bool = False
    # Requests per minute a throttled client without attack evidence may still send (0 = every
    # throttled request gets 429, as before v0.10.1).
    throttle_pace_per_min: float = 30.0
    _explicit_thresholds: bool = field(default=False, repr=False, compare=False)
    _profile_cache: OrderedDict[tuple[str, str, str], "PolicyConfig"] = field(
        default_factory=OrderedDict, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self.preset is not None:
            p = str(self.preset).strip().lower()
            if p not in PRESET_DEFINITIONS:
                raise ValueError(f"Unknown policy preset {self.preset!r}; expected one of {sorted(PRESET_DEFINITIONS)}")
            self.preset = p
        norm_caps: dict[str, str] = {}
        for k, v in (self.capabilities or {}).items():
            key = str(k).strip().lower()
            if key not in CAPABILITY_KEYS:
                raise ValueError(f"Unknown policy capability {k!r}; expected one of {list(CAPABILITY_KEYS)}")
            mode = str(v).strip().lower()
            if mode not in CAPABILITY_MODES:
                raise ValueError(f"Invalid mode {v!r} for capability {key!r}; expected one of {sorted(CAPABILITY_MODES)}")
            norm_caps[key] = mode
        if self.preset is not None:
            pdef = PRESET_DEFINITIONS[self.preset]
            merged = dict(pdef["capabilities"])
            merged.update(norm_caps)
            norm_caps = merged
            if not self._explicit_thresholds:
                for tkey, dflt in _DEFAULT_THRESHOLDS.items():
                    if getattr(self, tkey) == dflt:
                        setattr(self, tkey, float(pdef["thresholds"][tkey]))
                if not self.allow_single_ueba_block and pdef["allow_single_ueba_block"]:
                    self.allow_single_ueba_block = True
        self.capabilities = norm_caps
        from mtawaf.engines.protocol import compile_static_probe_patterns

        compile_static_probe_patterns((self.protocol or {}).get("static_probe_patterns"))
        if not 0.0 <= float(self.throttle_pace_per_min) <= 6000.0:
            raise ValueError(f"policy.throttle_pace_per_min must be 0..6000, got {self.throttle_pace_per_min}")
        if self.enforce_tiers is not None:
            for tv in self.enforce_tiers:
                if tv not in VALID_TIERS:
                    raise ValueError(f"Invalid enforce_tiers value {tv!r}; expected one of {sorted(VALID_TIERS)}")
        w, a, s, t, b = (
            self.watch_score_threshold,
            self.alert_score_threshold,
            self.step_up_score_threshold,
            self.throttle_score_threshold,
            self.block_score_threshold,
        )
        if not (0.0 < w <= a <= s <= t <= b <= 1.0):
            raise ValueError(
                f"Invalid score thresholds ordering: expected 0 < watch ({w}) <= alert ({a}) "
                f"<= step_up ({s}) <= throttle ({t}) <= block ({b}) <= 1.0"
            )
        for cidr in self.internal_cidrs:
            ipaddress.ip_network(str(cidr), strict=False)
        if self.profile_mode is not None and self.profile_mode not in VALID_PROFILE_MODES:
            raise ValueError(f"Invalid profile_mode {self.profile_mode!r}")

    def capability_mode(self, key: str) -> str:
        if self.shadow_mode:
            return "shadow"
        if self.capabilities:
            return self.capabilities.get(key, "enforce")
        return "enforce"

    def effective_for(self, event: RequestEvent) -> "PolicyConfig":
        """Return effective PolicyConfig view applying the most specific matching PolicyProfile."""
        if not self.profiles:
            return self
        ck = (event.host.lower(), event.route_template, event.method.upper())
        cached = self._profile_cache.get(ck)
        if cached is not None:
            self._profile_cache.move_to_end(ck)
            return cached

        best_prof: PolicyProfile | None = None
        best_spec: tuple[int, int, int, int] = (-1, -1, -1, -1)
        for prof in self.profiles:
            if not prof.matches(ck[0], ck[1], ck[2]):
                continue
            spec = prof.specificity_key()
            if spec > best_spec:
                best_spec = spec
                best_prof = prof

        if best_prof is None:
            resolved = self
        else:
            eff_preset = best_prof.preset if best_prof.preset is not None else self.preset
            eff_caps = dict(self.capabilities)
            if best_prof.preset is not None:
                eff_caps = dict(PRESET_DEFINITIONS[best_prof.preset]["capabilities"])
            if best_prof.capabilities:
                eff_caps.update(best_prof.capabilities)
            eff_enf = set(best_prof.enforce_tiers) if best_prof.enforce_tiers is not None else (
                set(self.enforce_tiers) if self.enforce_tiers is not None else None
            )
            eff_thr_defaults = (
                PRESET_DEFINITIONS[best_prof.preset]["thresholds"]
                if best_prof.preset is not None
                else None
            )
            def _pick_thr(attr: str) -> float:
                pv = getattr(best_prof, attr)
                if pv is not None:
                    return float(pv)
                if eff_thr_defaults is not None:
                    return float(eff_thr_defaults[attr])
                return float(getattr(self, attr))

            eff_shadow = self.shadow_mode
            eff_prof_mode = best_prof.mode
            if eff_prof_mode == "shadow":
                eff_shadow = True
            elif eff_prof_mode in {"step_up", "enforce"}:
                eff_shadow = False

            eff_single_ueba = (
                best_prof.allow_single_ueba_block
                if best_prof.allow_single_ueba_block is not None
                else (
                    bool(PRESET_DEFINITIONS[best_prof.preset]["allow_single_ueba_block"])
                    if best_prof.preset is not None
                    else self.allow_single_ueba_block
                )
            )
            resolved = PolicyConfig(
                shadow_mode=eff_shadow,
                state_db_path=self.state_db_path,
                internal_cidrs=self.internal_cidrs,
                geo=self.geo,
                burst_abuse=self.burst_abuse,
                ueba=self.ueba,
                payload_ml=self.payload_ml,
                protocol=self.protocol,
                body_limits=self.body_limits,
                capability=self.capability,
                active_defense=self.active_defense,
                cohort=self.cohort,
                backtest=self.backtest,
                summarizer=self.summarizer,
                exceptions=self.exceptions,
                profiles=(),  # type: ignore[arg-type]
                overrides_dir=self.overrides_dir,
                config_sha256=self.config_sha256,
                overrides_count=self.overrides_count,
                active_profile_name=best_prof.name,
                profile_mode=eff_prof_mode,
                enforce_tiers=eff_enf,
                preset=eff_preset,
                capabilities=eff_caps,
                block_score_threshold=_pick_thr("block_score_threshold"),
                throttle_score_threshold=_pick_thr("throttle_score_threshold"),
                step_up_score_threshold=_pick_thr("step_up_score_threshold"),
                alert_score_threshold=_pick_thr("alert_score_threshold"),
                watch_score_threshold=_pick_thr("watch_score_threshold"),
                allow_single_ueba_block=eff_single_ueba,
                _explicit_thresholds=True,
            )

        if len(self._profile_cache) >= _PROFILE_CACHE_MAX:
            self._profile_cache.popitem(last=False)
        self._profile_cache[ck] = resolved
        return resolved

    @classmethod
    def from_dict(
        cls,
        raw: dict[str, Any],
        *,
        config_sha256: str = "",
        overrides_count: int = 0,
        strict: bool = False,
    ) -> "PolicyConfig":
        pol = raw.get("policy") or {}
        if not isinstance(pol, dict):
            raise ValueError("policy must be a mapping")
        raw_exceptions = raw.get("exceptions") or []
        if not isinstance(raw_exceptions, list):
            raise ValueError("exceptions must be a list")
        exceptions = [
            ExceptionRule.from_dict(item, source=str(item.get("_source") or ""), strict=strict)
            for item in raw_exceptions
            if isinstance(item, dict)
        ]
        raw_profiles = pol.get("profiles") or raw.get("profiles") or []
        if not isinstance(raw_profiles, list):
            raise ValueError("policy.profiles must be a list")
        profiles = [
            PolicyProfile.from_dict(item, source=str(item.get("_source") or ""))
            for item in raw_profiles
            if isinstance(item, dict)
        ]
        raw_enforce = pol.get("enforce_tiers")
        enforce_tiers: set[str] | None = None
        if raw_enforce is not None:
            if not isinstance(raw_enforce, (list, tuple, set)):
                raise ValueError("policy.enforce_tiers must be a list")
            enforce_tiers = {str(t).strip().lower() for t in raw_enforce if t}
        raw_preset = pol.get("preset")
        preset: str | None = None
        if raw_preset is not None and str(raw_preset).strip():
            preset = str(raw_preset).strip().lower()
            if preset not in PRESET_DEFINITIONS:
                raise ValueError(f"Unknown policy preset {raw_preset!r}; expected one of {sorted(PRESET_DEFINITIONS)}")
        pdef = PRESET_DEFINITIONS[preset] if preset is not None else None
        raw_caps = pol.get("capabilities")
        if raw_caps is not None and not isinstance(raw_caps, dict):
            raise ValueError("policy.capabilities must be a mapping")
        caps = dict(raw_caps or {})
        thr_defaults = pdef["thresholds"] if pdef is not None else _DEFAULT_THRESHOLDS
        single_ueba_dflt = bool(pdef["allow_single_ueba_block"]) if pdef is not None else False
        return cls(
            shadow_mode=bool(raw.get("shadow_mode", False)),
            state_db_path=str(raw.get("state_db_path", ":memory:")),
            internal_cidrs=list(raw.get("internal_cidrs", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])),
            geo=dict(raw.get("geo", {})),
            burst_abuse=dict(raw.get("burst_abuse", {})),
            ueba=dict(raw.get("ueba", {})),
            payload_ml=dict(raw.get("payload_ml", {})),
            protocol=dict(raw.get("protocol", {})),
            body_limits=dict(raw.get("body_limits") or {}),
            capability=dict(raw.get("capability", {})),
            active_defense=dict(raw.get("active_defense", {})),
            cohort=dict(raw.get("cohort", {})),
            backtest=dict(raw.get("backtest", {})),
            summarizer=dict(raw.get("summarizer", {})),
            exceptions=exceptions,
            profiles=profiles,
            overrides_dir=str(raw["overrides_dir"]) if raw.get("overrides_dir") else None,
            config_sha256=config_sha256,
            overrides_count=overrides_count,
            enforce_tiers=enforce_tiers,
            preset=preset,
            capabilities=caps,
            block_score_threshold=float(pol["block_score_threshold"]) if "block_score_threshold" in pol else float(thr_defaults["block_score_threshold"]),
            throttle_score_threshold=float(pol["throttle_score_threshold"]) if "throttle_score_threshold" in pol else float(thr_defaults["throttle_score_threshold"]),
            step_up_score_threshold=float(pol["step_up_score_threshold"]) if "step_up_score_threshold" in pol else float(thr_defaults["step_up_score_threshold"]),
            alert_score_threshold=float(pol["alert_score_threshold"]) if "alert_score_threshold" in pol else float(thr_defaults["alert_score_threshold"]),
            watch_score_threshold=float(pol["watch_score_threshold"]) if "watch_score_threshold" in pol else float(thr_defaults["watch_score_threshold"]),
            allow_single_ueba_block=bool(pol["allow_single_ueba_block"]) if "allow_single_ueba_block" in pol else single_ueba_dflt,
            throttle_pace_per_min=float(pol["throttle_pace_per_min"]) if "throttle_pace_per_min" in pol else 30.0,
            _explicit_thresholds=True,
        )

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        *,
        overrides_dir: str | Path | None = None,
        strict: bool = False,
    ) -> "PolicyConfig":
        merged, sha, ov_files = load_merged_config_dict(path, overrides_dir=overrides_dir, strict=strict)
        return cls.from_dict(merged, config_sha256=sha, overrides_count=len(ov_files), strict=strict)


def _resolve_enforced(cfg: PolicyConfig, intended: DecisionTier) -> DecisionTier:
    if cfg.enforce_tiers is not None:
        return intended if intended.value in cfg.enforce_tiers else DecisionTier.ALLOW
    return DecisionTier.ALLOW if cfg.shadow_mode else intended


def _eval_tier_tree(
    cfg: PolicyConfig,
    event: RequestEvent,
    *,
    burst_score: float,
    ueba_score: float,
    payload_score: float,
    is_compound_ueba: bool,
    is_corroborated_recon_ueba: bool = False,
    protocol_score: float,
    soft_protocol_score: float,
    capability_score: float,
    active_defense_score: float,
    soft_active_defense_score: float,
    content_evidence: float = 0.0,
) -> tuple[DecisionTier, str, str, float, float | None, str, DecisionTier, float, dict[str, float]]:
    risk_score = max(
        burst_score,
        ueba_score,
        payload_score,
        protocol_score,
        soft_protocol_score,
        capability_score,
        active_defense_score,
        soft_active_defense_score,
    )
    exploit_max = max(payload_score, protocol_score, capability_score, active_defense_score)
    soft_burst = burst_score if burst_score < cfg.throttle_score_threshold else 0.0
    behavioral_max = max(ueba_score, soft_protocol_score, soft_active_defense_score, soft_burst)

    scores = {
        "burst_abuse": burst_score,
        "ueba": ueba_score,
        "payload_ml": payload_score,
        "protocol": protocol_score,
        "protocol_soft": soft_protocol_score,
        "capability": capability_score,
        "active_defense": active_defense_score,
        "active_defense_soft": soft_active_defense_score,
    }
    exploit_scores = {k: scores[k] for k in ("payload_ml", "protocol", "capability", "active_defense")}
    behavioral_scores = {
        "ueba": ueba_score,
        "protocol_soft": soft_protocol_score,
        "active_defense_soft": soft_active_defense_score,
        "burst_abuse": soft_burst,
    }

    def top(d: dict[str, float]) -> str:
        return max(d, key=lambda k: d[k]) if d else ""

    if exploit_max >= cfg.block_score_threshold or (is_compound_ueba and ueba_score >= cfg.block_score_threshold):
        intended = DecisionTier.BLOCK
        if exploit_max >= cfg.block_score_threshold:
            rule, driver, value = "exploit_ge_block", top(exploit_scores), exploit_max
        else:
            rule, driver, value = "compound_ueba_ge_block", "ueba", ueba_score
        thr = cfg.block_score_threshold
    elif burst_score >= cfg.throttle_score_threshold and burst_score >= exploit_max:
        intended = DecisionTier.THROTTLE
        rule, driver, value, thr = "burst_ge_throttle", "burst_abuse", burst_score, cfg.throttle_score_threshold
    elif is_corroborated_recon_ueba and ueba_score >= exploit_max:
        intended = DecisionTier.THROTTLE
        rule, driver, value, thr = "ueba_recon_ge_throttle", "ueba", ueba_score, cfg.throttle_score_threshold
    elif exploit_max >= cfg.throttle_score_threshold:
        intended = DecisionTier.BLOCK
        rule, driver, value, thr = "exploit_ge_throttle", top(exploit_scores), exploit_max, cfg.throttle_score_threshold
    elif behavioral_max >= cfg.step_up_score_threshold and (not cfg.allow_single_ueba_block or not is_compound_ueba):
        intended = DecisionTier.STEP_UP
        rule, driver, value, thr = "behavioral_ge_step_up", top(behavioral_scores), behavioral_max, cfg.step_up_score_threshold
    elif risk_score >= cfg.alert_score_threshold:
        intended = DecisionTier.ALERT
        rule, driver, value, thr = "risk_ge_alert", top(scores), risk_score, cfg.alert_score_threshold
    elif risk_score >= cfg.watch_score_threshold:
        intended = DecisionTier.WATCH
        rule, driver, value, thr = "risk_ge_watch", top(scores), risk_score, cfg.watch_score_threshold
    else:
        intended = DecisionTier.ALLOW
        rule, driver, value, thr = "below_watch", top(scores), risk_score, cfg.watch_score_threshold

    cap = ""
    before_cap = intended
    # Internal networks are capped for behavioral and inferred reasons; attack evidence in the
    # request itself (payload model, static rules, hard protocol findings, not body size) at the
    # block threshold blocks internal clients too: a trusted network, not a trusted request.
    if event.client_kind == "internal":
        if intended in {DecisionTier.BLOCK, DecisionTier.THROTTLE} and content_evidence < cfg.block_score_threshold:
            intended = DecisionTier.ALERT
            cap = "internal_capped_at_alert"
    elif event.client_kind == "regular" and intended == DecisionTier.THROTTLE and exploit_max < cfg.alert_score_threshold:
        intended = DecisionTier.ALERT
        cap = "regular_throttle_capped_at_alert"

    return intended, rule, driver, value, thr, cap, before_cap, float(risk_score), scores


def combine_decision(
    cfg: PolicyConfig,
    event: RequestEvent,
    *,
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
    explain: dict[str, Any] | None = None,
) -> tuple[DecisionTier, DecisionTier, float]:
    """Combine engine scores into (enforced_tier, intended_tier, combined_risk_score).

    explain, when given, is filled with why: the rule that set the intended
    tier, the score and threshold behind it, every input score, and a cap
    for internal or regular clients if one applied.
    """
    is_compound_ueba = any(r.code in {"ACCOUNT_TAKEOVER_COMPOUND", "WORKFLOW_EXFIL_COMPOUND"} for r in reasons)
    is_corroborated_recon_ueba = any(
        r.code == "AGENTIC_RECON_SEQUENCE_ML"
        and r.score >= cfg.throttle_score_threshold
        and bool((r.evidence or {}).get("corroborated_recon"))
        for r in reasons
    )

    if not cfg.capabilities:
        intended, rule, driver, value, thr, cap, before_cap, risk_score, scores = _eval_tier_tree(
            cfg,
            event,
            burst_score=burst_score,
            ueba_score=ueba_score,
            payload_score=payload_score,
            is_compound_ueba=is_compound_ueba,
            is_corroborated_recon_ueba=is_corroborated_recon_ueba,
            protocol_score=max(protocol_score, waf_body_score),
            soft_protocol_score=soft_protocol_score,
            capability_score=capability_score,
            active_defense_score=max(active_defense_score, cohort_score),
            soft_active_defense_score=max(soft_active_defense_score, soft_cohort_score),
            content_evidence=max(payload_score, protocol_score),
        )
        enforced = _resolve_enforced(cfg, intended)
        if cfg.profile_mode == "shadow" and enforced != intended:
            not_enforced_reason = f"profile={cfg.active_profile_name}:shadow"
        else:
            not_enforced_reason = "shadow_mode" if cfg.enforce_tiers is None else f"{intended.value} not in enforce_tiers"
    else:
        _static_codes = {"STATIC_DISALLOWED_METHOD", "STATIC_UNSUPPORTED_ENCODING", "STATIC_PROBE_BLOCK"}
        static_rule_score = max((r.score for r in reasons if r.code in _static_codes), default=0.0)
        pure_proto_score = (
            max((r.score for r in reasons if r.engine == "protocol" and r.code not in _static_codes), default=0.0)
            if static_rule_score > 0.0
            else protocol_score
        )

        def _project(allowed_modes: frozenset[str]) -> tuple[float, float, float, float, float, float, float, float, float]:
            caps = cfg.capabilities
            m = lambda k: caps.get(k, "enforce")
            b_sc = burst_score if m("burst_abuse") in allowed_modes else 0.0
            u_sc = ueba_score if m("ueba") in allowed_modes else 0.0
            p_sc = payload_score if m("payload_ml") in allowed_modes else 0.0
            wb_sc = waf_body_score if m("static_rules") in allowed_modes else 0.0
            sr_sc = static_rule_score if m("static_rules") in allowed_modes else 0.0
            pr_sc = max(pure_proto_score if m("protocol") in allowed_modes else 0.0, wb_sc, sr_sc)
            spr_sc = soft_protocol_score if m("protocol") in allowed_modes else 0.0
            cap_sc = capability_score if m("capability_bola") in allowed_modes else 0.0
            ad_sc = max(
                active_defense_score if m("active_defense") in allowed_modes else 0.0,
                cohort_score if m("cohort") in allowed_modes else 0.0,
            )
            sad_sc = max(
                soft_active_defense_score if m("active_defense") in allowed_modes else 0.0,
                soft_cohort_score if m("cohort") in allowed_modes else 0.0,
            )
            content_sc = max(p_sc, pure_proto_score if m("protocol") in allowed_modes else 0.0, sr_sc)
            return b_sc, u_sc, p_sc, pr_sc, spr_sc, cap_sc, ad_sc, sad_sc, content_sc

        int_args = _project(frozenset({"shadow", "step_up", "enforce"}))
        intended, rule, driver, value, thr, cap, before_cap, risk_score, scores = _eval_tier_tree(
            cfg,
            event,
            burst_score=int_args[0],
            ueba_score=int_args[1],
            payload_score=int_args[2],
            is_compound_ueba=is_compound_ueba and cfg.capabilities.get("ueba", "enforce") != "off",
            is_corroborated_recon_ueba=is_corroborated_recon_ueba and cfg.capabilities.get("ueba", "enforce") != "off",
            protocol_score=int_args[3],
            soft_protocol_score=int_args[4],
            capability_score=int_args[5],
            active_defense_score=int_args[6],
            soft_active_defense_score=int_args[7],
            content_evidence=int_args[8],
        )

        if cfg.shadow_mode:
            enforced = DecisionTier.ALLOW
            not_enforced_reason = "shadow_mode"
        else:
            enf_args = _project(frozenset({"enforce"}))
            enforced = _eval_tier_tree(
                cfg,
                event,
                burst_score=enf_args[0],
                ueba_score=enf_args[1],
                payload_score=enf_args[2],
                is_compound_ueba=is_compound_ueba and cfg.capabilities.get("ueba", "enforce") == "enforce",
                is_corroborated_recon_ueba=is_corroborated_recon_ueba and cfg.capabilities.get("ueba", "enforce") == "enforce",
                protocol_score=enf_args[3],
                soft_protocol_score=enf_args[4],
                capability_score=enf_args[5],
                active_defense_score=enf_args[6],
                soft_active_defense_score=enf_args[7],
                content_evidence=enf_args[8],
            )[0]
            if any(mode == "step_up" for mode in cfg.capabilities.values()):
                su_args = _project(frozenset({"enforce", "step_up"}))
                tier_su = _eval_tier_tree(
                    cfg,
                    event,
                    burst_score=su_args[0],
                    ueba_score=su_args[1],
                    payload_score=su_args[2],
                    is_compound_ueba=is_compound_ueba and cfg.capabilities.get("ueba", "enforce") in {"enforce", "step_up"},
                    is_corroborated_recon_ueba=is_corroborated_recon_ueba and cfg.capabilities.get("ueba", "enforce") in {"enforce", "step_up"},
                    protocol_score=su_args[3],
                    soft_protocol_score=su_args[4],
                    capability_score=su_args[5],
                    active_defense_score=su_args[6],
                    soft_active_defense_score=su_args[7],
                    content_evidence=su_args[8],
                )[0]
                if _TIER_RANK[tier_su] > _TIER_RANK[DecisionTier.STEP_UP]:
                    tier_su = DecisionTier.STEP_UP
                if _TIER_RANK[tier_su] > _TIER_RANK[enforced]:
                    enforced = tier_su
            if cfg.enforce_tiers is not None:
                enforced = _resolve_enforced(cfg, enforced)
            not_enforced_reason = f"preset={cfg.preset}" if cfg.preset else "capability_shadow"

    if cfg.profile_mode == "step_up" and _TIER_RANK[enforced] > _TIER_RANK[DecisionTier.STEP_UP]:
        enforced = DecisionTier.STEP_UP
        not_enforced_reason = f"profile={cfg.active_profile_name}:step_up"
    elif cfg.profile_mode == "shadow" and enforced != intended:
        not_enforced_reason = f"profile={cfg.active_profile_name}:shadow"

    if explain is not None:
        explain.clear()
        explain.update({
            "rule": rule,
            "driver": driver,
            "value": round(float(value), 4),
            "threshold": None if thr is None else round(float(thr), 4),
            "rule_tier": before_cap.value,
            "client_kind": event.client_kind,
            "scores": {k: round(float(v), 4) for k, v in scores.items() if v},
        })
        if cfg.active_profile_name:
            explain["profile"] = cfg.active_profile_name
        if cap:
            explain["cap"] = cap
        if enforced != intended:
            explain["not_enforced"] = not_enforced_reason
    return enforced, intended, float(risk_score)


def apply_exceptions(
    cfg: PolicyConfig,
    event: RequestEvent,
    *,
    prev_route: str,
    burst_score: float,
    ueba_score: float,
    payload_score: float,
    reasons: list[Reason],
    enforced: DecisionTier,
    intended: DecisionTier,
    risk_score: float,
    protocol_score: float = 0.0,
    soft_protocol_score: float = 0.0,
    capability_score: float = 0.0,
    active_defense_score: float = 0.0,
    soft_active_defense_score: float = 0.0,
    cohort_score: float = 0.0,
    soft_cohort_score: float = 0.0,
    waf_body_score: float = 0.0,
    explain: dict[str, Any] | None = None,
) -> tuple[DecisionTier, DecisionTier, float, list[Reason], list[str]]:
    """Apply narrow exception rules; non-exempt signals on the same request remain active.

    explain, when given, gets the matched exceptions, what each did, and the
    tier the rules had chosen before them.
    """
    if not cfg.exceptions or intended == DecisionTier.ALLOW:
        return enforced, intended, risk_score, reasons, []

    matched_names: list[str] = []
    cur_reasons = list(reasons)
    b_sc, u_sc, p_sc = burst_score, ueba_score, payload_score
    pr_sc, spr_sc = protocol_score, soft_protocol_score
    cap_sc, ad_sc, sad_sc = capability_score, active_defense_score, soft_active_defense_score
    co_sc, sco_sc, wb_sc = cohort_score, soft_cohort_score, waf_body_score

    for rule in cfg.exceptions:
        if not rule.matches(event, prev_route=prev_route, now_ts=event.ts):
            continue

        def _r_match(r: Reason, _rule: ExceptionRule = rule) -> bool:
            if _rule.reason_codes and r.code not in _rule.reason_codes:
                return False
            if _rule.attack_families:
                fam = str((r.evidence or {}).get("attack_family") or "").strip().lower()
                if not fam or fam not in _rule.attack_families:
                    return False
            return True

        if (rule.reason_codes or rule.attack_families) and not any(_r_match(r) for r in cur_reasons):
            continue

        matched_names.append(rule.name)
        if explain is not None:
            exc = explain.setdefault("exceptions", [])
            if not exc:
                explain["tier_before_exceptions"] = intended.value
            exc_entry: dict[str, Any] = {
                "name": rule.name,
                "action": rule.action,
                "suppressed": sorted({r.code for r in cur_reasons if _r_match(r)}),
            }
            if rule.rationale:
                exc_entry["rationale"] = rule.rationale
            exc.append(exc_entry)
        if rule.action == "allow":
            return DecisionTier.ALLOW, DecisionTier.ALLOW, 0.0, [], matched_names

        if rule.action == "downgrade_to_watch":
            intended = DecisionTier.WATCH
            enforced = _resolve_enforced(cfg, intended)
            continue

        # action == "suppress_reasons": strip only matching reason codes/families and recompute from remaining signals
        if rule.reason_codes or rule.attack_families:
            cur_reasons = [r for r in cur_reasons if not _r_match(r)]
        else:
            cur_reasons = []

        rem_engines = {r.engine for r in cur_reasons}
        rem_codes = {r.code for r in cur_reasons}
        if "burst_abuse" not in rem_engines:
            b_sc = 0.0
        if "ueba" not in rem_engines:
            u_sc = 0.0
        if "payload_ml" not in rem_engines:
            p_sc = 0.0
        if "protocol" not in rem_engines:
            pr_sc = 0.0
            spr_sc = 0.0
            wb_sc = 0.0
        elif not (rem_codes & _WAF_BODY_REASON_CODES):
            wb_sc = 0.0
        if "capability" not in rem_engines:
            cap_sc = 0.0
        if "active_defense" not in rem_engines:
            ad_sc = 0.0
            sad_sc = 0.0
        if "cohort" not in rem_engines and "ACTIVE_COHORT_MITIGATION" not in rem_codes:
            co_sc = 0.0
        if "cohort" not in rem_engines and "ACTIVE_COHORT_STEP_UP" not in rem_codes:
            sco_sc = 0.0

        sub: dict[str, Any] | None = {} if explain is not None else None
        enforced, intended, risk_score = combine_decision(
            cfg,
            event,
            explain=sub,
            burst_score=b_sc,
            ueba_score=u_sc,
            payload_score=p_sc,
            reasons=cur_reasons,
            protocol_score=pr_sc,
            soft_protocol_score=spr_sc,
            capability_score=cap_sc,
            active_defense_score=ad_sc,
            soft_active_defense_score=sad_sc,
            cohort_score=co_sc,
            soft_cohort_score=sco_sc,
            waf_body_score=wb_sc,
        )
        if explain is not None and sub is not None:
            kept = {k: explain[k] for k in ("exceptions", "tier_before_exceptions") if k in explain}
            explain.clear()
            explain.update(sub)
            explain.update(kept)

    return enforced, intended, risk_score, cur_reasons, matched_names
