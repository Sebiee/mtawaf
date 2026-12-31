"""Engine 5: Active Defense — Gray-Zone Proof-of-Work & Honeytoken Canary Traps."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Protocol

from mtawaf.backtest import TrafficPredicate
from mtawaf.normalizer import parse_cookies
from mtawaf.schema import Reason, RequestEvent


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


class KeyValueStore(Protocol):
    def get_kv(self, key: str) -> str | None: ...

    def set_kv(self, key: str, value: str, commit: bool = True) -> None: ...


SECRET_ENV = "MTAWAF_ACTIVE_DEFENSE_SECRET"
_SECRET_KV_KEY = "active_defense.secret_key"


def resolve_secret(cfg: dict[str, Any], kv: KeyValueStore | None) -> tuple[bytes, str]:
    """The HMAC key for canary tokens, PoW challenges and clearance cookies, and its source.

    In order: ``secret_key``, ``secret_key_file``, the MTAWAF_ACTIVE_DEFENSE_SECRET
    environment variable, else a key generated once and kept in the state store, so
    tokens handed out before a restart still verify after it. Replicas that must accept
    each other's tokens share the key through one of the first three.
    """
    raw = str(cfg.get("secret_key") or "").strip()
    if raw:
        return raw.encode("utf-8"), "config"
    path = str(cfg.get("secret_key_file") or "").strip()
    if path:
        raw = Path(path).read_text(encoding="utf-8").strip()
        if not raw:
            raise ValueError(f"active_defense.secret_key_file {path} is empty")
        return raw.encode("utf-8"), "file"
    raw = os.environ.get(SECRET_ENV, "").strip()
    if raw:
        return raw.encode("utf-8"), "env"
    if kv is not None:
        raw = (kv.get_kv(_SECRET_KV_KEY) or "").strip()
        if raw:
            return raw.encode("utf-8"), "state"
        raw = secrets.token_hex(32)
        kv.set_kv(_SECRET_KV_KEY, raw)
        return raw.encode("utf-8"), "state"
    return secrets.token_hex(32).encode("utf-8"), "ephemeral"


_CAMPAIGN_CAP = 20_000
_CAMPAIGN_MAX_IPS = 16

class ActiveDefenseEngine:
    """Stateless HMAC PoW challenges for gray-zone step-up + canary honeytoken traps."""

    def __init__(self, cfg: dict[str, Any] | None = None, *, kv: KeyValueStore | None = None) -> None:
        c = cfg or {}
        self.enabled: bool = bool(c.get("enabled", True))
        self._secret, self.secret_source = resolve_secret(c, kv)

        self.pow_enabled: bool = bool(c.get("pow_enabled", False))
        self.pow_difficulty: int = int(c.get("pow_difficulty", 16))
        self.pow_ttl_sec: int = int(c.get("pow_ttl_sec", 120))
        self.clearance_ttl_sec: int = int(c.get("clearance_ttl_sec", 1800))
        self.clearance_cookie_name: str = str(c.get("clearance_cookie_name", "__mtawaf_clearance"))
        self.verify_path: str = str(c.get("verify_path", "/__mtawaf/verify"))
        self.pow_challenge_api: bool = bool(c.get("pow_challenge_api", False))
        self.pow_status_code: int = int(c.get("pow_status_code", 429))

        self.canary_enabled: bool = bool(c.get("canary_enabled", True))
        self.canary_cookie_name: str = str(c.get("canary_cookie_name", "_mtawaf_pref"))
        self.canary_trap_prefix: str = str(c.get("canary_trap_prefix", "/__mtawaf/trap/"))
        self.canary_link_header: bool = bool(c.get("canary_link_header", True))
        self.canary_inject_in_shadow: bool = bool(c.get("canary_inject_in_shadow", False))
        self.quarantine_ttl_sec: int = int(c.get("quarantine_ttl_sec", 900))
        self.cohort_ttl_sec: int = int(c.get("cohort_ttl_sec", 900))
        self.campaign_memory: bool = bool(c.get("campaign_memory", True))
        self.campaign_ttl_sec: int = int(c.get("campaign_ttl_sec", 3600))
        self.campaign_min_ips: int = int(c.get("campaign_min_ips", 2))
        # "entity": the actor, session or IP+TLS fingerprint that tripped a trap.
        # "entity_and_ip": also every client behind its IP (a shared NAT included).
        self.quarantine_scope: str = str(c.get("quarantine_scope", "entity"))
        if self.quarantine_scope not in {"entity", "entity_and_ip"}:
            raise ValueError(f"active_defense.quarantine_scope must be entity or entity_and_ip, not {self.quarantine_scope!r}")

        self._used_nonces: OrderedDict[str, float] = OrderedDict()
        self._quarantine: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._cohort_mitigations: OrderedDict[str, tuple[float, TrafficPredicate, str, str]] = OrderedDict()
        self._cohort_by_host: dict[str, set[str]] = {}
        # Campaign memory: TLS fingerprint + User-Agent of clients blocked on attack evidence ->
        # [expiry, the addresses that were blocked]. Scanners rotate addresses; their tooling stays.
        self._campaigns: OrderedDict[str, list[Any]] = OrderedDict()
        self.campaign_hits_total = 0

        self.canary_hits_total = 0
        self.pow_issued_total = 0
        self.pow_passed_total = 0
        self.cohort_mitigations_activated_total = 0
        self.cohort_mitigations_hits_total = 0

    @staticmethod
    def validate_config(cfg: dict[str, Any] | None, *, kv: KeyValueStore | None = None) -> tuple[dict[str, Any], bytes, str]:
        """Validate candidate active_defense config without mutating runtime state."""
        c = cfg or {}
        pow_difficulty = int(c.get("pow_difficulty", 16))
        if not (1 <= pow_difficulty <= 32):
            raise ValueError(f"active_defense.pow_difficulty must be in [1, 32], got {pow_difficulty}")
        pow_ttl_sec = int(c.get("pow_ttl_sec", 120))
        if pow_ttl_sec < 1:
            raise ValueError(f"active_defense.pow_ttl_sec must be >= 1, got {pow_ttl_sec}")
        clearance_ttl_sec = int(c.get("clearance_ttl_sec", 1800))
        if clearance_ttl_sec < 1:
            raise ValueError(f"active_defense.clearance_ttl_sec must be >= 1, got {clearance_ttl_sec}")
        pow_status_code = int(c.get("pow_status_code", 429))
        if not (400 <= pow_status_code <= 599):
            raise ValueError(f"active_defense.pow_status_code must be in [400, 599], got {pow_status_code}")
        quarantine_ttl_sec = int(c.get("quarantine_ttl_sec", 900))
        if quarantine_ttl_sec < 1:
            raise ValueError(f"active_defense.quarantine_ttl_sec must be >= 1, got {quarantine_ttl_sec}")
        cohort_ttl_sec = int(c.get("cohort_ttl_sec", 900))
        if cohort_ttl_sec < 1:
            raise ValueError(f"active_defense.cohort_ttl_sec must be >= 1, got {cohort_ttl_sec}")
        campaign_ttl_sec = int(c.get("campaign_ttl_sec", 3600))
        if campaign_ttl_sec < 1:
            raise ValueError(f"active_defense.campaign_ttl_sec must be >= 1, got {campaign_ttl_sec}")
        campaign_min_ips = int(c.get("campaign_min_ips", 2))
        if not (1 <= campaign_min_ips <= _CAMPAIGN_MAX_IPS):
            raise ValueError(f"active_defense.campaign_min_ips must be in [1, {_CAMPAIGN_MAX_IPS}], got {campaign_min_ips}")
        quarantine_scope = str(c.get("quarantine_scope", "entity"))
        if quarantine_scope not in {"entity", "entity_and_ip"}:
            raise ValueError(f"active_defense.quarantine_scope must be entity or entity_and_ip, not {quarantine_scope!r}")
        secret, source = resolve_secret(c, kv)
        parsed = {
            "enabled": bool(c.get("enabled", True)),
            "pow_enabled": bool(c.get("pow_enabled", False)),
            "pow_difficulty": pow_difficulty,
            "pow_ttl_sec": pow_ttl_sec,
            "clearance_ttl_sec": clearance_ttl_sec,
            "clearance_cookie_name": str(c.get("clearance_cookie_name", "__mtawaf_clearance")),
            "verify_path": str(c.get("verify_path", "/__mtawaf/verify")),
            "pow_challenge_api": bool(c.get("pow_challenge_api", False)),
            "pow_status_code": pow_status_code,
            "canary_enabled": bool(c.get("canary_enabled", True)),
            "canary_cookie_name": str(c.get("canary_cookie_name", "_mtawaf_pref")),
            "canary_trap_prefix": str(c.get("canary_trap_prefix", "/__mtawaf/trap/")),
            "canary_link_header": bool(c.get("canary_link_header", True)),
            "canary_inject_in_shadow": bool(c.get("canary_inject_in_shadow", False)),
            "quarantine_ttl_sec": quarantine_ttl_sec,
            "cohort_ttl_sec": cohort_ttl_sec,
            "quarantine_scope": quarantine_scope,
            "campaign_memory": bool(c.get("campaign_memory", True)),
            "campaign_ttl_sec": campaign_ttl_sec,
            "campaign_min_ips": campaign_min_ips,
        }
        return parsed, secret, source

    def reconfigure(self, cfg: dict[str, Any] | None, *, kv: KeyValueStore | None = None) -> None:
        """Atomically update config while preserving active quarantines, nonces, cohorts, and counters."""
        parsed, secret, source = self.validate_config(cfg, kv=kv)
        self._secret = secret
        self.secret_source = source
        for k, v in parsed.items():
            setattr(self, k, v)

    def _sign(self, payload: str, length: int = 24) -> str:
        return hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:length]

    @staticmethod
    def _b64_host(host: str) -> str:
        return base64.urlsafe_b64encode(host.lower().encode("utf-8")).decode("ascii").rstrip("=")

    @staticmethod
    def _ua_hash(event: RequestEvent) -> str:
        return hashlib.sha256((event.user_agent or "").encode("utf-8")).hexdigest()[:8]

    @staticmethod
    def _is_https(event: RequestEvent) -> bool:
        if not event.headers:
            return False
        for hk, hv in event.headers.items():
            hl = hk.lower()
            if hl in {"x-forwarded-proto", ":scheme"} and hv.split(",", 1)[0].strip().lower() == "https":
                return True
        return False

    def _quarantine_keys(self, entity_key: str, client_ip: str) -> tuple[str, ...]:
        if self.quarantine_scope == "entity_and_ip" and client_ip:
            return (entity_key, f"ip:{client_ip}")
        return (entity_key,)

    def _quarantine_actor(self, entity_key: str, client_ip: str, now_ts: float, reason: str) -> None:
        exp = now_ts + self.quarantine_ttl_sec
        for key in self._quarantine_keys(entity_key, client_ip):
            if not key:
                continue
            if len(self._quarantine) >= 20_000:
                self._quarantine.popitem(last=False)
            self._quarantine[key] = (exp, reason)
            self._quarantine.move_to_end(key)

    def is_quarantined(self, entity_key: str, client_ip: str, now_ts: float | None = None) -> tuple[bool, str]:
        if not self.enabled:
            return False, ""
        now = time.time() if now_ts is None else float(now_ts)
        for key in self._quarantine_keys(entity_key, client_ip):
            rec = self._quarantine.get(key)
            if rec is None:
                continue
            exp, reason = rec
            if now <= exp:
                return True, reason
            del self._quarantine[key]
        return False, ""

    def check_quarantine(self, event: RequestEvent) -> tuple[float, list[Reason]]:
        q, detail = self.is_quarantined(event.entity_key, event.client_ip, event.ts)
        if not q:
            return 0.0, []
        return 0.96, [
            Reason(
                engine="active_defense",
                code="ACTIVE_QUARANTINE_BLOCK",
                score=0.96,
                detail=f"Actor/IP is quarantined ({detail})",
                # The finding that started the quarantine has its own evidence.
                evidence={"quarantined_for": detail, "entity": event.entity_key, "ip": event.client_ip,
                          "ttl_s": self.quarantine_ttl_sec},
            )
        ]

    # ---- Non-IP Composite Cohort Mitigations ----

    def activate_cohort_mitigation(
        self,
        predicate: TrafficPredicate,
        *,
        action: str,
        now_ts: float,
        ttl_sec: int | None = None,
        detail: str = "",
    ) -> bool:
        if action not in {"block", "step_up"}:
            return False
        if predicate.targets_public_get_entrypoint():
            return False
        key = predicate.key()
        ttl = self.cohort_ttl_sec if ttl_sec is None else int(ttl_sec)
        exp = float(now_ts) + ttl
        host = (predicate.host or "*").lower()
        is_new = key not in self._cohort_mitigations
        if is_new and len(self._cohort_mitigations) >= 512:
            old_k, (_, old_p, _, _) = self._cohort_mitigations.popitem(last=False)
            old_h = (old_p.host or "*").lower()
            s = self._cohort_by_host.get(old_h)
            if s is not None:
                s.discard(old_k)
                if not s:
                    del self._cohort_by_host[old_h]
        self._cohort_mitigations[key] = (exp, predicate, action, detail)
        self._cohort_mitigations.move_to_end(key)
        self._cohort_by_host.setdefault(host, set()).add(key)
        if is_new:
            self.cohort_mitigations_activated_total += 1
        return True

    @staticmethod
    def _campaign_key(event: RequestEvent) -> str | None:
        if not event.tls_ja4 or not event.user_agent:
            return None
        return f"{event.tls_ja4}|{event.user_agent[:256]}"

    def mark_campaign(self, event: RequestEvent) -> None:
        """Remembers the tooling (TLS fingerprint + User-Agent) of a client just blocked on attack
        evidence in its own request."""
        if not self.enabled or not self.campaign_memory or event.client_kind in ("internal", "regular") or not event.client_ip:
            return
        key = self._campaign_key(event)
        if key is None:
            return
        exp = float(event.ts) + self.campaign_ttl_sec
        rec = self._campaigns.get(key)
        if rec is None:
            rec = [exp, []]
            self._campaigns[key] = rec
            if len(self._campaigns) > _CAMPAIGN_CAP:
                self._campaigns.popitem(last=False)
        else:
            self._campaigns.move_to_end(key)
            if float(event.ts) > rec[0]:
                rec[1].clear()
        rec[0] = exp
        if event.client_ip not in rec[1]:
            if len(rec[1]) >= _CAMPAIGN_MAX_IPS:
                rec[1].pop(0)
            rec[1].append(event.client_ip)

    def check_campaign(self, event: RequestEvent, attack_signal: int) -> tuple[float, list[Reason]]:
        """A new address with the tooling of a campaign blocked from `campaign_min_ips` other
        addresses is blocked when its own request carries attack evidence too (attack signal 3+:
        payload model 0.17+ or a hard protocol finding), before its own history builds up."""
        if not self.enabled or not self.campaign_memory or attack_signal < 3 or event.client_kind in ("internal", "regular"):
            return 0.0, []
        key = self._campaign_key(event)
        if key is None:
            return 0.0, []
        rec = self._campaigns.get(key)
        if rec is None:
            return 0.0, []
        now = float(event.ts)
        if now > rec[0]:
            del self._campaigns[key]
            return 0.0, []
        others = sum(1 for ip in rec[1] if ip != event.client_ip)
        if others < self.campaign_min_ips:
            return 0.0, []
        self.campaign_hits_total += 1
        return 0.90, [
            Reason(
                engine="active_defense",
                code="CAMPAIGN_FINGERPRINT",
                score=0.90,
                detail=f"Same TLS fingerprint and User-Agent as a campaign blocked from {others} other addresses, with attack evidence",
                evidence={"kind": "campaign_fingerprint", "tls_ja4": event.tls_ja4, "blocked_addresses": others,
                          "attack_signal": int(attack_signal), "expires_in_s": round(rec[0] - now, 1)},
            )
        ]

    def check_cohort_mitigation(self, event: RequestEvent) -> tuple[float, float, list[Reason]]:
        """Check active non-IP cohort block/step-up rules. Returns (hard_score, soft_score, reasons)."""
        if not self.enabled or not self._cohort_mitigations or event.client_kind in ("internal", "regular"):
            return 0.0, 0.0, []
        host = event.host.lower()
        keys: list[str] = []
        h_keys = self._cohort_by_host.get(host)
        if h_keys:
            keys.extend(h_keys)
        w_keys = self._cohort_by_host.get("*")
        if w_keys:
            keys.extend(w_keys)
        if not keys:
            return 0.0, 0.0, []

        now = float(event.ts)
        best_step_up: tuple[TrafficPredicate, str] | None = None
        expired: list[tuple[str, str]] = []
        for k in keys:
            rec = self._cohort_mitigations.get(k)
            if rec is None:
                continue
            exp, pred, action, detail = rec
            if now > exp:
                expired.append((k, (pred.host or "*").lower()))
                continue
            if not pred.matches_event(event):
                continue
            if action == "block":
                self.cohort_mitigations_hits_total += 1
                suffix = f" ({detail})" if detail else ""
                return (
                    0.94,
                    0.0,
                    [
                        Reason(
                            engine="active_defense",
                            code="ACTIVE_COHORT_MITIGATION",
                            score=0.94,
                            detail=f"Matched active cohort rule {k}{suffix}",
                            evidence={"rule": k, "action": "block", "rule_detail": detail,
                                      "expires_in_s": round(exp - now, 1)},
                        )
                    ],
                )
            best_step_up = (pred, detail)

        for ek, eh in expired:
            self._cohort_mitigations.pop(ek, None)
            s = self._cohort_by_host.get(eh)
            if s is not None:
                s.discard(ek)
                if not s:
                    del self._cohort_by_host[eh]

        if best_step_up is not None:
            pred, detail = best_step_up
            if self.has_valid_clearance(event):
                return 0.0, 0.0, []
            self.cohort_mitigations_hits_total += 1
            suffix = f" ({detail})" if detail else ""
            return (
                0.0,
                0.62,
                [
                    Reason(
                        engine="active_defense",
                        code="ACTIVE_COHORT_STEP_UP",
                        score=0.62,
                        detail=f"Matched active cohort step-up {pred.key()}{suffix}",
                        evidence={"rule": pred.key(), "action": "step_up", "rule_detail": detail},
                    )
                ],
            )
        return 0.0, 0.0, []

    # ---- Canary honeytokens ----

    def mint_canary_token(self, host: str) -> str:
        """A signed token for one host. It is not bound to the client: a client's entity key
        changes legitimately (login, new IP, browser update), and a cookie that stops
        verifying then would read as tampering. Only a forged or altered token trips."""
        tid = secrets.token_hex(8)
        sig = self._sign(f"c1:{tid}:{host.lower()}", length=12)
        return f"c1.{tid}.{sig}"

    def has_canary_cookie(self, event: RequestEvent) -> bool:
        return self.canary_cookie_name in parse_cookies(event.headers)

    def build_canary_set_cookie(self, event: RequestEvent) -> str:
        tok = self.mint_canary_token(event.host)
        sec = "; Secure" if self._is_https(event) else ""
        return f"{self.canary_cookie_name}={tok}; Path=/; HttpOnly; SameSite=Lax{sec}"

    def build_canary_link_header(self, token: str) -> str:
        return f'<{self.canary_trap_prefix}{token}>; rel="nofollow"'

    @staticmethod
    def inject_html_canary(html_body: str, token: str, trap_prefix: str = "/__mtawaf/trap/") -> str:
        tag = f'<a href="{trap_prefix}{html.escape(token, quote=True)}" style="display:none" aria-hidden="true" tabindex="-1"></a>'
        idx = html_body.lower().rfind("</body>")
        if idx != -1:
            return html_body[:idx] + tag + html_body[idx:]
        return html_body + tag

    def check_canary_request(self, event: RequestEvent) -> tuple[float, list[Reason]]:
        if not (self.enabled and self.canary_enabled):
            return 0.0, []

        if event.path.startswith(self.canary_trap_prefix):
            self.canary_hits_total += 1
            detail = f"Client accessed hidden canary trap URL {event.path[:96]}"
            self._quarantine_actor(event.entity_key, event.client_ip, event.ts, "canary_trap_url")
            return 0.98, [
                Reason(
                    engine="active_defense",
                    code="ACTIVE_CANARY_TRIGGERED",
                    score=0.98,
                    detail=detail,
                    evidence={"trap": "url", "path": event.path[:200], "trap_prefix": self.canary_trap_prefix},
                )
            ]

        cookies = parse_cookies(event.headers)
        cval = cookies.get(self.canary_cookie_name)
        if not cval:
            return 0.0, []

        parts = cval.split(".")
        if len(parts) == 3 and parts[0] == "c1":
            _, tid, sig = parts
            expected_sig = self._sign(f"c1:{tid}:{event.host.lower()}", length=12)
            if hmac.compare_digest(sig, expected_sig):
                return 0.0, []
            detail = f"Canary cookie {self.canary_cookie_name} signature mismatch / tampered"
        else:
            detail = f"Canary cookie {self.canary_cookie_name} malformed / fuzzed"

        self.canary_hits_total += 1
        self._quarantine_actor(event.entity_key, event.client_ip, event.ts, "canary_cookie_tamper")
        return 0.98, [
            Reason(
                engine="active_defense",
                code="ACTIVE_CANARY_TRIGGERED",
                score=0.98,
                detail=detail,
                evidence={"trap": "cookie", "cookie": self.canary_cookie_name, "value_len": len(cval),
                          "value_parts": len(parts)},
            )
        ]

    # ---- Proof-of-Work challenge & clearance ----

    @staticmethod
    def is_browser_request(event: RequestEvent) -> bool:
        if event.method.upper() not in {"GET", "HEAD"}:
            return False
        if event.bearer_principal:
            return False
        saw_html_accept = False
        for hk, hv in event.headers.items():
            hl = hk.lower()
            if hl == "accept" and "text/html" in hv.lower():
                saw_html_accept = True
            elif hl in {"authorization", "x-api-key"} and hv.strip():
                return False
            elif hl == "x-requested-with" and hv.strip().lower() == "xmlhttprequest":
                return False
            elif hl == "sec-fetch-mode" and hv.strip().lower() not in {"", "navigate", "nested-navigate"}:
                return False
        if not saw_html_accept:
            return False
        if event.user_agent:
            ua_l = event.user_agent.lower()
            if "mozilla/" not in ua_l and "opera/" not in ua_l:
                return False
        return True

    def issue_pow_challenge(self, event: RequestEvent, risk_score: float = 0.55) -> tuple[str, int]:
        diff = self.pow_difficulty + (2 if risk_score >= 0.70 else 0)
        exp = int(event.ts) + self.pow_ttl_sec
        nonce = secrets.token_hex(8)
        host_b = self._b64_host(event.host)
        ip_bind = hashlib.sha256(event.client_ip.encode("utf-8")).hexdigest()[:8]
        body = f"p1.{host_b}.{ip_bind}.{exp}.{diff}.{nonce}"
        sig = self._sign(body, length=24)
        self.pow_issued_total += 1
        return f"{body}.{sig}", diff

    def verify_pow_solution(self, challenge_token: str, solution_nonce: str, event: RequestEvent) -> tuple[bool, str]:
        parts = (challenge_token or "").strip().split(".")
        if len(parts) != 7 or parts[0] != "p1":
            return False, "malformed_challenge"
        _, host_b, ip_bind, exp_s, diff_s, nonce, sig = parts
        if host_b != self._b64_host(event.host):
            return False, "host_mismatch"
        exp_ip = hashlib.sha256(event.client_ip.encode("utf-8")).hexdigest()[:8]
        if not hmac.compare_digest(ip_bind, exp_ip):
            return False, "ip_mismatch"
        try:
            exp = int(exp_s)
            diff = int(diff_s)
        except ValueError:
            return False, "invalid_params"
        if int(event.ts) > exp:
            return False, "expired_challenge"
        body = f"p1.{host_b}.{ip_bind}.{exp}.{diff}.{nonce}"
        if not hmac.compare_digest(sig, self._sign(body, length=24)):
            return False, "invalid_signature"

        if nonce in self._used_nonces:
            return False, "replayed_challenge"

        digest = hashlib.sha256(f"{challenge_token}:{solution_nonce}".encode("utf-8")).digest()
        if _leading_zero_bits(digest) < diff:
            return False, "insufficient_work"

        if len(self._used_nonces) >= 50_000:
            self._used_nonces.popitem(last=False)
        self._used_nonces[nonce] = float(exp)
        self.pow_passed_total += 1
        return True, "ok"

    def mint_clearance_cookie(self, event: RequestEvent) -> str:
        exp = int(event.ts) + self.clearance_ttl_sec
        host_b = self._b64_host(event.host)
        ip_bind = hashlib.sha256(event.client_ip.encode("utf-8")).hexdigest()[:8]
        ua_bind = self._ua_hash(event)
        body = f"k1.{host_b}.{ip_bind}.{ua_bind}.{exp}"
        sig = self._sign(body, length=24)
        sec = "; Secure" if self._is_https(event) else ""
        return f"{self.clearance_cookie_name}={body}.{sig}; Path=/; HttpOnly; SameSite=Lax; Max-Age={self.clearance_ttl_sec}{sec}"

    def has_valid_clearance(self, event: RequestEvent) -> bool:
        if not (self.enabled and self.pow_enabled):
            return False
        cval = parse_cookies(event.headers).get(self.clearance_cookie_name, "")
        parts = cval.split(".")
        if len(parts) != 6 or parts[0] != "k1":
            return False
        _, host_b, ip_bind, ua_bind, exp_s, sig = parts
        if host_b != self._b64_host(event.host):
            return False
        exp_ip = hashlib.sha256(event.client_ip.encode("utf-8")).hexdigest()[:8]
        if not hmac.compare_digest(ip_bind, exp_ip):
            return False
        if not hmac.compare_digest(ua_bind, self._ua_hash(event)):
            return False
        try:
            exp = int(exp_s)
        except ValueError:
            return False
        if int(event.ts) > exp:
            return False
        body = f"k1.{host_b}.{ip_bind}.{ua_bind}.{exp}"
        return hmac.compare_digest(sig, self._sign(body, length=24))

    @staticmethod
    def sanitize_return_to(raw_path: str) -> str:
        p = (raw_path or "/").strip()
        if not p.startswith("/") or p.startswith("//") or "\\" in p:
            return "/"
        return p[:512]

    def render_pow_html(self, challenge_token: str, difficulty: int, return_to: str = "/") -> str:
        safe_ret = self.sanitize_return_to(return_to)
        chal_js = html.escape(challenge_token, quote=True)
        ret_js = html.escape(safe_ret, quote=True)
        vpath = html.escape(self.verify_path, quote=True)
        return (
            "<!doctype html><html><head><meta charset=utf-8>"
            "<title>Verifying request...</title></head><body>"
            "<p>Verifying your browser session...</p>"
            f'<form id=f method=POST action="{vpath}">'
            f'<input type=hidden name=challenge value="{chal_js}">'
            f'<input type=hidden name=return_to value="{ret_js}">'
            "<input type=hidden id=n name=nonce value=0></form>"
            "<script>(async()=>{const c=document.querySelector('input[name=challenge]').value,"
            f"d={int(difficulty)},enc=new TextEncoder();let i=0;"
            "while(true){const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(c+':'+i)));"
            "let z=0;for(const b of h){if(b===0){z+=8}else{z+=Math.clz32(b)-24;break}}"
            "if(z>=d){document.getElementById('n').value=String(i);document.getElementById('f').submit();break}"
            "i++}})();</script></body></html>"
        )

    def render_pow_json(self, challenge_token: str, difficulty: int) -> str:
        return json.dumps(
            {
                "challenge": challenge_token,
                "difficulty": int(difficulty),
                "verify_path": self.verify_path,
                "algorithm": "sha256-leading-zero-bits",
            }
        )

    def export_active_cohorts(self, now_ts: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now_ts is None else float(now_ts)
        rows: list[dict[str, Any]] = []
        expired: list[tuple[str, str]] = []
        for k, (exp, pred, action, detail) in self._cohort_mitigations.items():
            if now > exp:
                expired.append((k, (pred.host or "*").lower()))
                continue
            rows.append({"exp": exp, "predicate": pred.to_dict(), "action": action, "detail": detail})
        for ek, eh in expired:
            self._cohort_mitigations.pop(ek, None)
            s = self._cohort_by_host.get(eh)
            if s is not None:
                s.discard(ek)
                if not s:
                    del self._cohort_by_host[eh]
        return rows

    def load_active_cohorts(self, rows: list[dict[str, Any]], now_ts: float | None = None) -> int:
        now = time.time() if now_ts is None else float(now_ts)
        loaded = 0
        for row in rows or ():
            try:
                exp = float(row["exp"])
                if now > exp:
                    continue
                pred = TrafficPredicate.from_dict(row["predicate"])
                if pred.targets_public_get_entrypoint():
                    continue
                action = str(row["action"])
                if action not in {"block", "step_up"}:
                    continue
                detail = str(row.get("detail", ""))
            except Exception:
                continue
            key = pred.key()
            host = (pred.host or "*").lower()
            if key not in self._cohort_mitigations and len(self._cohort_mitigations) >= 512:
                old_k, (_, old_p, _, _) = self._cohort_mitigations.popitem(last=False)
                old_h = (old_p.host or "*").lower()
                s = self._cohort_by_host.get(old_h)
                if s is not None:
                    s.discard(old_k)
                    if not s:
                        del self._cohort_by_host[old_h]
            self._cohort_mitigations[key] = (exp, pred, action, detail)
            self._cohort_by_host.setdefault(host, set()).add(key)
            loaded += 1
        return loaded

    def stats(self) -> dict[str, int]:
        return {
            "canary_hits": self.canary_hits_total,
            "pow_issued": self.pow_issued_total,
            "pow_passed": self.pow_passed_total,
            "quarantined": len(self._quarantine),
            "cohort_mitigations_activated": self.cohort_mitigations_activated_total,
            "cohort_mitigations_hits": self.cohort_mitigations_hits_total,
            "active_cohort_rules": len(self._cohort_mitigations),
        }
