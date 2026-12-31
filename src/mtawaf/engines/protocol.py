"""Engine 0: RFC Protocol Sanity, Learned Positive-Security Envelope, and Outbound Leak Guard."""

from __future__ import annotations

import base64
import re
import urllib.parse
import zlib
from typing import TYPE_CHECKING, Any

from mtawaf.normalizer import (
    _SKIP_HEADER_PREFIXES,
    _SKIP_HEADERS,
    decompress_bounded,
    is_static_asset,
    normalize_route,
    safe_log_snippet,
)
from mtawaf.schema import Reason, RequestEvent

if TYPE_CHECKING:
    from mtawaf.engines.ueba import HostModel

_PATH_DIFF_RE = re.compile(
    r"(?i)(?:\.\.;|;\.\.|%2e%2e|%252e%252e|%00|\x00|\.\.\\|%5c\.\.|%3f[a-z0-9_.-]{1,32}(?:=|%3d)[^/]*%25(?:2f|5c)|[\x00-\x1f\x7f]|%(?:0[0-9a-f]|1[0-9a-f]|7f))"
)
_ENCODED_OUTER_SCHEME_RE = re.compile(r"(?i)(?:https?|mailto)(?:%3a|:)%2f%2f")
_PROTO_REL_HOST_PATH_RE = re.compile(r"^/{2,}([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?:[:/?#]|$)")
_BENIGN_FILE_EXTS: frozenset[str] = frozenset(
    {
        "js", "mjs", "cjs", "css", "ecss", "map", "png", "jpg", "jpeg", "gif",
        "svg", "webp", "ico", "woff", "woff2", "ttf", "eot", "html", "htm",
        "php", "jsp", "jspx", "asp", "aspx", "jsf", "do", "action", "cgi",
        "json", "xml", "txt", "csv", "pdf", "zip", "gz",
    }
)
_VALID_HOST_AUTH_RE = re.compile(r"^(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?$")
_URL_DIFF_TRIGGERS: tuple[str, ...] = (
    "@", "%40", "\r", "%0d", "\u3002", "\uff0e", "\uff61", "%e3%80%82", "%ef%bc%8e", "%ef%bd%a1",
)
_USERINFO_DOMAIN_SPOOF_RE = re.compile(r"(?i)https?://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d{1,5})?@[A-Za-z0-9.-]+")
_EMAIL_PATH_SMUGGLE_RE = re.compile(
    r"(?i)(?:^|[?&\s\"=:])([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\.(?:json|xml|jsp|jspx|asp|aspx|ashx|asmx|php|svc|action|do)@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"
)
_COMPAT_DOT_SCHEME_RE = re.compile(r"(?i)https?://[A-Za-z0-9.-]*[\u3002\uff0e\uff61][A-Za-z0-9.-]+")
_URL_PARAM_COMPAT_DOT_RE = re.compile(
    r"(?i)(?:^|[?&])(?:url|uri|redirect|redirect_uri|redirect_url|next|next_url|return|return_url|dest|destination|target|callback|continue|goto|link|u|out)=([^&\s]+)"
)
_COMPAT_DOT_HOST_RE = re.compile(r"[A-Za-z0-9-]+[\u3002\uff0e\uff61][A-Za-z0-9-]+")
_BARE_CR_HOST_SPLIT_RE = re.compile(
    r"(?i)(?:https?://[^\s\"'<>]{1,120}\r(?!\n)[^\s\"'<>]{1,120}|\b[A-Za-z0-9-]{2,}\.[A-Za-z]{1,8}\r(?!\n)[A-Za-z]{1,12}\b)"
)
_HEADER_CTRL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_RAW_HIGH_BIT_RE = re.compile(r"[\x7f\x80-\x9f]")
_PCT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2})+")
_BYPASS_META_RE = re.compile(r"""(?i)(?:["'<>]|--|%22|%27|%3c|%3e|%2522|%2527|\bon[a-z]{2,16}=|\baccesskey=)""")


def _find_invalid_high_bit_or_ctrl(target: str) -> tuple[str, int] | None:
    """Return (matched_span, offset) for literal/percent-encoded DEL, 0xFF, C1 controls, or invalid UTF-8 bytes."""
    m_raw = _RAW_HIGH_BIT_RE.search(target)
    if m_raw:
        return m_raw.group(0), m_raw.start()
    for m_run in _PCT_RUN_RE.finditer(target):
        run = m_run.group(0)
        raw = bytes.fromhex(run.replace("%", ""))
        if 0x7F in raw or 0xFF in raw:
            return run, m_run.start()
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            return run, m_run.start()
        if any(ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in decoded):
            return run, m_run.start()
    return None
_VALID_TE_TOKENS: frozenset[str] = frozenset({"chunked", "compress", "deflate", "gzip", "x-gzip", "identity"})
_SENSITIVE_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
    "true-client-ip", "cf-connecting-ip", "x-client-ip", "authorization",
    "proxy-authorization", "cookie", "host", "x-api-key", "x-auth-token",
    "x-original-url", "x-rewrite-url",
})
_STANDARD_PRESENCE_HEADERS: frozenset[str] = frozenset(
    {
        "referer",
        "range",
        "if-match",
        "if-unmodified-since",
        "accept-charset",
        "from",
        "via",
        "forwarded",
        "upgrade",
        "amp-cache-transform",
    }
)

_PASSWD_LEAK_RE = re.compile(r"(?m)^(?:root|nobody|daemon|www-data):[x*!]:\d+:\d+:")
_PEM_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
_AWS_KEY_LEAK_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AWS_SECRET_CTX_RE = re.compile(r"(?i)(?:aws_secret_access_key|secretaccesskey)")
_GCP_SA_RE = re.compile(r'"type"\s*:\s*"service_account"[\s\S]{0,400}"private_key"\s*:')
_ENV_SECRET_ASSIGN_RE = re.compile(
    r"""(?m)^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]{1,48}_(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|KEY|DSN|URL|CREDENTIALS?)|DB_PASS|DB_PASSWORD|API_KEY|APP_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_TOKEN|JWT_SECRET|DATABASE_URL|REDIS_URL|MONGO_URL|SMTP_PASS)[ \t]*=[ \t]*['"]?([^\s'"#]{6,})"""
)
_CREDENTIALED_DSN_RE = re.compile(
    r"""(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^\s:@/'"]{1,64}:[^\s@/'"]{4,128}@[^\s/'"]{2,128}"""
)
_LIVE_SECRET_TOKEN_RE = re.compile(
    r"""\b(?:sk_(?:live|test)_[0-9A-Za-z]{16,}|gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,}|xox[baprs]-[0-9A-Za-z-]{16,}|AIza[0-9A-Za-z_-]{35}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{20,})\b"""
)
_DUMMY_SECRET_VAL_RE = re.compile(r"(?i)(?:example|placeholder|changeme|your[_-]|redacted|dummy|xxxx+|\$\{|\{\{|<[a-z_-]+>)")
_NATIVE_ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_NATIVE_SCANNER_UA_RE = re.compile(
    r"(?i)(?:sqlmap|nikto|nmap|masscan|nessus|openvas|dirbuster|gobuster|ffuf|nuclei|wfuzz|feroxbuster|acunetix|netsparker|qualys|w3af|arachni)"
)
_NATIVE_STATIC_URI_RE = re.compile(
    r"(?i)(?:/etc/(?:passwd|shadow|sudoers|my\.cnf)|/proc/self|/\.env(?:\.[a-z0-9._-]+)?(?:$|[/?#;])|/\.(?:git|svn|hg|bzr)(?:/|$|[?#;])|/\.(?:aws|ssh|kube|docker|gnupg)/|/\.(?:netrc|npmrc|pypirc|pgpass|bash_history|htaccess|htpasswd)(?:$|[/?#;])|(?:^|/)(?:web-inf|meta-inf)(?:/|$|[?#;])|(?:^|/)(?:c99|r57|shell|eval-stdin)\.php(?:$|[/?#;])|vendor/phpunit|(?:^|/)(?:docker-compose(?:\.[a-z0-9._-]+)?\.ya?ml|sftp-config\.json|wp-config\.php(?:\.[a-z0-9_~-]+)?|appsettings(?:\.[a-z0-9._-]+)?\.json|local\.settings\.json|id_rsa|id_ed25519|server\.key)(?:$|[/?#;])|(?:^|/)[a-z0-9_.-]+\.(?:php|jsp|asp|aspx|env|ini|cfg|conf|ya?ml)\.(?:bak|old|orig|save|swp|tmp)(?:$|[/?#;])|(?:^|/)(?:dump|backup|db|database)\.(?:sql|sql\.gz|bak)(?:$|[/?#;])|%c0%af|%e0%80%af|%c0%ae|%e0%80%ae)"
)
# Paths that only probes ask for, whatever runs behind mtawaf; matched on the path only. Paths that
# are probes only where a product is absent (WordPress, Movable Type, VPN portals) belong in
# protocol.static_probe_patterns.
_NATIVE_STATIC_PROBE_PATH_RE = re.compile(
    r"(?i)(?:phpinfo|/actuator/(?:env|heapdump|configprops|beans|mappings|threaddump|jolokia|gateway|loggers|httptrace|logfile)(?:$|[/;])|/jolokia(?:$|[/;])|/_profiler/(?:phpinfo|open)(?:$|[/;])|/server-status(?:\.php)?(?:$|[/;])|/\.ds_store(?:$|[/;])|/boaform/|/hnap1(?:$|[/;])|/cgi-bin/luci(?:$|[/;]))"
)


def compile_static_probe_patterns(patterns: list[str] | None) -> "re.Pattern[str] | None":
    """protocol.static_probe_patterns (regular expressions, case-insensitive, on the path) as one pattern."""
    pats = [str(p) for p in (patterns or [])]
    if not pats:
        return None
    for p in pats:
        try:
            re.compile(p)
        except re.error as e:
            raise ValueError(f"protocol.static_probe_patterns: invalid pattern {p!r}: {e}") from e
    return re.compile("(?i)" + "|".join(f"(?:{p})" for p in pats))


_STATIC_BR_ENC_RE = re.compile(r"(?i)(?:^|,)\s*br\s*(?:,|$)")
_ENCODED_HDR_CRLF_RE = re.compile(
    r"(?i)(?:%(?:25)?0[ad]\s*(?:set-cookie|location|content-length|content-type|transfer-encoding|refresh|access-control-allow-[a-z-]+|content-security-policy|cache-control|content-disposition|www-authenticate|pragma|bcc|cc|reply-to|http/1\.[01]|x-[a-z0-9-]+\s*:)|%(?:25)?0d%(?:25)?0a%(?:25)?0d%(?:25)?0a\s*(?:<|%3c|http/)|%(?:e5%98%8[ad]|ef%bc%8[da]|c4%8[da]))"
)
_UNICODE_HDR_CRLF_RE = re.compile(
    r"[\u560d\uff0d\u010d\u020d\u560a\uff0a\u010a\u020a]{2}|[\u560d\uff0d\u010d\u020d\u560a\uff0a\u010a\u020a]\s*[A-Za-z][A-Za-z0-9-]{1,32}\s*:"
)


def _is_range_amplification(range_val: str) -> tuple[bool, int, int]:
    rv = range_val.strip().lower()
    if not rv.startswith("bytes="):
        return False, 0, 0
    spec_part = rv[6:]
    specs = [s.strip() for s in spec_part.split(",") if s.strip()]
    inverted = 0
    for sp in specs:
        if "-" in sp:
            a, b = sp.split("-", 1)
            if a.isdigit() and b.isdigit() and int(a) > int(b):
                inverted += 1
    return (rv.count(",") >= 10 or inverted >= 4), len(specs), inverted
_PHPCGI_ARG_INJ_RE = re.compile(
    r"(?i)(?:^(?:-|%2d|%ad)\s*[dsr]\b|(?:^|[+&%20])(?:-|%2d|%ad)d(?:%20|\+|\s)*(?:allow_url_include|auto_prepend_file|safe_mode|suhosin|disable_functions))"
)
_LOOPBACK_SPOOF_RE = re.compile(
    r"(?i)^(?:\[?(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1|localhost|0\.0\.0\.0|169\.254\.169\.254)\]?)$"
)


class ProtocolEnvelopeEngine:
    """Stack-agnostic RFC protocol validator, learned host/route envelope, and response leak guard."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        cfg = cfg or {}
        self.enabled = bool(cfg.get("enabled", True))
        self.static_guards = bool(cfg.get("static_guards", True))
        self.static_probe_patterns = compile_static_probe_patterns(cfg.get("static_probe_patterns"))
        self.block_br_encoding = bool(cfg.get("block_br_encoding", False))
        self.max_decompressed_bytes = int(cfg.get("max_decompressed_bytes", 65_536))
        self.min_host_events = int(cfg.get("min_host_events_for_envelope", 200))
        self.min_host_clients = int(cfg.get("min_host_clients_for_envelope", 5))
        self.min_host_span_sec = float(cfg.get("min_host_span_sec_for_envelope", 900.0))
        self.sensitive_patterns = tuple(
            p.lower()
            for p in cfg.get(
                "sensitive_route_patterns",
                ["/export", "/dump", "/backup", "/admin", "/api-keys", "/tokens", "/users/all", "/billing", "/audit", "/download"],
            )
        )

    def try_decompress_body(self, event: RequestEvent) -> tuple[str | None, bool]:
        """Safely validate & decompress Content-Encoding (gzip, deflate, br) up to max_decompressed_bytes.

        Returns (decoded_utf8_or_none, encoding_is_valid).
        """
        if not self.enabled or not event.headers:
            return None, True

        enc = ""
        for hk, hv in event.headers.items():
            if hk.lower() == "content-encoding":
                enc = hv.split(",", 1)[0].strip().lower()
                break
        if not enc or enc == "identity":
            return None, True

        raw = event.raw_body if event.raw_body else event.body.encode("latin-1", errors="ignore")
        if not raw:
            return None, True
        out_b, ok = decompress_bounded(raw, enc, self.max_decompressed_bytes)
        if not ok:
            return None, False
        if out_b is not None:
            return out_b.decode("utf-8", errors="replace"), True
        return None, True

    def _check_envelope_deviations(
        self,
        event: RequestEvent,
        host_model: "HostModel",
        route: str,
    ) -> list[tuple[str, str]]:
        """Compare request headers/encoding/content-type against learned HostModel envelope."""
        if (
            not event.headers
            or not host_model.is_warm(self.min_host_events, self.min_host_clients, self.min_host_span_sec)
            or not host_model.header_counts
        ):
            return []

        devs: list[tuple[str, str]] = []
        is_write = event.method in {"POST", "PUT", "PATCH"}

        for hk, hv in event.headers.items():
            hkl = hk.lower()
            if hkl == "content-encoding":
                enc = hv.split(",", 1)[0].strip().lower() or "identity"
                known_encs = host_model.route_encodings.get(route)
                if known_encs and enc != "identity" and enc not in known_encs:
                    devs.append(("unseen_encoding", f"unseen Content-Encoding={enc} on {route}"))
                continue

            if hkl == "content-type":
                if is_write and host_model.route_write_counts.get(route, 0) >= 10:
                    media = hv.split(";", 1)[0].strip().lower()
                    known_cts = host_model.route_content_types.get(route)
                    if media and known_cts and media not in known_cts:
                        devs.append(("unseen_content_type", f"unseen Content-Type={media} on {route}"))
                continue

            if hkl in _SKIP_HEADERS or hkl.startswith(_SKIP_HEADER_PREFIXES):
                continue
            seen_cnt = host_model.header_counts.get(hkl, 0)
            if seen_cnt == 0:
                if hkl not in _STANDARD_PRESENCE_HEADERS:
                    devs.append(("unseen_header", f"unseen header {hkl}"))
            else:
                base_max = host_model.header_max_len.get(hkl, 0)
                if len(hv) >= max(512, 4 * max(base_max, 64)):
                    devs.append(("header_len_outlier", f"header {hkl} len={len(hv)} >> baseline max={base_max}"))

        return devs

    def score_request(
        self,
        event: RequestEvent,
        host_model: "HostModel",
        *,
        payload_score: float = 0.0,
        decompressed_ok: bool = True,
    ) -> tuple[float, float, list[Reason], bool]:
        """Evaluate RFC protocol sanity + learned positive-security envelope.

        Returns (hard_score, soft_score, reasons, had_envelope_deviations).
        """
        if not self.enabled:
            return 0.0, 0.0, [], False

        p = event.path
        q = event.query
        h = event.host
        raw_uri = f"{p}?{q}" if q else (p or "/")
        if self.static_guards:
            method_up = (event.method or "GET").upper()
            if method_up not in _NATIVE_ALLOWED_METHODS:
                return 0.98, 0.0, [
                    Reason(
                        engine="protocol",
                        code="STATIC_DISALLOWED_METHOD",
                        score=0.98,
                        detail=f"Disallowed HTTP method: {method_up}",
                        sample=safe_log_snippet(method_up, 32),
                        evidence={"method": method_up},
                    )
                ], False
            if self.block_br_encoding:
                for hk, hv in event.headers.items():
                    if hk.lower() == "content-encoding" and _STATIC_BR_ENC_RE.search(str(hv)):
                        snip = safe_log_snippet(str(hv), 64)
                        return 0.98, 0.0, [
                            Reason(
                                engine="protocol",
                                code="STATIC_UNSUPPORTED_ENCODING",
                                score=0.98,
                                detail=f"Unsupported Brotli request Content-Encoding: {snip}",
                                sample=snip,
                                evidence={"content_encoding": snip},
                            )
                        ], False
            if event.user_agent and _NATIVE_SCANNER_UA_RE.search(event.user_agent):
                return 0.98, 0.0, [
                    Reason(
                        engine="protocol",
                        code="STATIC_PROBE_BLOCK",
                        score=0.98,
                        detail="Known vulnerability scanner User-Agent",
                        sample=safe_log_snippet(event.user_agent, 120),
                        evidence={"kind": "scanner_ua"},
                    )
                ], False
            if (m_su := _NATIVE_STATIC_URI_RE.search(raw_uri)) is not None:
                return 0.98, 0.0, [
                    Reason(
                        engine="protocol",
                        code="STATIC_PROBE_BLOCK",
                        score=0.98,
                        detail=f"Static DMZ sensitive/probe path blocked: {safe_log_snippet(m_su.group(0), 80)}",
                        sample=safe_log_snippet(raw_uri, 160),
                        evidence={"kind": "static_uri", "matched": safe_log_snippet(m_su.group(0), 80)},
                    )
                ], False
            probe = None
            if (m_pp := _NATIVE_STATIC_PROBE_PATH_RE.search(p)) is not None:
                probe = ("builtin", m_pp.group(0))
            elif self.static_probe_patterns is not None and (m_cp := self.static_probe_patterns.search(p)) is not None:
                probe = ("config", m_cp.group(0))
            if probe is not None:
                source, matched = probe
                ms = safe_log_snippet(matched, 80)
                return 0.98, 0.0, [
                    Reason(
                        engine="protocol",
                        code="STATIC_PROBE_BLOCK",
                        score=0.98,
                        detail=f"Static probe path blocked ({source}): {ms}",
                        sample=safe_log_snippet(raw_uri, 160),
                        evidence={"kind": "static_probe_path", "source": source, "matched": ms},
                    )
                ], False

        if is_static_asset(event.method, p, q):
            return 0.0, 0.0, [], False
        if (
            not event.headers
            and not event.body
            and not event.raw_body
            and decompressed_ok
            and (not h or _VALID_HOST_AUTH_RE.match(h.strip()))
            and not p.startswith("//")
            and ".." not in p
            and ";" not in p
            and "%" not in p
            and "%" not in q
            and "\\" not in p
            and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in p)
            and "@" not in q
            and "\r" not in q
            and "\u3002" not in q
            and "\uff0e" not in q
            and "\uff61" not in q
            and not _RAW_HIGH_BIT_RE.search(p)
            and not _RAW_HIGH_BIT_RE.search(q)
        ):
            return 0.0, 0.0, [], False

        hard_score = 0.0
        soft_score = 0.0
        reasons: list[Reason] = []

        # 1. Hard RFC & parser-differential checks (stack-agnostic)
        m_diff = None
        for m_cand in _PATH_DIFF_RE.finditer(p):
            if m_cand.group(0).lower().startswith("%3f") and _ENCODED_OUTER_SCHEME_RE.search(p[: m_cand.start()]):
                continue
            m_diff = m_cand
            break
        if m_diff:
            hard_score = max(hard_score, 0.80)
            sample = safe_log_snippet(p, 180)
            reasons.append(
                Reason(
                    engine="protocol",
                    code="PROTOCOL_PATH_DIFFERENTIAL",
                    score=0.80,
                    detail=f"Path contains parser-differential, control byte, or encoded traversal sequence: {sample}",
                    sample=sample,
                    evidence={"matched": safe_log_snippet(m_diff.group(0), 120), "offset": m_diff.start(), "path_len": len(p)},
                )
            )
        else:
            m_rel = _PROTO_REL_HOST_PATH_RE.match(p)
            if m_rel and m_rel.group(1).rsplit(".", 1)[-1].lower() not in _BENIGN_FILE_EXTS:
                hard_score = max(hard_score, 0.80)
                sample = safe_log_snippet(p, 180)
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="PROTOCOL_PATH_DIFFERENTIAL",
                        score=0.80,
                        detail=f"Path starts with protocol-relative multi-slash external host authority: {sample}",
                        sample=sample,
                        evidence={"matched": safe_log_snippet(m_rel.group(0), 120), "offset": 0, "path_len": len(p)},
                    )
                )

        # 1b. PHP-CGI argument injection (CVE-2012-1823 / CVE-2024-4577)
        if q:
            before_eq = q.split("=", 1)[0]
            if (
                ("=" not in q or "+" in before_eq or "%20" in before_eq or before_eq.startswith(("-", "%2d", "%ad")))
                and _PHPCGI_ARG_INJ_RE.search(q)
            ):
                hard_score = max(hard_score, 0.92)
                sample = safe_log_snippet(q, 180)
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="PROTOCOL_PATH_DIFFERENTIAL",
                        score=0.92,
                        detail=f"PHP-CGI argument injection query sequence: {sample}",
                        sample=sample,
                        evidence={"kind": "php_cgi_arg_injection"},
                    )
                )

        # RFC 9110 §7.2 Host / X-Forwarded-Host / host-override authority validation
        bad_host_val = ""
        bad_host_name = ""
        if h and not _VALID_HOST_AUTH_RE.match(h.strip()):
            bad_host_name = "Host"
            bad_host_val = h
        elif event.headers:
            for hk, hv in event.headers.items():
                hkl = hk.lower()
                if hkl == "host":
                    if not _VALID_HOST_AUTH_RE.match(str(hv).strip()):
                        bad_host_name = hk
                        bad_host_val = str(hv)
                        break
                elif hkl in {"x-forwarded-host", "x-host", "x-http-host-override", "x-forwarded-server"}:
                    for part in str(hv).split(","):
                        ps = part.strip()
                        if ps and not _VALID_HOST_AUTH_RE.match(ps):
                            bad_host_name = hk
                            bad_host_val = ps
                            break
                    if bad_host_val:
                        break
        if bad_host_val:
            hard_score = max(hard_score, 0.86)
            sample = safe_log_snippet(f"{bad_host_name}: {bad_host_val}", 180)
            reasons.append(
                Reason(
                    engine="protocol",
                    code="PROTOCOL_INVALID_HOST_HEADER",
                    score=0.86,
                    detail=f"Invalid {bad_host_name} authority syntax (RFC 9110 §7.2): {sample}",
                    sample=sample,
                    evidence={"header": bad_host_name, "value": safe_log_snippet(bad_host_val, 140)},
                )
            )

        # URL authority, IDNA compatibility-dot, backend routing @-path, and bare-CR host splitting
        b_head = event.body[:8192] if event.body and len(event.body) <= 8192 else ""
        raw_carrier = f"{q}\n{b_head}" if (q and b_head) else (q or b_head)
        if raw_carrier:
            rc_low = raw_carrier.lower()
            if any(tr in rc_low for tr in _URL_DIFF_TRIGGERS):
                uq = urllib.parse.unquote(raw_carrier)
                url_diff_kind = ""
                url_diff_match = ""
                if (m_ud := _USERINFO_DOMAIN_SPOOF_RE.search(uq)) is not None:
                    url_diff_kind = "userinfo_authority_spoof"
                    url_diff_match = m_ud.group(0)
                elif (m_ud := _EMAIL_PATH_SMUGGLE_RE.search(uq)) is not None:
                    url_diff_kind = "email_path_routing_injection"
                    url_diff_match = m_ud.group(1)
                elif (m_ud := _COMPAT_DOT_SCHEME_RE.search(uq)) is not None:
                    url_diff_kind = "unicode_compat_dot_url"
                    url_diff_match = m_ud.group(0)
                elif (m_ud := _BARE_CR_HOST_SPLIT_RE.search(uq)) is not None:
                    url_diff_kind = "bare_cr_host_split"
                    url_diff_match = m_ud.group(0)
                else:
                    for m_up in _URL_PARAM_COMPAT_DOT_RE.finditer(uq):
                        val_u = m_up.group(1)
                        if _COMPAT_DOT_HOST_RE.search(val_u):
                            url_diff_kind = "unicode_compat_dot_host_param"
                            url_diff_match = val_u
                            break
                if url_diff_kind:
                    hard_score = max(hard_score, 0.80)
                    sample = safe_log_snippet(url_diff_match, 180)
                    reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_URL_PARSER_DIFFERENTIAL",
                            score=0.80,
                            detail=f"URL/routing parser differential ({url_diff_kind}): {sample}",
                            sample=sample,
                            evidence={"kind": url_diff_kind, "matched": sample},
                        )
                    )

        target_pq = f"{p}?{q}" if q else p
        if _ENCODED_HDR_CRLF_RE.search(target_pq) or _UNICODE_HDR_CRLF_RE.search(target_pq):
            hard_score = max(hard_score, 0.88)
            sample = safe_log_snippet(target_pq, 180)
            reasons.append(
                Reason(
                    engine="protocol",
                    code="PROTOCOL_HEADER_CONTROL_CHARS",
                    score=0.88,
                    detail="Request target contains encoded or Unicode CRLF splitting sequence",
                    sample=sample,
                    evidence={"in": "request_target"},
                )
            )
        hb_hit = _find_invalid_high_bit_or_ctrl(target_pq)
        m_meta = _BYPASS_META_RE.search(target_pq) if hb_hit else None
        if hb_hit and m_meta:
            hb_text, hb_off = hb_hit
            hard_score = max(hard_score, 0.76)
            sample = safe_log_snippet(target_pq, 180)
            reasons.append(
                Reason(
                    engine="protocol",
                    code="PROTOCOL_BYPASS_ENCODING",
                    score=0.76,
                    detail=f"Request target mixes non-standard control/high-bit bytes with markup/SQL metacharacters: {sample}",
                    sample=sample,
                    evidence={"high_bit": safe_log_snippet(hb_text, 60), "high_bit_offset": hb_off,
                              "high_bit_codepoints": [f"U+{ord(ch):04X}" for ch in hb_text[:8]],
                              "metachar": safe_log_snippet(m_meta.group(0), 60), "metachar_offset": m_meta.start(),
                              "target_len": len(target_pq)},
                )
            )

        if event.headers:
            cl_vals: list[str] = []
            te_vals: list[str] = []
            for hk, hv in event.headers.items():
                hkl = hk.lower()
                if hkl == "content-length":
                    cl_vals.extend(part.strip() for part in str(hv).split(",") if part.strip())
                elif hkl == "transfer-encoding":
                    te_vals.extend(part.strip().lower() for part in str(hv).split(",") if part.strip())

            smug_reason = ""
            if cl_vals and te_vals:
                smug_reason = f"Both Content-Length ({cl_vals}) and Transfer-Encoding ({te_vals}) present"
            elif len(cl_vals) > 1 or any(not v.isdigit() for v in cl_vals):
                smug_reason = f"Duplicate, conflicting, or invalid Content-Length values: {cl_vals}"
            elif len(te_vals) > 1 or any(v not in _VALID_TE_TOKENS for v in te_vals):
                smug_reason = f"Duplicate or non-standard Transfer-Encoding values: {te_vals}"

            if smug_reason:
                hard_score = max(hard_score, 0.90)
                sample = safe_log_snippet(smug_reason, 180)
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="PROTOCOL_REQUEST_SMUGGLING",
                        score=0.90,
                        detail=smug_reason,
                        sample=sample,
                        evidence={"content_length": cl_vals[:6], "transfer_encoding": te_vals[:6]},
                    )
                )

            for hk, hv in event.headers.items():
                m_ctrl = _HEADER_CTRL_RE.search(hk)
                in_name = m_ctrl is not None
                m_ctrl = m_ctrl or _HEADER_CTRL_RE.search(hv)
                if m_ctrl:
                    hard_score = max(hard_score, 0.88)
                    sample = safe_log_snippet(f"{hk}: {hv}", 180)
                    reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_HEADER_CONTROL_CHARS",
                            score=0.88,
                            detail=f"Header {hk} contains forbidden control/CRLF characters",
                            sample=sample,
                            evidence={"header": safe_log_snippet(hk, 80), "in": "name" if in_name else "value",
                                      "offset": m_ctrl.start(), "codepoints": [f"U+{ord(ch):04X}" for ch in m_ctrl.group(0)[:8]]},
                        )
                    )
                    break
                if _ENCODED_HDR_CRLF_RE.search(str(hv)) or _UNICODE_HDR_CRLF_RE.search(str(hv)):
                    hard_score = max(hard_score, 0.88)
                    sample = safe_log_snippet(f"{hk}: {hv}", 180)
                    reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_HEADER_CONTROL_CHARS",
                            score=0.88,
                            detail=f"Header {hk} contains encoded or Unicode CRLF splitting sequence",
                            sample=sample,
                            evidence={"header": safe_log_snippet(hk, 80), "in": "encoded_value"},
                        )
                    )
                    break

            for hk, hv in event.headers.items():
                hkl = hk.lower()
                if hkl == "connection":
                    conn_tokens = {part.strip().lower() for part in str(hv).split(",") if part.strip()}
                    stripped_sens = sorted(conn_tokens & _SENSITIVE_HOP_BY_HOP_HEADERS)
                    if stripped_sens:
                        hard_score = max(hard_score, 0.90)
                        sample = safe_log_snippet(f"{hk}: {hv}", 180)
                        reasons.append(
                            Reason(
                                engine="protocol",
                                code="PROTOCOL_HOP_BY_HOP_ABUSE",
                                score=0.90,
                                detail=f"Connection header attempts to strip sensitive headers: {stripped_sens}",
                                sample=sample,
                                evidence={"headers": stripped_sens},
                            )
                        )
                elif hkl == "x-middleware-subrequest" and event.client_kind != "internal" and str(hv).strip():
                    hard_score = max(hard_score, 0.92)
                    sample = safe_log_snippet(f"{hk}: {hv}", 180)
                    reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_AUTH_BYPASS_HEADER",
                            score=0.92,
                            detail="External client supplied internal x-middleware-subrequest header",
                            sample=sample,
                            evidence={"header": hkl},
                        )
                    )
                elif hkl == "proxy" and event.client_kind != "internal" and str(hv).strip():
                    hard_score = max(hard_score, 0.92)
                    sample = safe_log_snippet(f"{hk}: {hv}", 180)
                    reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_AUTH_BYPASS_HEADER",
                            score=0.92,
                            detail="External client supplied Proxy header (HTTPoxy CVE-2016-5385)",
                            sample=sample,
                            evidence={"header": hkl},
                        )
                    )
                elif hkl in {"x-http-method-override", "x-method-override", "x-http-method"} and str(hv).strip():
                    ov_m = str(hv).strip().upper()
                    req_m = (event.method or "GET").upper()
                    if ov_m not in _NATIVE_ALLOWED_METHODS or (
                        req_m in {"GET", "HEAD"} and ov_m in {"POST", "PUT", "PATCH", "DELETE"}
                    ):
                        hard_score = max(hard_score, 0.90)
                        sample = safe_log_snippet(f"{hk}: {hv}", 180)
                        reasons.append(
                            Reason(
                                engine="protocol",
                                code="PROTOCOL_AUTH_BYPASS_HEADER",
                                score=0.90,
                                detail=f"Disallowed or mutating method override ({req_m} -> {ov_m})",
                                sample=sample,
                                evidence={"header": hkl, "override_method": ov_m},
                            )
                        )
                elif hkl in {"x-original-url", "x-rewrite-url", "x-forwarded-url", "x-original-uri", "x-rewrite-uri"} and event.client_kind != "internal":
                    ov_path = str(hv).strip().split("?", 1)[0]
                    if ov_path and ov_path != (p or "/"):
                        hard_score = max(hard_score, 0.92)
                        sample = safe_log_snippet(f"{hk}: {hv}", 180)
                        reasons.append(
                            Reason(
                                engine="protocol",
                                code="PROTOCOL_AUTH_BYPASS_HEADER",
                                score=0.92,
                                detail=f"External client supplied path-override header {hkl}",
                                sample=sample,
                                evidence={"header": hkl, "override_path": safe_log_snippet(ov_path, 120)},
                            )
                        )
                elif hkl == "spring.cloud.function.routing-expression" and event.client_kind != "internal" and str(hv).strip():
                    hard_score = max(hard_score, 0.92)
                    sample = safe_log_snippet(f"{hk}: {hv}", 180)
                    reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_AUTH_BYPASS_HEADER",
                            score=0.92,
                            detail="External client supplied spring.cloud.function.routing-expression header",
                            sample=sample,
                            evidence={"header": hkl},
                        )
                    )
                elif (
                    hkl in {"x-custom-ip-authorization", "x-originating-ip", "x-remote-ip", "x-client-ip", "x-real-ip"}
                    and event.client_kind != "internal"
                    and not _LOOPBACK_SPOOF_RE.match(event.client_ip.strip())
                    and _LOOPBACK_SPOOF_RE.match(str(hv).split(",", 1)[0].strip())
                ):
                    hard_score = max(hard_score, 0.90)
                    sample = safe_log_snippet(f"{hk}: {hv}", 180)
                    reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_AUTH_BYPASS_HEADER",
                            score=0.90,
                            detail=f"External client spoofed loopback/metadata IP in {hkl}",
                            sample=sample,
                            evidence={"header": hkl},
                        )
                    )
                elif hkl == "range":
                    is_amp, n_ranges, n_inv = _is_range_amplification(str(hv))
                    if is_amp:
                        hard_score = max(hard_score, 0.88)
                        sample = safe_log_snippet(f"{hk}: {hv}", 180)
                        reasons.append(
                            Reason(
                                engine="protocol",
                                code="PROTOCOL_RANGE_AMPLIFICATION",
                                score=0.88,
                                detail=f"Excessive or inverted HTTP Range byte-range specs ({n_ranges} ranges, {n_inv} inverted)",
                                sample=sample,
                                evidence={"ranges": n_ranges, "inverted": n_inv},
                            )
                        )

            for hk, hv in event.headers.items():
                if hk.lower() == "authorization":
                    parts = hv.strip().split(None, 1)
                    if len(parts) == 2 and parts[0].lower() == "basic":
                        tok = parts[1].strip()
                        if tok and tok != "REDACTED_SECRET":
                            valid_b64 = True
                            if "===" in tok or (len(tok) % 4) != 0:
                                valid_b64 = False
                            else:
                                try:
                                    dec_b = base64.b64decode(tok, validate=True)
                                    if b":" not in dec_b:
                                        valid_b64 = False
                                except Exception:
                                    valid_b64 = False
                            if not valid_b64:
                                hard_score = max(hard_score, 0.76)
                                reasons.append(
                                    Reason(
                                        engine="protocol",
                                        code="PROTOCOL_MALFORMED_ENCODING",
                                        score=0.76,
                                        detail="Malformed Authorization Basic base64 token",
                                        sample="Authorization: Basic <malformed>",
                                        evidence={"token_len": len(tok), "len_mod_4": len(tok) % 4,
                                                  "triple_padding": "===" in tok},
                                    )
                                )
                    break

        if not decompressed_ok:
            hard_score = max(hard_score, 0.76)
            enc_hdr = next((hv for hk, hv in event.headers.items() if hk.lower() == "content-encoding"), "")
            sample = safe_log_snippet(f"Content-Encoding: {enc_hdr}" if enc_hdr else "Content-Encoding", 180)
            reasons.append(
                Reason(
                    engine="protocol",
                    code="PROTOCOL_MALFORMED_ENCODING",
                    score=0.76,
                    detail="Declared Content-Encoding stream failed decompression validation",
                    sample=sample,
                    evidence={"content_encoding": safe_log_snippet(enc_hdr, 60), "body_len": len(event.raw_body or b"")},
                )
            )

        # 2. Soft Learned Positive-Security Envelope (only corroborated anomalies escalate)
        route = event.route_template or normalize_route(p)[0]
        devs = self._check_envelope_deviations(event, host_model, route) if event.client_kind == "other" else []
        had_devs = bool(devs)

        if devs:
            asn = event.geo.asn if event.geo else None
            country = event.geo.country if event.geo else ""
            is_dc = bool(event.geo and event.geo.is_vpn_or_dc)
            rare_origin, origin_lbl = host_model.is_rare_origin(asn, country, is_dc)
            r_surp = host_model.route_surprisal(event.method, route)
            is_sensitive = any(sp in route.lower() for sp in self.sensitive_patterns)
            dev_summary = ", ".join(d[1] for d in devs[:3])
            env_ev = {"deviations": [[k, safe_log_snippet(str(v), 160)] for k, v in devs[:8]], "route": route,
                      "status": event.status, "rare_origin": bool(rare_origin), "origin": origin_lbl,
                      "route_surprisal_bits": round(float(r_surp), 2), "sensitive_route": is_sensitive,
                      "payload_score": round(float(payload_score), 4)}

            if event.status >= 500 and host_model.baseline_5xx_rate() < 0.10:
                sc = min(0.76, 0.56 + 0.08 * len(devs) + (0.08 if rare_origin else 0.0))
                soft_score = max(soft_score, sc)
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="HTTP_ENVELOPE_CRASH_COMPOUND",
                        score=sc,
                        detail=f"Envelope deviation ({dev_summary}) triggered upstream {event.status}",
                        evidence={**env_ev, "baseline_5xx_rate": round(float(host_model.baseline_5xx_rate()), 4)},
                    )
                )
            elif payload_score >= 0.25:
                sc = min(0.65, 0.42 + 0.10 * len(devs))
                soft_score = max(soft_score, sc)
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="HTTP_ENVELOPE_EXPLOIT_BOOST",
                        score=sc,
                        detail=f"Envelope deviation ({dev_summary}) corroborated payload signal",
                        evidence=env_ev,
                    )
                )
            elif len(devs) >= 2 and (rare_origin or r_surp >= 7.0 or event.status >= 400):
                sc = 0.56
                soft_score = max(soft_score, sc)
                origin_note = f" from {origin_lbl}" if rare_origin else ""
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="HTTP_ENVELOPE_ANOMALY",
                        score=sc,
                        detail=f"Multiple envelope deviations ({dev_summary}){origin_note}",
                        evidence=env_ev,
                    )
                )
            elif any(k == "unseen_header" for k, _ in devs) and rare_origin and (is_sensitive or r_surp >= 7.5):
                sc = 0.54
                soft_score = max(soft_score, sc)
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="HTTP_ENVELOPE_ANOMALY",
                        score=sc,
                        detail=f"Unseen header on sensitive/rare route ({dev_summary}) from {origin_lbl}",
                        evidence=env_ev,
                    )
                )

        return float(hard_score), float(soft_score), reasons, had_devs

    def score_response(
        self,
        event: RequestEvent,
        host_model: "HostModel",
        *,
        had_envelope_deviations: bool = False,
    ) -> tuple[float, float, list[Reason]]:
        """Response-phase check for outbound secret/OS leaks and two-phase envelope+5xx crashes."""
        if not self.enabled:
            return 0.0, 0.0, []

        hard_score = 0.0
        soft_score = 0.0
        reasons: list[Reason] = []

        if event.response_body:
            rb = event.response_body[:32_768]
            leak_kind = ""
            m_leak = None
            env_hits: list[tuple[str, re.Match[str]]] = []
            if "=" in rb:
                seen_keys: set[str] = set()
                for m_ev in _ENV_SECRET_ASSIGN_RE.finditer(rb):
                    k_ev, v_ev = m_ev.group(1), m_ev.group(2)
                    if k_ev not in seen_keys and not _DUMMY_SECRET_VAL_RE.search(v_ev):
                        seen_keys.add(k_ev)
                        env_hits.append((k_ev, m_ev))
            m_dsn = _CREDENTIALED_DSN_RE.search(rb) if "://" in rb else None
            if m_dsn and _DUMMY_SECRET_VAL_RE.search(m_dsn.group(0)):
                m_dsn = None
            m_tok = _LIVE_SECRET_TOKEN_RE.search(rb)
            if m_tok and _DUMMY_SECRET_VAL_RE.search(m_tok.group(0)):
                m_tok = None

            if ":0:0:" in rb and (m_leak := _PASSWD_LEAK_RE.search(rb)):
                leak_kind = "unix /etc/passwd"
            elif "PRIVATE KEY-----" in rb and (m_leak := _PEM_KEY_RE.search(rb)):
                leak_kind = "PEM private key"
            elif ("AKIA" in rb or "ASIA" in rb) and (m_leak := _AWS_KEY_LEAK_RE.search(rb)) and _AWS_SECRET_CTX_RE.search(rb):
                leak_kind = "AWS credentials"
            elif '"service_account"' in rb and (m_leak := _GCP_SA_RE.search(rb)):
                leak_kind = "GCP service account key"
            elif len(env_hits) >= 2 or (env_hits and (m_dsn is not None or m_tok is not None)):
                leak_kind = ".env secret bundle"
                m_leak = env_hits[0][1]
            elif m_dsn is not None:
                leak_kind = "credentialed database/service DSN"
                m_leak = m_dsn
            elif m_tok is not None:
                leak_kind = "live secret API token"
                m_leak = m_tok

            if leak_kind:
                hard_score = 0.92
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="OUTBOUND_SECRET_LEAK",
                        score=0.92,
                        detail=f"Outbound response leaked {leak_kind}",
                        # Where in the response, never the secret itself.
                        evidence={"kind": leak_kind, "offset": m_leak.start() if m_leak else -1,
                                  "match_len": (m_leak.end() - m_leak.start()) if m_leak else 0,
                                  "response_len": len(event.response_body)},
                    )
                )

        if had_envelope_deviations and event.status >= 500 and host_model.baseline_5xx_rate() < 0.10:
            route = event.route_template or normalize_route(event.path)[0]
            devs = self._check_envelope_deviations(event, host_model, route) if event.client_kind == "other" else []
            if devs:
                dev_summary = ", ".join(d[1] for d in devs[:3])
                resp_ev = {"deviations": [[k, safe_log_snippet(str(v), 160)] for k, v in devs[:8]], "route": route,
                           "status": event.status, "baseline_5xx_rate": round(float(host_model.baseline_5xx_rate()), 4)}
                sc = min(0.76, 0.56 + 0.08 * len(devs))
                soft_score = max(soft_score, sc)
                reasons.append(
                    Reason(
                        engine="protocol",
                        code="HTTP_ENVELOPE_CRASH_COMPOUND",
                        score=sc,
                        detail=f"Envelope deviation ({dev_summary}) triggered upstream {event.status}",
                        evidence=resp_ev,
                    )
                )

        return float(hard_score), float(soft_score), reasons
