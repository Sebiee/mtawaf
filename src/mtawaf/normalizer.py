"""Route normalization, syntax-safe PII redaction, and payload leaf extraction."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from functools import lru_cache
from typing import Iterable

from mtawaf.schema import RequestEvent

_UUID_RE = re.compile(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)")
_HEX_SEG_RE = re.compile(r"/[0-9a-fA-F]{16,}(?=/|$)")
_COMPOSITE_NUM_SEG_RE = re.compile(r"/\d{1,12}(?:-\d{2,16})+(?=/|$)")
_NUM_SEG_RE = re.compile(r"/\d+(?=/|$)")
_TOKEN_SEG_RE = re.compile(r"/[A-Za-z0-9_-]{24,}(?=/|$)")
_SEG_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SEG_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_SEG_COMPOSITE_NUM_RE = re.compile(r"^\d{1,12}(?:-\d{2,16})+$")
_SEG_PREFIXED_ID_RE = re.compile(r"^(?:[A-Z]{2,8}[-_]\d{2,16}|[A-Za-z]{1,6}[-_]\d{4,16})$")
_SEG_NUM_RE = re.compile(r"^\d+$")
_SEG_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,}$")
_API_VERSION_SEG_RE = re.compile(r"^v\d{1,2}(?:\.\d+)*$", re.I)
_MATRIX_PARAM_RE = re.compile(r";[^/?#]*")
_JSESSIONID_RE = re.compile(r"(?i);jsessionid=[A-Za-z0-9._-]+")
_JSESSIONID_TOK_RE = re.compile(r"(?i);jsessionid=([A-Za-z0-9._-]{8,128})")
_COOKIE_SESS_RE = re.compile(
    r"(?i)(?:^|[;\s])(?:JSESSIONID|PHPSESSID|sessionid|connect\.sid|_oauth2_proxy)=([^;\s]{8,128})"
)
_MULTI_SLASH_RE = re.compile(r"/{2,}")
_BOUNDARY_RE = re.compile(r'(?i)boundary=(?:"([^"]+)"|([^;\s]+))')
_CD_NAME_RE = re.compile(r'(?i)\bname="([^"]*)"')
_CD_FILENAME_RE = re.compile(r'(?i)\bfilename="([^"]*)"')
_CD_FILENAME_ALL_RE = re.compile(r"""(?i)\bfilename(\*(?:\d+\*?|\s*))?\s*=\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([^;\r\n]+))""")
_RFC2047_WORD_RE = re.compile(r"=\?([^?]+)\?([BbQq])\?([^?]*)\?=")
_RFC2231_CONT_RE = re.compile(r"""(?i)\bfilename\*(\d+)(\*)?\s*=\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([^;\r\n]+))""")
_SUSPECT_STD_HDR_RE = re.compile(
    r"(?i)(?:%0[ad0]|%250[ad]|%e5%98%8[ad]|%ef%bc%8[da]|%c4%8[da]|[\r\n\x00\u560d\uff0d\u010d\u020d\u560a\uff0a\u010a\u020a]|[$%#]\{|\{\{|\$\(|`[^`\r\n]{2,80}`|\(\s*\)\s*\{|<\s*(?:script|svg|img|iframe|body|details|marquee|math|object|embed)\b|\bon[a-z]{3,16}\s*=|(?:java|vb)script:|\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|['\"]\s*(?:or|and)\s+['\"0-9a-z]|\.\.[/\\]|%2e%2e)"
)
_PROTO_OR_MONGO_KEY_RE = re.compile(
    r"(?i)(?:(?:^|[.\[])(?:__proto__|prototype|constructor)(?:$|[.\]])|(?:^|[.\[])\$[a-zA-Z]{2,20}\b|class\.module\.classloader)"
)
_SKIP_HEADERS: frozenset[str] = frozenset(
    {
        ":method",
        ":path",
        ":authority",
        ":scheme",
        "host",
        "connection",
        "keep-alive",
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "pragma",
        "upgrade-insecure-requests",
        "dnt",
        "te",
        "content-length",
        "content-type",
        "content-encoding",
        "origin",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-fetch-user",
        "sec-fetch-storage-access",
        "sec-gpc",
        "sec-purpose",
        "purpose",
        "priority",
        "save-data",
        "dpr",
        "viewport-width",
        "device-memory",
        "ect",
        "rtt",
        "downlink",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "if-none-match",
        "if-modified-since",
        "x-request-id",
        "x-envoy-external-address",
        "x-envoy-internal",
        "x-envoy-decorator-operation",
        "x-envoy-expected-rq-timeout-ms",
        "x-envoy-downstream-service-cluster",
        "x-envoy-downstream-service-node",
        "x-forwarded-proto",
        "x-forwarded-port",
        "cookie2",
        "traceparent",
        "tracestate",
        "user-agent",
    }
)
_SKIP_HEADER_PREFIXES: tuple[str, ...] = ("x-mtawaf-", "sec-ch-ua-")
_OPAQUE_SESSION_COOKIES: frozenset[str] = frozenset(
    {
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "connect.sid",
        "_oauth2_proxy",
        "sessionid",
        "csrftoken",
        "xsrf-token",
        "_ga",
        "_gid",
        "_gat",
        "__mtawaf_clearance",
        "_mtawaf_pref",
    }
)
_SAFE_AMP_TRANSFORM_RE = re.compile(
    r'^[a-z0-9._-]+(?:;\s*[a-z0-9._-]+=(?:"[a-z0-9._-]+"|[a-z0-9._-]+))*$',
    re.I,
)

_STATIC_EXT_RE = re.compile(
    r"(?i)(?:^/(?:org\.richfaces\.resources|javax\.faces\.resource)/[^;]+|^/(?:favicon|apple-touch-icon(?:-precomposed)?)$|\.(?:js|css|ecss|png|gif|jpe?g|ico|svg|woff2?|ttf|map)(?:\.jsf)?$)"
)
_JSF_BENIGN_QUERY_RE = re.compile(r"^[A-Za-z0-9_=&./-]{0,128}$")
_PATH_SUSPECT_CHARS: tuple[str, ...] = (";", "%", "'", '"', "<", ">", "`", "$", "{", "}", "|", "\\", "(", ")", "[", "]", ":")
_PATH_SUSPECT_SUBSTRS: tuple[str, ...] = (
    "/web-inf/", "/meta-inf/", "/etc/", "/proc/", "/actuator/",
    "/var/", "/root/", "/boot", "/usr/", "/opt/", "/home/", "/tmp/", "/dev/", "/sys/", "/srv/",
    "/windows/", "/winnt/", "/inetpub/",
    ".env", ".bak", ".swp", ".old", ".sql",
    ".ini", ".conf", ".cfg", ".pem", ".key", ".htpasswd", ".htaccess",
    "id_rsa", "id_ed25519", "passwd", "shadow",
)
_BINARY_CONTENT_TYPE_PREFIXES: tuple[str, ...] = ("image/", "video/", "audio/", "font/")
_BINARY_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/x-zip-compressed",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/gzip",
        "application/x-gzip",
        "application/x-bzip2",
        "application/x-xz",
        "application/x-tar",
        "application/wasm",
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    }
)
_PART_CT_RE = re.compile(r"(?im)^content-type:\s*([^\r\n]+)")
_BINARY_MAGIC_PREFIXES: tuple[str, ...] = ("%PDF-", "\x89PNG", "PK\x03\x04")
_B64_CAND_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_B64_STRUCT_CHARS: str = " :/?=&'\"<>;()`${}[]\\"
_STATIC_B64_RISK_MARKERS: tuple[str, ...] = ("://", "..", "/etc/", "<", "'", '"', ";", "$", "`")
_STATIC_ENC_RISK_MARKERS: tuple[str, ...] = ("%25", "%3f", "%23", "%2f", "%5c", "%00")
_STATIC_UNQ_RISK_CHARS: tuple[str, ...] = ("'", '"', "<", ">", "`", "$", "{", "}", "|", "\\")
_COMPAT_ASCII_DOT_RE = re.compile(r"(?<=[A-Za-z0-9])[\u3002\uff0e\uff61](?=[A-Za-z0-9])")
_ACTIVE_MARKUP_PREFIXES: tuple[str, ...] = (
    "<?xml",
    "<svg",
    "<!doctype",
    "<!entity",
    "<html",
    "<script",
    "<?php",
    "<%",
    "<jsp:",
)
_PASSIVE_EXT_RE = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|bmp|ico|tiff?|pdf|txt|csv)$")
_ACTIVE_SPOOF_MIMES: frozenset[str] = frozenset(
    {
        "image/svg+xml",
        "text/html",
        "application/xhtml+xml",
        "text/xml",
        "application/xml",
        "text/javascript",
        "application/javascript",
    }
)


def _decode_opportunistic_b64(val: str) -> str | None:
    """Safely decode bounded standard/URL-safe base64 only when it yields printable UTF-8 structured text."""
    s = val.strip()
    n = len(s)
    if n < 20 or n > 4096 or (n % 4) == 1:
        return None
    if _SEG_UUID_RE.match(s) or _SEG_HEX_RE.match(s):
        return None
    if not _B64_CAND_RE.match(s):
        return None
    has_up = False
    has_lo = False
    has_extra = False
    for ch in s:
        if "A" <= ch <= "Z":
            has_up = True
        elif "a" <= ch <= "z":
            has_lo = True
        elif ("0" <= ch <= "9") or ch in "+/=-_":
            has_extra = True
        if has_up and has_lo and has_extra:
            break
    if not (has_up and has_lo and has_extra):
        return None
    s_pad = s + ("=" * ((-n) % 4))
    try:
        raw = base64.urlsafe_b64decode(s_pad) if ("-" in s or "_" in s) else base64.b64decode(s_pad)
    except Exception:
        return None
    if len(raw) < 10:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    printable = sum(1 for ch in text if (0x20 <= ord(ch) <= 0x7E) or ch in "\t\r\n")
    if (printable / float(len(text))) < 0.92:
        return None
    if not any(ch in text for ch in _B64_STRUCT_CHARS):
        return None
    return text


def has_suspect_path_chars(path: str) -> bool:
    """Return True if path (ignoring ;jsessionid) has traversal, control, encoded-b64, or exploit metacharacters."""
    if not path:
        return False
    cleaned = _JSESSIONID_RE.sub("", path)
    if cleaned.startswith("//") or ".." in cleaned:
        return True
    if not cleaned.isascii():
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _PATH_SUSPECT_CHARS for ch in cleaned):
        return True
    cl_low = cleaned.lower()
    if any(m in cl_low for m in _PATH_SUSPECT_SUBSTRS):
        return True
    for seg in cleaned.split("/"):
        if 20 <= len(seg) <= 512:
            unq = urllib.parse.unquote(seg) if "%" in seg else seg
            if _decode_opportunistic_b64(unq) is not None:
                return True
    return False


def is_binary_content_type(content_type: str) -> bool:
    """Return True for binary media/archive content types that should skip text leaf parsing."""
    if not content_type:
        return False
    media = content_type.split(";", 1)[0].strip().lower()
    if not media:
        return False
    if media == "image/svg+xml" or media.endswith("+xml"):
        return False
    return media.startswith(_BINARY_CONTENT_TYPE_PREFIXES) or media in _BINARY_CONTENT_TYPES


def decode_http_body(raw: bytes, content_type: str = "") -> str:
    """Decode raw HTTP body bytes respecting UTF-16 BOM and Content-Type charset."""
    if not raw:
        return ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    ct = (content_type or "").lower()
    if "charset=utf-16le" in ct or 'charset="utf-16le"' in ct:
        return raw.decode("utf-16-le", errors="replace")
    if "charset=utf-16be" in ct or 'charset="utf-16be"' in ct:
        return raw.decode("utf-16-be", errors="replace")
    if "charset=utf-16" in ct or 'charset="utf-16"' in ct:
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace")

# Syntax-safe PII & secret scrubbing: redacts standard tokens/cards/SSNs while
# preserving any value containing exploit metacharacters.
_EXPLOIT_META_RE = re.compile(
    r"""(?i)(?:['"`<>|;$\\{}\[\]()]|\.\.|%00|--|/\*|\*/|\b(?:select|union|drop|insert|update|delete|exec|script|javascript|onload|onerror|jndi|ldap|etc/passwd)\b)"""
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9\-._~+/]{16,}=*)")
_BASIC_AUTH_RE = re.compile(r"(?i)\b(basic\s+)([^\s&,;]{8,})")
_SENSITIVE_JSON_KV_RE = re.compile(
    r'(?i)("(?:password|passwd|client_secret|api_key|access_token|refresh_token)"\s*:\s*")([^"]{3,128})(")'
)
_SENSITIVE_FORM_KV_RE = re.compile(
    r"(?i)\b(password|passwd|client_secret|api_key|access_token|refresh_token)=([^&\s]{3,128})"
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PAN_RE = re.compile(r"(?<!\d)(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){2,3}(?!\d)")


def _is_luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return (total % 10) == 0


def redact_pii(text: str) -> str:
    """Redact JWTs, bearer secrets, AWS keys, SSNs, and Luhn-valid PANs safely."""
    if not text or len(text) < 11:
        return text

    def _sub_bearer(m: re.Match[str]) -> str:
        tok = m.group(2)
        if _EXPLOIT_META_RE.search(tok):
            return m.group(0)
        return f"{m.group(1)}REDACTED_SECRET"

    def _sub_basic(m: re.Match[str]) -> str:
        tok = m.group(2)
        if not re.fullmatch(r"[A-Za-z0-9+/]{8,}={0,2}", tok) or _EXPLOIT_META_RE.search(tok):
            return m.group(0)
        return f"{m.group(1)}REDACTED_SECRET"

    def _sub_json_kv(m: re.Match[str]) -> str:
        val = m.group(2)
        if val == "REDACTED_SECRET" or _EXPLOIT_META_RE.search(val):
            return m.group(0)
        return f"{m.group(1)}REDACTED_SECRET{m.group(3)}"

    def _sub_form_kv(m: re.Match[str]) -> str:
        val = m.group(2)
        if val == "REDACTED_SECRET" or _EXPLOIT_META_RE.search(val):
            return m.group(0)
        return f"{m.group(1)}=REDACTED_SECRET"

    def _sub_pan(m: re.Match[str]) -> str:
        raw = m.group(0)
        digits = re.sub(r"[ -]", "", raw)
        return "REDACTED_CC" if _is_luhn_valid(digits) else raw

    out = text
    if "earer " in out or "EARER " in out:
        out = _BEARER_RE.sub(_sub_bearer, out)
    if "asic " in out or "ASIC " in out:
        out = _BASIC_AUTH_RE.sub(_sub_basic, out)
    low_out = out.lower()
    if any(k in low_out for k in ("password", "passwd", "client_secret", "api_key", "access_token", "refresh_token")):
        out = _SENSITIVE_JSON_KV_RE.sub(_sub_json_kv, out)
        out = _SENSITIVE_FORM_KV_RE.sub(_sub_form_kv, out)
    if "eyJ" in out:
        out = _JWT_RE.sub("REDACTED_JWT", out)
    if len(out) >= 20 and ("AKIA" in out or "ASIA" in out or "AGPA" in out or "AIDA" in out):
        out = _AWS_KEY_RE.sub("REDACTED_SECRET", out)
    if "-" in out and any("0" <= c <= "9" for c in out):
        out = _SSN_RE.sub("REDACTED_SSN", out)
    if len(out) >= 13 and any("0" <= c <= "9" for c in out):
        out = _PAN_RE.sub(_sub_pan, out)
    return out


def safe_log_snippet(text: str, max_len: int = 180) -> str:
    """Redact PII/secrets, escape control characters, and truncate for safe structured logs."""
    if not text:
        return ""
    cleaned = redact_pii(text)
    out_chars: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if ch == "\r":
            out_chars.append("\\r")
        elif ch == "\n":
            out_chars.append("\\n")
        elif ch == "\t":
            out_chars.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out_chars.append(f"\\x{code:02x}")
        else:
            out_chars.append(ch)
    escaped = "".join(out_chars)
    if max_len > 3 and len(escaped) > max_len:
        return escaped[: max_len - 3] + "..."
    return escaped[:max_len]


def extract_hashed_session_id(
    host: str,
    path: str,
    headers: dict[str, str] | None = None,
    raw_session: str | None = None,
) -> str | None:
    """Extract ;jsessionid or session cookie token and return a host-scoped SHA-256 prefix (never raw)."""
    if ";" not in path and not headers and not raw_session:
        return None
    tok = ""
    if ";" in path:
        m_path = _JSESSIONID_TOK_RE.search(path)
        if m_path:
            tok = m_path.group(1)
    if not tok and headers:
        cookie_val = headers.get("Cookie") or headers.get("cookie") or ""
        if not cookie_val:
            for hk, hv in headers.items():
                if hk.lower() == "cookie":
                    cookie_val = hv
                    break
        if cookie_val:
            m_ck = _COOKIE_SESS_RE.search(cookie_val)
            if m_ck:
                tok = m_ck.group(1)
    if not tok and raw_session:
        tok = raw_session.strip()
        if tok.startswith("sha256:"):
            return tok[7:23]
    if not tok:
        return None
    return hashlib.sha256(f"{host.lower()}:{tok}".encode("utf-8")).hexdigest()[:16]



_BEARER_TOKEN_RE = re.compile(r"(?i)^\s*bearer\s+([A-Za-z0-9\-._~+/]+=*)\s*$")
_API_TOKEN_RE = re.compile(r"^[A-Za-z0-9\-._~+/]{16,4096}=*$")
_API_TOKEN_HEADERS: frozenset[str] = frozenset({"x-api-key", "x-auth-token", "api-key", "x-access-token"})
API_TOKEN_QUERY_KEYS: frozenset[str] = frozenset({"access_token", "token", "api_key", "apikey", "auth_token"})
_API_TOKEN_QUERY_KEYS = API_TOKEN_QUERY_KEYS
_RAW_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def id_entropy_bits(res_id: str) -> float:
    """Approximate total Shannon information (bits) of an identifier (0.0 for pure digits/short IDs)."""
    if not res_id or res_id.isdigit():
        return 0.0
    core = res_id.replace("-", "") if _RAW_UUID_RE.match(res_id) else res_id
    if len(core) < 16:
        return 0.0
    has_digit = any(ch.isdigit() for ch in core)
    has_alpha = any(ch.isalpha() for ch in core)
    if not (has_digit and has_alpha):
        return 0.0
    counts: dict[str, int] = {}
    for ch in core:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(core))
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return n * ent


def extract_bearer_principal(headers: dict[str, str] | None, query: str = "") -> str | None:
    """Return a stable, hashed principal for Bearer, API-key header, or RFC 6750 query tokens (never raw).

    A JWT gives ``bearer:<sha256(iss|sub)>``, the same across the token refreshes of one
    login; an opaque token gives the hash of the token. The token is not verified: callers
    may rely on the claim only where the application itself has accepted it (a 2xx answer),
    never to key state that could be pinned on another user.
    """
    tok = ""
    if headers:
        auth = ""
        api_hdr = ""
        for hk, hv in headers.items():
            hl = hk.lower()
            if hl == "authorization" and not auth:
                auth = hv
            elif hl in _API_TOKEN_HEADERS and not api_hdr:
                api_hdr = hv.strip()
        m = _BEARER_TOKEN_RE.match(auth[:8192]) if auth else None
        if m:
            tok = m.group(1)
        elif api_hdr and _API_TOKEN_RE.match(api_hdr):
            tok = api_hdr
    if not tok and query:
        ql = query.lower()
        if "token" in ql or "key" in ql:
            for k, v in urllib.parse.parse_qsl(query, keep_blank_values=False):
                if k.lower() in _API_TOKEN_QUERY_KEYS:
                    cand = v.strip()
                    if _API_TOKEN_RE.match(cand):
                        tok = cand
                        break
    if not tok:
        return None
    ident = ""
    parts = tok.split(".")
    if len(parts) == 3 and parts[1]:
        try:
            seg = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(seg.encode("ascii")))
            if isinstance(claims, dict) and isinstance(claims.get("sub"), str) and claims["sub"]:
                ident = f"{claims.get('iss', '')}|{claims['sub']}"
        except (ValueError, UnicodeDecodeError):
            ident = ""
    if not ident:
        return "bearer:opq:" + hashlib.sha256(f"token|{tok}".encode("utf-8")).hexdigest()[:16]
    return "bearer:jwt:" + hashlib.sha256(ident.encode("utf-8")).hexdigest()[:16]

def split_path_query(raw_path: str) -> tuple[str, str]:
    """Split raw request target into (path, query)."""
    if not raw_path:
        return "/", ""
    if "?" in raw_path:
        p, q = raw_path.split("?", 1)
        return (p or "/"), q
    return raw_path, ""


@lru_cache(maxsize=16384)
def normalize_route(path: str) -> tuple[str, str]:
    """Normalize a URL path into a canonical route template and extract resource ID if any.

    Returns (route_template, extracted_resource_id).
    """
    p = path.split("?", 1)[0] or "/"
    if p.lower().startswith("/data:"):
        return "/data:{data_uri}", ""
    p = _MATRIX_PARAM_RE.sub("", p)
    p = _MULTI_SLASH_RE.sub("/", p)

    extracted = ""
    segs = p.split("/")
    out_segs: list[str] = []
    for seg in segs:
        if not seg:
            out_segs.append(seg)
            continue
        if (
            _SEG_UUID_RE.match(seg)
            or _SEG_HEX_RE.match(seg)
            or _SEG_COMPOSITE_NUM_RE.match(seg)
            or _SEG_PREFIXED_ID_RE.match(seg)
            or _SEG_NUM_RE.match(seg)
        ):
            extracted = seg
            out_segs.append("{id}")
        elif _SEG_TOKEN_RE.match(seg):
            extracted = seg
            out_segs.append("{token}")
        else:
            out_segs.append(seg)
    p = "/".join(out_segs) or "/"

    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    return (p or "/"), extracted


@lru_cache(maxsize=16384)
def has_static_asset_extension(path: str) -> bool:
    """Return True if path (ignoring ;jsessionid and query) ends with a static asset extension."""
    if not path:
        return False
    p = path.split("?", 1)[0]
    cleaned = _JSESSIONID_RE.sub("", p)
    if ";" in cleaned:
        return False
    return bool(_STATIC_EXT_RE.search(cleaned))


@lru_cache(maxsize=16384)
def is_static_asset(method: str, path: str, query: str) -> bool:
    """Return True for pure GET/HEAD static asset requests (and safe JSF resource queries)."""
    if method.upper() not in {"GET", "HEAD"}:
        return False
    cleaned = _JSESSIONID_RE.sub("", path)
    if ";" in cleaned or cleaned.startswith("//") or ".." in cleaned:
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned):
        return False
    if not _STATIC_EXT_RE.search(cleaned):
        return False
    cl_low = cleaned.lower()
    if any(m in cl_low for m in _STATIC_ENC_RISK_MARKERS):
        return False
    unq = urllib.parse.unquote(cleaned) if "%" in cleaned else cleaned
    if ".." in unq or any(ord(c) < 0x20 or ord(c) == 0x7F or c in _STATIC_UNQ_RISK_CHARS for c in unq):
        return False
    for seg in cleaned.split("/"):
        if 20 <= len(seg) <= 512:
            seg_unq = urllib.parse.unquote(seg) if "%" in seg else seg
            dec = _decode_opportunistic_b64(seg_unq)
            if dec is not None and any(mk in dec.lower() for mk in _STATIC_B64_RISK_MARKERS):
                return False
    if query:
        # Allow benign JSF resource query strings like ?ln=images, reject anything with exploit chars
        if not ("/javax.faces.resource/" in cleaned or "/org.richfaces.resources/" in cleaned or cleaned.lower().endswith(".jsf")):
            return False
        return bool(_JSESSIONID_RE.match(query) or _JSF_BENIGN_QUERY_RE.match(query)) and ".." not in query
    return True


def is_opaque_high_entropy_id(res_id: str) -> bool:
    """Return True for UUIDs and long mixed-alphanumeric opaque tokens (SHA-256, MD5, ULID, etc.)."""
    if not res_id:
        return False
    if _SEG_UUID_RE.match(res_id):
        return True
    if res_id.isdigit() or len(res_id) < 16:
        return False
    has_digit = any(ch.isdigit() for ch in res_id)
    has_alpha = any(ch.isalpha() for ch in res_id)
    if not (has_digit and has_alpha):
        return False
    counts: dict[str, int] = {}
    for ch in res_id:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(res_id))
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return ent >= 3.0


_OVERLONG_UTF8_RE = re.compile(r"(?i)%(?:c0%a|e0%80%a)([ef])")
_OVERLONG_MULTI_RE = re.compile(
    r"(?i)%(?:e0|f0%80|f8%80%80|fc%80%80%80)%(8[01])%([89ab][0-9a-f])"
)
_OVERLONG_2B_RE = re.compile(r"(?i)%(c[01])%([0-9a-f]{2})")
_OVERLONG_NIBBLE_RUN_RE = re.compile(r"(?i)(?:%[0-9a-z]{2}){2,}")
_NON_HEX_ALNUM_RE = re.compile(r"(?i)[g-z]")
_BARE_OVERLONG_CONT_RE = re.compile(r"(?i)(?<=\.\.)%(af|9c|dc)|%(af|9c|dc)(?=\.\.)")
_LATIN1_OVERLONG_2B_RE = re.compile(r"([\xc0\xc1])([\x80-\xbf])")
_DANGLING_C0C1_RE = re.compile(r"(?i)%c[01](?=[/\\.])")
_IIS_UNICODE_ESC_RE = re.compile(r"(?i)%u([0-9a-f]{4})")
_C0_NON_WS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_HEX_LIT_SLASH_RE = re.compile(r"(?i)(?<=\.\.)0x2f|0x2f(?=\.\.|etc|windows|system32|drivers|passwd|issue|hosts)")
_HEX_LIT_BSLASH_RE = re.compile(r"(?i)(?<=\.\.)0x5c|0x5c(?=\.\.|etc|windows|system32|drivers|passwd|issue|hosts)")
_UNICODE_SLASH_RE = re.compile(r"[\u2215\u2044\uff0f]")
_UNICODE_BSLASH_RE = re.compile(r"[\u2216\uff3c]")
_SHELL_VAR_PATH_RE = re.compile(
    r"(?i)\$[A-Za-z_][A-Za-z0-9_]{0,15}/(?=(?:bin|usr|etc|sbin|tmp|var|proc|dev)\b|(?:cat|sh|bash|dash|zsh|passwd|shadow|nc|curl|wget|id|whoami)\b)"
)
_SHELL_VAR_TAIL_RE = re.compile(
    r"(?i)(/(?:bin|etc)/(?:cat|sh|bash|passwd|shadow))\$[A-Za-z_][A-Za-z0-9_]{0,15}\b"
)


def _sub_overlong_multi(m: re.Match[str]) -> str:
    b_hi = int(m.group(1), 16) & 0x01
    b_lo = int(m.group(2), 16) & 0x3F
    code = (b_hi << 6) | b_lo
    return chr(code) if code >= 0x20 else ""


def _sub_overlong_2b(m: re.Match[str]) -> str:
    b0 = int(m.group(1), 16)
    b1 = int(m.group(2), 16)
    if 0x20 <= b1 <= 0x7E:
        return chr(b1)
    code = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
    return chr(code) if code >= 0x20 else ""


def _sub_iis_unicode(m: re.Match[str]) -> str:
    code = int(m.group(1), 16)
    if 0xD800 <= code <= 0xDFFF or code == 0:
        return ""
    return chr(code)


def _c_nibble_overflow_byte(c1: str, c2: str) -> int:
    hi = (ord(c1) - 48) if "0" <= c1 <= "9" else (ord(c1.lower()) - 87)
    lo = (ord(c2) - 48) if "0" <= c2 <= "9" else (ord(c2.lower()) - 87)
    return ((hi << 4) + lo) & 0xFF


def _sub_nibble_overflow_run(m: re.Match[str]) -> str:
    run = m.group(0)
    if not _NON_HEX_ALNUM_RE.search(run):
        return run
    n_trips = len(run) // 3
    trips = [run[3 * k : 3 * k + 3] for k in range(n_trips)]
    bs = [_c_nibble_overflow_byte(t[1], t[2]) for t in trips]
    out: list[str] = []
    i = 0
    while i < n_trips:
        b0 = bs[i]
        if b0 in (0xC0, 0xC1) and i + 1 < n_trips:
            b1 = bs[i + 1]
            ch_code = b1 if 0x20 <= b1 <= 0x7E else (((b0 & 0x1F) << 6) | (b1 & 0x3F))
            if 0x20 <= ch_code <= 0x7E:
                out.append(chr(ch_code))
                i += 2
                continue
        elif b0 in (0xE0, 0xF0, 0xF8, 0xFC):
            pad = 0 if b0 == 0xE0 else (1 if b0 == 0xF0 else (2 if b0 == 0xF8 else 3))
            if (
                i + pad + 2 < n_trips
                and all(bs[i + 1 + k] == 0x80 for k in range(pad))
                and bs[i + pad + 1] in (0x80, 0x81)
                and 0x80 <= bs[i + pad + 2] <= 0xBF
            ):
                ch_code = ((bs[i + pad + 1] & 0x01) << 6) | (bs[i + pad + 2] & 0x3F)
                if 0x20 <= ch_code <= 0x7E:
                    out.append(chr(ch_code))
                    i += pad + 3
                    continue
        out.append(trips[i])
        i += 1
    return "".join(out)


def _sub_bare_overlong_cont(m: re.Match[str]) -> str:
    hx = (m.group(1) or m.group(2) or "").lower()
    return "/" if hx == "af" else "\\"


def _sub_latin1_overlong_2b(m: re.Match[str]) -> str:
    b0 = ord(m.group(1))
    b1 = ord(m.group(2))
    code = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
    if code in (0x2E, 0x2F, 0x5C):
        return chr(code)
    return m.group(0)


def _decode_overlong_utf8_slashes(val: str) -> str:
    if "%" not in val:
        return val
    out = _OVERLONG_NIBBLE_RUN_RE.sub(_sub_nibble_overflow_run, val)
    out = _OVERLONG_MULTI_RE.sub(_sub_overlong_multi, out)
    out = _OVERLONG_2B_RE.sub(_sub_overlong_2b, out)
    out = _DANGLING_C0C1_RE.sub("", out)
    out = _OVERLONG_UTF8_RE.sub(lambda m: "." if m.group(1).lower() == "e" else "/", out)
    if ".." in out:
        out = _BARE_OVERLONG_CONT_RE.sub(_sub_bare_overlong_cont, out)
    if "%u" in out or "%U" in out:
        out = _IIS_UNICODE_ESC_RE.sub(_sub_iis_unicode, out)
    return out


def url_decode_twice(val: str) -> str:
    """Safely double-URL-decode a string (including overlong UTF-8 dots/slashes) without crashing."""
    try:
        out = _decode_overlong_utf8_slashes(val)
        out = urllib.parse.unquote_plus(out)
        out = _decode_overlong_utf8_slashes(out)
        return urllib.parse.unquote_plus(out)
    except Exception:
        return val


_MYSQL_VER_COMMENT_RE = re.compile(r"/\*!\d*\s*([\s\S]{0,512}?)\s*\*/")
_INLINE_BLOCK_COMMENT_RE = re.compile(r"/\*[^*]{0,256}\*+(?:[^/*][^*]{0,256}\*+)*/")
_STR_CONCAT_SQ_RE = re.compile(r"'([A-Za-z0-9_./:-]{1,32})'\s*(?:\+|\|\|)\s*'([A-Za-z0-9_./:-]{1,32})'")
_STR_CONCAT_DQ_RE = re.compile(r'"([A-Za-z0-9_./:-]{1,32})"\s*\+\s*"([A-Za-z0-9_./:-]{1,32})"')
_SHELL_IFS_RE = re.compile(r"(?i)\$\{IFS\}|\$IFS(?:\$\d)?")
_GQL_DOC_HEAD_RE = re.compile(r"^\s*(?:#[^\n]*\n\s*)*(?:(?:query|mutation|subscription)\b[^{]*\{|\{\s*[A-Za-z_])")
_GQL_STR_LIT_RE = re.compile(r'"""([\s\S]{0,1024}?)"""|"((?:\\.|[^"\\\r\n]){1,512})"')


def fold_syntax_obfuscation(val: str) -> str:
    """Fold SQL/C inline comments, adjacent string concatenations, and shell $IFS deterministically."""
    if not val:
        return val
    out = val
    if "/*" in out and "*/" in out:
        if "/*!" in out:
            out = _MYSQL_VER_COMMENT_RE.sub(lambda m: f" {m.group(1)} ", out)
        # Only fold inline block comments when adjacent to SQL/script tokens (not URLs/prose).
        if not out.lstrip().startswith(("http://", "https://")):
            out = _INLINE_BLOCK_COMMENT_RE.sub(" ", out)
    if "ifs" in out.lower() and "$ifs" in out.lower():
        out = _SHELL_IFS_RE.sub(" ", out)
    if "$" in out and "/" in out:
        out = _SHELL_VAR_PATH_RE.sub("/", out)
        out = _SHELL_VAR_TAIL_RE.sub(r"\1", out)
    if ("'+" in out or "' +" in out or "'||" in out or "' ||" in out) and "'" in out:
        for _ in range(4):
            nxt = _STR_CONCAT_SQ_RE.sub(r"'\1\2'", out)
            if nxt == out:
                break
            out = nxt
    if ('"+' in out or '" +' in out) and '"' in out:
        for _ in range(4):
            nxt = _STR_CONCAT_DQ_RE.sub(r'"\1\2"', out)
            if nxt == out:
                break
            out = nxt
    return out


def extract_graphql_string_args(doc: str, max_args: int = 16) -> list[str]:
    """Extract scalar string argument literals from a candidate GraphQL query/mutation document."""
    if not doc or "{" not in doc or "}" not in doc or not _GQL_DOC_HEAD_RE.match(doc):
        return []
    args: list[str] = []
    for m in _GQL_STR_LIT_RE.finditer(doc):
        val = m.group(1) if m.group(1) is not None else m.group(2)
        if val:
            args.append(val)
            if len(args) >= max_args:
                break
    return args


_ESC_UNICODE_HEX_RE = re.compile(r"\\(?:u00|x)([0-9a-fA-F]{2})")
_CARRIER_HTML_ZONES: tuple[str, ...] = (
    "ARGS_",
    "QUERY_STRING",
    "REQUEST_URI",
    "XML:",
    "XML_ATTR:",
    "REQUEST_HEADERS:",
    "COOKIES:",
    "MULTIPART:",
    "body:",
    "REQUEST_BODY",
)


def _sub_ascii_escape(m: re.Match[str]) -> str:
    code = int(m.group(1), 16)
    if 0x20 <= code <= 0x7E:
        return chr(code)
    return m.group(0)


def unescape_carrier_escapes(zone: str, val: str) -> str:
    """Decode printable ASCII \\u00XX / \\xXX escapes and HTML entities on carrier leaves."""
    if not val:
        return val
    out = val
    low = out.lower()
    if "\\u00" in low or "\\x" in low:
        out = _ESC_UNICODE_HEX_RE.sub(_sub_ascii_escape, out)
    if "&" in out and (not zone or zone.startswith(_CARRIER_HTML_ZONES)):
        low2 = out.lower()
        if "<pre" not in low2 and "<code" not in low2:
            if ";" in out or "&#" in out:
                out = html.unescape(out)
    return out


# Canonical zone token IDs shared between runtime (OnnxBytePayloadModel) and training.
# Byte values occupy 1..256 (0 is padding); zone tokens occupy 257..267 in vocab=272.
ZONE_VOCAB_SIZE: int = 272
ZONE_TOKEN_GENERIC: int = 257
ZONE_TOKEN_QUERY: int = 258
ZONE_TOKEN_FORM: int = 259
ZONE_TOKEN_JSON_VAL: int = 260
ZONE_TOKEN_JSON_KEY: int = 261
ZONE_TOKEN_FILENAME: int = 262
ZONE_TOKEN_HEADER: int = 263
ZONE_TOKEN_COOKIE: int = 264
ZONE_TOKEN_XML: int = 265
ZONE_TOKEN_PATH: int = 266
ZONE_TOKEN_BODY: int = 267


def zone_token_id(zone: str) -> int:
    """Map a leaf zone name to its canonical <ZONE> prefix token ID (257..267)."""
    if not zone:
        return ZONE_TOKEN_GENERIC
    z = zone.upper()
    if z.startswith("DATA_URI_DECODED:"):
        z = z[17:]
    elif z.startswith("B64_DECODED:"):
        z = z[12:]
    if z.startswith(("JSON_KEY:",)):
        return ZONE_TOKEN_JSON_KEY
    if z.startswith(("MULTIPART_FILENAME:", "MULTIPART_MISMATCH:")):
        return ZONE_TOKEN_FILENAME
    if z.startswith(("ARGS_GET:", "QUERY_STRING")):
        return ZONE_TOKEN_QUERY
    if z.startswith(("ARGS_POST:", "MULTIPART:")):
        return ZONE_TOKEN_FORM
    if z.startswith("BODY:"):
        return ZONE_TOKEN_JSON_VAL
    if z.startswith(("XML:", "XML_ATTR:")):
        return ZONE_TOKEN_XML
    if z.startswith("COOKIES:"):
        return ZONE_TOKEN_COOKIE
    if z.startswith("REQUEST_HEADERS:"):
        return ZONE_TOKEN_HEADER
    if z.startswith("REQUEST_URI"):
        return ZONE_TOKEN_PATH
    if z == "REQUEST_BODY":
        return ZONE_TOKEN_BODY
    return ZONE_TOKEN_GENERIC


_DOUBLE_ESC_RE = re.compile(r"\\\\(?:u00|x)([0-9a-fA-F]{2})")
_ACTIVE_DATA_URI_RE = re.compile(
    r"(?i)data:(image/svg(?:\+xml|\s+xml)|text/html|application/xhtml\+xml|application/xml|text/xml)(?:;[^,;]{1,40})*;base64,([A-Za-z0-9+/=_\-\s]{8,8192})"
)


def _maybe_decode_utf16_leaf(val: str) -> str:
    """Decode UTF-16 BOM or NUL-interleaved ASCII strings emitted inside text leaves."""
    if not val or len(val) < 4:
        return val
    if val.startswith(("\xff\xfe", "\xfe\xff")):
        try:
            return val.encode("latin-1", errors="ignore").decode("utf-16", errors="replace")
        except Exception:
            return val
    if "\x00" in val:
        sample = val[:256]
        nul_ratio = sample.count("\x00") / max(1, len(sample))
        if nul_ratio >= 0.35 and len(val) % 2 == 0:
            raw = val.encode("latin-1", errors="ignore")
            even_nul = sum(1 for i in range(0, min(len(raw), 256), 2) if raw[i] == 0)
            odd_nul = sum(1 for i in range(1, min(len(raw), 256), 2) if raw[i] == 0)
            enc = "utf-16-be" if even_nul > odd_nul else "utf-16-le"
            try:
                decoded = raw.decode(enc, errors="replace")
                if "\x00" not in decoded[:128]:
                    return decoded
            except Exception:
                return val
    return val


def canonicalize_leaf(zone: str, val: str, max_passes: int = 4) -> str:
    """Bounded multi-pass URL + overlong-UTF8 + escape + UTF-16 + comment/concat canonicalization."""
    if not val:
        return val
    out = _maybe_decode_utf16_leaf(val)
    for _ in range(max_passes):
        prev = out
        if "%" in out or "+" in out:
            out = _decode_overlong_utf8_slashes(out)
            try:
                out = urllib.parse.unquote(out) if "base64," in out.lower() else urllib.parse.unquote_plus(out)
            except Exception:
                pass
            out = _decode_overlong_utf8_slashes(out)
        if "\xc0" in out or "\xc1" in out:
            out = _LATIN1_OVERLONG_2B_RE.sub(_sub_latin1_overlong_2b, out)
        if "\u3002" in out or "\uff0e" in out or "\uff61" in out:
            out = out.replace("\uff0e", ".")
            out = _COMPAT_ASCII_DOT_RE.sub(".", out)
        if any(ch in out for ch in ("\u2215", "\u2044", "\uff0f")):
            out = _UNICODE_SLASH_RE.sub("/", out)
        if "\u2216" in out or "\uff3c" in out:
            out = _UNICODE_BSLASH_RE.sub(r"\\", out)
        if _C0_NON_WS_RE.search(out):
            out = _C0_NON_WS_RE.sub("", out)
        if "0x2f" in out.lower():
            out = _HEX_LIT_SLASH_RE.sub("/", out)
        if "0x5c" in out.lower():
            out = _HEX_LIT_BSLASH_RE.sub(r"\\", out)
        if "\\\\u00" in out.lower() or "\\\\x" in out.lower():
            out = _DOUBLE_ESC_RE.sub(_sub_ascii_escape, out)
        if "\\u00" in out.lower() or "\\x" in out.lower() or "&" in out:
            out = unescape_carrier_escapes(zone, out)
        out = _maybe_decode_utf16_leaf(out)
        if out == prev:
            break
    if not zone.startswith(("MULTIPART_FILENAME:", "DATA_URI_DECODED:")):
        out = fold_syntax_obfuscation(out)
    return out


def _extract_decoded_data_uris(val: str) -> tuple[str, list[str]]:
    """Decode active-content base64 data URIs into cleartext leaves and mask opaque base64."""
    if "base64," not in val.lower():
        return val, []
    decoded_parts: list[str] = []

    def _sub(m: re.Match[str]) -> str:
        mime = m.group(1)
        # Form-urlencoded bodies decoded via parse_qsl turn literal base64 '+' into ' '.
        b64_raw = m.group(2).strip().replace("\r", "").replace("\n", "").replace("\t", "")
        b64_raw = b64_raw.replace(" ", "+")
        b64_pad = b64_raw + ("=" * (-len(b64_raw) % 4))
        try:
            raw = base64.b64decode(b64_pad.encode("ascii"), validate=False)
        except Exception:
            return m.group(0)
        if not raw:
            return m.group(0)
        text = decode_http_body(raw[:8192])
        if text.strip():
            decoded_parts.append(text)
            return f"data:{mime};base64,[DECODED]"
        return m.group(0)

    masked = _ACTIVE_DATA_URI_RE.sub(_sub, val)
    return masked, decoded_parts


_JSON_META_CHARS: frozenset[str] = frozenset("'\"<>;`${}|\\()[]")


def _json_leaf_priority(item: tuple[str, str]) -> tuple[int, int]:
    zone, val = item
    if zone.startswith("JSON_KEY:"):
        tier = 3
    elif _EXPLOIT_META_RE.search(val):
        tier = 2
    else:
        tier = 1
    meta_cnt = sum(1 for ch in val[:512] if ch in _JSON_META_CHARS)
    return (tier, meta_cnt)


def _collect_json_leaves(
    obj: object,
    prefix: str,
    out: list[tuple[str, str]],
    limit: int = 256,
    depth: int = 0,
) -> None:
    if len(out) >= limit or depth > 14:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if len(out) >= limit:
                break
            ks = str(k)
            key_path = f"{prefix}.{ks}" if prefix else ks
            if (
                ks.startswith(("__", "$"))
                or ".." in ks
                or (ks == "prototype" and key_path.endswith("constructor.prototype"))
                or (ks == "constructor" and isinstance(v, dict) and "prototype" in v)
                or _PROTO_OR_MONGO_KEY_RE.search(ks)
                or _PROTO_OR_MONGO_KEY_RE.search(key_path)
                or _EXPLOIT_META_RE.search(ks)
            ):
                try:
                    v_repr = json.dumps(v, ensure_ascii=False)[:160]
                except Exception:
                    v_repr = str(v)[:160]
                out.append((f"JSON_KEY:{key_path}", f'"{ks}": {v_repr}'))
            _collect_json_leaves(v, key_path, out, limit, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:32]:
            if len(out) >= limit:
                break
            _collect_json_leaves(item, prefix, out, limit, depth + 1)
    elif isinstance(obj, str) and obj:
        s = obj.strip()
        if depth < 6 and len(s) >= 4 and ((s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]"))):
            try:
                nested = json.loads(s)
                _collect_json_leaves(nested, prefix, out, limit, depth + 1)
                return
            except Exception:
                pass
        out.append((f"body:{prefix or 'root'}", obj))


def _collect_xml_leaves(raw_xml: str, out: list[tuple[str, str]], limit: int = 32) -> bool:
    """Safely extract element text and non-namespace attributes from an XML/SOAP body."""
    raw_xml = raw_xml.lstrip("\ufeff")
    low = raw_xml.lower()
    if "<!doctype" in low or "<!entity" in low:
        return False
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return False
    for elem in root.iter():
        if len(out) >= limit:
            break
        tag = elem.tag.rsplit("}", 1)[-1] if "}" in elem.tag else elem.tag
        txt = (elem.text or "").strip()
        if txt:
            out.append((f"XML:{tag}", txt))
        for ak, av in elem.attrib.items():
            if len(out) >= limit:
                break
            ak_short = ak.rsplit("}", 1)[-1] if "}" in ak else ak
            if ak_short.lower() in {"type", "encodingstyle", "mustunderstand", "actor"} or ak_short.startswith("xmlns"):
                continue
            av_s = av.strip()
            if av_s:
                out.append((f"XML_ATTR:{tag}.{ak_short}", av_s))
    return True


def _parse_multipart_parts_detailed(
    content_type: str,
    body: str,
    max_parts: int = 32,
) -> list[tuple[str, str, str, str]]:
    """Parse multipart/form-data body into (field_name, filename, part_content_type, part_body) tuples."""
    if not body:
        return []
    boundary = ""
    if content_type:
        m = _BOUNDARY_RE.search(content_type)
        if m:
            boundary = m.group(1) or m.group(2) or ""
    if not boundary and body.startswith("--") and "Content-Disposition:" in body[:512]:
        first_line = body.split("\n", 1)[0].rstrip("\r")
        if len(first_line) > 2:
            boundary = first_line[2:].strip()
    if not boundary:
        return []

    delim = f"--{boundary}"
    parts: list[tuple[str, str, str, str]] = []
    for chunk in body.split(delim)[1 : max_parts + 2]:
        if not chunk or chunk.startswith("--"):
            continue
        chunk = chunk.lstrip("\r\n")
        if "\r\n\r\n" in chunk:
            hdr_block, part_body = chunk.split("\r\n\r\n", 1)
        elif "\n\n" in chunk:
            hdr_block, part_body = chunk.split("\n\n", 1)
        else:
            continue
        part_body = part_body.rstrip("\r\n")
        m_name = _CD_NAME_RE.search(hdr_block)
        m_ct = _PART_CT_RE.search(hdr_block)
        fname = m_name.group(1) if m_name else "part"
        def _unescape_quoted_pair(s: str) -> str:
            if "\\" not in s:
                return s
            return re.sub(r'\\(["\\])', r"\1", s)

        def _decode_rfc2047(s: str) -> str:
            if "=?" not in s:
                return s

            def _repl(m_w: re.Match[str]) -> str:
                enc_kind = m_w.group(2).upper()
                data = m_w.group(3)
                try:
                    if enc_kind == "B":
                        pad = data + ("=" * ((-len(data)) % 4))
                        return base64.b64decode(pad).decode("utf-8", errors="replace")
                    import quopri
                    return quopri.decodestring(data.replace("_", " ").encode("ascii", errors="ignore")).decode("utf-8", errors="replace")
                except Exception:
                    return m_w.group(0)

            return _RFC2047_WORD_RE.sub(_repl, s)

        fn_vals: list[str] = []
        cont_parts: list[tuple[int, bool, str]] = []
        for m_fn in _CD_FILENAME_ALL_RE.finditer(hdr_block):
            suffix = (m_fn.group(1) or "").strip()
            raw_fn = m_fn.group(2) if m_fn.group(2) is not None else (m_fn.group(3) if m_fn.group(3) is not None else (m_fn.group(4) or ""))
            raw_fn = _unescape_quoted_pair(raw_fn.strip())
            if suffix.startswith("*") and len(suffix) > 1 and suffix[1:2].isdigit():
                # Handled by RFC 2231 continuation assembly below
                continue
            is_ext = suffix == "*"
            if is_ext and "''" in raw_fn:
                raw_fn = urllib.parse.unquote(raw_fn.split("''", 1)[1])
            elif is_ext:
                raw_fn = urllib.parse.unquote(raw_fn)
            raw_fn = _decode_rfc2047(raw_fn)
            if raw_fn and raw_fn not in fn_vals:
                fn_vals.append(raw_fn)
        for m_c in _RFC2231_CONT_RE.finditer(hdr_block):
            idx_c = int(m_c.group(1))
            is_ext_c = bool(m_c.group(2))
            val_c = m_c.group(3) if m_c.group(3) is not None else (m_c.group(4) if m_c.group(4) is not None else (m_c.group(5) or ""))
            cont_parts.append((idx_c, is_ext_c, _unescape_quoted_pair(val_c.strip())))
        if cont_parts:
            cont_parts.sort(key=lambda t: t[0])
            any_ext = any(t[1] for t in cont_parts)
            joined = "".join(t[2] for t in cont_parts)
            if any_ext:
                if "''" in joined:
                    joined = urllib.parse.unquote(joined.split("''", 1)[1])
                else:
                    joined = urllib.parse.unquote(joined)
            joined = _decode_rfc2047(joined)
            if joined and joined not in fn_vals:
                fn_vals.append(joined)
        filename = "\n".join(fn_vals) if fn_vals else ""
        part_ct = m_ct.group(1).strip() if m_ct else ""
        parts.append((fname, filename, part_ct, part_body))
        if len(parts) >= max_parts:
            break
    return parts


def parse_multipart_parts(content_type: str, body: str, max_parts: int = 32) -> list[tuple[str, str, str]]:
    """Parse multipart/form-data body into (field_name, filename, part_body) tuples."""
    return [(n, fn, pb) for n, fn, _ct, pb in _parse_multipart_parts_detailed(content_type, body, max_parts=max_parts)]


def extract_payload_leaves(
    event: RequestEvent,
    max_leaves: int = 64,
    body_override: str | None = None,
) -> list[tuple[str, str]]:
    """Extract decoded HTTP parameter/header/body leaves."""
    leaves: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(zone: str, val: str) -> None:
        if len(leaves) >= max_leaves or not val:
            return
        pre_masked, pre_decoded = _extract_decoded_data_uris(val)
        canon = canonicalize_leaf(zone, pre_masked)
        masked, post_decoded = _extract_decoded_data_uris(canon)
        data_uri_decoded = pre_decoded + post_decoded
        cleaned = redact_pii(masked)
        key = (zone, cleaned[:512])
        if key not in seen:
            seen.add(key)
            leaves.append((zone, cleaned))
        for dec in data_uri_decoded:
            if len(leaves) >= max_leaves:
                break
            dec_clean = redact_pii(canonicalize_leaf(f"DATA_URI_DECODED:{zone}", dec))
            dec_key = (f"DATA_URI_DECODED:{zone}", dec_clean[:512])
            if dec_key not in seen:
                seen.add(dec_key)
                leaves.append((f"DATA_URI_DECODED:{zone}", dec_clean))
        if (
            len(leaves) < max_leaves
            and not zone.startswith(("DATA_URI_DECODED:", "B64_DECODED:", "MULTIPART_MISMATCH:", "REQUEST_HEADERS:"))
        ):
            b64_txt = _decode_opportunistic_b64(cleaned)
            if b64_txt is None and " " in val and len(val) >= 20 and zone.startswith(("ARGS_GET:", "ARGS_POST:")):
                b64_txt = _decode_opportunistic_b64(val.replace(" ", "+"))
            if b64_txt:
                bt = b64_txt.strip()
                if (bt.startswith("{") and bt.endswith("}")) or (bt.startswith("[") and bt.endswith("]")):
                    try:
                        parsed_b64 = json.loads(bt)
                        tmp_b64: list[tuple[str, str]] = []
                        _collect_json_leaves(parsed_b64, "", tmp_b64, limit=16)
                        if tmp_b64:
                            for bz, bv in tmp_b64:
                                _add(f"B64_DECODED:{bz}", bv)
                        else:
                            _add(f"B64_DECODED:{zone}", b64_txt)
                    except Exception:
                        _add(f"B64_DECODED:{zone}", b64_txt)
                else:
                    _add(f"B64_DECODED:{zone}", b64_txt)

    if event.query:
        for k, v in urllib.parse.parse_qsl(_decode_overlong_utf8_slashes(event.query), keep_blank_values=True):
            if k and _PROTO_OR_MONGO_KEY_RE.search(k):
                _add(f"JSON_KEY:{k}", k)
            if k and any(ch in k for ch in ("'", '"', "<", ">", ";", "`", "$", "{", "}", "|", "\\", "(", ")")):
                _add(f"ARGS_GET:{k}", f"{k}={v}")
            _add(f"ARGS_GET:{k}", v)
        if not leaves:
            _add("QUERY_STRING", event.query)

    if has_suspect_path_chars(event.path):
        _add("REQUEST_URI", event.path)
        for seg in _JSESSIONID_RE.sub("", event.path).split("/"):
            if len(leaves) >= max_leaves:
                break
            if 20 <= len(seg) <= 512:
                seg_unq = urllib.parse.unquote(seg) if "%" in seg else seg
                dec_seg = _decode_opportunistic_b64(seg_unq)
                if dec_seg is not None:
                    _add("B64_DECODED:REQUEST_URI", dec_seg)

    body_text = body_override if body_override is not None else event.body
    if body_text:
        b = body_text.lstrip("\ufeff").strip()
        ct_raw = ""
        for hk, hv in event.headers.items():
            if hk.lower() == "content-type":
                ct_raw = hv
                break
        if is_binary_content_type(ct_raw):
            b = ""
        is_multipart = ("multipart/form-data" in ct_raw.lower()) or (
            not ct_raw and b.startswith("--") and "Content-Disposition:" in b[:512]
        )
        if not b:
            pass
        elif is_multipart:
            mp_parts = _parse_multipart_parts_detailed(ct_raw, body_text, max_parts=max_leaves)
            if mp_parts:
                for pname, pfile, p_ct, pbody in mp_parts:
                    if pfile:
                        fn_list = [f for f in pfile.split("\n") if f]
                        for fn_item in fn_list:
                            _add(f"MULTIPART_FILENAME:{pname}", fn_item)
                        if len(fn_list) >= 2:
                            _add(f"MULTIPART_MISMATCH:{pname}", f"duplicate_filenames={fn_list}")
                    pb_strip = pbody.lstrip("\ufeff").strip()
                    starts_with_active_markup = pb_strip[:32].lower().startswith(_ACTIVE_MARKUP_PREFIXES) or (
                        not pbody.startswith(_BINARY_MAGIC_PREFIXES)
                        and pb_strip.startswith("<")
                        and len(pb_strip) >= 8
                        and (pb_strip[1:2].isalpha() or pb_strip[1:2] in {"?", "!"})
                    )
                    p_media = p_ct.split(";", 1)[0].strip().lower() if p_ct else ""
                    if pfile and _PASSIVE_EXT_RE.search(pfile) and (p_media in _ACTIVE_SPOOF_MIMES or starts_with_active_markup):
                        _add(
                            f"MULTIPART_MISMATCH:{pname}",
                            f"filename={pfile}; content-type={p_ct}; head={pb_strip[:96]}",
                        )
                    if not starts_with_active_markup and (
                        is_binary_content_type(p_ct)
                        or (bool(pfile) and pbody.startswith(_BINARY_MAGIC_PREFIXES))
                    ):
                        continue
                    if (pb_strip.startswith("{") and pb_strip.endswith("}")) or (
                        pb_strip.startswith("[") and pb_strip.endswith("]")
                    ):
                        try:
                            parsed = json.loads(pb_strip)
                            tmp: list[tuple[str, str]] = []
                            _collect_json_leaves(parsed, pname, tmp, limit=256)
                            if len(tmp) > max_leaves:
                                tmp.sort(key=_json_leaf_priority, reverse=True)
                            for z, v in tmp[:max_leaves]:
                                _add(z, v)
                            continue
                        except Exception:
                            pass
                    if pbody:
                        _add(f"MULTIPART:{pname}", pbody)
            else:
                _add("REQUEST_BODY", b)
        elif (b.startswith("{") and b.endswith("}")) or (b.startswith("[") and b.endswith("]")):
            try:
                parsed = json.loads(b)
                tmp = []
                _collect_json_leaves(parsed, "", tmp, limit=256)
                if len(tmp) > max_leaves:
                    tmp.sort(key=_json_leaf_priority, reverse=True)
                for z, v in tmp[:max_leaves]:
                    _add(z, v)
                    if z.lower().endswith("query") and "{" in v and "}" in v:
                        for g_idx, g_arg in enumerate(extract_graphql_string_args(v)):
                            _add(f"GRAPHQL_ARG:{g_idx}", g_arg)
            except Exception:
                _add("REQUEST_BODY", b)
        elif ("xml" in ct_raw.lower() or b.startswith("<?xml")) and b.startswith("<"):
            tmp_xml: list[tuple[str, str]] = []
            if _collect_xml_leaves(b, tmp_xml, limit=max_leaves):
                for z, v in tmp_xml:
                    _add(z, v)
            else:
                _add("REQUEST_BODY", b)
        elif "=" in b and "\n" not in b and not _GQL_DOC_HEAD_RE.match(b):
            for k, v in urllib.parse.parse_qsl(_decode_overlong_utf8_slashes(b), keep_blank_values=True):
                if k and _PROTO_OR_MONGO_KEY_RE.search(k):
                    _add(f"JSON_KEY:{k}", k)
                if k and any(ch in k for ch in ("'", '"', "<", ">", ";", "`", "$", "{", "}", "|", "\\", "(", ")")):
                    _add(f"ARGS_POST:{k}", f"{k}={v}")
                _add(f"ARGS_POST:{k}", v)
        else:
            _add("REQUEST_BODY", b)
            if "{" in b and "}" in b:
                for g_idx, g_arg in enumerate(extract_graphql_string_args(b)):
                    _add(f"GRAPHQL_ARG:{g_idx}", g_arg)

    if event.user_agent:
        _add("REQUEST_HEADERS:User-Agent", event.user_agent)

    for hk, hv in event.headers.items():
        hkl = hk.lower()
        if hkl.startswith(":") or hkl.startswith(_SKIP_HEADER_PREFIXES):
            continue
        if hkl in _SKIP_HEADERS and not _SUSPECT_STD_HDR_RE.search(hv):
            continue
        if hkl == "cookie":
            for part in hv.split(";"):
                if "=" not in part:
                    continue
                ck, cv = part.split("=", 1)
                ck = ck.strip()
                cv = cv.strip().strip('"')
                if not cv:
                    continue
                ckl = ck.lower()
                if (
                    ckl in _OPAQUE_SESSION_COOKIES
                    or ckl.startswith(("_ga_", "__host-", "__secure-"))
                ) and not _EXPLOIT_META_RE.search(cv):
                    continue
                _add(f"COOKIES:{ck}", cv)
            continue
        if hkl == "amp-cache-transform" and _SAFE_AMP_TRANSFORM_RE.fullmatch(hv.strip()):
            continue
        _add(f"REQUEST_HEADERS:{hk}", hv)

    return leaves


def match_any_prefix_or_pattern(text: str, patterns: Iterable[str]) -> bool:
    tl = text.lower()
    return any(p.lower() in tl for p in patterns)


_TOKEN_SCALAR_RE = re.compile(r"^(?:\d{1,20}|[A-Za-z0-9][A-Za-z0-9._:-]{1,95})$")
_HTML_URL_ATTR_RE = re.compile(r"""(?i)\b(?:href|action|data-url|data-href)\s*=\s*["']([^"'#]+)["']""")
_HTML_ID_SEG_RE = re.compile(
    r"/(\d{1,20}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,64}|[A-Za-z0-9_-]{8,64})(?=/|\?|$)"
)


def parse_cookies(headers: dict[str, str] | None) -> dict[str, str]:
    """Parse HTTP Cookie header(s) into a {name: value} mapping."""
    cookies: dict[str, str] = {}
    if not headers:
        return cookies
    for hk, hv in headers.items():
        if hk.lower() != "cookie" or not hv:
            continue
        for part in hv.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            k = k.strip()
            if k:
                cookies[k] = v.strip()
    return cookies


def decompress_bounded(
    raw: bytes,
    content_encoding: str,
    max_out: int = 65_536,
) -> tuple[bytes | None, bool]:
    """Safely validate and decompress gzip, deflate, or brotli payloads up to max_out bytes.

    Returns (decompressed_bytes_or_none, encoding_is_valid).
    """
    enc = (content_encoding or "").split(",", 1)[0].strip().lower()
    if not enc or enc == "identity" or not raw:
        return (raw[:max_out] if raw else None), True

    if enc in {"gzip", "x-gzip"}:
        try:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = dec.decompress(raw, max_out)
            if not out:
                return None, False
            return out, True
        except Exception:
            return None, False

    if enc == "deflate":
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                dec = zlib.decompressobj(wbits)
                out = dec.decompress(raw, max_out)
                if out:
                    return out, True
            except Exception:
                continue
        return None, False

    if enc == "br":
        for mod_name in ("brotli", "brotlicffi"):
            try:
                mod = __import__(mod_name)
            except ImportError:
                continue
            try:
                dec = mod.Decompressor()
                out = dec.process(raw) if hasattr(dec, "process") else dec.decompress(raw)
                if not out:
                    return None, False
                return out[:max_out], True
            except Exception:
                return None, False
        return None, True

    return raw[:max_out], True


def resource_family(route_template: str) -> str:
    """Canonicalize a normalized route template into its resource family path.

    Strips placeholder segments like {id}, {uuid}, {hex}, {token} so that
    collection routes (/api/items) and item routes (/api/items/{id}) share
    the same ownership scope, while distinct resources (/api/users/{id} vs
    /api/orders/{id}) remain isolated.
    """
    if not route_template:
        return "/"
    parts = [
        seg
        for seg in route_template.split("/")
        if seg and not (seg.startswith("{") and seg.endswith("}"))
    ]
    return "/" + "/".join(parts) if parts else "/"


def _is_non_id_path_word(seg: str) -> bool:
    """Return True for monocase dictionary/route words (<20 chars) and API version tags."""
    if _API_VERSION_SEG_RE.match(seg):
        return True
    if len(seg) < 20 and seg.isalpha() and (seg.islower() or seg.isupper()):
        return True
    return False


def _is_candidate_token(val: str) -> bool:
    if not val or len(val) > 96:
        return False
    low = val.lower()
    if low in {"true", "false", "null", "none", "ok", "error", "success"}:
        return False
    return bool(_TOKEN_SCALAR_RE.match(val))


def extract_response_tokens(
    body: str | bytes,
    content_type: str = "",
    content_encoding: str = "",
    max_bytes: int = 65_536,
    max_tokens: int = 512,
) -> list[tuple[str, str]]:
    """Extract (struct_path, token_value) candidates from a response body without hardcoded field names."""
    if not body:
        return []
    if isinstance(body, bytes):
        raw = body
        if content_encoding:
            dec, ok = decompress_bounded(raw, content_encoding, max_bytes)
            if not ok or dec is None:
                return []
            raw = dec
        text = raw[:max_bytes].decode("utf-8", errors="replace")
    else:
        if content_encoding and content_encoding.lower() not in {"", "identity"}:
            dec, ok = decompress_bounded(body.encode("latin-1", errors="ignore"), content_encoding, max_bytes)
            if not ok or dec is None:
                return []
            text = dec.decode("utf-8", errors="replace")
        else:
            text = body[:max_bytes]

    stripped = text.lstrip()
    if not stripped:
        return []

    ct = (content_type or "").lower()
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _emit(spath: str, val: str) -> None:
        if len(out) >= max_tokens:
            return
        if not _is_candidate_token(val):
            return
        pair = (spath, val)
        if pair not in seen:
            seen.add(pair)
            out.append(pair)

    if "json" in ct or stripped[0] in "{[":
        try:
            obj = json.loads(stripped)
            stack: list[tuple[str, object, int]] = [("", obj, 0)]
            while stack and len(out) < max_tokens:
                spath, cur, depth = stack.pop()
                if depth > 8:
                    continue
                if isinstance(cur, dict):
                    for k, v in reversed(list(cur.items())):
                        child = f"{spath}.{k}" if spath else str(k)
                        stack.append((child, v, depth + 1))
                elif isinstance(cur, list):
                    child = f"{spath}[]" if spath else "[]"
                    for item in reversed(cur[:128]):
                        stack.append((child, item, depth + 1))
                elif isinstance(cur, bool):
                    continue
                elif isinstance(cur, int):
                    if cur > 0:
                        _emit(spath or "$", str(cur))
                elif isinstance(cur, str):
                    s = cur.strip()
                    if _is_candidate_token(s):
                        _emit(spath or "$", s)
                    elif s.startswith("/") and len(s) <= 256:
                        for m in _HTML_ID_SEG_RE.finditer(s):
                            seg_val = m.group(1)
                            if not _is_non_id_path_word(seg_val):
                                _emit(f"{spath or '$'}.path", seg_val)
            if out:
                return out
        except Exception:
            pass

    if (
        ("xml" in ct or stripped[0] == "<")
        and "html" not in ct
        and not stripped[:128].lower().startswith(("<!doctype html", "<html"))
    ):
        if "<!entity" not in stripped[:2048].upper():
            try:
                root = ET.fromstring(stripped)
                xstack: list[tuple[str, ET.Element, int]] = []
                rtag = root.tag.rsplit("}", 1)[-1]
                xstack.append((rtag, root, 0))
                while xstack and len(out) < max_tokens:
                    spath, elem, depth = xstack.pop()
                    if depth > 8:
                        continue
                    for ak, av in elem.attrib.items():
                        _emit(f"{spath}.@{ak.rsplit('}', 1)[-1]}", av.strip())
                    if elem.text:
                        _emit(spath, elem.text.strip())
                    for child in reversed(list(elem)[:128]):
                        ctag = child.tag.rsplit("}", 1)[-1]
                        xstack.append((f"{spath}.{ctag}", child, depth + 1))
                if out:
                    return out
            except Exception:
                pass

    for m in _HTML_URL_ATTR_RE.finditer(text):
        if len(out) >= max_tokens:
            break
        url_val = m.group(1).strip()
        p_part, q_part = split_path_query(url_val)
        for seg_m in _HTML_ID_SEG_RE.finditer(p_part):
            seg_val = seg_m.group(1)
            if not _is_non_id_path_word(seg_val):
                _emit("html.link", seg_val)
        if q_part:
            for k, v in urllib.parse.parse_qsl(q_part, keep_blank_values=False):
                _emit(f"html.query.{k}", v.strip())

    return out
