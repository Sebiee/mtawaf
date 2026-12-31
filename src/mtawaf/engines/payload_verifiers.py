"""Deterministic structural verifiers for ambiguous HTTP payload formats.

Zero-ML, RFC/OWASP-exact verifiers run on suspicious leaves alongside the
two-stage neural cascade:
  1. Exact recursive PHP serialize() parser (scalar-only benign vs O:/C: gadgets).
  2. Stdlib HTMLParser/XML safety check (soften only when zero active sinks exist).
  3. Strict zone invariants (MULTIPART_FILENAME, JSON_KEY, raw CRLF header splitting).
"""

from __future__ import annotations

import html.parser
import ipaddress
import re
import socket
import urllib.parse
from dataclasses import dataclass
from typing import Literal

VerifierAction = Literal["none", "confirm_attack", "suppress_benign", "soften_markup"]


@dataclass(frozen=True, slots=True)
class VerifierVerdict:
    action: VerifierAction = "none"
    reason: str = ""
    confidence: float = 0.0


_NONE_VERDICT = VerifierVerdict()

_PHP_SER_START_RE = re.compile(r"^(?:[aOC]:\d+:|[sRridb]:-?\d|N;)")
_PHP_STRING_EXPLOIT_RE = re.compile(
    r"""(?ix)
      <\s*(?:script|iframe|svg|object|embed|applet)\b
    | \bon[a-z]{3,}\s*=
    | (?:java|vb)script\s*:
    | \b(?:union\s+(?:all\s+)?select|select\b.{1,40}\bfrom\b|sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|xp_cmdshell)\b
    | ['"]\s*(?:or|and|xor)\s+(?:\d+\s*=\s*\d+|['"]\w+['"]\s*=\s*['"]\w+['"])
    | \$\{\s*(?:jndi|env|sys|lower|upper)\b | \{\{[^}]*(?:__class__|__mro__|getruntime|\d+\s*\*\s*\d+)
    | \$\([^)]{1,80}\) | `(?:id|whoami|uname|cat|curl|wget|bash|sh)\b
    | (?:php|gopher|dict|phar|ldap|rmi|file)://
    | /etc/(?:passwd|shadow) | \.\./\.\./ | <!entity\b | <!doctype\b
    | \b(?:system|passthru|shell_exec|eval|exec|popen|unserialize)\s*\(
    """
)
_PHP_OBJECT_GADGET_RE = re.compile(r'(?:^|[;{}])(?:O|C):(\d+):"')

_DANGEROUS_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "iframe",
        "frame",
        "frameset",
        "object",
        "embed",
        "applet",
        "base",
        "foreignobject",
        "animate",
        "animatetransform",
        "animatemotion",
        "set",
        "handler",
        "listener",
        "xss",
    }
)
_DANGEROUS_URI_RE = re.compile(r"(?i)^\s*(?:javascript|vbscript|livescript|mocha|data\s*:\s*(?:text/html|image/svg|application/xhtml))")
_MARKUP_ACTIVE_RAW_RE = re.compile(
    r"""(?ix)
      <!(?:doctype|entity)\b
    | <\?(?:php|=)
    | <%
    | <asp:
    | <\#(?:assign|import|include)\b
    | \bon[a-z]{3,}\s*=
    | \b(?:srcdoc|formaction)\s*=
    | \bxlink:href\s*=\s*["']\s*(?:https?:|//)
    | (?:java|vb)script\s*:
    | data\s*:\s*(?:text/html|image/svg|application/xhtml)
    | \$\{\s*(?:jndi|env|sys|lower|upper|T\()
    | \{\{[^}]*(?:__class__|__mro__|getruntime|constructor)
    | \b(?:union\s+(?:all\s+)?select|sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|xp_cmdshell)\b
    | \$\([^)]{1,80}\)
    | `(?:id|whoami|uname|cat|curl|wget|bash|sh)\b
    | (?:php|gopher|dict|phar|ldap|rmi|file|expect|netdoc)://
    | /etc/(?:passwd|shadow)
    | \b(?:document\.(?:cookie|domain|location|write)|window\.location|eval\s*\(|alert\s*\()\b
    | xsl:(?:value-of|stylesheet|include|import)\b | xi:include\b
    | \bphp:function\b
    | \bdocument\s*\(\s*['"]https?:
    """
)
_MARKUP_TAG_HINT_RE = re.compile(r"^\s*(?:<\?xml\b|<(?:svg|html|body|div|p|section|article|table|soap|soapenv|bundle|patient|invoice|feed|rss|urlset|plist|xliff|[a-z][a-z0-9:_-]*\s))", re.I)

_EXEC_FILENAME_EXT_RE = re.compile(
    r"""(?ix)
      (?:^|[/\\])web\.config(?:$|[.;%\s\x00:/\\])
    | \.(?:php[34578]?|phtml|pht|phar|jsp[ax]?|asp[x]?|ashx|asmx|cfc|cfm|shtml|htaccess|htpasswd|user\.ini|cgi|pl|py|rb|sh|bat|cmd|ps1|war|ear|cshtml|vbhtml)(?:[. ]+$|[;%\x00:/\\]|\.(?:jpe?g|png|gif|webp|txt|pdf|csv)$|$)
    | ::(\$data)\b
    """
)
_FILENAME_TRAVERSAL_OR_CMD_RE = re.compile(
    r"""(?ix)
      \.\.[/\\]
    | %2e%2e
    | %00 | \x00
    | \$\( | `[^`]+`
    | (?:[;|]|&&|\|\|)\s*(?:/(?:bin|usr|etc|tmp|var|dev|proc)\b|(?:sh|bash|dash|zsh|ksh|cmd|powershell|pwsh|cat|id|whoami|uname|curl|wget|nc|ncat|python[23]?|perl|php|ruby|awk|sed|chmod|chown|rm|cp|mv|nslookup|dig|ping|sleep|echo|env|printenv)\b)
    """
)
_STRICT_JSON_KEY_RE = re.compile(
    r"""(?ix)(?:["']?(?:__proto__|constructor\s*(?:\.|\[["']?prototype|["']\s*:\s*\{\s*["']prototype))["']?|(?:\.|\[)__proto__(?:\.|\]|$)|class\.module\.classloader|(?:^|[\[\."'])\$(?:where|function|accumulator|ne|gt|gte|lt|lte|nin|regex|expr)(?:$|[\]\."':]))"""
)
_RAW_CRLF_SPLIT_RE = re.compile(
    r"(?im)(?:\r\n|\n|\r)[ \t]*(?:set-cookie|location|content-length|transfer-encoding|x-forwarded-for)[ \t]*:|(?:\r\n|\n|\r)HTTP/1\.[01][ \t]+\d{3}|(?:\r\n|\n|\r)[ \t]*(?:rcpt[ \t]+to|mail[ \t]+from)[ \t]*:|(?:\r\n)[ \t]*data[ \t]*\r\n"
)
_DOUBLE_CRLF_BODY_SPLIT_RE = re.compile(
    r"(?i)(?:\r\n\r\n|\n\n)\s*(?:<(?:!doctype|html|head|body|script|svg|img|iframe|meta)\b|HTTP/1\.[01]\s+\d{3})"
)
_BODY_RESP_SMTP_SPLIT_RE = re.compile(
    r"(?im)(?:\r\n|\n|\r)HTTP/1\.[01][ \t]+\d{3}|(?:\r\n|\n|\r)[ \t]*(?:rcpt[ \t]+to|mail[ \t]+from)[ \t]*:|(?:\r\n)[ \t]*data[ \t]*\r\n"
)
_ANY_HDR_CRLF_SPLIT_RE = re.compile(
    r"(?m)(?:\r\n|\n|\r)[ \t]*[A-Za-z][A-Za-z0-9-]{1,40}[ \t]*:[ \t]*\S"
)
_UNICODE_CRLF_TRUNC_RE = re.compile(r"[\u560d\uff0d\u010d\u020d\u560a\uff0a\u010a\u020a]{2}|[\u560d\uff0d\u010d\u020d\u560a\uff0a\u010a\u020a]\s*[A-Za-z][A-Za-z0-9-]{1,32}\s*:")
_MARKDOWN_FENCE_RE = re.compile(r"```[\s\S]*?```|`[^`\r\n]{1,200}`")
_ACTIVE_DOM_TAG_SINK_RE = re.compile(
    r"""(?ix)
      <\s*(?:script|iframe|frame|frameset|object|embed|applet)\b(?:\s[^>]*)?>
    | <\s*(?:marquee|video|audio|img|svg|math|details|body|input|select|textarea|button|form|a|div|span|style|link|base|meta|source|track|table|td|p|h[1-6]|section|label|fieldset|xss|handler|listener|foreignobject|animate|animatetransform|animatemotion|set)\b[^>]*?\bon[a-z]{3,24}\s*=
    | <\s*style\b[^>]*>[\s\S]{0,600}(?:@keyframes[\s\S]{0,300}onanimation|expression\s*\(|javascript\s*:)
    | <\s*link\b[^>]*?\brel\s*=\s*["']?(?:stylesheet|import|preload)["']?[^>]*?\bhref\s*=\s*["']?\s*(?:https?:|//)
    | <\s*base\b[^>]*?\bhref\s*=\s*["']?\s*(?:https?:|//)
    | <\s*[a-z][a-z0-9:_-]*\b[^>]*?\b(?:href|src|action|data|xlink:href|formaction|poster|background)\s*=\s*["']?\s*(?:javascript|vbscript|livescript|data\s*:\s*(?:text/html|image/svg|application/xhtml))\s*:
    | <\s*[a-z][a-z0-9:_-]*\b[^>]*?\bsrcdoc\s*=
    | <!entity\b[^>]*\b(?:system|public)\b
    | <!doctype\b[^>]*\[[\s\S]{0,400}<!entity\b
    | <!doctype\b[^>]*\b(?:system|public)\b
    | <\s*(?:xi:include|[a-z0-9_-]+:include)\b[^>]*\bhref\s*=
    | xmlns(?::[a-z0-9_-]+)?\s*=\s*["']http://www\.w3\.org/2001/xinclude["']
    | <\s*xsl:(?:stylesheet|transform|include|import)\b
    """
)
_GQL_OP_RE = re.compile(r"^\s*(?:(?:query|mutation|subscription)(?:\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s*\([^)]*\))?\s*)?\{", re.I)
_GQL_STRING_LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_GQL_DANGEROUS_INTRO_RE = re.compile(r"\b(?:__schema|__type)\b")
_GQL_EXPLOIT_STR_RE = re.compile(
    r"""(?ix)
      <\s*(?:script|iframe|svg|marquee|video|audio|img|object|embed|link|base|style)\b
    | \bon[a-z]{3,24}\s*=
    | (?:java|vb)script\s*:
    | \b(?:union\s+(?:all\s+)?select|select\b.{1,40}\bfrom\b|sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|xp_cmdshell)\b
    | ['"]\s*(?:or|and|xor)\s+(?:\d+\s*=\s*\d+|['"]\w+['"]\s*=\s*['"]\w+['"])
    | \$\{\s*(?:jndi|env|sys|lower|upper)\b
    | \{\{[^}]*(?:__class__|__mro__|getruntime|\d+\s*\*\s*\d+)
    | \$\([^)]{1,80}\) | `(?:id|whoami|uname|cat|curl|wget|bash|sh)\b
    | (?:php|gopher|dict|phar|ldap|rmi|file|expect|netdoc)://
    | /etc/(?:passwd|shadow) | \.\./\.\./ | <!entity\b | <!doctype\b
    | 169\.254\.169\.254 | metadata\.google\.internal | 100\.100\.100\.200
    | __proto__ | constructor\.prototype | \$where\b | \$function\b
    """
)
_SSRF_URL_RE = re.compile(r"""(?i)\b([a-z][a-z0-9+.-]{1,12})://([^\s/?#'"<>]+)""")
_SSRF_DANGEROUS_SCHEMES: frozenset[str] = frozenset({
    "gopher", "dict", "file", "php", "phar", "jar", "netdoc", "expect", "iiop", "corba",
})
_SSRF_METADATA_HOSTS: frozenset[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.internal",
    "metadata.azure.com",
    "metadata.azure.internal",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "168.63.129.16",
    "100.100.100.200",
    "192.0.0.192",
    "fd00:ec2::254",
    "kubernetes.default.svc",
    "kubernetes.default.svc.cluster.local",
    "localtest.me",
    "lvh.me",
    "vcap.me",
})
_SSRF_FIXED_REBIND_RE = re.compile(r"(?i)(?:^|\.)(?:localtest\.me|lvh\.me|vcap\.me|1u\.ms|rbndr\.us)$")
_SSRF_WILDCARD_IP_DOMAIN_RE = re.compile(r"(?i)\.?(?:nip\.io|sslip\.io|xip\.io)$")
_SSRF_EMBEDDED_IPV4_RE = re.compile(r"(?i)(?:(?:\d{1,3}[.-]){3}\d{1,3}|0x[0-9a-f]{8})")
_SSRF_ALWAYS_BLOCK_V4: frozenset[ipaddress.IPv4Address] = frozenset({
    ipaddress.IPv4Address("169.254.169.254"),
    ipaddress.IPv4Address("169.254.170.2"),
    ipaddress.IPv4Address("100.100.100.200"),
    ipaddress.IPv4Address("168.63.129.16"),
})
_SSRF_EXACT_URL_RE = re.compile(r"""(?i)^\s*[a-z][a-z0-9+.-]{1,12}://[^\s"'<>]+\s*$""")
_SSRF_EXCLUDED_HEADER_ZONES: tuple[str, ...] = (
    "REQUEST_HEADERS:HOST",
    "REQUEST_HEADERS:ORIGIN",
    "REQUEST_HEADERS:REFERER",
    "REQUEST_HEADERS:X-FORWARDED-HOST",
    "REQUEST_HEADERS:X-ENVOY-EXTERNAL-ADDRESS",
    "REQUEST_HEADERS:X-REAL-IP",
    "REQUEST_HEADERS:USER-AGENT",
    "REQUEST_HEADERS:ACCEPT",
    "REQUEST_HEADERS:COOKIE",
    "REQUEST_HEADERS:AUTHORIZATION",
    "REQUEST_URI",
    "COOKIES:",
)
_SVG_EXT_SSRF_RE = re.compile(
    r"""(?is)<\s*svg\b.*?\b(?:xlink:href|href|src)\s*=\s*["']\s*(?:https?:|//|(?:file|gopher|dict|ldap|ldaps|ftp|jar|netdoc):)"""
)
_JSFUCK_RE = re.compile(r"(?=[!+\[\]()]{24,})(?=[!+\[\]()]*\[\])(?=[!+\[\]()]*!)(?=[!+\[\]()]*\+)[!+\[\]()]{24,}")
_JJENCODE_RE = re.compile(r"\$=~\[\];\s*\$=\{[^}]{20,}\}")
_URI_ATTR_BREAKOUT_RE = re.compile(r"""["']\s*[A-Za-z][A-Za-z0-9_:-]{0,24}\s*=\s*["']""")
_DANGEROUS_CLI_FLAG_RE = re.compile(
    r"""(?i)^--(?:upload-pack|receive-pack|exec|config|git-dir|work-tree|no-index|proxy-header|post-file|interactive|inspect|inspect-brk|prof-process|eval)(?:=|\s|$)"""
)
_STANDALONE_BACKTICK_CMD_RE = re.compile(
    r"""(?i)^\s*(?:[;&|($=<>'"]\s*)?`(?:cat|id|whoami|uname|curl|wget|nc|ncat|bash|sh|nslookup|dig|ping|sleep|env|printenv|ls|pwd|chmod|rm)\s+[^`\r\n]{1,120}`\s*(?:[;&|)'"]\s*)?$"""
)
_CRLF_KW_HINTS: tuple[str, ...] = ("set-cookie:", "location:", "content-length:", "transfer-encoding:", "rcpt to:", "mail from:", "http/1.")


class _PhpSerializeParser:
    """Bounded recursive-descent parser for PHP serialize() wire format."""

    __slots__ = ("s", "n", "pos", "has_object", "strings")

    def __init__(self, s: str) -> None:
        self.s = s
        self.n = len(s)
        self.pos = 0
        self.has_object = False
        self.strings: list[str] = []

    def _read_until(self, ch: str) -> str | None:
        idx = self.s.find(ch, self.pos)
        if idx == -1:
            return None
        out = self.s[self.pos : idx]
        self.pos = idx + 1
        return out

    def parse_value(self, depth: int = 0) -> bool:
        if depth > 12 or self.pos >= self.n:
            return False
        tag = self.s[self.pos]
        self.pos += 1
        if tag == "N":
            if self.pos < self.n and self.s[self.pos] == ";":
                self.pos += 1
                return True
            return False
        if self.pos >= self.n or self.s[self.pos] != ":":
            return False
        self.pos += 1

        if tag == "b":
            if self.pos + 1 < self.n and self.s[self.pos] in ("0", "1") and self.s[self.pos + 1] == ";":
                self.pos += 2
                return True
            return False
        if tag in ("i", "R", "r"):
            raw = self._read_until(";")
            return raw is not None and bool(re.fullmatch(r"-?\d+", raw))
        if tag == "d":
            raw = self._read_until(";")
            return raw is not None and bool(re.fullmatch(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|INF|-INF|NAN", raw))
        if tag == "s":
            len_s = self._read_until(":")
            if len_s is None or not len_s.isdigit():
                return False
            byte_len = int(len_s)
            if byte_len < 0 or byte_len > 65536:
                return False
            if self.pos >= self.n or self.s[self.pos] != '"':
                return False
            self.pos += 1
            # PHP counts UTF-8 byte lengths, while Python slices chars; match byte length when possible.
            rem = self.s[self.pos :]
            rem_bytes = rem.encode("utf-8", errors="replace")
            if len(rem_bytes) < byte_len + 2:
                return False
            try:
                val = rem_bytes[:byte_len].decode("utf-8")
            except UnicodeDecodeError:
                return False
            if rem_bytes[byte_len : byte_len + 2] != b'";':
                # Fallback to char-length match in case payload was already decoded/truncated on char boundary.
                if self.pos + byte_len + 2 <= self.n and self.s[self.pos + byte_len : self.pos + byte_len + 2] == '";':
                    val = self.s[self.pos : self.pos + byte_len]
                    self.pos += byte_len + 2
                else:
                    return False
            else:
                self.pos += len(val) + 2
            self.strings.append(val)
            return True
        if tag == "a":
            cnt_s = self._read_until(":")
            if cnt_s is None or not cnt_s.isdigit():
                return False
            cnt = int(cnt_s)
            if cnt < 0 or cnt > 512 or self.pos >= self.n or self.s[self.pos] != "{":
                return False
            self.pos += 1
            for _ in range(cnt):
                if not self.parse_value(depth + 1):
                    return False
                if not self.parse_value(depth + 1):
                    return False
            if self.pos >= self.n or self.s[self.pos] != "}":
                return False
            self.pos += 1
            return True
        if tag in ("O", "C"):
            self.has_object = True
            return False
        return False


def verify_php_serialized(text: str) -> VerifierVerdict:
    """Confirm PHP object gadgets (O:/C:) and suppress pure scalar serialized arrays/values."""
    s = text.strip()
    if len(s) < 6 or not _PHP_SER_START_RE.match(s):
        return _NONE_VERDICT
    if _PHP_OBJECT_GADGET_RE.search(s):
        # Validate that it really looks like O:<len>:"<class>" or C:<len>:"<class>"
        if re.search(r'(?:^|[;{}])(?:O|C):\d+:"[A-Za-z_\\][A-Za-z0-9_\\]{1,128}":\d+:', s):
            return VerifierVerdict("confirm_attack", "php_serialized_object_gadget", 0.999)
        return _NONE_VERDICT
    # Also accept common key=value wrapper only if not wrapped? Only suppress exact pure payloads.
    if s[0] not in ("a", "s", "i", "d", "b", "N"):
        return _NONE_VERDICT
    parser = _PhpSerializeParser(s)
    if not parser.parse_value(0) or parser.pos != parser.n or parser.has_object:
        return _NONE_VERDICT
    for sv in parser.strings:
        if _PHP_STRING_EXPLOIT_RE.search(sv):
            return VerifierVerdict("none", "php_serialized_scalar_contains_suspect_text", 0.0)
    return VerifierVerdict("suppress_benign", "php_serialized_scalar_only", 0.99)


class _MarkupSafetyParser(html.parser.HTMLParser):
    __slots__ = ("unsafe_reason",)

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.unsafe_reason = ""

    def _check_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.unsafe_reason:
            return
        t_low = tag.lower()
        t_short = t_low.rsplit(":", 1)[-1]
        if t_short in _DANGEROUS_TAGS or t_low.startswith(("xsl:", "xi:", "asp:")):
            self.unsafe_reason = f"dangerous_tag:{t_low}"
            return
        for k, v in attrs:
            kl = (k or "").lower()
            vl = (v or "").strip()
            if kl.startswith("on") and len(kl) >= 4:
                self.unsafe_reason = f"event_handler:{kl}"
                return
            if kl in {"srcdoc", "formaction"}:
                self.unsafe_reason = f"dangerous_attr:{kl}"
                return
            if kl == "http-equiv" and vl.lower() in {"refresh", "set-cookie", "content-security-policy"}:
                self.unsafe_reason = f"dangerous_meta:{vl.lower()}"
                return
            if kl in {"href", "src", "action", "data", "xlink:href", "poster", "background", "dynsrc", "lowsrc"}:
                if _DANGEROUS_URI_RE.match(vl):
                    self.unsafe_reason = f"dangerous_uri:{kl}"
                    return
            if kl == "style" and ("expression(" in vl.lower() or _DANGEROUS_URI_RE.search(vl) or "javascript:" in vl.lower()):
                self.unsafe_reason = "dangerous_style"
                return

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._check_attrs(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._check_attrs(tag, attrs)

    def handle_decl(self, decl: str) -> None:
        d_low = decl.strip().lower()
        if d_low and not d_low.startswith("doctype html"):
            self.unsafe_reason = f"xml_decl:{d_low[:24]}"
        elif "<!entity" in d_low or "[" in d_low:
            self.unsafe_reason = "doctype_entity"

    def handle_pi(self, data: str) -> None:
        d_low = data.strip().lower()
        if not d_low.startswith("xml "):
            self.unsafe_reason = f"pi:{d_low[:16]}"

    def unknown_decl(self, data: str) -> None:
        self.unsafe_reason = f"unknown_decl:{data[:16]}"


def verify_markup_safety(text: str) -> VerifierVerdict:
    """Two-sided DOM sink verifier: confirm active sinks outside code spans, soften clean markup."""
    if len(text) < 8 or "<" not in text or ">" not in text:
        return _NONE_VERDICT
    # First check active DOM sinks outside Markdown code fences/spans
    stripped_md = _MARKDOWN_FENCE_RE.sub(" ", text) if "`" in text else text
    if "<" in stripped_md and ">" in stripped_md:
        if _ACTIVE_DOM_TAG_SINK_RE.search(stripped_md[:16384]):
            return VerifierVerdict("confirm_attack", "active_dom_sink", 0.999)
    s = text.lstrip("\ufeff").strip()
    if not _MARKUP_TAG_HINT_RE.match(s):
        return _NONE_VERDICT
    if _MARKUP_ACTIVE_RAW_RE.search(s):
        return _NONE_VERDICT
    parser = _MarkupSafetyParser()
    try:
        parser.feed(s[:16384])
        parser.close()
    except Exception:
        return _NONE_VERDICT
    if parser.unsafe_reason:
        return _NONE_VERDICT
    return VerifierVerdict("soften_markup", "clean_markup_no_active_sinks", 0.90)


def verify_graphql_safety(text: str) -> VerifierVerdict:
    """Suppress benign GraphQL operations whose structure and string arguments are clean."""
    if "{" not in text or "}" not in text or len(text) < 5 or len(text) > 32768:
        return _NONE_VERDICT
    s = text.strip()
    if "{{" in s or "}}" in s:
        return _NONE_VERDICT
    if not _GQL_OP_RE.match(s):
        return _NONE_VERDICT
    if _GQL_DANGEROUS_INTRO_RE.search(s):
        return _NONE_VERDICT
    # Check balanced braces/parens outside string literals and bounded nesting depth
    depth = 0
    max_depth = 0
    p_depth = 0
    in_str = False
    esc = False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return _NONE_VERDICT
        elif ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth -= 1
            if p_depth < 0:
                return _NONE_VERDICT
    if in_str or depth != 0 or p_depth != 0 or max_depth < 1 or max_depth > 10:
        return _NONE_VERDICT
    # Inspect non-string code tokens strictly against GraphQL grammar characters
    code_only = _GQL_STRING_LIT_RE.sub('""', s)
    code_norm = re.sub(r"#[^\r\n]*", " ", code_only)
    code_norm = re.sub(r"\.\.\.", " ", code_norm)
    code_norm = re.sub(r"\b\d+\.\d+\b", "0", code_norm)
    if re.fullmatch(r'[A-Za-z0-9_${}()\[\]:,!=@\-\s"]+', code_norm) is None:
        return _NONE_VERDICT
    if "__" in re.sub(r"\b__typename\b", "typename", code_norm):
        return _NONE_VERDICT
    if re.search(r"\{\s*(?:\.\.\.\s*(?:on\s+)?)?[A-Za-z_][A-Za-z0-9_]*", code_only) is None:
        return _NONE_VERDICT
    is_explicit_op = bool(re.match(r"^(?:query|mutation|subscription)\b", s, re.I))
    if not is_explicit_op and max_depth < 2 and "(" not in code_only and len(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", code_norm)) < 2:
        return _NONE_VERDICT
    for m_str in _GQL_STRING_LIT_RE.finditer(s):
        sv = m_str.group(1)
        if sv and _GQL_EXPLOIT_STR_RE.search(sv):
            return _NONE_VERDICT
    return VerifierVerdict("suppress_benign", "clean_graphql_operation", 0.99)


def _parse_obfuscated_ip(host: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address | None, bool]:
    """Parse standard and obfuscated IPv4/IPv6 literals; returns (ip_or_none, was_obfuscated)."""
    h = host.strip().strip("[]").lower()
    if not h:
        return None, False
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped, True
        return ip, False
    except ValueError:
        pass
    # Pure integer/hex/octal IPv4 (e.g., 2130706433, 0x7f000001, 017700000001, 127.1, 0177.0.0.1)
    if re.fullmatch(r"0x[0-9a-f]+", h):
        val = int(h, 16)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val), True
    if re.fullmatch(r"0[0-7]+", h) and len(h) >= 8:
        val = int(h, 8)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val), True
    if h.isdigit() and len(h) >= 7:
        val = int(h, 10)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val), True
    if re.fullmatch(r"[0-9a-fx.]+", h):
        parts = h.split(".")
        if 1 <= len(parts) <= 4 and all(parts):
            vals: list[int] = []
            was_obf = len(parts) < 4
            ok = True
            for part in parts:
                if part.startswith("0x"):
                    if len(part) <= 2 or not re.fullmatch(r"0x[0-9a-f]+", part):
                        ok = False
                        break
                    vals.append(int(part, 16))
                    was_obf = True
                elif part.startswith("0") and len(part) > 1:
                    if not re.fullmatch(r"0[0-7]+", part):
                        ok = False
                        break
                    vals.append(int(part, 8))
                    was_obf = True
                elif part.isdigit():
                    vals.append(int(part, 10))
                else:
                    ok = False
                    break
            if ok:
                if len(vals) == 1 and 0 <= vals[0] <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(vals[0]), True
                if len(vals) == 2 and 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFFFFFF:
                    return ipaddress.IPv4Address((vals[0] << 24) | vals[1]), True
                if len(vals) == 3 and 0 <= vals[0] <= 0xFF and 0 <= vals[1] <= 0xFF and 0 <= vals[2] <= 0xFFFF:
                    return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2]), True
                if len(vals) == 4 and all(0 <= v <= 0xFF for v in vals):
                    return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]), was_obf
        try:
            packed = socket.inet_aton(h)
            return ipaddress.IPv4Address(packed), True
        except OSError:
            pass
    return None, False


def verify_ssrf_target(zone: str, text: str) -> VerifierVerdict:
    """RFC 3986/4291 SSRF verifier for URL-bearing input parameters (never Host/Origin/Referer)."""
    if "://" not in text:
        return _NONE_VERDICT
    z_up = (zone or "").upper()
    if z_up.startswith("B64_DECODED:"):
        z_up = z_up[12:]
    elif z_up.startswith("DATA_URI_DECODED:"):
        z_up = z_up[17:]
    if any(z_up.startswith(pref) for pref in _SSRF_EXCLUDED_HEADER_ZONES):
        return _NONE_VERDICT
    is_exact_url = bool(_SSRF_EXACT_URL_RE.match(text))
    for m in _SSRF_URL_RE.finditer(text[:4096]):
        scheme = m.group(1).lower()
        authority = m.group(2)
        if scheme in _SSRF_DANGEROUS_SCHEMES:
            return VerifierVerdict("confirm_attack", f"ssrf_dangerous_scheme:{scheme}", 0.999)
        if scheme not in {"http", "https", "ftp", "ldap", "ldaps"}:
            continue
        # Strip userinfo (user:pass@host) and port cleanly
        host_part = authority.rsplit("@", 1)[-1]
        if host_part.startswith("["):
            end_b = host_part.find("]")
            host = host_part[: end_b + 1] if end_b != -1 else host_part
        else:
            host = host_part.split(":", 1)[0]
        host_low = host.strip().lower().rstrip(".")
        if not host_low:
            continue
        host_unbracket = host_low.strip("[]")
        if host_low in _SSRF_METADATA_HOSTS or host_unbracket in _SSRF_METADATA_HOSTS:
            return VerifierVerdict("confirm_attack", "ssrf_cloud_metadata", 0.999)
        if _SSRF_FIXED_REBIND_RE.search(host_low):
            return VerifierVerdict("confirm_attack", "ssrf_dns_rebind_localhost", 0.999)
        m_wc = _SSRF_WILDCARD_IP_DOMAIN_RE.search(host_low)
        if m_wc:
            sub = host_low[: m_wc.start()]
            for m_ip in _SSRF_EMBEDDED_IPV4_RE.finditer(sub):
                cand = m_ip.group(0).replace("-", ".")
                ip_rb, _ = _parse_obfuscated_ip(cand)
                if ip_rb is not None and not ip_rb.is_global:
                    return VerifierVerdict("confirm_attack", "ssrf_dns_rebind_non_global", 0.999)
        ip, was_obf = _parse_obfuscated_ip(host_low)
        if ip is not None and not ip.is_global:
            if (
                was_obf
                or is_exact_url
                or isinstance(ip, ipaddress.IPv6Address)
                or ip in _SSRF_ALWAYS_BLOCK_V4
            ):
                return VerifierVerdict("confirm_attack", "ssrf_non_global_ip", 0.999)
        elif is_exact_url and host_low == "localhost":
            return VerifierVerdict("confirm_attack", "ssrf_localhost_target", 0.995)
    return _NONE_VERDICT


def verify_strict_zone_invariants(zone: str, text: str) -> VerifierVerdict:
    """Confirm deterministic attacks that violate strict HTTP zone invariants."""
    if not text:
        return _NONE_VERDICT
    z_up = (zone or "").upper()
    if z_up.startswith("B64_DECODED:"):
        z_up = z_up[12:]
    elif z_up.startswith("DATA_URI_DECODED:"):
        z_up = z_up[17:]
    if z_up.startswith("MULTIPART_MISMATCH:"):
        return VerifierVerdict("confirm_attack", "multipart_mime_or_magic_spoofing", 0.999)
    if z_up.startswith("MULTIPART_FILENAME:"):
        if _EXEC_FILENAME_EXT_RE.search(text):
            return VerifierVerdict("confirm_attack", "multipart_executable_filename", 0.999)
        if _FILENAME_TRAVERSAL_OR_CMD_RE.search(text):
            return VerifierVerdict("confirm_attack", "multipart_filename_traversal_or_cmd", 0.998)
        if _URI_ATTR_BREAKOUT_RE.search(text):
            return VerifierVerdict("confirm_attack", "uri_or_filename_attr_breakout", 0.998)
    elif z_up.startswith("REQUEST_URI"):
        path_only = text.split("?", 1)[0]
        if _URI_ATTR_BREAKOUT_RE.search(path_only):
            return VerifierVerdict("confirm_attack", "uri_or_filename_attr_breakout", 0.998)
    elif z_up.startswith("JSON_KEY:"):
        key_path = z_up.split(":", 1)[1]
        if _STRICT_JSON_KEY_RE.search(text) or _STRICT_JSON_KEY_RE.search(key_path):
            return VerifierVerdict("confirm_attack", "dangerous_json_key", 0.999)
    if z_up.startswith(("MULTIPART:", "DATA_URI_DECODED:")) or (zone or "").upper().startswith("DATA_URI_DECODED:"):
        if "<svg" in text.lower() and _SVG_EXT_SSRF_RE.search(text):
            return VerifierVerdict("confirm_attack", "svg_upload_external_ssrf", 0.998)
    if ("[" in text or "$=~" in text) and (_JSFUCK_RE.search(text) or _JJENCODE_RE.search(text)):
        return VerifierVerdict("confirm_attack", "non_alnum_js_obfuscation", 0.999)
    if (
        text.startswith("--")
        and len(text) <= 256
        and z_up.startswith(("ARGS_GET:", "ARGS_POST:", "BODY:", "QUERY_STRING"))
        and _DANGEROUS_CLI_FLAG_RE.match(text)
    ):
        return VerifierVerdict("confirm_attack", "cli_flag_injection", 0.997)
    if (
        "`" in text
        and "```" not in text
        and len(text) <= 256
        and z_up.startswith(("ARGS_", "XML:", "XML_ATTR:", "COOKIES:", "REQUEST_URI", "REQUEST_HEADERS:", "REQUEST_BODY", "BODY:"))
        and _STANDALONE_BACKTICK_CMD_RE.match(text)
    ):
        return VerifierVerdict("confirm_attack", "backtick_command_substitution", 0.998)
    if z_up.startswith(("REQUEST_HEADERS:", "COOKIES:", "ARGS_", "QUERY_STRING", "REQUEST_URI", "BODY:", "XML:", "XML_ATTR:", "MULTIPART:", "REQUEST_BODY", "GRAPHQL_ARG:")):
        is_body_like = z_up.startswith(("BODY:", "XML:", "XML_ATTR:", "ARGS_POST:", "MULTIPART:", "REQUEST_BODY", "GRAPHQL_ARG:"))
        chk_t = _MARKDOWN_FENCE_RE.sub(" ", text) if (is_body_like and "```" in text) else text
        t_low = chk_t.lower()
        if ("utf-7" in t_low or "+adw" in t_low) and re.search(
            r"""(?ix)<\?xml[^>]{0,120}\bencoding\s*=\s*["']?utf-7\b|\+ADw-(?:!DOCTYPE|!ENTITY|script|iframe|svg|img|body)\b|\+ADwAIQ-(?:DOCTYPE|ENTITY)\b""",
            chk_t,
        ):
            return VerifierVerdict("confirm_attack", "utf7_encoding_bypass", 0.999)
        if any(
            k in t_low
            for k in (
                "..", "\\\\", "web-inf", "meta-inf", "php://", "expect://", "phar://", "zip://",
                "/etc/", "/proc/", "compress.", "win.ini", "system.ini", "boot.ini", "inetpub",
                "ntuser.dat", "kubernetes.io", "bash_history",
            )
        ) and re.search(
            r"""(?ix)(?:(?:\.\.[/\\]|^|[\s"'=:]|file:/)[^\s"'<>]{0,120}?(?:etc[/\\](?:passwd|shadow|issue|hosts|group|hostname|fstab|sudoers|crontab|my\.cnf|resolv\.conf|ssh[/\\]|nginx[/\\]|apache2[/\\]|httpd[/\\]|pam\.d[/\\]|security[/\\])|proc[/\\](?:self|\d+)[/\\](?:environ|cmdline|maps|mounts|status|fd|cgroup|net)|windows[/\\](?:win\.ini|system\.ini|debug[/\\]|repair[/\\]|panther[/\\]|system32[/\\])|boot\.ini|inetpub[/\\]|ntuser\.dat|(?:web-inf|meta-inf)[/\\](?:web\.xml|classes|lib|manifest\.mf|application\.properties)|root[/\\]\.(?:ssh|bash_history|kube|aws)|var[/\\]run[/\\]secrets[/\\]kubernetes\.io[/\\])|(?:^|[\s"'=])\\\\[A-Za-z0-9:._-]+\\[A-Za-z]\$\\|(?:^|[\s"'=])(?:php://(?:filter|input|fd|memory|temp)|expect://|phar://|zip://|compress\.(?:zlib|bzip2)://))""",
            chk_t,
        ):
            return VerifierVerdict("confirm_attack", "lfi_os_path_traversal", 0.999)
        if (
            z_up.startswith(("ARGS_GET:", "QUERY_STRING", "REQUEST_URI", "MULTIPART_FILENAME:"))
            or (z_up.startswith("ARGS_POST:") and not any(c.isspace() for c in text))
        ) and ".." in text and (
            re.search(r"(?:\.\.[/\\]){2,}", text)
            or (z_up.startswith("REQUEST_URI") and re.search(r"(?:^|[/\\])\.\.(?:[/\\;]|$)", text))
        ):
            return VerifierVerdict("confirm_attack", "directory_traversal", 0.998)
        if "?.(" in chk_t and re.search(r"(?i)\b(?:alert|confirm|prompt|eval|Function)\s*\?\.\s*\(", chk_t):
            return VerifierVerdict("confirm_attack", "js_optional_chain_sink", 0.998)
        if "(" in chk_t and "{" in chk_t:
            for m_ss in re.finditer(r"\(\s*\)\s*\{(?:[^}]{0,160}[;\r\n}][^}]{0,40}|\s*\([A-Za-z0-9_]+\)\s*=>)", chk_t, re.S):
                prev = chk_t[: m_ss.start()]
                if prev and (prev[-1].isalnum() or prev[-1] in "_$"):
                    continue
                if prev.rstrip().lower().endswith("function"):
                    continue
                matched = m_ss.group(0)
                after = chk_t[m_ss.end() :]
                has_sep = ";" in matched or "=>" in matched
                has_redir = bool(after) and (after[0] in ">;|&$(/ \t" or after[0].isalpha())
                if has_sep or has_redir:
                    return VerifierVerdict("confirm_attack", "shellshock_func_def", 0.999)
        if _UNICODE_CRLF_TRUNC_RE.search(text):
            return VerifierVerdict("confirm_attack", "crlf_unicode_truncation_splitting", 0.999)
        if "\r" in text or "\n" in text:
            if is_body_like:
                chk_text = chk_t
                chk_low = chk_text.lower()
                if any(h in chk_low for h in ("http/1.", "rcpt to:", "mail from:", "data\r\n")) and _BODY_RESP_SMTP_SPLIT_RE.search(chk_text):
                    return VerifierVerdict("confirm_attack", "crlf_header_or_smtp_splitting", 0.999)
            else:
                if _DOUBLE_CRLF_BODY_SPLIT_RE.search(text):
                    return VerifierVerdict("confirm_attack", "crlf_response_body_splitting", 0.999)
                if any(h in t_low for h in _CRLF_KW_HINTS) and _RAW_CRLF_SPLIT_RE.search(text):
                    return VerifierVerdict("confirm_attack", "crlf_header_or_smtp_splitting", 0.999)
                if _ANY_HDR_CRLF_SPLIT_RE.search(text):
                    if z_up.startswith(("ARGS_GET:", "QUERY_STRING")) and "{" in text and verify_graphql_safety(text).action == "suppress_benign":
                        return _NONE_VERDICT
                    return VerifierVerdict("confirm_attack", "crlf_header_injection", 0.999)
    return _NONE_VERDICT


def verify_leaf(zone: str, text: str) -> VerifierVerdict:
    """Run all deterministic structural verifiers on a canonicalized payload leaf."""
    if not text:
        return _NONE_VERDICT
    strict = verify_strict_zone_invariants(zone, text)
    if strict.action != "none":
        return strict
    ssrf_v = verify_ssrf_target(zone, text)
    if ssrf_v.action != "none":
        return ssrf_v
    php_v = verify_php_serialized(text)
    if php_v.action != "none":
        return php_v
    gql_v = verify_graphql_safety(text)
    if gql_v.action != "none":
        return gql_v
    if "<" in text and ">" in text:
        mk_v = verify_markup_safety(text)
        if mk_v.action != "none":
            return mk_v
    return _NONE_VERDICT
