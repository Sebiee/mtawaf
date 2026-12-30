"""Repeatable offline multi-step HackerOne disclosed-report blind benchmark (`mtawaf bench-h1`).

Strictly static parsing (zero execution of anything from write-ups, zero network calls to report
targets). Supports both legacy `extracted_requests.jsonl` and chronological `extracted_chains.jsonl`.
"""

from __future__ import annotations

import ast
import collections
import csv
import ipaddress
import json
import re
import shlex
import time
import urllib.parse
from pathlib import Path
from typing import Any

from mtawaf.engines.payload_ml import OnnxBytePayloadModel, PayloadMlEngine, should_inspect_leaf
from mtawaf.normalizer import extract_bearer_principal, extract_hashed_session_id, extract_payload_leaves
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import CorazaSignal, DecisionTier, RequestEvent

ALERT_PLUS = {DecisionTier.ALERT, DecisionTier.STEP_UP, DecisionTier.THROTTLE, DecisionTier.BLOCK}
HARD_ACTION = {DecisionTier.STEP_UP, DecisionTier.THROTTLE, DecisionTier.BLOCK}

ID_RE = re.compile(r"reports/(\d+)")
FENCE_RE = re.compile(
    r"```(?:(?!(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|curl)\b)[a-zA-Z0-9_+-]*[ \t]*\n)?(.*?)```",
    re.S,
)
HTTP_START_RE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*|https?://\S+)\s+HTTP/[0-9.]+",
    re.M,
)
HTTP_RESP_RE = re.compile(r"^HTTP/[0-9.]+\s+(\d{3})\b[^\n]*", re.M)
CURL_LINE_RE = re.compile(r"(?:^|\n)\s*\$?\s*(curl\s+[^\n]*(?:\\\s*\n[^\n]*)*)", re.M)
URL_RE = re.compile(r"https?://[^\s<>\"'`]{6,8192}")
_SQLMAP_PAYLOAD_RE = re.compile(r"(?m)^\s*Payload:\s*(.+)$")
_EXPLOIT_BLOCK_HINT_RE = re.compile(
    r"(?i)(?:\{\{[^}]{4,}\}\}|<\s*(?:script|svg|iframe)\b|\bon(?:error|load|focus|mouseover)\s*=|rcpt\s+to\s*:|union\s+(?:all\s+)?select|\bsleep\s*\(|\bpg_sleep\s*\(|waitfor\s+delay)"
)
_KV_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]{1,48})=([^\r\n]+?)\s*$")
_PLACEHOLDER_HOST_RE = re.compile(r"<(?:EXAMPLE_SERVER|HOST|TARGET|DOMAIN|YOUR[_-]?(?:DOMAIN|HOST))>", re.I)
_URL_REDACTED_HOST_RE = re.compile(r"(https?://)([A-Za-z0-9.-]*\u2588+[A-Za-z0-9.\u2588-]*)")
WAF_BYPASS_RE = re.compile(
    r"\b(waf|cloudflare|akamai|modsecurity|mod_security|imperva|incapsula|aws\s*waf|fastly|bypass|filter|sanitiz|evasion|evad)\b",
    re.I,
)
EXPLICIT_WAF_RE = re.compile(
    r"\b(waf|cloudflare|akamai|modsecurity|mod_security|imperva|incapsula|aws\s*waf|fastly)\b",
    re.I,
)
DANGEROUS_SCHEMES_RE = re.compile(r"(?i)(?:file|gopher|dict|php|phar|ldap|ldaps|rmi|expect|data|javascript):")
EXPLOIT_META_CHARS = ("'", '"', "<", ">", ";", "`", "$", "{", "}", "|", "..", "%", "\\", "\r", "\n")
OOB_SSRF_HINT_RE = re.compile(
    r"(?i)(?:oastify|oast\.|interact\.sh|interactsh|burpcollaborator|dnslog|requestbin|webhook\.site|ngrok|169\.254\.169\.254|metadata\.google|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|file://|gopher://|dict://)"
)
MINIMAL_SQL_KEYWORDS_RE = re.compile(
    r"(?i)\b(?:union\s+select|select\b.*\bfrom|sleep\s*\(|benchmark\s*\(|pg_sleep|waitfor\s+delay|extractvalue|updatexml|information_schema|or\s+1\s*=\s*1|and\s+1\s*=\s*1)\b"
)

NOISE_DOMAINS = (
    "hackerone.com",
    "hackerone-user-content.com",
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "imgur.com",
    "i.imgur.com",
    "youtube.com",
    "youtu.be",
    "owasp.org",
    "cwe.mitre.org",
    "portswigger.net",
    "developer.mozilla.org",
    "w3.org",
    "twitter.com",
    "x.com",
    "medium.com",
    "stackoverflow.com",
    "cve.mitre.org",
    "nvd.nist.gov",
    "wikipedia.org",
    "docs.google.com",
    "drive.google.com",
    "postimg.cc",
    "prnt.sc",
    "vimeo.com",
    "streamable.com",
    # OOB callback listeners & doc placeholder hosts (target request Host filter only)
    "oastify.com",
    "burpcollaborator.net",
    "interact.sh",
    "interactsh.com",
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "canarytokens.com",
    "dnslog.cn",
    "bxss.me",
    "ngrok.io",
    "ngrok-free.app",
    "example.target",
)

DEFAULT_SAMPLE_QUOTAS: dict[str, int] = {
    "waf_bypass": 95,
    "sqli": 75,
    "xss": 70,
    "ssrf": 70,
    "path_traversal": 65,
    "cmdi_rce": 70,
    "crlf_smuggling": 55,
    "xxe_ssti_deser": 60,
    "idor_auth": 65,
}


def macro_bucket(vt: str, title: str) -> str:
    vl = vt.lower()
    tl = title.lower()
    if any(
        k in vl
        for k in (
            "memory corruption",
            "use after free",
            "buffer over-read",
            "out-of-bounds",
            "heap",
            "stack overflow",
            "integer overflow",
            "double free",
            "null pointer",
            "buffer overflow",
            "classic buffer",
            "type confusion",
        )
    ):
        return "D_non_http_or_oob"
    a_vts = (
        "cross-site scripting",
        "xss",
        "sql injection",
        "server-side request forgery",
        "ssrf",
        "path traversal",
        "directory traversal",
        "command injection",
        "os command",
        "code injection",
        "crlf",
        "http request smuggling",
        "request smuggling",
        "http response splitting",
        "xml external entities",
        "xxe",
        "xml injection",
        "server-side template injection",
        "ssti",
        "template injection",
        "deserialization",
        "open redirect",
        "ldap injection",
        "xpath injection",
        "nosql",
        "el injection",
        "expression language",
        "file inclusion",
        "unrestricted upload",
        "improper neutralization",
        "format string",
        "header injection",
        "type juggling",
        "prototype pollution",
    )
    if any(k in vl for k in a_vts):
        return "A_http_payload_protocol"
    b_vts = (
        "idor",
        "insecure direct object",
        "improper access control",
        "missing authorization",
        "incorrect authorization",
        "missing authentication",
        "improper authentication",
        "authentication bypass",
        "broken authentication",
        "improper restriction of authentication attempts",
        "brute force",
        "cross-site request forgery",
        "csrf",
        "privilege escalation",
        "uncontrolled resource consumption",
        "denial of service",
        "resource exhaustion",
        "session fixation",
        "insufficient session expiration",
        "account takeover",
        "race condition",
        "insufficiently protected credentials",
    )
    if any(k in vl for k in b_vts):
        return "B_http_stateful_auth_abuse"
    c_vts = (
        "business logic",
        "clickjacking",
        "ui redressing",
        "cors",
        "cross-origin",
        "same-origin",
        "violation of secure design",
        "privacy violation",
        "trust boundary",
        "client-side",
        "tabnabbing",
        "open url",
    )
    if any(k in vl for k in c_vts):
        return "C_business_logic_browser"
    d_vts = (
        "cryptograph",
        "cleartext storage",
        "cleartext transmission",
        "information disclosure",
        "information exposure",
        "misconfiguration",
        "security misconfiguration",
        "improper certificate",
        "weak password",
        "hard-coded",
        "insufficient logging",
        "exposure of sensitive",
        "debug",
    )
    if any(k in vl for k in d_vts):
        return "D_non_http_or_oob"
    if any(
        k in tl
        for k in (
            "xss", "sqli", "sql injection", "ssrf", "rce", "command injection", "code execution",
            "lfi", "rfi", "path traversal", "directory traversal", "xxe", "ssti", "template injection",
            "request smuggling", "crlf", "deserialization", "open redirect", "header injection",
            "prototype pollution", "nosql", "ldap injection", "cache poisoning", "host header",
            "waf", "bypass filter", "ognl", "jndi", "log4j", "spel", "upload",
        )
    ):
        return "A_http_payload_protocol"
    if any(
        k in tl
        for k in (
            "idor", "bola", "csrf", "privilege escalation", "auth bypass", "authentication bypass",
            "account takeover", "2fa", "mfa", "otp", "rate limit", "brute force", "dos",
            "denial of service", "race condition", "unauthorized", "unauthenticated",
            "access control", "permission",
        )
    ):
        return "B_http_stateful_auth_abuse"
    if any(
        k in tl
        for k in (
            "clickjack", "cors", "postmessage", "sop", "business logic", "price", "coupon",
            "checkout", "subdomain takeover", "dangling dns", "spf", "dmarc",
        )
    ):
        return "C_business_logic_browser"
    return "D_non_http_or_oob"


def stratum_for(vt: str, title: str, bucket: str) -> str | None:
    vl = vt.lower()
    tl = title.lower()
    if bucket == "A_http_payload_protocol" and WAF_BYPASS_RE.search(tl):
        if any(
            k in tl
            for k in (
                "waf", "cloudflare", "akamai", "modsecurity", "mod_security", "imperva",
                "incapsula", "aws waf", "fastly", "filter", "sanitiz", "xss", "sqli", "sql",
                "ssrf", "rce", "traversal", "smuggl", "crlf", "xxe", "ssti", "deser",
                "command", "bypass",
            )
        ):
            return "waf_bypass"
    if "sql injection" in vl or ("sqli" in tl and bucket == "A_http_payload_protocol"):
        return "sqli"
    if "cross-site scripting" in vl or "xss" in vl:
        return "xss"
    if "server-side request forgery" in vl or "ssrf" in vl:
        return "ssrf"
    if "path traversal" in vl or "directory traversal" in vl or "file inclusion" in vl:
        return "path_traversal"
    if "command injection" in vl or "code injection" in vl or "os command" in vl:
        return "cmdi_rce"
    if "request smuggling" in vl or "crlf" in vl or "response splitting" in vl or "smuggling" in tl:
        return "crlf_smuggling"
    if any(k in vl for k in ("xxe", "xml external", "template injection", "ssti", "deserialization")) or any(
        k in tl for k in ("xxe", "ssti", "deserialization", "jndi", "log4j", "ognl")
    ):
        return "xxe_ssti_deser"
    if "idor" in vl or "insecure direct object" in vl or "improper access control" in vl or "improper authentication" in vl:
        return "idor_auth"
    return None


def sample_h1_csv(
    csv_path: str | Path,
    *,
    quotas: dict[str, int] | None = None,
    seed_sample_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Deterministically build a stratified sample, preserving all seed IDs as a subset."""
    qmap = dict(quotas or DEFAULT_SAMPLE_QUOTAS)
    rows_by_id: dict[int, dict[str, Any]] = {}
    stratum_pools: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    with Path(csv_path).open("r", encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            m = ID_RE.search(row.get("link") or "")
            if not m:
                continue
            rid = int(m.group(1))
            vt = (row.get("vuln_type") or "").strip()
            title = (row.get("title") or "").strip()
            program = (row.get("program") or "").strip()
            try:
                upvotes = int(float(row.get("upvotes") or 0))
            except ValueError:
                upvotes = 0
            try:
                bounty = float(row.get("bounty") or 0.0)
            except ValueError:
                bounty = 0.0
            bucket = macro_bucket(vt, title)
            stratum = stratum_for(vt, title, bucket)
            item = {
                "id": rid,
                "program": program,
                "title": title,
                "vuln_type": vt,
                "upvotes": upvotes,
                "bounty": bounty,
                "bucket": bucket,
                "stratum": stratum,
            }
            rows_by_id[rid] = item
            if stratum:
                stratum_pools[stratum].append(item)

    def _sort_key(st: str, r: dict[str, Any]) -> tuple[int, int, float, int]:
        if st == "waf_bypass":
            is_exp = 1 if EXPLICIT_WAF_RE.search(r["title"]) else 0
            return (-is_exp, -r["upvotes"], -r["bounty"], -r["id"])
        if st == "xss":
            is_dom = 1 if "dom" in r["vuln_type"].lower() or "dom xss" in r["title"].lower() else 0
            return (is_dom, -r["upvotes"], -r["bounty"], -r["id"])
        return (0, -r["upvotes"], -r["bounty"], -r["id"])

    sample: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    picked_per_stratum: collections.Counter[str] = collections.Counter()

    # Keep all prior seed IDs first so frozen comparisons remain exact subsets.
    if seed_sample_path and Path(seed_sample_path).exists():
        for prev in json.loads(Path(seed_sample_path).read_text(encoding="utf-8")):
            rid = int(prev["id"])
            if rid in seen_ids:
                continue
            item = rows_by_id.get(rid, prev)
            seen_ids.add(rid)
            sample.append(item)
            if item.get("stratum"):
                picked_per_stratum[str(item["stratum"])] += 1

    for st, q in qmap.items():
        pool = sorted(stratum_pools.get(st, []), key=lambda x, s=st: _sort_key(s, x))
        for r in pool:
            if picked_per_stratum[st] >= q:
                break
            if r["id"] in seen_ids:
                continue
            seen_ids.add(r["id"])
            sample.append(r)
            picked_per_stratum[st] += 1

    return sample


def _clean_text(doc: dict[str, Any]) -> str:
    parts: list[str] = []
    if doc.get("vulnerability_information"):
        parts.append(str(doc["vulnerability_information"]))
    for s in doc.get("summaries") or []:
        if isinstance(s, dict) and s.get("content"):
            parts.append(str(s["content"]))
    return "\n\n".join(parts).replace("\r\n", "\n")


def _clean_url_tail(u: str) -> str:
    s = u.rstrip(".,;:!?'\"")
    while s.endswith(")") and s.count(")") > s.count("("):
        s = s[:-1]
    while s.endswith("]") and s.count("]") > s.count("["):
        s = s[:-1]
    return s.rstrip(".,;:!?'\"")


def _normalize_extracted_host(host: str) -> str:
    h = (host or "").strip()
    if not h:
        return "target.example"
    h = h.replace(":<PORT>", ":8080").replace(":<port>", ":8080")
    h = _PLACEHOLDER_HOST_RE.sub("example.target", h)
    if "\u2588" in h:
        port_sfx = ""
        if ":" in h and not h.startswith("["):
            h_main, port_num = h.rsplit(":", 1)
            if port_num.isdigit():
                h = h_main
                port_sfx = f":{port_num}"
        h = re.sub(r"\u2588+", "redacted", h)
        if "." not in h:
            h = f"{h}.target"
        h = f"{h}{port_sfx}"
    return h[:128]


def _is_noise_url(host: str, path: str, query: str) -> bool:
    hl = _normalize_extracted_host(host).lower().split(":", 1)[0]
    if not hl or "." not in hl:
        return True
    if any(hl == d or hl.endswith("." + d) for d in NOISE_DOMAINS):
        return True
    if hl in ("example.com", "www.example.com", "example.org") and path in ("", "/") and not query:
        return True
    return False


def _parse_response_chunk(chunk: str) -> tuple[int, list[list[str]], str]:
    head, sep, body = chunk.partition("\n\n")
    lines = head.split("\n")
    if not lines:
        return 0, [], ""
    m = HTTP_RESP_RE.match(lines[0].strip())
    if not m:
        return 0, [], ""
    status = int(m.group(1))
    headers: list[list[str]] = []
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k = k.strip()
        if not k or " " in k or len(k) > 64:
            continue
        headers.append([k, v.lstrip(" ")])
    return status, headers, (body[:16384] if sep else "")


def _parse_raw_http_block(block: str, base_offset: int = 0) -> list[tuple[int, dict[str, Any]]]:
    out: list[tuple[int, dict[str, Any]]] = []
    matches = list(HTTP_START_RE.finditer(block))
    for i, m in enumerate(matches):
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(block)
        chunk = block[start:end].strip()
        resp_status = 0
        resp_headers: list[list[str]] = []
        resp_body = ""
        resp_m = re.search(r"\nHTTP/[0-9.]+\s+\d{3}\b", chunk)
        if resp_m:
            resp_chunk = chunk[resp_m.start() + 1 :].strip()
            chunk = chunk[: resp_m.start()].strip()
            resp_status, resp_headers, resp_body = _parse_response_chunk(resp_chunk)

        head, sep, body = chunk.partition("\n\n")
        lines = head.split("\n")
        if not lines:
            continue
        req_line = lines[0].strip().split()
        if len(req_line) < 2:
            continue
        method = req_line[0].upper()
        raw_target = req_line[1]
        if raw_target.startswith(("http://", "https://")):
            pu = urllib.parse.urlsplit(raw_target)
            host_from_url = pu.netloc
            path = pu.path or "/"
            query = pu.query
        else:
            host_from_url = ""
            path, _, query = raw_target.partition("?")
            path = path or "/"

        headers: list[list[str]] = []
        host = host_from_url
        cl_count = 0
        te_count = 0
        for ln in lines[1:]:
            if ":" not in ln:
                continue
            k, v = ln.split(":", 1)
            k = k.strip()
            v = v.lstrip(" ")
            if not k or " " in k or len(k) > 64:
                continue
            kl = k.lower()
            if kl == "host" and v.strip():
                host = v.strip()
            elif kl == "content-length":
                cl_count += 1
            elif kl == "transfer-encoding":
                te_count += 1
            headers.append([k, v])

        if not host:
            host = "target.example"
        host = _normalize_extracted_host(host)
        if _is_noise_url(host, path, query) and not (cl_count > 1 or te_count > 1 or (cl_count >= 1 and te_count >= 1)):
            continue
        body_clean = body[:16384] if sep else ""
        if not headers and path == "/" and not query and not body_clean:
            continue
        out.append(
            (
                base_offset + start,
                {
                    "extractor": "raw_http",
                    "method": method,
                    "host": host[:128],
                    "path": path[:2048],
                    "query": query[:2048],
                    "headers": headers,
                    "body": body_clean,
                    "has_smuggling_headers": (cl_count > 1) or (te_count > 1) or (cl_count >= 1 and te_count >= 1),
                    "resp_status": resp_status,
                    "resp_headers": resp_headers,
                    "resp_body": resp_body,
                },
            )
        )
    return out


def _parse_curl(cmd: str) -> dict[str, Any] | None:
    joined = re.sub(r"\\\s*\n\s*", " ", cmd).strip()
    try:
        toks = shlex.split(joined, comments=False)
    except ValueError:
        return None
    if not toks or toks[0] != "curl":
        return None
    method = ""
    headers: list[list[str]] = []
    data_parts: list[str] = []
    url = ""
    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ("-X", "--request") and i + 1 < len(toks):
            method = toks[i + 1].upper()
            i += 2
        elif t in ("-H", "--header") and i + 1 < len(toks):
            hv = toks[i + 1]
            if ":" in hv:
                k, v = hv.split(":", 1)
                headers.append([k.strip(), v.lstrip(" ")])
            i += 2
        elif t in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form") and i + 1 < len(toks):
            data_parts.append(toks[i + 1])
            i += 2
        elif t in ("-A", "--user-agent") and i + 1 < len(toks):
            headers.append(["User-Agent", toks[i + 1]])
            i += 2
        elif t in ("-b", "--cookie") and i + 1 < len(toks):
            headers.append(["Cookie", toks[i + 1]])
            i += 2
        elif t in ("-e", "--referer") and i + 1 < len(toks):
            headers.append(["Referer", toks[i + 1]])
            i += 2
        elif t in ("-u", "--user") and i + 1 < len(toks):
            import base64

            enc = base64.b64encode(toks[i + 1].encode("utf-8", errors="replace")).decode("ascii")
            headers.append(["Authorization", f"Basic {enc}"])
            i += 2
        elif t in ("--path-as-is", "-i", "-s", "-S", "-k", "-L", "-v", "--compressed", "-I", "--head"):
            if t in ("-I", "--head") and not method:
                method = "HEAD"
            i += 1
        elif t in ("-o", "--output", "-x", "--proxy", "--resolve", "--connect-timeout", "-m", "--max-time"):
            i += 2
        elif t.startswith(("http://", "https://")) and not url:
            url = t
            i += 1
        elif t == "--url" and i + 1 < len(toks):
            url = toks[i + 1]
            i += 2
        else:
            i += 1
    if not url:
        return None
    try:
        pu = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    host = _normalize_extracted_host(pu.netloc or "target.example")
    if _is_noise_url(host, pu.path, pu.query):
        return None
    body = "&".join(data_parts)
    if not method:
        method = "POST" if body else "GET"
    if not any(k.lower() == "host" for k, _ in headers):
        headers.insert(0, ["Host", host])
    cl_c = sum(1 for k, _ in headers if k.lower() == "content-length")
    te_c = sum(1 for k, _ in headers if k.lower() == "transfer-encoding")
    return {
        "extractor": "curl",
        "method": method,
        "host": host[:128],
        "path": (pu.path or "/")[:2048],
        "query": pu.query[:2048],
        "headers": headers,
        "body": body[:16384],
        "has_smuggling_headers": (cl_c > 1) or (te_c > 1) or (cl_c >= 1 and te_c >= 1),
        "resp_status": 0,
        "resp_headers": [],
        "resp_body": "",
    }


def _lit_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool)):
        return str(node.value)
    return None


def _lit_dict(node: ast.AST | None) -> dict[str, str]:
    if not isinstance(node, ast.Dict):
        return {}
    out: dict[str, str] = {}
    for k, v in zip(node.keys, node.values):
        ks = _lit_str(k)
        vs = _lit_str(v)
        if ks is not None and vs is not None:
            out[ks] = vs
    return out


def _parse_python_requests_ast(block: str, base_offset: int = 0) -> list[tuple[int, dict[str, Any]]]:
    """Strictly passive AST literal extractor for requests.<verb>(...) snippets."""
    if "requests." not in block:
        return []
    try:
        tree = ast.parse(block)
    except SyntaxError:
        return []
    out: list[tuple[int, dict[str, Any]]] = []
    valid_verbs = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Attribute) or node.func.attr.lower() not in valid_verbs:
            continue
        if not isinstance(node.func.value, ast.Name) or node.func.value.id != "requests":
            continue
        verb = node.func.attr.lower()
        kw = {a.arg: a.value for a in node.keywords if a.arg}
        if verb == "request":
            m_str = _lit_str(node.args[0]) if len(node.args) >= 1 else _lit_str(kw.get("method"))
            url_str = _lit_str(node.args[1]) if len(node.args) >= 2 else _lit_str(kw.get("url"))
            method = (m_str or "GET").upper()
        else:
            url_str = _lit_str(node.args[0]) if len(node.args) >= 1 else _lit_str(kw.get("url"))
            method = verb.upper()
        if not url_str or not url_str.startswith(("http://", "https://")):
            continue
        try:
            pu = urllib.parse.urlsplit(url_str)
        except ValueError:
            continue
        if _is_noise_url(pu.netloc, pu.path, pu.query):
            continue
        hdr_map = _lit_dict(kw.get("headers"))
        headers = [[k, v] for k, v in hdr_map.items()]
        if not any(k.lower() == "host" for k, _ in headers):
            headers.insert(0, ["Host", pu.netloc])
        for ck, cv in _lit_dict(kw.get("cookies")).items():
            headers.append(["Cookie", f"{ck}={cv}"])
        query = pu.query
        p_dict = _lit_dict(kw.get("params"))
        if p_dict:
            extra_q = urllib.parse.urlencode(p_dict)
            query = f"{query}&{extra_q}" if query else extra_q
        body = ""
        if "json" in kw:
            try:
                val = ast.literal_eval(kw["json"])
                body = json.dumps(val)
            except Exception:
                body = ""
        elif "data" in kw:
            ds = _lit_str(kw["data"])
            if ds is not None:
                body = ds
            else:
                dd = _lit_dict(kw["data"])
                if dd:
                    body = urllib.parse.urlencode(dd)
        cl_c = sum(1 for k, _ in headers if k.lower() == "content-length")
        te_c = sum(1 for k, _ in headers if k.lower() == "transfer-encoding")
        pos = base_offset + getattr(node, "lineno", 0)
        out.append(
            (
                pos,
                {
                    "extractor": "python_requests",
                    "method": method,
                    "host": pu.netloc[:128],
                    "path": (pu.path or "/")[:2048],
                    "query": query[:2048],
                    "headers": headers,
                    "body": body[:16384],
                    "has_smuggling_headers": (cl_c > 1) or (te_count := te_c) > 1 or (cl_c >= 1 and te_count >= 1),
                    "resp_status": 0,
                    "resp_headers": [],
                    "resp_body": "",
                },
            )
        )
    out.sort(key=lambda pair: pair[0])
    return out


def _extract_urls(text: str, base_offset: int = 0) -> list[tuple[int, dict[str, Any]]]:
    out: list[tuple[int, dict[str, Any]]] = []
    seen_u: set[str] = set()
    norm_text = _URL_REDACTED_HOST_RE.sub(lambda m: m.group(1) + _normalize_extracted_host(m.group(2)), text)
    for m in URL_RE.finditer(norm_text):
        u = _clean_url_tail(m.group(0))
        if u in seen_u:
            continue
        seen_u.add(u)
        try:
            pu = urllib.parse.urlsplit(u)
        except ValueError:
            continue
        if pu.scheme not in ("http", "https") or not pu.netloc:
            continue
        host_n = _normalize_extracted_host(pu.netloc)
        if _is_noise_url(host_n, pu.path, pu.query):
            continue
        if (pu.path in ("", "/")) and not pu.query:
            continue
        out.append(
            (
                base_offset + m.start(),
                {
                    "extractor": "url",
                    "method": "GET",
                    "host": host_n[:128],
                    "path": (pu.path or "/")[:2048],
                    "query": pu.query[:2048],
                    "headers": [["Host", host_n[:128]]],
                    "body": "",
                    "has_smuggling_headers": False,
                    "resp_status": 0,
                    "resp_headers": [],
                    "resp_body": "",
                },
            )
        )
    return out


def _clone_step(base: dict[str, Any], **updates: Any) -> dict[str, Any]:
    cp = {
        **base,
        "headers": [list(p) for p in base.get("headers") or []],
        "resp_status": 0,
        "resp_headers": [],
        "resp_body": "",
    }
    cp.update(updates)
    return cp


def _pair_payload_fences(
    wire_items: list[tuple[int, dict[str, Any]]],
    url_items: list[tuple[int, dict[str, Any]]],
    payload_fences: list[tuple[int, str]],
) -> list[tuple[int, dict[str, Any]]]:
    """Passively pair fenced mutation/sqlmap/JSON/XML payload blocks with baseline requests."""
    extra: list[tuple[int, dict[str, Any]]] = []
    if wire_items:
        all_existing_text = "\n".join(
            f"{r['path']}?{r['query']}\n{r['body']}" for _, r in wire_items
        )
        for off, blk in payload_fences:
            bs = blk.strip()
            if not bs:
                continue
            # Prefer closest preceding wire request, else first wire request
            preceding = [it for it in wire_items if it[0] <= off]
            base_req = (preceding[-1] if preceding else wire_items[0])[1]

            # (1) sqlmap `Payload:` block
            m_sql = _SQLMAP_PAYLOAD_RE.search(bs)
            if m_sql:
                pl = m_sql.group(1).strip()
                if base_req["method"] in ("GET", "HEAD"):
                    extra.append((off, _clone_step(base_req, query=pl[:2048], extractor="raw_http")))
                else:
                    extra.append((off, _clone_step(base_req, body=pl[:16384], extractor="raw_http")))
                continue

            # (2) Single-line parameter mutation matching an existing query or form body key
            lines = [ln.strip() for ln in bs.splitlines() if ln.strip()]
            if len(lines) == 1:
                m_kv = _KV_LINE_RE.match(lines[0])
                if m_kv and m_kv.group(0).strip() not in all_existing_text:
                    k_mut, v_mut = m_kv.group(1), m_kv.group(2)
                    q_pairs = urllib.parse.parse_qsl(base_req.get("query") or "", keep_blank_values=True)
                    b_raw = base_req.get("body") or ""
                    b_pairs = urllib.parse.parse_qsl(b_raw, keep_blank_values=True) if ("=" in b_raw and "\n" not in b_raw and not b_raw.lstrip().startswith("{")) else []
                    if any(k == k_mut for k, _ in b_pairs):
                        new_b = "&".join(f"{k}={v_mut if k == k_mut else v}" for k, v in b_pairs)
                        extra.append((off, _clone_step(base_req, body=new_b[:16384], extractor="raw_http")))
                        continue
                    if any(k == k_mut for k, _ in q_pairs):
                        new_q = "&".join(f"{k}={v_mut if k == k_mut else v}" for k, v in q_pairs)
                        extra.append((off, _clone_step(base_req, query=new_q[:2048], extractor="raw_http")))
                        continue

            # (3) Template / XSS / SMTP / SQLi payload fence not already inside any wire request
            if len(bs) <= 2048 and _EXPLOIT_BLOCK_HINT_RE.search(bs) and bs[:60] not in all_existing_text:
                # Skip huge response dumps or code listings
                if bs.startswith(("HTTP/", "EHLO ", "250-", "import ", "def ", "class ", "#!/")):
                    continue
                target_base = next(
                    (r for _, r in reversed(wire_items) if r["method"] in ("POST", "PUT", "PATCH")),
                    base_req,
                )
                extra.append((off, _clone_step(target_base, method="POST", body=bs[:16384], extractor="raw_http")))
    elif url_items and payload_fences:
        # Pair prose target URLs with adjacent fenced JSON/XML bodies (no wire block present)
        for off, blk in payload_fences:
            bs = blk.strip()
            if not bs or len(bs) > 8192:
                continue
            is_json = bs.startswith("{") and bs.endswith("}")
            is_xml = bs.startswith("<") and bs.endswith(">") and ("<?xml" in bs.lower() or "<svg" in bs.lower() or "<!entity" in bs.lower() or "<!doctype" in bs.lower())
            if not (is_json or is_xml):
                continue
            if is_json:
                try:
                    json.loads(bs)
                except Exception:
                    continue
            preceding_u = [it for it in url_items if it[0] <= off]
            if not preceding_u:
                continue
            u_off, u_req = preceding_u[-1]
            if off - u_off > 1200:
                continue
            ct = "application/json" if is_json else "application/xml"
            hdrs = [["Host", u_req["host"]], ["Content-Type", ct]]
            extra.append(
                (
                    off,
                    _clone_step(
                        u_req,
                        extractor="url_paired_body",
                        method="POST",
                        headers=hdrs,
                        body=bs[:16384],
                    ),
                )
            )
    return extra


def extract_report_chain(doc: dict[str, Any], max_steps: int = 8) -> list[dict[str, Any]]:
    """Extract chronologically ordered HTTP steps from one H1 report JSON (zero execution)."""
    text = _clean_text(doc)
    if not text:
        return []
    wire_items: list[tuple[int, dict[str, Any]]] = []
    payload_fences: list[tuple[int, str]] = []

    for fm in FENCE_RE.finditer(text):
        blk = fm.group(1)
        off = fm.start(1)
        f_wire: list[tuple[int, dict[str, Any]]] = []
        f_wire.extend(_parse_raw_http_block(blk, off))
        for cm in CURL_LINE_RE.finditer(blk):
            c = _parse_curl(cm.group(1))
            if c:
                f_wire.append((off + cm.start(), c))
        f_wire.extend(_parse_python_requests_ast(blk, off))
        if f_wire:
            wire_items.extend(f_wire)
        else:
            payload_fences.append((off, blk))

    if not any(item[1]["extractor"] == "raw_http" for item in wire_items):
        wire_items.extend(_parse_raw_http_block(FENCE_RE.sub(lambda m: " " * len(m.group(0)), text), 0))
    if not any(item[1]["extractor"] == "curl" for item in wire_items):
        for cm in CURL_LINE_RE.finditer(text):
            c = _parse_curl(cm.group(1))
            if c:
                wire_items.append((cm.start(), c))

    if wire_items:
        candidates = list(wire_items)
        candidates.extend(_pair_payload_fences(wire_items, [], payload_fences))
    else:
        candidates = []
        for fm in FENCE_RE.finditer(text):
            candidates.extend(_extract_urls(fm.group(1), fm.start(1)))
        if not candidates:
            candidates = _extract_urls(text, 0)
        if candidates and payload_fences:
            candidates.extend(_pair_payload_fences([], candidates, payload_fences))

    candidates.sort(key=lambda pair: pair[0])
    seen_sig: set[tuple[Any, ...]] = set()
    ordered: list[dict[str, Any]] = []
    for _, req in candidates:
        sig = (
            req["method"],
            req["host"],
            req["path"],
            req["query"],
            req["body"],
            bool(req["has_smuggling_headers"]),
            tuple((k.lower(), v) for k, v in req["headers"] if k.lower() in ("authorization", "cookie")),
        )
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        req["step_index"] = len(ordered)
        ordered.append(req)
        if len(ordered) >= max_steps:
            break
    return ordered


def _is_substantive_step(rec: dict[str, Any]) -> bool:
    if rec.get("extractor") in ("raw_http", "curl", "python_requests", "url_paired_body"):
        return True
    if rec.get("has_smuggling_headers"):
        return True
    pqb = f"{rec.get('path', '')}{rec.get('query', '')}{rec.get('body', '')}"
    if any(ch in pqb for ch in EXPLOIT_META_CHARS):
        return True
    if DANGEROUS_SCHEMES_RE.search(pqb):
        return True
    return False


def _is_substantive_report(rows: list[dict[str, Any]]) -> bool:
    if any(_is_substantive_step(r) for r in rows):
        return True
    if len(rows) >= 2:
        has_param_or_auth = any(
            bool(r.get("query"))
            or any(k.lower() in ("authorization", "cookie", "x-api-key") for k, _ in (r.get("headers") or []))
            for r in rows
        )
        if has_param_or_auth:
            return True
    return False


def _is_strict_wire_report(rows: list[dict[str, Any]]) -> bool:
    return any(r.get("extractor") in ("raw_http", "curl", "python_requests") for r in rows)


def extract_dataset_chains(
    h1_dir: str | Path,
    *,
    sample_path: str | Path | None = None,
    out_path: str | Path | None = None,
    max_steps: int = 8,
) -> dict[str, Any]:
    """Build `extracted_chains.jsonl` from cached H1 report JSONs under `h1_dir`."""
    base = Path(h1_dir)
    sp = Path(sample_path) if sample_path else (base / "sample_ids.json")
    reports_dir = base / "reports"
    op = Path(out_path) if out_path else (base / "extracted_chains.jsonl")

    sample = json.loads(sp.read_text(encoding="utf-8"))
    fetched_non_missing = 0
    yielded_reports = 0
    multi_step_reports = 0
    by_extractor: collections.Counter[str] = collections.Counter()
    by_stratum_fetched: collections.Counter[str] = collections.Counter()
    by_stratum_yielded: collections.Counter[str] = collections.Counter()
    total_steps = 0

    with op.open("w", encoding="utf-8") as out_f:
        for item in sample:
            rid = int(item["id"])
            st = str(item.get("stratum") or "other")
            rp = reports_dir / f"{rid}.json"
            if not rp.exists():
                continue
            try:
                doc = json.loads(rp.read_text(encoding="utf-8"))
            except Exception:
                continue
            if doc.get("_missing"):
                continue
            fetched_non_missing += 1
            by_stratum_fetched[st] += 1
            steps = extract_report_chain(doc, max_steps=max_steps)
            if not steps:
                continue
            yielded_reports += 1
            by_stratum_yielded[st] += 1
            if len(steps) >= 2:
                multi_step_reports += 1
            for s in steps:
                by_extractor[s["extractor"]] += 1
                total_steps += 1
                rec = {
                    "req_id": f"{rid}:{s['step_index']}",
                    "report_id": rid,
                    "program": item.get("program", ""),
                    "title": item.get("title", ""),
                    "vuln_type": item.get("vuln_type", ""),
                    "stratum": st,
                    "bucket": item.get("bucket", ""),
                    "upvotes": int(item.get("upvotes") or 0),
                    **s,
                }
                out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    return {
        "out_path": str(op),
        "fetched_non_missing": fetched_non_missing,
        "yielded_reports": yielded_reports,
        "multi_step_reports": multi_step_reports,
        "total_steps": total_steps,
        "by_extractor": dict(by_extractor),
        "by_stratum_fetched": dict(by_stratum_fetched),
        "by_stratum_yielded": dict(by_stratum_yielded),
    }


def _resolve_default_payload_model() -> str:
    for cand in (
        Path("models/payload_v11"),
        Path("models/payload_v5"),
    ):
        if cand.exists():
            return str(cand)
    return "models/payload_v11"


def _credential_bucket(hdrs: dict[str, str], query: str) -> str:
    for hk, hv in hdrs.items():
        if hk.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token") and hv.strip():
            return f"{hk.lower()}:{hv.strip()[:64]}"
    if query:
        for k, v in urllib.parse.parse_qsl(query, keep_blank_values=False):
            if k.lower() in ("token", "access_token", "api_key", "apikey"):
                return f"q:{k.lower()}:{v[:64]}"
    return "anon"


def _ip_for_report_cred(rid: int, cred_idx: int) -> str:
    base = int(ipaddress.IPv4Address("198.18.0.0"))
    offset = ((rid * 7) + cred_idx) % 65500
    return str(ipaddress.IPv4Address(base + offset + 1))


def _make_event(rec: dict[str, Any], coraza: CorazaSignal, step_idx: int, client_ip: str) -> RequestEvent:
    hdrs: dict[str, str] = {}
    ua = ""
    for pair in rec.get("headers") or []:
        if len(pair) != 2:
            continue
        k, v = str(pair[0]), str(pair[1])
        if k.lower() == "user-agent":
            ua = v
        if k in hdrs:
            hdrs[k] = hdrs[k] + ", " + v
        else:
            hdrs[k] = v
    host = str(rec.get("host") or "target.example")
    path = str(rec.get("path") or "/")
    query = str(rec.get("query") or "")
    body = str(rec.get("body") or "")
    resp_status = int(rec.get("resp_status") or 200)
    return RequestEvent(
        ts=1_700_000_000.0 + step_idx * 0.5,
        client_ip=client_ip,
        method=str(rec.get("method") or "GET"),
        host=host,
        path=path,
        query=query,
        status=resp_status,
        user_agent=ua or "Mozilla/5.0 (compatible; EvalClient/1.0)",
        session_id=extract_hashed_session_id(host, path, hdrs),
        bearer_principal=extract_bearer_principal(hdrs, query),
        request_id=str(rec["req_id"]),
        headers=hdrs,
        body=body,
        raw_body=body.encode("utf-8", errors="replace"),
        coraza=coraza,
        client_kind="other",
    )


def _coraza_shadow_signal(cz: dict[str, Any]) -> CorazaSignal:
    rules = [(int(r["id"]), f"pl{r.get('paranoia', 1)}") for r in (cz.get("pl2_rules") or [])]
    pls = [int(r.get("paranoia", 1)) for r in (cz.get("pl2_rules") or [])]
    return CorazaSignal(
        total_score=int(cz.get("pl2_score") or 0),
        pl1_score=int(cz.get("pl1_score") or 0),
        blocked=bool(cz.get("pl1_blocked")),
        listed_block=False,
        matched_rules=rules,
        paranoia_levels=pls,
        matched_vars=list(cz.get("pl2_matched_vars") or []),
        matched_data=list(cz.get("pl2_matched_data") or []),
    )


def _build_pipeline(model_dir: str, model_obj: OnnxBytePayloadModel) -> MtawafPipeline:
    cfg = PolicyConfig(
        shadow_mode=True,
        state_db_path=":memory:",
        active_defense={"enabled": True, "pow_enabled": False, "canary_enabled": False},
        payload_ml={"enabled": True, "onnx_model_path": model_dir},
    )
    eng = PayloadMlEngine(cfg.payload_ml, model=model_obj)
    return MtawafPipeline(cfg, payload_engine=eng)


def _classify_miss(
    rec: dict[str, Any],
    ev: RequestEvent,
    payload_model: OnnxBytePayloadModel,
    thr: float,
    cz: dict[str, Any],
    is_substantive: bool,
) -> tuple[str, dict[str, Any]]:
    hdr_keys = [str(pair[0]).lower() for pair in (rec.get("headers") or []) if len(pair) == 2]
    cl_c = hdr_keys.count("content-length")
    te_c = hdr_keys.count("transfer-encoding")
    if rec.get("has_smuggling_headers") or (cl_c > 1) or (te_c > 1) or (cl_c >= 1 and te_c >= 1):
        return "PROTOCOL_OR_SMUGGLING_GAP", {"detail": f"CL={cl_c}, TE={te_c}"}

    if not is_substantive:
        return "BENIGN_SETUP_URL_ONLY", {"detail": "No wire request, smuggling header, metacharacter, or multi-step auth"}

    leaves = extract_payload_leaves(ev)
    best_skipped = (0.0, "", "")
    best_inspected = (0.0, "", "")
    for zone, val in leaves:
        p = payload_model.predict_proba(val)
        if should_inspect_leaf(zone, val, ev):
            if p > best_inspected[0]:
                best_inspected = (p, zone, val[:120])
        else:
            if p > best_skipped[0]:
                best_skipped = (p, zone, val[:120])

    if best_skipped[0] >= thr:
        return "GATE_SKIPPED", {
            "zone": best_skipped[1],
            "raw_score": round(best_skipped[0], 4),
            "sample": best_skipped[2],
        }

    st = str(rec.get("stratum") or "")
    if st == "idor_auth":
        return "STATEFUL_OR_APP_LOGIC", {
            "detail": "IDOR/Auth/Access-control report",
            "max_leaf_score": round(max(best_inspected[0], best_skipped[0]), 4),
        }

    # Check 2.2b: SSRF plain outbound URL / callback parameter context
    pqb = f"{ev.path}?{ev.query}\n{ev.body}"
    if (st == "ssrf" or OOB_SSRF_HINT_RE.search(pqb)) and (
        "http://" in pqb.lower() or "https://" in pqb.lower() or OOB_SSRF_HINT_RE.search(pqb)
    ):
        return "SSRF_OUTBOUND_URL_CONTEXT", {
            "zone": best_inspected[1] or best_skipped[1],
            "max_score": round(max(best_inspected[0], best_skipped[0]), 4),
            "sample": best_inspected[2] or best_skipped[2] or pqb[:120],
            "pl2_score": int(cz.get("pl2_score") or 0),
        }

    # Check 2.2a: Isolated minimal quote/metacharacter SQLi probe (e.g. `en'`, `1'`)
    if st == "sqli":
        for z, val in leaves:
            if ("'" in val or '"' in val) and len(val) <= 24 and not MINIMAL_SQL_KEYWORDS_RE.search(val):
                return "SINGLE_QUOTE_OR_BLIND_PROBING", {
                    "zone": z,
                    "max_score": round(max(best_inspected[0], best_skipped[0]), 4),
                    "sample": val[:80],
                    "pl2_score": int(cz.get("pl2_score") or 0),
                }

    if st == "crlf_smuggling":
        return "PROTOCOL_OR_SMUGGLING_GAP", {
            "detail": "Header/protocol/cache/smuggling vector",
            "max_leaf_score": round(max(best_inspected[0], best_skipped[0]), 4),
            "sample": best_inspected[2] or best_skipped[2],
        }

    return "PAYLOAD_BLIND_SPOT", {
        "zone": best_inspected[1] or best_skipped[1],
        "max_score": round(max(best_inspected[0], best_skipped[0]), 4),
        "sample": best_inspected[2] or best_skipped[2],
        "pl2_score": int(cz.get("pl2_score") or 0),
        "pl2_rules": [r["id"] for r in (cz.get("pl2_rules") or [])][:5],
    }


def build_benign_control_requests(per_family: int = 60) -> list[dict[str, Any]]:
    """Build a deterministic realistic hard-benign HTTP control suite (10 families x per_family)."""
    rows: list[dict[str, Any]] = []
    idx = 0

    def _emit(
        family: str,
        method: str,
        host: str,
        path: str,
        query: str = "",
        headers: list[list[str]] | None = None,
        body: str = "",
    ) -> None:
        nonlocal idx
        hdrs = [["Host", host]]
        if headers:
            hdrs.extend(headers)
        rows.append(
            {
                "req_id": f"benign:{idx:04d}",
                "report_id": -1,
                "family": family,
                "method": method,
                "host": host,
                "path": path,
                "query": query,
                "headers": hdrs,
                "body": body,
                "has_smuggling_headers": False,
            }
        )
        idx += 1

    tenants = ["portal.health-example.org", "app.research-example.org", "sso.portal-example.net", "api.registry-lab.org"]
    cats = ["cardiology", "oncology", "orthopedics", "history", "summary", "billing"]
    tabs = ["details", "documents", "timeline", "overview", "audit", "notes"]
    prose_samples = [
        "N'oubliez pas : l'alerte se déclenche à partir de 1670 mmHg, please select option 2 from the dropdown.",
        "It's Dr. O'Brien's follow-up note — update the patient status and delete duplicate reminder entries.",
        "Der Patient berichtete über Rückenschmerzen; das Medikament 'Ibuprofen 400' wurde gut vertragen.",
        "Customer asked: \"Why didn't my order show up?\" Please check invoice #2049 and send confirmation.",
        "Meeting summary: union representatives from Austin and Denver agreed to select the final schedule on Friday.",
        "Note from QA: entering O'Connor or D'Angelo in the surname field must work without errors.",
    ]
    md_samples = [
        "To avoid bugs, always use prepared statements instead of `SELECT * FROM users WHERE id = ?` in your code.\n```sql\nSELECT name, created_at FROM patients WHERE active = 1 ORDER BY name;\n```",
        "Setup steps:\n```bash\ncat config.example.yml\ndocker compose up -d\n```\nThen verify health endpoint returns 200.",
        "Please run `cat options.xml` locally to inspect the default XML config before opening a PR.",
        "Example Python snippet:\n```python\ndef add(a: int, b: int) -> int:\n    return a + b\n```\nWorks on Python 3.11+.",
        "Search tip: pass the `--no-index` flag only in your local terminal when diffing two untracked files.",
        "C++ comparator example:\n```cpp\nbool cmp(int a, int b) { return a < b && b > 0; }\n```\nStandard strict weak ordering.",
    ]
    fake_jwt = (
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJ1c2VyLTAwNDIiLCJpc3MiOiJodHRwczovL3Nzby5jbGluaWMtaHViLm5ldCIsInJvbGUiOiJjbGluaWNpYW4ifQ."
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    )
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

    for i in range(per_family):
        h = tenants[i % len(tenants)]
        uid = f"550e8400-e29b-41d4-a716-{i + 1000:012d}"

        # 1. REST lookups with notorious CRS PL2 ARGS_NAMES (?id=, ?cat=, ?history=)
        _emit(
            "rest_id_lookup",
            "GET",
            h,
            f"/api/v1/{'orders' if i % 2 == 0 else 'records'}",
            f"id={uid if i % 3 == 0 else 1000 + i}&cat={cats[i % len(cats)]}&tab={tabs[i % len(tabs)]}&page={(i % 10) + 1}&limit=20",
            [["User-Agent", ua], ["Accept", "application/json"]],
        )

        # 2. Same-site OAuth/logout redirects (triggers CRS PL2 931130 on benign apps)
        base_dom = ".".join(h.split(".")[-2:])
        cb_host = f"app.{base_dom}" if i % 2 == 0 else h
        _emit(
            "oauth_same_site_redirect",
            "GET",
            h,
            "/oauth2/authorize" if i % 2 == 0 else "/login",
            f"client_id=portal-web&response_type=code&redirect_uri={urllib.parse.quote(f'https://{cb_host}/auth/callback', safe='')}&next_url={urllib.parse.quote(f'https://sso.{base_dom}/logout', safe='')}&state=st{i:04d}",
            [["User-Agent", ua], ["Accept", "text/html"]],
        )

        # 3. Multilingual prose with apostrophes, quotes, SQL-like English words
        p_txt = prose_samples[i % len(prose_samples)] + f" (ref {i + 1})"
        _emit(
            "multilingual_prose",
            "POST",
            h,
            "/api/v1/notes",
            "",
            [["User-Agent", ua], ["Content-Type", "application/json"]],
            json.dumps({"note": p_txt, "author": "Dr. O'Brien", "record_id": i + 1}),
        )

        # 4. Markdown documentation & code blocks with inline/triple backticks
        md_txt = md_samples[i % len(md_samples)] + f"\nTicket #{3000 + i}."
        _emit(
            "markdown_code_docs",
            "POST",
            h,
            "/api/v1/docs/comments",
            "",
            [["User-Agent", ua], ["Content-Type", "application/json"]],
            json.dumps({"title": f"Documentation update {i}", "markdown": md_txt}),
        )

        # 5. SOAP/XML (with UTF-8 BOM), FHIR XML, clean HTML, clean inline SVG
        if i % 3 == 0:
            xml_b = (
                '\ufeff<?xml version="1.0" encoding="UTF-8"?>'
                f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
                f"<soapenv:Body><GetStatus><PatientId>{10000 + i}</PatientId><Lang>de</Lang></GetStatus></soapenv:Body>"
                "</soapenv:Envelope>"
            )
            _emit("soap_xml_html", "POST", h, "/ws/status", "", [["User-Agent", ua], ["Content-Type", "application/xml"]], xml_b)
        elif i % 3 == 1:
            html_b = json.dumps({"summary": f"<p>Patient <strong>stable</strong> &amp; improving (visit {i + 1}).</p>"})
            _emit("soap_xml_html", "POST", h, "/api/v1/summaries", "", [["User-Agent", ua], ["Content-Type", "application/json"]], html_b)
        else:
            svg_b = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M{i % 5} 2L2 22h20z"/></svg>'
            _emit("soap_xml_html", "POST", h, "/api/v1/icons", "", [["User-Agent", ua], ["Content-Type", "image/svg+xml"]], svg_b)

        # 6. Complex form-urlencoded & JSF ViewState
        form_b = urllib.parse.urlencode(
            {
                "javax.faces.partial.ajax": "true",
                "javax.faces.ViewState": f"{i + 12345}:-987654321098765432",
                "filter[status]": "open",
                "items[0][qty]": str((i % 9) + 1),
                "surname": "O'Connor" if i % 2 == 0 else "Mueller",
                "website": f"https://{cb_host}/profile/{i}",
            }
        )
        _emit(
            "forms_and_jsf",
            "POST",
            h,
            "/portal/patientList.jsf",
            "",
            [["User-Agent", ua], ["Content-Type", "application/x-www-form-urlencoded"]],
            form_b,
        )

        # 7. JSON REST & GraphQL with Bearer JWT & CSRF header
        if i % 2 == 0:
            gql_b = json.dumps(
                {
                    "operationName": "GetPatient",
                    "variables": {"id": uid},
                    "query": "query GetPatient($id: ID!) { patient(id: $id) { id fullName department } }",
                }
            )
            _emit(
                "json_rest_graphql",
                "POST",
                h,
                "/graphql",
                "",
                [
                    ["User-Agent", ua],
                    ["Content-Type", "application/json"],
                    ["Authorization", f"Bearer {fake_jwt}"],
                    ["X-CSRF-Token", "ca/m3aW88KsRSpDmudAHJrJBPrXdClc4T/D88ZltUf6E="],
                ],
                gql_b,
            )
        else:
            rest_b = json.dumps(
                {
                    "id": uid,
                    "createdAt": f"2026-12-{(i % 28) + 1:02d}T10:15:30Z",
                    "metrics": {"bp": "120/80", "hr": 68 + (i % 15)},
                    "tags": ["routine", "verified"],
                }
            )
            _emit(
                "json_rest_graphql",
                "PUT",
                h,
                f"/api/v2/observations/{uid}",
                "",
                [["User-Agent", ua], ["Content-Type", "application/json"], ["Authorization", f"Bearer {fake_jwt}"]],
                rest_b,
            )

        # 8. Benign multipart uploads (PNG, PDF, CSV, clean logo.svg)
        bnd = f"----BenignBoundary{i:04d}"
        if i % 4 == 0:
            part = (
                f"--{bnd}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="Screenshot 2026 ({i + 1}).png"\r\n'
                "Content-Type: image/png\r\n\r\n"
                "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\r\n"
                f"--{bnd}--\r\n"
            )
        elif i % 4 == 1:
            part = (
                f"--{bnd}\r\n"
                f'Content-Disposition: form-data; name="doc"; filename="discharge_summary_{i}.pdf"\r\n'
                "Content-Type: application/pdf\r\n\r\n"
                "%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\r\n"
                f"--{bnd}--\r\n"
            )
        elif i % 4 == 2:
            part = (
                f"--{bnd}\r\n"
                f'Content-Disposition: form-data; name="export"; filename="report_{i}.csv"\r\n'
                "Content-Type: text/csv\r\n\r\n"
                f"id,status,score\n{i},ok,98\r\n"
                f"--{bnd}--\r\n"
            )
        else:
            part = (
                f"--{bnd}\r\n"
                f'Content-Disposition: form-data; name="logo"; filename="logo_{i}.svg"\r\n'
                "Content-Type: image/svg+xml\r\n\r\n"
                '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle cx="16" cy="16" r="10"/></svg>\r\n'
                f"--{bnd}--\r\n"
            )
        _emit(
            "multipart_benign_uploads",
            "POST",
            h,
            "/api/v1/uploads",
            "",
            [["User-Agent", ua], ["Content-Type", f"multipart/form-data; boundary={bnd}"]],
            part,
        )

        # 9. Static CMS assets
        if i % 3 == 0:
            _emit("static_assets_cms", "GET", h, f"/_assets/{i:08x}/JavaScript/utility-{i}.js", "", [["User-Agent", ua]])
        elif i % 3 == 1:
            _emit("static_assets_cms", "GET", h, f"/fileadmin/Report%202026%20({i + 1}).png", "", [["User-Agent", ua]])
        else:
            _emit("static_assets_cms", "GET", h, f"/resources/css/welcome.css", f"random={i + 1}", [["User-Agent", ua]])

        # 10. Benign Cookies & scalar PHP serialized preferences
        php_pref = f'a:2:{{s:4:"lang";s:2:"{"de" if i % 2 == 0 else "fr"}";s:5:"theme";s:5:"light";}}'
        _emit(
            "cookies_and_php_scalar",
            "GET",
            h,
            "/dashboard",
            f"view=overview&page={(i % 5) + 1}",
            [
                ["User-Agent", ua],
                ["Accept-Language", "de-DE,de;q=0.9,en;q=0.7"],
                ["Cookie", f"PHPSESSID=abcd1234efgh5678{i:04d}; _ga=GA1.2.12345.{1700000000 + i}; prefs={urllib.parse.quote(php_pref, safe='')}"],
            ],
        )

    return rows


def write_benign_control_jsonl(out_path: str | Path, per_family: int = 60) -> dict[str, Any]:
    """Write the deterministic realistic benign control suite to JSONL."""
    op = Path(out_path)
    op.parent.mkdir(parents=True, exist_ok=True)
    rows = build_benign_control_requests(per_family=per_family)
    with op.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"out_path": str(op), "total": len(rows), "per_family": per_family}


def _evaluate_benign_control(
    benign_reqs_path: Path,
    benign_cz_path: Path,
    model_dir: str,
    payload_model: OnnxBytePayloadModel,
) -> dict[str, Any]:
    reqs = [json.loads(ln) for ln in benign_reqs_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    cz_map = {
        obj["req_id"]: obj
        for ln in benign_cz_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
        for obj in [json.loads(ln)]
    }
    pipe_alone = _build_pipeline(model_dir, payload_model)
    pipe_combo = _build_pipeline(model_dir, payload_model)

    fp_pl1 = 0
    fp_pl2 = 0
    fp_alone_a = 0
    fp_alone_h = 0
    fp_combo_a = 0
    fp_combo_h = 0
    by_family: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {"total": 0, "pl1": 0, "pl2": 0, "alone_a": 0, "combo_a": 0, "combo_h": 0}
    )
    fp_samples: list[dict[str, Any]] = []

    evaluated = 0
    for i, rec in enumerate(reqs):
        cz = cz_map.get(rec["req_id"])
        if cz is None:
            continue
        evaluated += 1
        fam = str(rec.get("family") or "unknown")
        by_family[fam]["total"] += 1
        cip = _ip_for_report_cred(9000 + i, 0)

        pl1_hit = bool(cz.get("pl1_blocked"))
        pl2_hit = bool(cz.get("pl2_blocked_sim"))

        ev_a = _make_event(rec, CorazaSignal(), i, cip)
        da = pipe_alone.evaluate_request(ev_a)
        ev_c = _make_event(rec, _coraza_shadow_signal(cz), i, cip)
        dc = pipe_combo.evaluate_request(ev_c)

        a_a = da.intended_tier in ALERT_PLUS
        a_h = da.intended_tier in HARD_ACTION
        c_a = dc.intended_tier in ALERT_PLUS
        c_h = dc.intended_tier in HARD_ACTION

        if pl1_hit:
            fp_pl1 += 1
            by_family[fam]["pl1"] += 1
        if pl2_hit:
            fp_pl2 += 1
            by_family[fam]["pl2"] += 1
        if a_a:
            fp_alone_a += 1
            by_family[fam]["alone_a"] += 1
        if a_h:
            fp_alone_h += 1
        if c_a:
            fp_combo_a += 1
            by_family[fam]["combo_a"] += 1
            if len(fp_samples) < 25:
                fp_samples.append({
                    "req_id": rec["req_id"],
                    "family": fam,
                    "path": rec.get("path", ""),
                    "tier": dc.intended_tier.value,
                    "reasons": [r.code for r in dc.reasons],
                })
        if c_h:
            fp_combo_h += 1
            by_family[fam]["combo_h"] += 1

    def _rate(cnt: int) -> float:
        return round((cnt / evaluated) if evaluated else 0.0, 6)

    return {
        "total": evaluated,
        "coraza_pl1_fp": fp_pl1,
        "coraza_pl1_fpr": _rate(fp_pl1),
        "coraza_pl2_sim_fp": fp_pl2,
        "coraza_pl2_sim_fpr": _rate(fp_pl2),
        "mtawaf_alone_alert_fp": fp_alone_a,
        "mtawaf_alone_alert_fpr": _rate(fp_alone_a),
        "mtawaf_alone_hard_fp": fp_alone_h,
        "mtawaf_alone_hard_fpr": _rate(fp_alone_h),
        "combo_alert_fp": fp_combo_a,
        "combo_alert_fpr": _rate(fp_combo_a),
        "combo_hard_fp": fp_combo_h,
        "combo_hard_fpr": _rate(fp_combo_h),
        "by_family": dict(sorted(by_family.items())),
        "combo_fp_samples": fp_samples,
    }


def _net_metrics(tp: int, tot_pos: int, fp: int, tot_neg: int) -> dict[str, float]:
    tpr = (tp / tot_pos) if tot_pos else 0.0
    fpr = (fp / tot_neg) if tot_neg else 0.0
    prec = (tp / (tp + fp)) if (tp + fp) else 0.0
    f1 = (2.0 * prec * tpr / (prec + tpr)) if (prec + tpr) else 0.0
    return {
        "tpr": round(tpr, 4),
        "fpr": round(fpr, 4),
        "informedness": round(tpr - fpr, 4),
        "precision": round(prec, 4),
        "f1": round(f1, 4),
    }


def run_h1_benchmark(
    h1_dir: str | Path,
    *,
    payload_model_path: str | Path | None = None,
    reqs_file: str | None = None,
    coraza_file: str | None = None,
    benign_reqs_file: str | None = None,
    benign_coraza_file: str | None = None,
) -> dict[str, Any]:
    """Run stateful multi-step blind H1 benchmark against real Coraza CRS v4 scores."""
    base = Path(h1_dir)
    if reqs_file:
        rp = Path(reqs_file)
    elif (base / "extracted_chains.jsonl").exists():
        rp = base / "extracted_chains.jsonl"
    else:
        rp = base / "extracted_requests.jsonl"
    cp = Path(coraza_file) if coraza_file else (base / "coraza_scored.jsonl")

    reqs = [json.loads(ln) for ln in rp.read_text(encoding="utf-8").splitlines() if ln.strip()]
    cz_map: dict[str, dict[str, Any]] = {}
    for ln in cp.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            obj = json.loads(ln)
            cz_map[obj["req_id"]] = obj

    by_report: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
    for rec in reqs:
        if rec["req_id"] in cz_map:
            by_report[int(rec["report_id"])].append(rec)

    model_dir = str(payload_model_path) if payload_model_path else _resolve_default_payload_model()
    payload_model = OnnxBytePayloadModel(model_dir)
    thr = float(payload_model.alert_threshold or 0.9458)

    report_results: dict[int, dict[str, Any]] = {}
    t0 = time.perf_counter()

    for rid in sorted(by_report.keys()):
        steps = sorted(by_report[rid], key=lambda x: int(x.get("step_index", 0)))
        sub = _is_substantive_report(steps)
        wire = _is_strict_wire_report(steps)
        pipe_alone = _build_pipeline(model_dir, payload_model)
        pipe_combo = _build_pipeline(model_dir, payload_model)

        cred_to_idx: dict[str, int] = {}
        step_rows: list[dict[str, Any]] = []
        for s_idx, rec in enumerate(steps):
            cz = cz_map[rec["req_id"]]
            hdr_dict = {str(p[0]): str(p[1]) for p in (rec.get("headers") or []) if len(p) == 2}
            cb = _credential_bucket(hdr_dict, str(rec.get("query") or ""))
            if cb not in cred_to_idx:
                cred_to_idx[cb] = len(cred_to_idx)
            cip = _ip_for_report_cred(rid, cred_to_idx[cb])

            pl1_hit = bool(cz.get("pl1_blocked"))
            pl2_sim = bool(cz.get("pl2_blocked_sim"))
            r_status = int(rec.get("resp_status") or 200)
            r_hdrs = {str(p[0]): str(p[1]) for p in (rec.get("resp_headers") or []) if len(p) == 2}
            r_body = str(rec.get("resp_body") or "")

            ev_a = _make_event(rec, CorazaSignal(), s_idx, cip)
            da_req = pipe_alone.evaluate_request(ev_a)
            da_resp = pipe_alone.observe_response(ev_a, r_status, len(r_body), response_headers=r_hdrs or None)
            if r_body:
                pipe_alone.observe_response_body(ev_a, r_body, content_type=r_hdrs.get("Content-Type", ""))

            ev_c = _make_event(rec, _coraza_shadow_signal(cz), s_idx, cip)
            dc_req = pipe_combo.evaluate_request(ev_c)
            dc_resp = pipe_combo.observe_response(ev_c, r_status, len(r_body), response_headers=r_hdrs or None)
            if r_body:
                pipe_combo.observe_response_body(ev_c, r_body, content_type=r_hdrs.get("Content-Type", ""))

            a_alert = (da_req.intended_tier in ALERT_PLUS) or (da_resp.intended_tier in ALERT_PLUS)
            a_hard = (da_req.intended_tier in HARD_ACTION) or (da_resp.intended_tier in HARD_ACTION)
            c_alert = (dc_req.intended_tier in ALERT_PLUS) or (dc_resp.intended_tier in ALERT_PLUS)
            c_hard = (dc_req.intended_tier in HARD_ACTION) or (dc_resp.intended_tier in HARD_ACTION)
            c_reasons = [r.code for r in dc_req.reasons] + [r.code for r in dc_resp.reasons]

            miss_kind = None
            miss_detail: dict[str, Any] = {}
            if not c_alert:
                miss_kind, miss_detail = _classify_miss(rec, ev_a, payload_model, thr, cz, sub)

            step_rows.append({
                "req_id": rec["req_id"],
                "extractor": rec.get("extractor", "url"),
                "method": rec.get("method", "GET"),
                "host": rec.get("host", ""),
                "path": str(rec.get("path", ""))[:120],
                "pl1_blocked": pl1_hit,
                "pl2_sim_block": pl2_sim,
                "pl2_score": int(cz.get("pl2_score") or 0),
                "alone_alert": a_alert,
                "alone_hard": a_hard,
                "combo_alert": c_alert,
                "combo_hard": c_hard,
                "combo_reasons": c_reasons,
                "miss_kind": miss_kind,
                "miss_detail": miss_detail,
            })

        combo_alert = any(r["combo_alert"] for r in step_rows)
        pl1_any = any(r["pl1_blocked"] for r in step_rows)
        miss_kind = None
        miss_detail = {}
        sample_miss = None
        if not combo_alert:
            prio = {
                "PROTOCOL_OR_SMUGGLING_GAP": 0,
                "GATE_SKIPPED": 1,
                "SSRF_OUTBOUND_URL_CONTEXT": 2,
                "SINGLE_QUOTE_OR_BLIND_PROBING": 3,
                "PAYLOAD_BLIND_SPOT": 4,
                "STATEFUL_OR_APP_LOGIC": 5,
                "BENIGN_SETUP_URL_ONLY": 6,
            }
            best_m = min(step_rows, key=lambda x: prio.get(x["miss_kind"] or "", 9))
            miss_kind = best_m["miss_kind"] or "UNKNOWN"
            miss_detail = best_m["miss_detail"]
            sample_miss = best_m

        report_results[rid] = {
            "report_id": rid,
            "program": steps[0].get("program", ""),
            "title": steps[0].get("title", ""),
            "vuln_type": steps[0].get("vuln_type", ""),
            "stratum": steps[0].get("stratum", "other"),
            "n_steps": len(step_rows),
            "substantive_poc": sub,
            "strict_wire": wire,
            "coraza_pl1": pl1_any,
            "coraza_pl2_sim": any(r["pl2_sim_block"] for r in step_rows),
            "mtawaf_alone_alert": any(r["alone_alert"] for r in step_rows),
            "mtawaf_alone_hard": any(r["alone_hard"] for r in step_rows),
            "combo_alert": combo_alert,
            "combo_hard": any(r["combo_hard"] for r in step_rows),
            "new_over_pl1": (not pl1_any) and combo_alert,
            "new_reasons": sorted({rc for r in step_rows for rc in r["combo_reasons"] if rc != "CORAZA_PL1_BLOCK"}),
            "miss_kind": miss_kind,
            "miss_detail": miss_detail,
            "sample_path": sample_miss["path"] if sample_miss else step_rows[0]["path"],
        }

    elapsed = time.perf_counter() - t0

    def _agg(rids: list[int]) -> dict[str, int]:
        n = len(rids)
        return {
            "total": n,
            "coraza_pl1": sum(1 for r in rids if report_results[r]["coraza_pl1"]),
            "coraza_pl2_sim": sum(1 for r in rids if report_results[r]["coraza_pl2_sim"]),
            "mtawaf_alone_alert": sum(1 for r in rids if report_results[r]["mtawaf_alone_alert"]),
            "mtawaf_alone_hard": sum(1 for r in rids if report_results[r]["mtawaf_alone_hard"]),
            "combo_alert": sum(1 for r in rids if report_results[r]["combo_alert"]),
            "combo_hard": sum(1 for r in rids if report_results[r]["combo_hard"]),
            "new_over_pl1": sum(1 for r in rids if report_results[r]["new_over_pl1"]),
        }

    all_rids = sorted(report_results.keys())
    excl_idor_rids = [r for r in all_rids if report_results[r]["stratum"] != "idor_auth"]
    sub_rids = [r for r in excl_idor_rids if report_results[r]["substantive_poc"]]
    wire_rids = [r for r in excl_idor_rids if report_results[r]["strict_wire"]]

    by_stratum_sub: dict[str, dict[str, int]] = {}
    for st in sorted({report_results[r]["stratum"] for r in all_rids}):
        srids = [r for r in all_rids if report_results[r]["stratum"] == st and report_results[r]["substantive_poc"]]
        if srids:
            by_stratum_sub[st] = _agg(srids)

    miss_counts_sub = collections.Counter(
        report_results[r]["miss_kind"]
        for r in sub_rids
        if not report_results[r]["combo_alert"] and report_results[r]["miss_kind"]
    )
    miss_counts_all = collections.Counter(
        report_results[r]["miss_kind"]
        for r in all_rids
        if not report_results[r]["combo_alert"] and report_results[r]["miss_kind"]
    )

    new_catches = [report_results[r] for r in all_rids if report_results[r]["new_over_pl1"]]
    sub_misses = [report_results[r] for r in sub_rids if not report_results[r]["combo_alert"]]

    b_reqs_p = Path(benign_reqs_file) if benign_reqs_file else (base / "benign_control.jsonl")
    b_cz_p = Path(benign_coraza_file) if benign_coraza_file else (base / "benign_control_coraza.jsonl")
    benign_control: dict[str, Any] | None = None
    net_vs_pl2_sub: dict[str, dict[str, float]] | None = None
    net_vs_pl2_wire: dict[str, dict[str, float]] | None = None
    if b_reqs_p.exists() and b_cz_p.exists():
        benign_control = _evaluate_benign_control(b_reqs_p, b_cz_p, model_dir, payload_model)
        sub_agg = _agg(sub_rids)
        wire_agg = _agg(wire_rids)
        bn = benign_control["total"]
        net_vs_pl2_sub = {
            "coraza_pl1": _net_metrics(sub_agg["coraza_pl1"], sub_agg["total"], benign_control["coraza_pl1_fp"], bn),
            "coraza_pl2_sim": _net_metrics(sub_agg["coraza_pl2_sim"], sub_agg["total"], benign_control["coraza_pl2_sim_fp"], bn),
            "mtawaf_alone_alert": _net_metrics(sub_agg["mtawaf_alone_alert"], sub_agg["total"], benign_control["mtawaf_alone_alert_fp"], bn),
            "combo_alert": _net_metrics(sub_agg["combo_alert"], sub_agg["total"], benign_control["combo_alert_fp"], bn),
            "combo_hard": _net_metrics(sub_agg["combo_hard"], sub_agg["total"], benign_control["combo_hard_fp"], bn),
        }
        net_vs_pl2_wire = {
            "coraza_pl1": _net_metrics(wire_agg["coraza_pl1"], wire_agg["total"], benign_control["coraza_pl1_fp"], bn),
            "coraza_pl2_sim": _net_metrics(wire_agg["coraza_pl2_sim"], wire_agg["total"], benign_control["coraza_pl2_sim_fp"], bn),
            "mtawaf_alone_alert": _net_metrics(wire_agg["mtawaf_alone_alert"], wire_agg["total"], benign_control["mtawaf_alone_alert_fp"], bn),
            "combo_alert": _net_metrics(wire_agg["combo_alert"], wire_agg["total"], benign_control["combo_alert_fp"], bn),
            "combo_hard": _net_metrics(wire_agg["combo_hard"], wire_agg["total"], benign_control["combo_hard_fp"], bn),
        }

    return {
        "model_dir": model_dir,
        "reqs_file": str(rp),
        "elapsed_sec": round(elapsed, 2),
        "total_requests": sum(len(by_report[r]) for r in all_rids),
        "total_reports": len(all_rids),
        "multi_step_reports": sum(1 for r in all_rids if report_results[r]["n_steps"] >= 2),
        "payload_alert_threshold": payload_model.alert_threshold,
        "payload_block_threshold": payload_model.block_threshold,
        "denominators": {
            "all_extracted": _agg(all_rids),
            "excl_idor": _agg(excl_idor_rids),
            "substantive_poc": _agg(sub_rids),
            "strict_wire": _agg(wire_rids),
        },
        "benign_control": benign_control,
        "net_metrics_substantive": net_vs_pl2_sub,
        "net_metrics_strict_wire": net_vs_pl2_wire,
        "by_stratum_substantive": by_stratum_sub,
        "miss_kinds_substantive": dict(miss_counts_sub),
        "miss_kinds_all": dict(miss_counts_all),
        "new_catches_count": len(new_catches),
        "new_catches": new_catches,
        "substantive_misses": sub_misses,
        "reports": [report_results[r] for r in all_rids],
    }


def format_h1_benchmark_report(rep: dict[str, Any]) -> str:
    def _pct(a: int, b: int) -> str:
        return f"{a / b * 100:5.1f}%" if b else "  n/a "

    lines = [
        f"=== mtawaf HackerOne Blind Benchmark ({rep['total_reports']} reports, {rep['total_steps'] if 'total_steps' in rep else rep['total_requests']} steps, {rep['multi_step_reports']} multi-step) ===",
        f"Model: {rep['model_dir']} (alert={rep['payload_alert_threshold']}, block={rep['payload_block_threshold']}) | elapsed={rep['elapsed_sec']:.2f}s",
        "",
        f"{'Denominator':18s} {'Tot':>4s} {'PL1':>12s} {'PL2*':>12s} {'ML Alone':>12s} {'Combo(A+)':>12s} {'Combo(H)':>12s} {'+New':>5s}",
    ]
    for label in ("all_extracted", "excl_idor", "substantive_poc", "strict_wire"):
        d = rep["denominators"][label]
        t = d["total"]
        lines.append(
            f"{label:18s} {t:4d} "
            f"{d['coraza_pl1']:3d} ({_pct(d['coraza_pl1'], t)}) "
            f"{d['coraza_pl2_sim']:3d} ({_pct(d['coraza_pl2_sim'], t)}) "
            f"{d['mtawaf_alone_alert']:3d} ({_pct(d['mtawaf_alone_alert'], t)}) "
            f"{d['combo_alert']:3d} ({_pct(d['combo_alert'], t)}) "
            f"{d['combo_hard']:3d} ({_pct(d['combo_hard'], t)}) "
            f"{d['new_over_pl1']:5d}"
        )

    lines.append("\nBy Stratum (Substantive PoCs):")
    lines.append(f"{'Stratum':16s} {'Tot':>4s} {'PL1':>4s} {'PL2*':>5s} {'Alone':>6s} {'Combo':>6s} {'Hard':>5s} {'+New':>5s}")
    for st, d in rep["by_stratum_substantive"].items():
        lines.append(
            f"{st:16s} {d['total']:4d} {d['coraza_pl1']:4d} {d['coraza_pl2_sim']:5d} "
            f"{d['mtawaf_alone_alert']:6d} {d['combo_alert']:6d} {d['combo_hard']:5d} {d['new_over_pl1']:5d}"
        )

    lines.append("\nMiss Kinds (Substantive PoCs, excl. IDOR):")
    for mk, c in sorted(rep["miss_kinds_substantive"].items(), key=lambda kv: -kv[1]):
        lines.append(f"  {mk:30s}: {c}")
    lines.append(f"\nNew catches beyond Coraza PL1: {rep['new_catches_count']}")

    bc = rep.get("benign_control")
    if bc:
        bn = bc["total"]
        lines.append(f"\n=== Paired Benign Control Set ({bn} hard-benign HTTP requests) ===")
        lines.append(
            f"  Coraza PL1     : {bc['coraza_pl1_fp']:3d}/{bn} ({bc['coraza_pl1_fpr']*100:5.2f}% FPR)\n"
            f"  Coraza PL2*    : {bc['coraza_pl2_sim_fp']:3d}/{bn} ({bc['coraza_pl2_sim_fpr']*100:5.2f}% FPR)\n"
            f"  mtawaf Alone   : {bc['mtawaf_alone_alert_fp']:3d}/{bn} ({bc['mtawaf_alone_alert_fpr']*100:5.2f}% FPR)\n"
            f"  Combo (A+)     : {bc['combo_alert_fp']:3d}/{bn} ({bc['combo_alert_fpr']*100:5.2f}% FPR)\n"
            f"  Combo (Hard)   : {bc['combo_hard_fp']:3d}/{bn} ({bc['combo_hard_fpr']*100:5.2f}% FPR)"
        )
        nm_sub = rep.get("net_metrics_substantive") or {}
        if nm_sub:
            lines.append("\nHead-to-Head (Substantive PoCs vs Benign Control):")
            lines.append(f"  {'System':20s} {'TPR':>7s} {'FPR':>7s} {'J(TPR-FPR)':>11s} {'Prec':>7s} {'F1':>7s}")
            for key in ("coraza_pl1", "coraza_pl2_sim", "mtawaf_alone_alert", "combo_alert", "combo_hard"):
                m = nm_sub[key]
                lines.append(
                    f"  {key:20s} {m['tpr']*100:6.1f}% {m['fpr']*100:6.2f}% {m['informedness']*100:+10.1f}% "
                    f"{m['precision']*100:6.1f}% {m['f1']*100:6.1f}%"
                )
        nm_wire = rep.get("net_metrics_strict_wire") or {}
        if nm_wire:
            lines.append("\nHead-to-Head (Strict Wire PoCs vs Benign Control):")
            lines.append(f"  {'System':20s} {'TPR':>7s} {'FPR':>7s} {'J(TPR-FPR)':>11s} {'Prec':>7s} {'F1':>7s}")
            for key in ("coraza_pl1", "coraza_pl2_sim", "mtawaf_alone_alert", "combo_alert", "combo_hard"):
                m = nm_wire[key]
                lines.append(
                    f"  {key:20s} {m['tpr']*100:6.1f}% {m['fpr']*100:6.2f}% {m['informedness']*100:+10.1f}% "
                    f"{m['precision']*100:6.1f}% {m['f1']*100:6.1f}%"
                )
    return "\n".join(lines)
