"""Real-world attack leaves from ProjectDiscovery nuclei-templates (MIT), cut like the runtime cuts them.

Each template request (path list, raw request, body) becomes a RequestEvent; mtawaf's own
extract_payload_leaves splits it into the leaves production scores. A leaf is an attack sample
only if it shows exploit grammar: most template requests only fingerprint a product.

Templates are split by file, so every request of one CVE lands in the same split. The holdout
part is a real-world CVE test set the model never trains on (in the measuring runs).
"""

from __future__ import annotations

import base64
import hashlib
import random
import re
import urllib.parse
from pathlib import Path

import yaml

_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

from mtawaf.normalizer import extract_payload_leaves
from mtawaf.schema import RequestEvent
from mtawaf.training.corpus import PayloadSample, has_exploit_grammar

_DIRS = ("http/cves", "http/vulnerabilities", "http/cnvd", "http/fuzzing", "dast")
_PLACEHOLDER_RE = re.compile(r"\{\{([^{}]*)\}\}")
_FUNC_RE = re.compile(r"^(base64|url_encode|urlencode|hex_encode|to_lower|to_upper)\(\s*['\"](.*)['\"]\s*\)$", re.S)


def _fill(text: str, rng: random.Random, variables: dict[str, str]) -> str:
    def one(m: re.Match[str]) -> str:
        name = m.group(1).strip()
        low = name.lower()
        if low in {"baseurl", "rooturl"}:
            return ""
        if low in {"hostname", "host", "fqdn", "rdn"}:
            return "target.example"
        if "interactsh" in low or low.startswith("oast"):
            return f"{''.join(rng.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(10))}.oast.example"
        if name in variables:
            return variables[name]
        fm = _FUNC_RE.match(name)
        if fm:
            fn, arg = fm.group(1), fm.group(2)
            if fn == "base64":
                return base64.b64encode(arg.encode()).decode()
            if fn in {"url_encode", "urlencode"}:
                return urllib.parse.quote(arg, safe="")
            if fn == "hex_encode":
                return arg.encode().hex()
            return arg.lower() if fn == "to_lower" else arg.upper()
        if low.startswith(("rand_int", "randint")):
            return str(rng.randint(1000, 99999))
        return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8))

    for _ in range(3):  # nested placeholders
        new = _PLACEHOLDER_RE.sub(one, text)
        if new == text:
            break
        text = new
    return text.replace("§", "")


def _events_from_request(req: dict, rng: random.Random, variables: dict[str, str]) -> list[RequestEvent]:
    out: list[RequestEvent] = []
    method = str(req.get("method") or "GET").upper()
    body = req.get("body")
    headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    for p in req.get("path") or []:
        p = _fill(str(p), rng, variables)
        path, _, query = p.partition("?")
        hdrs = {str(k): _fill(str(v), rng, variables) for k, v in headers.items()}
        out.append(RequestEvent(ts=0.0, client_ip="198.51.100.1", method=method, host="target.example",
                                path=path or "/", query=query, headers=hdrs,
                                body=_fill(str(body), rng, variables) if body else None))
    for raw in req.get("raw") or []:
        text = _fill(str(raw), rng, variables).replace("\r\n", "\n")
        head, _, rbody = text.partition("\n\n")
        lines = [ln for ln in head.split("\n") if ln.strip()]
        if not lines:
            continue
        first = lines[0].split(" ")
        if len(first) < 2:
            continue
        hdrs = {}
        for ln in lines[1:]:
            k, sep, v = ln.partition(":")
            if sep:
                hdrs[k.strip()] = v.strip()
        path, _, query = first[1].partition("?")
        out.append(RequestEvent(ts=0.0, client_ip="198.51.100.1", method=first[0].upper(), host="target.example",
                                path=path or "/", query=query, headers=hdrs, body=rbody.strip() or None))
    return out


def _template_leaves(doc: dict, rng: random.Random) -> list[str]:
    reqs = []
    for key in ("http", "requests"):
        if isinstance(doc.get(key), list):
            reqs.extend(r for r in doc[key] if isinstance(r, dict))
    leaves: list[str] = []
    for req in reqs:
        payloads = req.get("payloads") if isinstance(req.get("payloads"), dict) else {}
        # One instance per value of each payload list (up to 6), so fuzz lists contribute variety.
        combos: list[dict[str, str]] = [{}]
        for name, vals in payloads.items():
            if isinstance(vals, list) and vals:
                picks = vals if len(vals) <= 6 else rng.sample(vals, 6)
                combos = [dict(c, **{str(name): str(v)}) for c in combos[:6] for v in picks][:12]
        for variables in combos:
            for ev in _events_from_request(req, rng, variables):
                for zone, val in extract_payload_leaves(ev):
                    if zone.startswith("REQUEST_HEADERS:") and zone.split(":", 1)[1].lower() in {"host", "content-length", "connection", "accept-encoding"}:
                        continue
                    if 4 <= len(val) <= 2048 and has_exploit_grammar(val):
                        leaves.append(val)
    return leaves


def load_nuclei_split(
    root: str | Path,
    seed: int = 42,
    holdout_frac: float = 0.20,
    val_frac: float = 0.10,
    max_per_template: int = 12,
) -> tuple[list[PayloadSample], list[PayloadSample], list[PayloadSample]]:
    """Return (train, val, holdout) attack samples, split by template file."""
    base = Path(root)
    if not base.exists():
        return [], [], []
    rng = random.Random(seed)
    tr: list[PayloadSample] = []
    va: list[PayloadSample] = []
    ho: list[PayloadSample] = []
    seen: set[str] = set()
    for d in _DIRS:
        for fp in sorted((base / d).rglob("*.yaml")):
            try:
                doc = yaml.load(fp.read_text(encoding="utf-8", errors="ignore"), Loader=_YAML_LOADER)
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue
            leaves = []
            for leaf in _template_leaves(doc, rng):
                if leaf not in seen:
                    seen.add(leaf)
                    leaves.append(leaf)
            if not leaves:
                continue
            h = int(hashlib.sha256(f"{seed}:{fp.name}".encode()).hexdigest()[:8], 16) % 10_000 / 10_000
            cat = "nuclei_cve" if "/cves/" in str(fp) else "nuclei_other"
            part = ho if h < holdout_frac else va if h < holdout_frac + val_frac else tr
            for leaf in leaves[:max_per_template]:
                part.append(PayloadSample(text=leaf[:2048], label=1, category=cat))
    return tr, va, ho
