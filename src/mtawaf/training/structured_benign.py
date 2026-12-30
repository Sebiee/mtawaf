"""Benign structured text from public open-source files (JSON, XML, YAML, CSS, HTML, Markdown, ...).

Taken from the package files of the training VM itself (/usr/share, site-packages): public
software, no user data. It teaches that structured syntax with quotes, braces, ';' and '|' is
normal, so values of a format the model never saw (FHIR, HL7, iCal, ...) are not attacks by default.
Lines with exploit grammar are dropped (security test suites ship attack strings).
"""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

from mtawaf.training.corpus import PayloadSample, _split_by_family_key, has_exploit_grammar

# Data formats only. Code (.js, .sql, .sh, ...) holds SQL, shell and eval lines that must
# not be learned as harmless.
_EXTS = {".json", ".xml", ".yaml", ".yml", ".css", ".html", ".htm", ".md", ".toml", ".ini", ".cfg", ".properties", ".csv", ".xsd", ".wsdl", ".svg"}

# Lines that are code even inside a data file: SQL, shell, JavaScript, regex literals,
# headers. Dropping them costs little variety and keeps the label honest.
_CODE_LINE_RE = re.compile(
    r"""(?x)
      (?-i:\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|UNION|JOIN|AND\s+CASE|ORDER\s+BY|GROUP\s+BY|CREATE|ALTER|DROP)\b)
    | (?i:\b(?:select|insert|delete|union|exec|eval|echo|sudo|chmod|wget|curl|bash|cmd|powershell|system|passwd|javascript)\b)
    | \$[\w{(@] | `  | \#! | /etc/ | /bin/ | /usr/bin | /dev/ | \.\./
    | \bfunction\b | => | \b(?:var|let|const|return|import|require|lambda|def)\s | \.(?:test|match|exec|replace|eatWhile|call|apply)\(
    | /\[ | \\[wdsb] | (?i:set-cookie|cookie:|authorization:) | (?i:<\s*/?\s*(?:script|style|iframe|select|form|input|object|embed)\b)
    | (?i:\bon[a-z]{3,}\s*=) | (?i:expression\s*\() | (?i:url\s*\(\s*['"]?\s*(?:javascript|data):)
    """
)


def _json_snippets(obj: object, out: list[str], depth: int = 0) -> None:
    if len(out) > 40 or depth > 6:
        return
    if isinstance(obj, dict):
        s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        if 12 <= len(s) <= 400:
            out.append(s)
        for v in list(obj.values())[:12]:
            _json_snippets(v, out, depth + 1)
    elif isinstance(obj, list):
        s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        if 8 <= len(s) <= 300:
            out.append(s)
        for v in obj[:8]:
            _json_snippets(v, out, depth + 1)
    elif isinstance(obj, str) and 6 <= len(obj) <= 300:
        out.append(obj)


def load_structured_benign_split(
    roots: list[str | Path],
    seed: int = 42,
    max_samples: int = 40_000,
    per_file: int = 12,
) -> tuple[list[PayloadSample], list[PayloadSample], list[PayloadSample]]:
    rng = random.Random(seed)
    files: list[Path] = []
    for root in roots:
        base = Path(root)
        if base.exists():
            files.extend(p for p in base.rglob("*") if p.suffix.lower() in _EXTS and p.is_file() and p.stat().st_size < 2_000_000)
    rng.shuffle(files)
    seen: set[str] = set()
    items: list[PayloadSample] = []
    per_ext: dict[str, int] = {}
    ext_cap = int(max_samples * 0.30)
    for fp in files:
        ext = fp.suffix.lower()
        if per_ext.get(ext, 0) >= ext_cap:
            continue
        try:
            text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        cands: list[str] = []
        if fp.suffix.lower() == ".json":
            try:
                _json_snippets(json.loads(text), cands)
            except ValueError:
                pass
        lines = [ln.strip() for ln in text.splitlines() if 8 <= len(ln.strip()) <= 400]
        cands += rng.sample(lines, min(len(lines), per_file))
        if len(lines) > 3:
            i = rng.randrange(len(lines) - 2)
            joined = "\n".join(lines[i : i + rng.randint(2, 3)])
            if len(joined) <= 500:
                cands.append(joined)
        taken = 0
        for c in cands:
            if taken >= per_file or c in seen or has_exploit_grammar(c) or _CODE_LINE_RE.search(c):
                continue
            # skip long base64 / hex blobs: they carry no syntax
            if len(c) > 40 and sum(ch.isalnum() for ch in c) / len(c) > 0.97:
                continue
            seen.add(c)
            taken += 1
            per_ext[ext] = per_ext.get(ext, 0) + 1
            items.append(PayloadSample(text=c, label=0, category="public_structured"))
        if len(items) >= max_samples:
            break
    return _split_by_family_key(items, seed)
