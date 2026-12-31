"""What a refused client sees: the body of a block (406, 413, ...) or throttle (429).

A browser (Accept: text/html) gets an HTML page: the operator's template
(``ext_proc.block_page_file``, ``ext_proc.throttle_page_file``) or a plain built-in one.
Other clients get JSON. Both carry the request's reference (x-request-id), so a person
refused by mistake can quote it and the operator can find the request and its finding.
Neither says why: the reasons and the score stay in the logs.

Template placeholders, each replaced HTML-escaped: ``{{status}}``, ``{{request_id}}``,
``{{time}}`` (UTC), ``{{host}}``. Mirrors native/mtawaf-rs/src/refusal.rs.
"""

from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone
from typing import Any

MAX_PAGE_BYTES = 512 * 1024

BLOCK = "block"
THROTTLE = "throttle"

_BUILTIN_BLOCK = (
    '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">'
    '<title>Request blocked</title></head><body style="font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem">'
    "<h1>Request blocked</h1><p>This request was stopped by the site's security filter. "
    "If you were doing normal work, contact the site's operator and give this reference.</p>"
    "<p>Reference: <code>{{request_id}}</code><br>Time: {{time}}<br>Site: {{host}}</p></body></html>\n"
)

_BUILTIN_THROTTLE = (
    '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">'
    '<title>Too many requests</title></head><body style="font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem">'
    "<h1>Too many requests</h1><p>Please wait a minute, then try again. "
    "If this keeps happening during normal work, contact the site's operator and give this reference.</p>"
    "<p>Reference: <code>{{request_id}}</code><br>Time: {{time}}<br>Site: {{host}}</p></body></html>\n"
)


def load_page(path: str | None) -> str | None:
    """Read a page template; None or an empty path means no template. Raises on a bad file."""
    p = (path or "").strip()
    if not p:
        return None
    size = os.path.getsize(p)
    if size > MAX_PAGE_BYTES:
        raise ValueError(f"page {p!r}: {size} bytes, over {MAX_PAGE_BYTES}")
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def clean_request_id(rid: str) -> str:
    """The client may send its own x-request-id: keep only what an ID is made of."""
    return "".join(c for c in (rid or "") if (c.isascii() and c.isalnum()) or c in "-_.")[:80]


def _clean_host(host: str) -> str:
    return "".join(c for c in (host or "") if (c.isascii() and c.isalnum()) or c in "-.:[]")[:253]


def _utc_time(ts: float) -> str:
    secs = int(ts) if ts and ts > 0 else 0
    return datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _header(event: Any, name: str) -> str:
    hdrs = getattr(event, "headers", None) or {}
    for k, v in hdrs.items():
        if k.lower() == name:
            return str(v)
    return ""


def wants_html(event: Any) -> bool:
    return event is not None and "text/html" in _header(event, "accept").lower()


def render(kind: str, status: int, template: str | None, event: Any, now_ts: float) -> tuple[bytes, str]:
    """The body and content type of a refusal. ``now_ts`` is used when there is no event."""
    rid = clean_request_id(getattr(event, "request_id", "") or "") if event is not None else ""
    if not wants_html(event):
        body = {
            "error": "blocked" if kind == BLOCK else "too_many_requests",
            "status": int(status),
            "request_id": rid,
        }
        return json.dumps(body, separators=(",", ":")).encode("utf-8"), "application/json"
    tpl = template if template is not None else (_BUILTIN_BLOCK if kind == BLOCK else _BUILTIN_THROTTLE)
    ts = getattr(event, "ts", 0.0) or now_ts
    out = (
        tpl.replace("{{status}}", str(int(status)))
        .replace("{{request_id}}", html.escape(rid, quote=True))
        .replace("{{time}}", html.escape(_utc_time(ts), quote=True))
        .replace("{{host}}", html.escape(_clean_host(getattr(event, "host", "") or ""), quote=True))
    )
    return out.encode("utf-8"), "text/html; charset=utf-8"
