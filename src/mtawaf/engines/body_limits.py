"""Request body size limits: one limit for any body, larger limits on listed paths.

Config (section ``body_limits``, the same for the Rust runtime)::

    body_limits:
      mode: log            # off | log | reject
      default_kib: 128     # any body
      multipart_kib: 8192  # multipart/form-data on an exception path
      max_fields_kib: 512  # combined size of the text fields of a multipart body
      exceptions_kib:      # path (without query and ;params) -> limit in KiB
        /home.jsf: 512

A body over its limit gives reason PROTOCOL_BODY_LIMIT_EXCEEDED (score 0.95 in
reject mode, 0.45 in log mode) and, in reject mode, deny status 413. The policy
enforces it through capability ``static_rules`` and honours ``shadow_mode``.
"""

from __future__ import annotations

import re
from typing import Any

from mtawaf.normalizer import is_binary_content_type, is_static_asset, safe_log_snippet
from mtawaf.schema import Reason, RequestEvent

BODY_LIMIT_MODES: frozenset[str] = frozenset({"off", "log", "reject"})

_BOUNDARY_RE = re.compile(r'(?i)boundary=(?:"([^"]+)"|([^;\s]+))')
_PART_CT_RE = re.compile(rb"(?im)^content-type:\s*([^\r\n]+)")
_PART_FILENAME_RE = re.compile(rb'(?i)\bfilename="([^"]*)"')
_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (b"%PDF-", b"\x89PNG", b"PK\x03\x04", b"GIF87a", b"GIF89a", b"\xff\xd8\xff")
_ACTIVE_MARKUP_BYTES: tuple[bytes, ...] = (b"<?xml", b"<svg", b"<!doctype", b"<!entity", b"<html", b"<script", b"<?php", b"<%", b"<jsp:")


def strip_large_binary_multipart(raw: bytes, content_type: str, binary_keep_bytes: int = 4096) -> tuple[bytes, int]:
    """Sum non-binary multipart text field bytes and replace large binary attachment bodies with placeholders."""
    m = _BOUNDARY_RE.search(content_type)
    if not m:
        return raw, len(raw)
    boundary = (m.group(1) or m.group(2) or "").encode("latin-1", errors="ignore")
    if not boundary:
        return raw, len(raw)
    delim = b"--" + boundary
    if delim not in raw:
        return raw, len(raw)

    parts = raw.split(delim)
    rebuilt: list[bytes] = [parts[0]]
    text_fields_bytes = 0
    for chunk in parts[1:]:
        if not chunk or chunk.startswith(b"--"):
            rebuilt.append(chunk)
            continue
        sep = b"\r\n\r\n" if b"\r\n\r\n" in chunk else (b"\n\n" if b"\n\n" in chunk else b"")
        if not sep:
            rebuilt.append(chunk)
            continue
        hdr_block, body = chunk.split(sep, 1)
        m_ct = _PART_CT_RE.search(hdr_block)
        p_ct = m_ct.group(1).decode("latin-1", errors="ignore").strip() if m_ct else ""
        has_file = _PART_FILENAME_RE.search(hdr_block) is not None
        stripped = body.lstrip()[:32].lower()
        is_active = stripped.startswith(_ACTIVE_MARKUP_BYTES)
        is_bin = (not is_active) and (is_binary_content_type(p_ct) or (has_file and body.startswith(_BINARY_MAGIC_PREFIXES)))
        if is_bin:
            if len(body) > binary_keep_bytes:
                tail = b"\r\n" if body.endswith(b"\r\n") else (b"\n" if body.endswith(b"\n") else b"")
                rebuilt.append(hdr_block + sep + b"[binary-omitted]" + tail)
            else:
                rebuilt.append(chunk)
        else:
            body_clean = body[:-2] if body.endswith(b"\r\n") else (body[:-1] if body.endswith(b"\n") else body)
            text_fields_bytes += len(body_clean)
            rebuilt.append(chunk)
    return delim.join(rebuilt), text_fields_bytes


def _content_type(event: RequestEvent) -> str:
    for hk, hv in event.headers.items():
        if hk.lower() == "content-type":
            return hv
    return ""


class BodyLimitsEngine:
    """Checks a request body against the configured size limits (always on unless mode is off)."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        self.mode: str = "log"
        self.default_kib: int = 128
        self.multipart_kib: int = 8192
        self.max_fields_kib: int = 512
        self.exceptions_kib: dict[str, int] = {}
        self.reconfigure(cfg)

    def reconfigure(self, cfg: dict[str, Any] | None) -> None:
        cfg = cfg or {}
        raw_mode = str(cfg.get("mode", "log")).strip().lower()
        self.mode = raw_mode if raw_mode in BODY_LIMIT_MODES else "log"
        self.default_kib = max(1, int(cfg.get("default_kib", 128)))
        self.multipart_kib = max(self.default_kib, int(cfg.get("multipart_kib", 8192)))
        self.max_fields_kib = max(1, int(cfg.get("max_fields_kib", 512)))
        raw_exc = cfg.get("exceptions_kib") or {}
        self.exceptions_kib = {str(k): int(v) for k, v in raw_exc.items() if k}

    def body_limit_bytes(self, path: str, content_type: str) -> int:
        base_path = path.split(";", 1)[0]
        exc_kib = self.exceptions_kib.get(base_path)
        if exc_kib is not None:
            if "multipart/form-data" in content_type.lower():
                return self.multipart_kib * 1024
            return max(self.default_kib, exc_kib) * 1024
        return self.default_kib * 1024

    def stream_buffer_limit_bytes(self, event: RequestEvent, default_max: int) -> int:
        """Return max bytes ext_proc should buffer for body inspection (up to the route's body limit)."""
        if self.mode == "off":
            return default_max
        return max(default_max, self.body_limit_bytes(event.path, _content_type(event)))

    def _reason(self, detail: str, event: RequestEvent, evidence: dict[str, Any]) -> Reason:
        return Reason(
            engine="protocol",
            code="PROTOCOL_BODY_LIMIT_EXCEEDED",
            score=0.95 if self.mode == "reject" else 0.45,
            detail=detail,
            sample=safe_log_snippet(event.path, 120),
            evidence=evidence,
        )

    def evaluate(
        self,
        event: RequestEvent,
        *,
        total_raw_body_len: int | None = None,
        decompressed_body: str | None = None,
    ) -> tuple[int | None, list[Reason]]:
        """Return (deny status or None, reasons): 413 when a limit is exceeded in reject mode."""
        if self.mode == "off":
            return None, []
        if is_static_asset(event.method, event.path, event.query) and not event.query and ";" not in event.path:
            return None, []

        ct = _content_type(event)
        raw_body = (
            decompressed_body.encode("utf-8", errors="replace")
            if decompressed_body is not None
            else (event.raw_body if event.raw_body else event.body.encode("utf-8", errors="replace"))
        )
        actual_len = int(total_raw_body_len) if total_raw_body_len is not None else len(raw_body)
        deny = 413 if self.mode == "reject" else None

        limit_bytes = self.body_limit_bytes(event.path, ct)
        if actual_len > limit_bytes:
            return deny, [
                self._reason(
                    f"Request body {actual_len} bytes exceeds limit {limit_bytes} bytes on {event.path}",
                    event,
                    {"body_bytes": actual_len, "limit_bytes": limit_bytes, "mode": self.mode},
                )
            ]
        if "multipart/form-data" in ct.lower() and raw_body:
            _, text_fields_bytes = strip_large_binary_multipart(raw_body, ct)
            max_fields = self.max_fields_kib * 1024
            if text_fields_bytes > max_fields:
                return deny, [
                    self._reason(
                        f"Multipart form fields {text_fields_bytes} bytes exceed limit {max_fields} bytes",
                        event,
                        {"field_bytes": text_fields_bytes, "limit_bytes": max_fields, "mode": self.mode},
                    )
                ]
        return None, []
