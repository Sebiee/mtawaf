"""In-process native Coraza v3 + OWASP CRS v4 sensor (`libcoraza_crs.so`).

Calls the compiled Go `c-shared` library via `ctypes` (GIL released) so CRS PL1+PL2
scoring, static DMZ block rules, and body-size / strict-parse enforcement live inside
`mtawaf` without a separate Envoy proxy-wasm filter.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import sys
import threading
from collections import OrderedDict
from dataclasses import replace
from pathlib import Path
from typing import Any

from mtawaf.normalizer import is_binary_content_type, is_static_asset, safe_log_snippet
from mtawaf.schema import CorazaSignal, Reason, RequestEvent

_ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_STATIC_UA_RE = re.compile(
    r"(?i)(?:sqlmap|nikto|nmap|masscan|nessus|openvas|dirbuster|gobuster|ffuf|nuclei|wfuzz|feroxbuster|acunetix|netsparker|qualys|w3af|arachni)"
)
_STATIC_BR_ENC_RE = re.compile(r"(?i)(?:^|,)\s*br\s*(?:,|$)")
_STATIC_URI_RULES: tuple[tuple[int, str, re.Pattern[str]], ...] = (
    (10002, "static: system file probe", re.compile(r"(?i)(?:/etc/(?:passwd|shadow)|/proc/self)")),
    (10003, "static: WordPress probe", re.compile(r"(?i)(?:wp-admin|wp-login|wp-content|wp-includes|xmlrpc\.php)")),
    (10004, "static: phpunit probe", re.compile(r"(?i)(?:phpunit|vendor/phpunit)")),
    (10009, "static: phpmyadmin probe", re.compile(r"(?i)phpmyadmin")),
    (10005, "static: sensitive file probe", re.compile(r"(?i)(?:\.env$|/\.git/|/\.svn/|\.htaccess|\.htpasswd)")),
    (10006, "static: web shell probe", re.compile(r"(?i)(?:shell\.php|c99\.php|r57\.php|eval-stdin)")),
)
_BOUNDARY_RE = re.compile(r'(?i)boundary=(?:"([^"]+)"|([^;\s]+))')
_PART_CT_RE = re.compile(rb"(?im)^content-type:\s*([^\r\n]+)")
_PART_FILENAME_RE = re.compile(rb'(?i)\bfilename="([^"]*)"')
_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (b"%PDF-", b"\x89PNG", b"PK\x03\x04", b"GIF87a", b"GIF89a", b"\xff\xd8\xff")
_ACTIVE_MARKUP_BYTES: tuple[bytes, ...] = (b"<?xml", b"<svg", b"<!doctype", b"<!entity", b"<html", b"<script", b"<?php", b"<%", b"<jsp:")


def _find_library(explicit_path: str | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_p = os.environ.get("MTAWAF_LIBCORAZA_PATH")
    if env_p:
        candidates.append(Path(env_p))
    candidates.append(Path("/usr/local/lib/libcoraza_crs.so"))
    candidates.append(Path(__file__).with_name("libcoraza_crs.so"))
    for p in candidates:
        if p.is_file():
            return p
    return None


def _strip_large_binary_multipart(raw: bytes, content_type: str, binary_keep_bytes: int = 4096) -> tuple[bytes, int]:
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


class EmbeddedCorazaEngine:
    """Thread-safe native Coraza v3 + CRS v4 sensor with DMZ static rules & body-limit parity."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        self._lock = threading.RLock()
        self._lib: ctypes.CDLL | None = None
        self._lib_path: Path | None = None
        self._handle: int = 0
        self._directive_key: tuple[Any, ...] | None = None

        self.enabled: bool = False
        self.max_paranoia: int = 2
        self.waf_bodies: str = "log"
        self.default_body_limit_kib: int = 128
        self.multipart_max_kib: int = 8192
        self.max_combined_fields_kib: int = 512
        self.body_exceptions_kib: dict[str, int] = {}
        self.static_blocklist: bool = True
        self.block_cms_probes: bool = False
        self.crs_block_threshold: int = 5
        self.crs_host_thresholds: dict[str, int] = {}
        self.extra_pre_crs: str = ""
        self.extra_post_crs: str = ""
        self.eval_count: int = 0
        self.cache_hits: int = 0
        self._cache_max: int = 8192
        self._cache: OrderedDict[tuple[Any, ...], tuple[CorazaSignal, int | None, list[Reason]]] = OrderedDict()
        self.errors_count: int = 0
        self.load_error: str = ""

        self.reconfigure(cfg)

    def _load_lib(self, explicit_path: str | None) -> ctypes.CDLL:
        p = _find_library(explicit_path)
        if p is None:
            raise FileNotFoundError("libcoraza_crs.so not found (set embedded_coraza.lib_path or MTAWAF_LIBCORAZA_PATH)")
        if self._lib is not None and self._lib_path == p:
            return self._lib
        lib = ctypes.CDLL(str(p))
        lib.coraza_waf_new.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
        lib.coraza_waf_new.restype = ctypes.c_longlong
        lib.coraza_waf_free.argtypes = [ctypes.c_longlong]
        lib.coraza_waf_free.restype = None
        lib.coraza_str_free.argtypes = [ctypes.c_void_p]
        lib.coraza_str_free.restype = None
        lib.coraza_waf_eval.argtypes = [
            ctypes.c_longlong,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        lib.coraza_waf_eval.restype = ctypes.c_void_p
        self._lib = lib
        self._lib_path = p
        return lib

    def reconfigure(self, cfg: dict[str, Any] | None) -> None:
        cfg = cfg or {}
        with self._lock:
            self._cache.clear()
            enabled = bool(cfg.get("enabled", False))
            self.max_paranoia = max(1, min(4, int(cfg.get("max_paranoia", 2))))
            raw_bodies = str(cfg.get("waf_bodies", "log")).lower()
            self.waf_bodies = raw_bodies if raw_bodies in {"off", "log", "reject"} else "log"
            self.default_body_limit_kib = max(1, int(cfg.get("default_body_limit_kib", 128)))
            self.multipart_max_kib = max(self.default_body_limit_kib, int(cfg.get("multipart_max_kib", 8192)))
            self.max_combined_fields_kib = max(1, int(cfg.get("max_combined_fields_kib", 512)))
            raw_exc = cfg.get("body_exceptions_kib") or {}
            self.body_exceptions_kib = {str(k): int(v) for k, v in raw_exc.items() if k}
            self.static_blocklist = bool(cfg.get("static_blocklist", True))
            self.block_cms_probes = bool(cfg.get("block_cms_probes", False))
            self.crs_block_threshold = int(cfg.get("crs_block_threshold", 5))
            raw_host_thr = cfg.get("crs_host_thresholds") or {}
            self.crs_host_thresholds = {
                str(k).split(":", 1)[0].strip().lower(): int(v)
                for k, v in raw_host_thr.items()
                if k
            }
            self.extra_pre_crs = str(cfg.get("extra_pre_crs", "") or "")
            self.extra_post_crs = str(cfg.get("extra_post_crs", "") or "")
            explicit_lib = cfg.get("lib_path")

            if not enabled:
                self.enabled = False
                return

            env_lib = os.environ.get("MTAWAF_LIBCORAZA_PATH", "").strip()
            if not explicit_lib and not env_lib and _find_library(None) is None:
                print(
                    "[mtawaf] notice: embedded_coraza.enabled=true ignored (Zero-Coraza v0.8.0 runtime; libcoraza_crs.so not installed)",
                    file=sys.stderr,
                    flush=True,
                )
                self.enabled = False
                self.load_error = "libcoraza_crs.so not installed (Zero-Coraza runtime)"
                return

            pre = self.extra_pre_crs if self.extra_pre_crs.strip() else ""
            post = self.extra_post_crs if self.extra_post_crs.strip() else ""
            key = (str(explicit_lib or ""), self.max_paranoia, pre, post)
            if self._handle and self._directive_key == key:
                self.enabled = True
                return

            lib = self._load_lib(explicit_lib)
            err_ptr = ctypes.c_void_p(0)
            new_h = int(lib.coraza_waf_new(self.max_paranoia, pre.encode("utf-8"), post.encode("utf-8"), ctypes.byref(err_ptr)))
            if new_h == 0:
                msg = ""
                if err_ptr.value:
                    try:
                        msg = ctypes.string_at(err_ptr.value).decode("utf-8", errors="replace")
                    finally:
                        lib.coraza_str_free(err_ptr)
                self.load_error = msg or "coraza_waf_new failed"
                raise RuntimeError(f"EmbeddedCorazaEngine init failed: {self.load_error}")

            old_h = self._handle
            self._handle = new_h
            self._directive_key = key
            self.enabled = True
            self.load_error = ""
            if old_h:
                lib.coraza_waf_free(old_h)

    def close(self) -> None:
        with self._lock:
            if self._lib is not None and self._handle:
                self._lib.coraza_waf_free(self._handle)
                self._handle = 0
            self.enabled = False

    def _body_limit_bytes(self, path: str, content_type: str) -> int:
        base_path = path.split(";", 1)[0]
        exc_kib = self.body_exceptions_kib.get(base_path)
        if exc_kib is not None:
            if "multipart/form-data" in content_type.lower():
                return self.multipart_max_kib * 1024
            return max(self.default_body_limit_kib, exc_kib) * 1024
        return self.default_body_limit_kib * 1024

    def stream_buffer_limit_bytes(self, event: RequestEvent, default_max: int) -> int:
        """Return max bytes ext_proc should buffer for body inspection (up to 8 MiB on allowed multipart routes)."""
        if not self.enabled or self.waf_bodies == "off":
            return default_max
        ct = ""
        for hk, hv in event.headers.items():
            if hk.lower() == "content-type":
                ct = hv
                break
        return max(default_max, self._body_limit_bytes(event.path, ct))

    def _check_static_blocklist(self, event: RequestEvent, raw_uri: str) -> tuple[CorazaSignal, int, list[Reason]] | None:
        if not self.static_blocklist:
            return None
        method = (event.method or "GET").upper()
        if method not in _ALLOWED_METHODS:
            sig = CorazaSignal(total_score=5, pl1_score=5, blocked=True, listed_block=True, matched_rules=[(10007, "static: unusual method")], tags=["static-block"], paranoia_levels=[1], evaluated=True)
            rsn = Reason(
                engine="protocol",
                code="STATIC_DISALLOWED_METHOD",
                score=0.98,
                detail=f"Disallowed HTTP method: {method}",
                sample=safe_log_snippet(method, 32),
                evidence={"rule_id": 10007, "method": method},
            )
            return sig, 405, [rsn]

        for hk, hv in event.headers.items():
            if hk.lower() == "content-encoding" and _STATIC_BR_ENC_RE.search(hv):
                sig = CorazaSignal(
                    total_score=5,
                    pl1_score=5,
                    blocked=True,
                    listed_block=True,
                    matched_rules=[(10008, "static: br request body")],
                    tags=["static-block"],
                    paranoia_levels=[1],
                    matched_vars=["REQUEST_HEADERS:Content-Encoding"],
                    matched_data=[safe_log_snippet(hv, 64)],
                    evaluated=True,
                )
                rsn = Reason(
                    engine="protocol",
                    code="STATIC_UNSUPPORTED_ENCODING",
                    score=0.98,
                    detail=f"Unsupported Brotli request Content-Encoding: {safe_log_snippet(hv, 64)}",
                    sample=safe_log_snippet(hv, 64),
                    evidence={"rule_id": 10008, "content_encoding": safe_log_snippet(hv, 64)},
                )
                return sig, 415, [rsn]

        ua = event.user_agent or ""
        if ua and _STATIC_UA_RE.search(ua):
            sig = CorazaSignal(
                total_score=5,
                pl1_score=5,
                blocked=True,
                listed_block=True,
                matched_rules=[(10001, "static: scanner User-Agent")],
                tags=["static-block"],
                paranoia_levels=[1],
                matched_vars=["REQUEST_HEADERS:User-Agent"],
                matched_data=[safe_log_snippet(ua, 160)],
                evaluated=True,
            )
            return sig, 406, []

        for rid, msg, rx in _STATIC_URI_RULES:
            if not self.block_cms_probes and rid in {10003, 10009}:
                continue
            if rx.search(raw_uri):
                sig = CorazaSignal(
                    total_score=5,
                    pl1_score=5,
                    blocked=True,
                    listed_block=True,
                    matched_rules=[(rid, msg)],
                    tags=["static-block"],
                    paranoia_levels=[1],
                    matched_vars=["REQUEST_URI"],
                    matched_data=[safe_log_snippet(raw_uri, 160)],
                    evaluated=True,
                )
                return sig, 406, []
        return None

    def evaluate(
        self,
        event: RequestEvent,
        *,
        total_raw_body_len: int | None = None,
        decompressed_body: str | None = None,
    ) -> tuple[CorazaSignal, int | None, list[Reason]]:
        """Evaluate static rules, body limits, and native Coraza CRS PL1+PL2 in one pass."""
        if not self.enabled:
            return CorazaSignal(), None, []

        raw_uri = f"{event.path}?{event.query}" if event.query else (event.path or "/")
        static_hit = self._check_static_blocklist(event, raw_uri)
        if static_hit is not None:
            return static_hit

        if is_static_asset(event.method, event.path, event.query) and not event.query and ";" not in event.path:
            return CorazaSignal(evaluated=True), None, []

        ct = ""
        for hk, hv in event.headers.items():
            if hk.lower() == "content-type":
                ct = hv
                break
        ct_low = ct.lower()

        raw_body = (
            decompressed_body.encode("utf-8", errors="replace")
            if decompressed_body is not None
            else (event.raw_body if event.raw_body else event.body.encode("utf-8", errors="replace"))
        )
        actual_len = int(total_raw_body_len) if total_raw_body_len is not None else len(raw_body)
        extra_reasons: list[Reason] = []
        deny_status: int | None = None
        eval_body = raw_body
        body_errors: list[str] = []

        if self.waf_bodies == "off":
            eval_body = b""
        else:
            limit_bytes = self._body_limit_bytes(event.path, ct)
            if actual_len > limit_bytes:
                body_errors.append(f"body_over_limit:{actual_len}>{limit_bytes}")
                sc = 0.95 if self.waf_bodies == "reject" else 0.45
                extra_reasons.append(
                    Reason(
                        engine="protocol",
                        code="PROTOCOL_BODY_LIMIT_EXCEEDED",
                        score=sc,
                        detail=f"Request body {actual_len} bytes exceeds limit {limit_bytes} bytes on {event.path}",
                        sample=safe_log_snippet(event.path, 120),
                        evidence={"body_bytes": actual_len, "limit_bytes": limit_bytes, "mode": self.waf_bodies},
                    )
                )
                if self.waf_bodies == "reject":
                    return CorazaSignal(body_errors=body_errors, evaluated=True), 413, extra_reasons
                eval_body = raw_body[:limit_bytes]
            elif "multipart/form-data" in ct_low and raw_body:
                eval_body, text_fields_bytes = _strip_large_binary_multipart(raw_body, ct)
                max_fields = self.max_combined_fields_kib * 1024
                if text_fields_bytes > max_fields:
                    body_errors.append(f"multipart_fields_over_limit:{text_fields_bytes}>{max_fields}")
                    sc = 0.95 if self.waf_bodies == "reject" else 0.45
                    extra_reasons.append(
                        Reason(
                            engine="protocol",
                            code="PROTOCOL_BODY_LIMIT_EXCEEDED",
                            score=sc,
                            detail=f"Multipart form fields {text_fields_bytes} bytes exceed limit {max_fields} bytes",
                            sample=safe_log_snippet(event.path, 120),
                            evidence={"field_bytes": text_fields_bytes, "limit_bytes": max_fields, "mode": self.waf_bodies, "rule_id": 10213},
                        )
                    )
                    if self.waf_bodies == "reject":
                        return CorazaSignal(body_errors=body_errors, evaluated=True), 413, extra_reasons
                    return CorazaSignal(body_errors=body_errors, evaluated=True), None, extra_reasons

        with self._lock:
            lib = self._lib
            handle = self._handle
        if lib is None or not handle:
            return CorazaSignal(body_errors=body_errors), deny_status, extra_reasons

        hdr_pairs: list[list[str]] = []
        has_host = False
        has_cl = False
        has_te = False
        for hk, hv in event.headers.items():
            if hk.startswith(":"):
                continue
            hkl = hk.lower()
            if hkl == "host":
                has_host = True
            elif hkl == "content-length":
                has_cl = True
            elif hkl == "transfer-encoding":
                has_te = True
            hdr_pairs.append([hk, hv])
        if not has_host and event.host:
            hdr_pairs.append(["Host", event.host])
        if eval_body and not has_cl and not has_te:
            hdr_pairs.append(["Content-Length", str(len(eval_body))])

        cache_key: tuple[Any, ...] | None = None
        if not eval_body and actual_len == 0 and not body_errors:
            cache_key = (
                self.max_paranoia,
                self.waf_bodies,
                (event.host or "").split(":", 1)[0].strip().lower(),
                (event.method or "GET").upper(),
                raw_uri,
                tuple(sorted((hk.lower(), hv) for hk, hv in hdr_pairs)),
            )
            with self._lock:
                cached = self._cache.get(cache_key)
                if cached is not None:
                    self._cache.move_to_end(cache_key)
                    self.cache_hits += 1
                    c_sig, c_status, c_rs = cached
                    return (
                        replace(
                            c_sig,
                            matched_rules=list(c_sig.matched_rules),
                            tags=list(c_sig.tags),
                            paranoia_levels=list(c_sig.paranoia_levels),
                            matched_vars=list(c_sig.matched_vars),
                            matched_data=list(c_sig.matched_data),
                            body_errors=list(c_sig.body_errors),
                        ),
                        c_status,
                        list(c_rs),
                    )

        hdr_json = json.dumps(hdr_pairs, separators=(",", ":")).encode("utf-8")
        # ctypes automatically releases the Python GIL during native C calls.
        ptr = lib.coraza_waf_eval(
            handle,
            (event.client_ip or "127.0.0.1").encode("utf-8", errors="ignore"),
            (event.method or "GET").encode("utf-8", errors="ignore"),
            raw_uri.encode("utf-8", errors="replace"),
            hdr_json,
            eval_body if eval_body else None,
            len(eval_body),
        )
        if not ptr:
            self.errors_count += 1
            return CorazaSignal(body_errors=body_errors), deny_status, extra_reasons

        try:
            raw_res = ctypes.string_at(ptr)
        finally:
            lib.coraza_str_free(ctypes.c_void_p(ptr))

        self.eval_count += 1
        try:
            parsed = json.loads(raw_res)
        except Exception:
            self.errors_count += 1
            return CorazaSignal(body_errors=body_errors), deny_status, extra_reasons

        rules_raw = parsed.get("rules") or []
        pl1_score = int(parsed.get("pl1_score") or 0)
        total_score = int(parsed.get("total_score") or 0)
        parsed_tags = list(parsed.get("tags") or [])
        parsed_vars = list(parsed.get("vars") or [])
        parsed_data = list(parsed.get("data") or [])
        # RFC 9113 empty-body invariant: HTTP/2 END_STREAM POSTs with verified 0-byte body
        # and no Transfer-Encoding cannot smuggle a payload; strip CRS 920180 on those alone.
        if actual_len == 0 and not has_te and any(int(r[0]) == 920180 for r in rules_raw):
            rules_raw = [r for r in rules_raw if int(r[0]) != 920180]
            pl1_score = sum(int(r[2]) if len(r) >= 3 else 5 for r in rules_raw if int(r[1]) <= 1)
            total_score = sum(int(r[2]) if len(r) >= 3 else 5 for r in rules_raw)
            if not rules_raw:
                parsed_tags = []
                parsed_vars = []
                parsed_data = []
        matched_rules = [(int(r[0]), f"pl{int(r[1])}") for r in rules_raw]
        paranoia_levels = [int(r[1]) for r in rules_raw]
        cz_body_errs = list(parsed.get("body_errors") or [])
        ct_media = ct_low.split(";", 1)[0].strip()
        if (
            self.waf_bodies != "off"
            and eval_body
            and (ct_media == "application/json" or ct_media.endswith("+json"))
            and not body_errors
        ):
            try:
                json.loads(eval_body)
            except Exception as exc:
                cz_body_errs.append(f"reqbody_error:JSON: {type(exc).__name__}: {str(exc)[:80]}")
        all_body_errs = body_errors + cz_body_errs

        if cz_body_errs and self.waf_bodies == "reject" and not body_errors:
            deny_status = 400
            extra_reasons.append(
                Reason(
                    engine="protocol",
                    code="PROTOCOL_MALFORMED_BODY",
                    score=0.92,
                    detail=f"Strict request body parsing failed: {', '.join(cz_body_errs[:2])}",
                    sample=safe_log_snippet(cz_body_errs[0], 120),
                    evidence={"body_errors": cz_body_errs[:4], "mode": self.waf_bodies},
                )
            )

        host_clean = (event.host or "").split(":", 1)[0].strip().lower()
        eff_crs_thr = self.crs_host_thresholds.get(host_clean, self.crs_block_threshold)
        is_crs_blocked = bool(eff_crs_thr > 0 and pl1_score >= eff_crs_thr)
        sig = CorazaSignal(
            total_score=total_score,
            pl1_score=pl1_score,
            blocked=is_crs_blocked,
            listed_block=False,
            matched_rules=matched_rules,
            tags=parsed_tags,
            paranoia_levels=paranoia_levels,
            matched_vars=parsed_vars,
            matched_data=parsed_data,
            body_errors=all_body_errs,
            evaluated=True,
        )
        if cache_key is not None:
            with self._lock:
                if len(self._cache) >= self._cache_max:
                    self._cache.popitem(last=False)
                self._cache[cache_key] = (
                    replace(
                        sig,
                        matched_rules=list(sig.matched_rules),
                        tags=list(sig.tags),
                        paranoia_levels=list(sig.paranoia_levels),
                        matched_vars=list(sig.matched_vars),
                        matched_data=list(sig.matched_data),
                        body_errors=list(sig.body_errors),
                    ),
                    deny_status,
                    list(extra_reasons),
                )
        return sig, deny_status, extra_reasons
