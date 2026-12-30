"""C-ABI ctypes wrapper over libmtawaf_rs.so (native Rust hot data plane)."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
from typing import Any, Iterator

import yaml

from mtawaf.schema import RequestEvent


def find_native_library() -> Path | None:
    """Locate compiled libmtawaf_rs.so if present."""
    env_p = os.environ.get("MTAWAF_RS_LIB")
    if env_p:
        p = Path(env_p)
        if p.is_file():
            return p
    repo_root = Path(__file__).resolve().parent.parent.parent
    candidates = [
        Path(__file__).resolve().parent / "engines" / "libmtawaf_rs.so",
        repo_root / "native" / "mtawaf-rs" / "target" / "release" / "libmtawaf_rs.so",
        repo_root / "native" / "mtawaf-rs" / "target" / "debug" / "libmtawaf_rs.so",
        Path("/usr/local/lib/libmtawaf_rs.so"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def find_native_binary() -> Path | None:
    """Locate compiled mtawaf-rs standalone binary if present."""
    env_p = os.environ.get("MTAWAF_RS_BIN")
    if env_p:
        p = Path(env_p)
        if p.is_file() and os.access(p, os.X_OK):
            return p
    repo_root = Path(__file__).resolve().parent.parent.parent
    candidates = [
        repo_root / "native" / "mtawaf-rs" / "target" / "release" / "mtawaf-rs",
        Path("/usr/local/bin/mtawaf-rs"),
        repo_root / "native" / "mtawaf-rs" / "target" / "debug" / "mtawaf-rs",
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    return None


def _event_to_json(event: RequestEvent | dict[str, Any]) -> bytes:
    if isinstance(event, dict):
        return json.dumps(event).encode("utf-8")
    d: dict[str, Any] = {
        "ts": event.ts,
        "client_ip": event.client_ip,
        "method": event.method,
        "host": event.host,
        "path": event.path,
        "query": event.query,
        "status": event.status,
        "bytes_sent": event.bytes_sent,
        "bytes_received": getattr(event, "bytes_received", 0),
        "user_agent": event.user_agent,
        "tls_ja4": event.tls_ja4,
        "actor_id": event.actor_id,
        "session_id": event.session_id,
        "bearer_principal": getattr(event, "bearer_principal", ""),
        "client_kind": event.client_kind,
        "request_id": event.request_id,
        "trace_id": getattr(event, "trace_id", ""),
        "headers": dict(event.headers or {}),
        "body": event.body,
        "response_body": getattr(event, "response_body", ""),
        "coraza": {
            "total_score": event.coraza.total_score,
            "pl1_score": getattr(event.coraza, "pl1_score", 0),
            "blocked": event.coraza.blocked,
            "listed_block": event.coraza.listed_block,
            "evaluated": getattr(event.coraza, "evaluated", False),
            "matched_rules": [[int(r), str(m)] for r, m in event.coraza.matched_rules],
            "tags": list(event.coraza.tags),
            "paranoia_levels": [int(x) for x in event.coraza.paranoia_levels],
            "matched_vars": list(event.coraza.matched_vars),
            "matched_data": list(event.coraza.matched_data),
            "body_errors": list(event.coraza.body_errors),
        },
    }
    if event.geo is not None:
        d["geo"] = {
            "country": event.geo.country,
            "city": event.geo.city,
            "lat": event.geo.lat,
            "lon": event.geo.lon,
            "asn": event.geo.asn,
            "org": event.geo.org,
            "is_vpn_or_dc": bool(event.geo.is_vpn_or_dc),
        }
    return json.dumps(d).encode("utf-8")


class NativeMtawafPipeline:
    """Thin ctypes wrapper around libmtawaf_rs.so for differential parity testing & embedding."""

    def __init__(self, cfg: dict[str, Any] | str | Path | None = None, lib_path: str | Path | None = None) -> None:
        resolved = Path(lib_path) if lib_path else find_native_library()
        if resolved is None or not resolved.is_file():
            raise FileNotFoundError("libmtawaf_rs.so not found; build native/mtawaf-rs first")
        self._lib = ctypes.CDLL(str(resolved))
        self._bind()

        if cfg is None:
            raw = "{}"
        elif isinstance(cfg, (str, Path)):
            raw = str(cfg)
        else:
            raw = yaml.safe_dump(cfg)
        self._handle = self._lib.mtawaf_rs_new(raw.encode("utf-8"))
        if not self._handle:
            raise RuntimeError("mtawaf_rs_new returned NULL (invalid config or missing runtime dependency)")

    def _bind(self) -> None:
        L = self._lib
        L.mtawaf_rs_new.argtypes = [ctypes.c_char_p]
        L.mtawaf_rs_new.restype = ctypes.c_void_p
        L.mtawaf_rs_free.argtypes = [ctypes.c_void_p]
        L.mtawaf_rs_free.restype = None
        L.mtawaf_rs_str_free.argtypes = [ctypes.c_void_p]
        L.mtawaf_rs_str_free.restype = None
        L.mtawaf_rs_reload.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        L.mtawaf_rs_reload.restype = ctypes.c_int
        L.mtawaf_rs_calibrate_benign.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        L.mtawaf_rs_calibrate_benign.restype = ctypes.c_int
        L.mtawaf_rs_process_event.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        L.mtawaf_rs_process_event.restype = ctypes.c_void_p
        L.mtawaf_rs_process_batch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        L.mtawaf_rs_process_batch.restype = ctypes.c_void_p
        L.mtawaf_rs_evaluate_request.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        L.mtawaf_rs_evaluate_request.restype = ctypes.c_void_p
        L.mtawaf_rs_observe_response.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_char_p,
        ]
        L.mtawaf_rs_observe_response.restype = ctypes.c_void_p
        L.mtawaf_rs_observe_response_body.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        L.mtawaf_rs_observe_response_body.restype = ctypes.c_void_p
        L.mtawaf_rs_observe_upstream_block.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        L.mtawaf_rs_observe_upstream_block.restype = ctypes.c_int
        L.mtawaf_rs_checkpoint.argtypes = [ctypes.c_void_p]
        L.mtawaf_rs_checkpoint.restype = ctypes.c_int
        L.mtawaf_rs_metrics.argtypes = [ctypes.c_void_p]
        L.mtawaf_rs_metrics.restype = ctypes.c_void_p

    def _consume_c_str(self, ptr: int | None) -> str:
        if not ptr:
            return ""
        try:
            raw = ctypes.cast(ptr, ctypes.c_char_p).value
            return raw.decode("utf-8", errors="replace") if raw else ""
        finally:
            self._lib.mtawaf_rs_str_free(ptr)

    def _require_handle(self) -> int:
        if not self._handle:
            raise RuntimeError("NativeMtawafPipeline has been closed")
        return self._handle

    def calibrate_benign(self, events: list[RequestEvent | dict[str, Any]]) -> int:
        if not events:
            return 0
        payload = b"\n".join(_event_to_json(ev) for ev in events)
        return int(self._lib.mtawaf_rs_calibrate_benign(self._require_handle(), payload))

    def process_event(self, event: RequestEvent | dict[str, Any]) -> dict[str, Any]:
        ptr = self._lib.mtawaf_rs_process_event(self._require_handle(), _event_to_json(event))
        return json.loads(self._consume_c_str(ptr))

    def process_batch(
        self,
        events: list[RequestEvent | dict[str, Any]],
        *,
        min_full_tier: str | None = None,
        chunk_size: int = 1024,
    ) -> Iterator[dict[str, Any]]:
        """Process events in batched NDJSON FFI calls, yielding one decision dict per event."""
        if not events:
            return
        handle = self._require_handle()
        tier_b = min_full_tier.encode("utf-8") if min_full_tier else None
        step = max(1, int(chunk_size))
        for start in range(0, len(events), step):
            chunk = events[start : start + step]
            payload = b"\n".join(_event_to_json(ev) for ev in chunk)
            ptr = self._lib.mtawaf_rs_process_batch(handle, payload, tier_b)
            raw = self._consume_c_str(ptr)
            if not raw:
                continue
            for line in raw.split("\n"):
                if line:
                    yield json.loads(line)

    def evaluate_request(self, event: RequestEvent | dict[str, Any]) -> dict[str, Any]:
        ptr = self._lib.mtawaf_rs_evaluate_request(self._require_handle(), _event_to_json(event))
        return json.loads(self._consume_c_str(ptr))

    def observe_response(
        self,
        event: RequestEvent | dict[str, Any],
        status: int,
        bytes_sent: int,
        response_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        hdr_b = json.dumps(response_headers).encode("utf-8") if response_headers else None
        ptr = self._lib.mtawaf_rs_observe_response(
            self._require_handle(),
            _event_to_json(event),
            int(status),
            int(bytes_sent),
            hdr_b,
        )
        return json.loads(self._consume_c_str(ptr))

    def observe_response_body(
        self,
        event: RequestEvent | dict[str, Any],
        body: bytes | str,
        content_type: str = "",
        content_encoding: str = "",
    ) -> dict[str, Any]:
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        ptr = self._lib.mtawaf_rs_observe_response_body(
            self._require_handle(),
            _event_to_json(event),
            raw,
            len(raw),
            content_type.encode("utf-8"),
            content_encoding.encode("utf-8"),
        )
        return json.loads(self._consume_c_str(ptr))

    def observe_upstream_block(self, event: RequestEvent | dict[str, Any], status: int) -> None:
        self._lib.mtawaf_rs_observe_upstream_block(self._require_handle(), _event_to_json(event), int(status))

    def reload(self, cfg: dict[str, Any] | str | Path) -> bool:
        raw = str(cfg) if isinstance(cfg, (str, Path)) else yaml.safe_dump(cfg)
        return self._lib.mtawaf_rs_reload(self._require_handle(), raw.encode("utf-8")) == 0

    def checkpoint(self) -> None:
        if self._handle:
            self._lib.mtawaf_rs_checkpoint(self._handle)

    def prometheus_metrics(self) -> str:
        ptr = self._lib.mtawaf_rs_metrics(self._require_handle())
        return self._consume_c_str(ptr)

    def close(self) -> None:
        if self._handle:
            self._lib.mtawaf_rs_free(self._handle)
            self._handle = None

    def __enter__(self) -> "NativeMtawafPipeline":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
