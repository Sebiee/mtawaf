"""Regression tests for bounded memory growth and TTL sweeping."""

from __future__ import annotations

import ctypes
import json

import pytest

from mtawaf.engines.capability import CapabilityTracker
from mtawaf.native_engine import find_native_library
from mtawaf.schema import RequestEvent


def test_python_capability_tracker_bounds_inner_opaque_sets() -> None:
    ct = CapabilityTracker({"max_sessions": 64, "max_ids_per_session": 64, "max_routes": 64})
    t0 = 1_760_000_000.0
    for i in range(600):
        ev = RequestEvent(
            ts=t0 + i * 0.1,
            client_ip="198.51.100.1",
            method="GET",
            host="ws.example.org",
            path=f"/api/mod{i % 20}/item/{100_000 + i}",
            query=f"caseId={200_000 + i}",
            headers={"host": "ws.example.org", "authorization": "Bearer static-sync-token-1234567890"},
            bearer_principal="bearer:opq:0123456789abcdef",
            status=200,
        )
        ct.score_request(ev)
        ct.observe_response(ev, response_headers={})

    for s in ct._opaque_owners_idx.values():
        assert len(s) <= 256
    for s in ct._opaque_issuers_idx.values():
        assert len(s) <= 256
    for s in ct._opaque_caps_idx.values():
        assert len(s) <= 128


def test_rust_sweep_expired_and_bounded_state() -> None:
    lib_path = find_native_library()
    if lib_path is None:
        pytest.skip("libmtawaf_rs.so not built")
    lib = ctypes.CDLL(str(lib_path))
    lib.mtawaf_rs_new.argtypes = [ctypes.c_char_p]
    lib.mtawaf_rs_new.restype = ctypes.c_void_p
    lib.mtawaf_rs_free.argtypes = [ctypes.c_void_p]
    lib.mtawaf_rs_str_free.argtypes = [ctypes.c_void_p]
    lib.mtawaf_rs_evaluate_request.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.mtawaf_rs_evaluate_request.restype = ctypes.c_void_p
    lib.mtawaf_rs_observe_response.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_char_p,
    ]
    lib.mtawaf_rs_observe_response.restype = ctypes.c_void_p
    lib.mtawaf_rs_sweep_expired.argtypes = [ctypes.c_void_p, ctypes.c_double]
    lib.mtawaf_rs_sweep_expired.restype = ctypes.c_int
    lib.mtawaf_rs_metrics.argtypes = [ctypes.c_void_p]
    lib.mtawaf_rs_metrics.restype = ctypes.c_void_p

    cfg = {"state_db_path": ":memory:", "policy": {"preset": "balanced"}}
    h = lib.mtawaf_rs_new(json.dumps(cfg).encode("utf-8"))
    assert h
    try:
        t0 = 1_760_000_000.0
        for i in range(250):
            ev = {
                "ts": t0 + i * 0.1,
                "client_ip": f"203.0.113.{(i % 200) + 1}",
                "method": "GET",
                "host": "app.example.org",
                "path": f"/probe-{i}/index.php",
                "headers": {"host": "app.example.org", "user-agent": "Scanner/1.0"},
                "status": 404,
            }
            b = json.dumps(ev).encode("utf-8")
            p1 = lib.mtawaf_rs_evaluate_request(h, b)
            lib.mtawaf_rs_str_free(p1)
            p2 = lib.mtawaf_rs_observe_response(h, b, 404, 128, b"{}")
            lib.mtawaf_rs_str_free(p2)

        for i in range(50):
            ev = {
                "ts": t0 + i * 0.1,
                "client_ip": f"198.51.100.{(i % 2) + 1}",
                "method": "POST",
                "host": "ws.example.org",
                "path": f"/ws/service/{i}",
                "headers": {
                    "host": "ws.example.org",
                    "cookie": f"JSESSIONID=SESS{i:016x}ABCDEF",
                    "user-agent": "SyncClient/1.0",
                },
                "status": 200,
            }
            b = json.dumps(ev).encode("utf-8")
            p1 = lib.mtawaf_rs_evaluate_request(h, b)
            lib.mtawaf_rs_str_free(p1)
            p2 = lib.mtawaf_rs_observe_response(h, b, 200, 1024, b"{}")
            lib.mtawaf_rs_str_free(p2)

        swept = lib.mtawaf_rs_sweep_expired(h, t0 + 3600.0)
        assert swept > 0

        mp = lib.mtawaf_rs_metrics(h)
        metrics = ctypes.cast(mp, ctypes.c_char_p).value.decode("utf-8")
        lib.mtawaf_rs_str_free(mp)
        assert "mtawaf_process_rss_bytes " in metrics
        assert 'mtawaf_state_entries{store="burst_ips"} 0' in metrics
        assert 'mtawaf_state_entries{store="cohort_windows"} 0' in metrics
        assert 'mtawaf_state_entries{store="ueba_actors"} 0' in metrics
    finally:
        lib.mtawaf_rs_free(h)
