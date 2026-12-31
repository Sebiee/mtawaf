"""Milestone 6 tests: Native Rust hot data plane (differential parity, SQLite cross-compat, live gRPC/HTTP & hot-reload)."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import grpc
import pytest
import yaml

from mtawaf.ext_proc_proto import get_ext_proc_types
from mtawaf.native_engine import NativeMtawafPipeline, find_native_binary, find_native_library
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import GeoInfo, RequestEvent

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _require_rust_lib() -> Path:
    lib = find_native_library()
    if lib is None:
        pytest.skip("libmtawaf_rs.so not built")
    return lib


def _require_rust_bin() -> Path:
    b = find_native_binary()
    if b is None:
        pytest.skip("mtawaf-rs binary not built")
    return b


def _pair(cfg_dict: dict[str, Any] | None = None) -> tuple[MtawafPipeline, NativeMtawafPipeline]:
    _require_rust_lib()
    d = dict(cfg_dict or {})
    d.setdefault("state_db_path", ":memory:")
    py_cfg = PolicyConfig.from_dict(d)
    return MtawafPipeline(py_cfg), NativeMtawafPipeline(d)


def _ev(**kw: Any) -> RequestEvent:
    kw.setdefault("ts", 1_760_000_000.0)
    kw.setdefault("client_ip", "198.51.100.10")
    kw.setdefault("method", "GET")
    kw.setdefault("host", "app.example.com")
    kw.setdefault("path", "/api/v1/items")
    kw.setdefault("user_agent", "Mozilla/5.0")
    kw.setdefault("headers", {"host": kw["host"], "user-agent": kw["user_agent"], "accept": "application/json"})
    return RequestEvent(**kw)


def _http_get(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=3.0) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def _http_post(url: str, body: bytes, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, data=body, method="POST", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=3.0) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8")


def _wait_ready(url: str, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            code, _ = _http_get(url)
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise AssertionError(f"Service at {url} did not become ready within {timeout}s")


def test_differential_clean_and_static_and_internal() -> None:
    py, rs = _pair({"internal_cidrs": ["10.0.0.0/8"]})
    try:
        for ev in [
            _ev(path="/api/v1/health"),
            _ev(method="GET", path="/static/app.bundle.js"),
            _ev(client_ip="10.2.3.4", path="/admin/metrics"),
        ]:
            d_py = py.process_event(ev).to_dict()
            d_rs = rs.process_event(ev)
            assert d_rs["tier"] == d_py["tier"] == "allow", (ev.path, d_py, d_rs)
            assert d_rs["intended_tier"] == d_py["intended_tier"] == "allow"
    finally:
        rs.close()


def test_differential_protocol_engine0() -> None:
    py, rs = _pair()
    try:
        cases = [
            # CL/TE smuggling
            _ev(
                method="POST",
                path="/upload",
                headers={"host": "app.example.com", "content-length": "10", "transfer-encoding": "chunked"},
                body="0\r\n\r\n",
            ),
            # Double-encoded traversal
            _ev(path="/files/%252e%252e/%252e%252e/etc/passwd"),
            # Auth-bypass header
            _ev(path="/admin", headers={"host": "app.example.com", "x-original-url": "/admin/secret"}),
            # Hop-by-hop spoofing
            _ev(path="/me", headers={"host": "app.example.com", "connection": "close, x-forwarded-for"}),
            # Outbound secret leak
            _ev(path="/debug", response_body="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:/usr/sbin"),
            # AWS access key leak (requires secret key context)
            _ev(path="/config", response_body="AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            # PEM private key leak
            _ev(path="/key", response_body="-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA"),
        ]
        for ev in cases:
            d_py = py.process_event(ev)
            d_rs = rs.process_event(ev)
            assert d_rs["tier"] == d_py.tier.value, (ev.path, d_py.to_dict(), d_rs)
            py_codes = {r.code for r in d_py.reasons}
            rs_codes = {r["code"] for r in d_rs["reasons"]}
            assert py_codes & rs_codes, (ev.path, py_codes, rs_codes)
    finally:
        rs.close()


def test_differential_payload_sqli_and_ssrf_block() -> None:
    model_dir = REPO_ROOT / "models" / "payload_v12"
    if not model_dir.is_dir():
        pytest.skip("models/payload_v12 not present")
    py, rs = _pair({"payload_ml": {"onnx_model_path": str(model_dir)}})
    try:
        for ev in [
            _ev(client_ip="203.0.113.88", path="/search", query="q=1' UNION SELECT password FROM users--"),
            _ev(client_ip="203.0.113.89", path="/fetch", query="url=http://169.254.169.254/latest/meta-data/"),
        ]:
            dp = py.process_event(ev)
            dr = rs.process_event(ev)
            assert dp.tier.value == dr["tier"] == "block", (ev.query, dp.to_dict(), dr)
            assert "PAYLOAD_EXPLOIT_ML" in {r["code"] for r in dr["reasons"]}
    finally:
        rs.close()


def test_differential_burst_abuse_detectors() -> None:
    # Pace 0: every throttled request is refused, so both engines' detectors are compared directly.
    py, rs = _pair({
        "policy": {"throttle_pace_per_min": 0},
        "burst_abuse": {"fuzz_404_threshold": 10, "stuffing_401_threshold": 6, "crash_5xx_threshold": 4},
    })
    try:
        t0 = 1_760_000_000.0
        # 404 fuzzing flood across distinct paths
        for i in range(11):
            ev = _ev(ts=t0 + i * 0.5, client_ip="203.0.113.50", path=f"/probe-{i}", status=404)
            dp = py.process_event(ev)
            dr = rs.process_event(ev)
        assert dp.tier.value == dr["tier"] == "throttle"
        assert "PATH_FUZZING_404_FLOOD" in {r.code for r in dp.reasons}
        assert "PATH_FUZZING_404_FLOOD" in {r["code"] for r in dr["reasons"]}

        # Credential stuffing IP
        for i in range(7):
            ev = _ev(ts=t0 + 20 + i, client_ip="203.0.113.51", method="POST", path="/login", status=401)
            dp = py.process_event(ev)
            dr = rs.process_event(ev)
        assert dp.tier.value == dr["tier"] == "throttle"
        assert "CREDENTIAL_STUFFING_IP" in {r.code for r in dp.reasons}
        assert "CREDENTIAL_STUFFING_IP" in {r["code"] for r in dr["reasons"]}

        # Upstream 5xx crash burst
        for i in range(5):
            ev = _ev(ts=t0 + 40 + i, client_ip="203.0.113.52", path="/crash", status=500)
            dp = py.process_event(ev)
            dr = rs.process_event(ev)
        assert dp.tier.value == dr["tier"] == "throttle"
        assert "UPSTREAM_CRASH_5XX_BURST" in {r.code for r in dp.reasons}
        assert "UPSTREAM_CRASH_5XX_BURST" in {r["code"] for r in dr["reasons"]}
    finally:
        rs.close()


def test_differential_capability_bola_and_value_flow() -> None:
    for scorer in ("bayesian", "gbdt"):
        py, rs = _pair({"capability": {"enabled": True, "scorer": scorer}})
        try:
            t0 = 1_760_000_000.0
            # Seed 4 private orders owned by alice -> establishes route privacy & alice's capabilities
            for i in range(1, 5):
                oid = f"ORD-100{i}"
                ev = _ev(
                    ts=t0 + i,
                    client_ip="198.51.100.1",
                    actor_id="alice",
                    method="POST",
                    path=f"/api/v1/orders/{oid}",
                    status=201,
                    headers={"host": "app.example.com", "authorization": "Bearer tok-alice"},
                )
                py.process_event(ev)
                rs.process_event(ev)

            # Alice accesses her own order -> allow in both
            own = _ev(
                ts=t0 + 10,
                client_ip="198.51.100.1",
                actor_id="alice",
                method="GET",
                path="/api/v1/orders/ORD-1001",
                headers={"host": "app.example.com", "authorization": "Bearer tok-alice"},
            )
            assert py.process_event(own).tier.value == rs.process_event(own)["tier"] == "allow"

            # Mallory attempts write to alice's order -> cross-owner BOLA block in both
            attack = _ev(
                ts=t0 + 12,
                client_ip="198.51.100.99",
                actor_id="mallory",
                method="DELETE",
                path="/api/v1/orders/ORD-1001",
                headers={"host": "app.example.com", "authorization": "Bearer tok-mallory"},
            )
            dp = py.process_event(attack)
            dr = rs.process_event(attack)
            assert dp.tier.value == dr["tier"] == "block", (scorer, dp.to_dict(), dr)
            assert "CAPABILITY_CROSS_OWNER_BOLA" in {r["code"] for r in dr["reasons"]}
        finally:
            rs.close()


def test_differential_policy_presets_profiles_exceptions() -> None:
    cfg = {
        "policy": {
            "preset": "strict",
            "profiles": [
                {
                    "name": "shadow-admin",
                    "hosts": ["admin.example.com"],
                    "mode": "shadow",
                }
            ],
        },
        "exceptions": [
            {
                "name": "allow-env-probe",
                "hosts": ["app.example.com"],
                "routes": ["/.env"],
                "reason_codes": ["STATIC_PROBE_BLOCK"],
                "action": "allow",
                "rationale": "synthetic test",
            }
        ],
    }
    py, rs = _pair(cfg)
    try:
        # Profile overrides admin.example.com to shadow mode
        e_admin = _ev(host="admin.example.com", path="/.env", headers={"host": "admin.example.com"})
        dp_a = py.process_event(e_admin)
        dr_a = rs.process_event(e_admin)
        assert dp_a.tier.value == dr_a["tier"] == "allow"
        assert dp_a.intended_tier.value == dr_a["intended_tier"] == "block"

        # Exception allows matching route & reason
        e_exc = _ev(host="app.example.com", path="/.env")
        dp_e = py.process_event(e_exc)
        dr_e = rs.process_event(e_exc)
        assert dp_e.tier.value == dr_e["tier"] == "allow"
        assert dp_e.intended_tier.value == dr_e["intended_tier"] == "allow"

        # The exception covers only its route: another static probe still blocks
        e_git = _ev(host="app.example.com", path="/.git/config")
        assert py.process_event(e_git).tier.value == rs.process_event(e_git)["tier"] == "block"
    finally:
        rs.close()


def test_sqlite_state_cross_compat_python_and_rust() -> None:
    _require_rust_lib()
    with tempfile.TemporaryDirectory() as td:
        db_path = str(Path(td) / "state.sqlite")
        cfg = {"state_db_path": db_path, "active_defense": {"enabled": True}}

        # Python writes actor + kv + route baseline
        py_pipe = MtawafPipeline(PolicyConfig.from_dict(cfg))
        for i in range(6):
            py_pipe.process_event(
                _ev(
                    ts=1_760_000_000.0 + i,
                    client_ip="198.51.100.5",
                    actor_id="bob",
                    path="/api/v1/profile",
                    status=200,
                )
            )
        py_pipe.checkpoint()
        py_secret = py_pipe.ueba_engine.store.get_kv("active_defense.secret_key")
        assert py_secret
        py_pipe.close()

        # Rust opens Python's DB, sees state, writes new actor & checkpoints
        rs_pipe = NativeMtawafPipeline(cfg)
        rs_pipe.process_event(
            _ev(
                ts=1_760_000_100.0,
                client_ip="198.51.100.6",
                actor_id="carol",
                path="/api/v1/orders",
                status=200,
            )
        )
        rs_pipe.checkpoint()
        rs_pipe.close()

        # Python re-opens and sees BOTH bob and carol + same secret key
        py2 = MtawafPipeline(PolicyConfig.from_dict(cfg))
        try:
            assert py2.ueba_engine.store.get_kv("active_defense.secret_key") == py_secret
            assert py2.ueba_engine.store.get_actor("actor:bob").event_count >= 6
            assert py2.ueba_engine.store.get_actor("actor:carol").event_count >= 1
        finally:
            py2.close()


def test_live_mtawaf_rs_ext_proc_grpc_http_and_hot_reload() -> None:
    rs_bin = _require_rust_bin()
    grpc_port = _free_port()
    metrics_port = _free_port()

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg_file = td_p / "config.yaml"
        cfg_data = {
            "shadow_mode": False,
            "state_db_path": str(td_p / "state.sqlite"),
            "ext_proc": {
                "grpc_host": "127.0.0.1",
                "grpc_port": grpc_port,
                "metrics_host": "127.0.0.1",
                "metrics_port": metrics_port,
                "config_reload_interval_sec": 0.3,
                "reload_dry_run_mode": "log",
                "emit_stdout": False,
                "findings_file": str(td_p / "findings.jsonl"),
            },
        }
        cfg_file.write_text(yaml.safe_dump(cfg_data), encoding="utf-8")

        proc = subprocess.Popen(
            [str(rs_bin), "ext-proc", "--config", str(cfg_file), "--quiet"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            _wait_ready(f"http://127.0.0.1:{metrics_port}/readyz")

            # Check /healthz
            code, body = _http_get(f"http://127.0.0.1:{metrics_port}/healthz")
            assert code == 200
            hz = json.loads(body)
            assert hz["status"] == "ok"
            initial_sha = hz["config_sha256"]

            t = get_ext_proc_types()
            with grpc.insecure_channel(f"127.0.0.1:{grpc_port}") as ch:
                # Health check RPC
                hc = ch.unary_unary(
                    "/grpc.health.v1.Health/Check",
                    request_serializer=t["HealthCheckRequest"].SerializeToString,
                    response_deserializer=t["HealthCheckResponse"].FromString,
                )
                hc_resp = hc(t["HealthCheckRequest"](service=""), timeout=3.0)
                assert hc_resp.status == 1  # SERVING

                # Bidirectional Process RPC
                proc_rpc = ch.stream_stream(
                    "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
                    request_serializer=t["ProcessingRequest"].SerializeToString,
                    response_deserializer=t["ProcessingResponse"].FromString,
                )

                def _make_hdr_req(hdrs: dict[str, str], eos: bool = True) -> Any:
                    hm = t["HeaderMap"]()
                    for k, v in hdrs.items():
                        hv = hm.headers.add()
                        hv.key = k
                        hv.raw_value = v.encode("utf-8")
                    return t["ProcessingRequest"](request_headers=t["HttpHeaders"](headers=hm, end_of_stream=eos))

                # 1. Clean GET -> ALLOW with x-mtawaf-tier header
                res_ok = list(
                    proc_rpc(
                        iter([_make_hdr_req({":method": "GET", ":authority": "app.example.com", ":path": "/api/ok", "x-forwarded-for": "198.51.100.1"})]),
                        timeout=3.0,
                    )
                )
                assert len(res_ok) == 1
                assert res_ok[0].WhichOneof("response") == "request_headers"
                set_h = {
                    o.header.key: o.header.raw_value.decode()
                    for o in res_ok[0].request_headers.response.header_mutation.set_headers
                }
                assert set_h["x-mtawaf-tier"] == "allow"

                # 2. Static probe -> ImmediateResponse 403
                res_blk = list(
                    proc_rpc(
                        iter(
                            [
                                _make_hdr_req(
                                    {
                                        ":method": "GET",
                                        ":authority": "app.example.com",
                                        ":path": "/.env",
                                        "x-forwarded-for": "198.51.100.2",
                                    }
                                )
                            ]
                        ),
                        timeout=3.0,
                    )
                )
                assert len(res_blk) == 1
                assert res_blk[0].WhichOneof("response") == "immediate_response"
                assert res_blk[0].immediate_response.status.code == 403

            # Verify OCSF finding emitted with `"level"` strictly FIRST
            findings_p = td_p / "findings.jsonl"
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and (not findings_p.exists() or findings_p.stat().st_size == 0):
                time.sleep(0.05)
            raw_line = findings_p.read_text(encoding="utf-8").splitlines()[0]
            assert raw_line.startswith('{"level":'), f"OCSF finding must start with level key: {raw_line[:80]}"

            # Verify /metrics
            code, metrics = _http_get(f"http://127.0.0.1:{metrics_port}/metrics")
            assert code == 200
            assert "mtawaf_ext_proc_requests_total 2" in metrics
            assert "mtawaf_ext_proc_blocked_total 1" in metrics

            # Hot-reload config -> shadow_mode: true
            cfg_data["shadow_mode"] = True
            cfg_file.write_text(yaml.safe_dump(cfg_data), encoding="utf-8")
            deadline = time.monotonic() + 4.0
            reloaded = False
            while time.monotonic() < deadline:
                _, body = _http_get(f"http://127.0.0.1:{metrics_port}/healthz")
                hz2 = json.loads(body)
                if hz2["shadow_mode"] is True and hz2["config_sha256"] != initial_sha:
                    reloaded = True
                    break
                time.sleep(0.1)
            assert reloaded, "Expected mtawaf-rs to hot-reload config.yaml"
        finally:
            proc.terminate()
            proc.wait(timeout=5.0)


def test_live_mtawaf_rs_serve_endpoints_and_cli_execv() -> None:
    _require_rust_bin()
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "mtawaf", "serve", "--host", "127.0.0.1", "--port", str(port), "--engine", "rust"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_ready(f"http://127.0.0.1:{port}/healthz")
        st, hdrs, body = _http_post(
            f"http://127.0.0.1:{port}/v1/score",
            json.dumps({"client_ip": "198.51.100.7", "method": "GET", "host": "app.example.com", "path": "/ok", "format": "ocsf"}).encode("utf-8"),
            {"Content-Type": "application/json"},
        )
        assert st == 200
        assert body.startswith('{"level":'), body[:80]

        st2, hdrs2, _ = _http_post(
            f"http://127.0.0.1:{port}/v1/ext_authz",
            b"",
            {
                "Host": "app.example.com",
                "X-Original-Method": "GET",
                "X-Original-Uri": "/files/%252e%252e/%252e%252e/etc/passwd",
                "X-Forwarded-For": "198.51.100.8",
            },
        )
        assert st2 == 403
        assert hdrs2.get("x-mtawaf-tier") == "block"
    finally:
        proc.terminate()
        proc.wait(timeout=5.0)


def test_differential_ueba_travel_workflow_and_exfil() -> None:
    py, rs = _pair(
        {
            "ueba": {
                "min_actor_events_for_workflow": 10,
                "exfil_min_bytes": 100_000,
                "exfil_ratio_threshold": 5.0,
                "exfil_zscore_threshold": 3.0,
            }
        }
    )
    try:
        t0 = 1_760_000_000.0
        # Seed normal baseline for alice from Paris (same JA4, small responses)
        for i in range(12):
            ev = _ev(
                ts=t0 + i * 2.0,
                client_ip="198.51.100.10",
                actor_id="alice",
                tls_ja4="t13d1516h2_abc_def",
                path="/api/v1/home",
                bytes_sent=512,
                geo=GeoInfo(country="FR", city="Paris", lat=48.8566, lon=2.3522, asn=12322),
            )
            py.process_event(ev)
            rs.process_event(ev)

        # Impossible travel from Tokyo + SAME JA4 -> watch (dampened, never block)
        e_same_ja4 = _ev(
            ts=t0 + 60.0,
            client_ip="203.0.113.20",
            actor_id="alice",
            tls_ja4="t13d1516h2_abc_def",
            path="/api/v1/home",
            bytes_sent=512,
            geo=GeoInfo(country="JP", city="Tokyo", lat=35.6762, lon=139.6503, asn=4713),
        )
        dp_s = py.process_event(e_same_ja4)
        dr_s = rs.process_event(e_same_ja4)
        assert dp_s.tier.value == dr_s["tier"] == "watch", (dp_s.to_dict(), dr_s)
        assert "IMPOSSIBLE_TRAVEL_SAME_JA4" in {r.code for r in dp_s.reasons}
        assert "IMPOSSIBLE_TRAVEL_SAME_JA4" in {r["code"] for r in dr_s["reasons"]}

        # Impossible travel + NEW JA4 -> step_up (never dampen)
        e_new_ja4 = _ev(
            ts=t0 + 70.0,
            client_ip="203.0.113.21",
            actor_id="alice",
            tls_ja4="t13d1516h2_NEW_DEVICE",
            path="/api/v1/home",
            bytes_sent=512,
            geo=GeoInfo(country="FR", city="Paris", lat=48.8566, lon=2.3522, asn=12322),
        )
        dp_n = py.process_event(e_new_ja4)
        dr_n = rs.process_event(e_new_ja4)
        assert dp_n.tier.value == dr_n["tier"] == "step_up", (dp_n.to_dict(), dr_n)
        assert "IMPOSSIBLE_TRAVEL_NEW_DEVICE" in {r.code for r in dp_n.reasons}
        assert "IMPOSSIBLE_TRAVEL_NEW_DEVICE" in {r["code"] for r in dr_n["reasons"]}

        # Markov sensitive jump + bulk data exfil
        e_exfil = _ev(
            ts=t0 + 90.0,
            client_ip="198.51.100.10",
            actor_id="alice",
            tls_ja4="t13d1516h2_abc_def",
            path="/admin/export",
            bytes_sent=5_000_000,
        )
        dp = py.process_event(e_exfil)
        dr = rs.process_event(e_exfil)
        assert dp.tier.value == dr["tier"], (dp.to_dict(), dr)
        assert "BULK_DATA_EXFIL" in {r.code for r in dp.reasons}
        assert "BULK_DATA_EXFIL" in {r["code"] for r in dr["reasons"]}
        assert "WORKFLOW_SENSITIVE_JUMP" in {r.code for r in dp.reasons}
        assert "WORKFLOW_SENSITIVE_JUMP" in {r["code"] for r in dr["reasons"]}
        assert "WORKFLOW_EXFIL_COMPOUND" in {r.code for r in dp.reasons}
        assert "WORKFLOW_EXFIL_COMPOUND" in {r["code"] for r in dr["reasons"]}
    finally:
        rs.close()


def test_differential_active_defense_canary_and_cohort() -> None:
    py, rs = _pair(
        {
            "active_defense": {
                "enabled": True,
                "secret_key": "0123456789abcdef0123456789abcdef",
                "canary_enabled": True,
                "canary_trap_prefix": "/__mtawaf/trap/",
            },
            "cohort": {"enabled": True, "min_distinct_ips": 3, "min_bad_signal_ips": 3, "min_bad_signal_events": 3},
        }
    )
    try:
        t0 = 1_760_000_000.0
        # 1. Canary trap access triggers quarantine in both
        trap = _ev(ts=t0, client_ip="203.0.113.77", path="/__mtawaf/trap/deadbeef")
        dp = py.process_event(trap)
        dr = rs.process_event(trap)
        assert dp.tier.value == dr["tier"] == "block", (dp.to_dict(), dr)

        # Follow-up normal request from quarantined entity is blocked in both
        follow = _ev(ts=t0 + 5, client_ip="203.0.113.77", path="/api/v1/items")
        assert py.process_event(follow).tier.value == rs.process_event(follow)["tier"] == "block"

        # 2. Forged canary cookie triggers tripwire in both (default name: _mtawaf_pref)
        forged = _ev(
            ts=t0 + 10,
            client_ip="203.0.113.88",
            path="/api/v1/items",
            headers={"host": "app.example.com", "cookie": "_mtawaf_pref=deadbeef.0000000000000000"},
        )
        dp_f = py.process_event(forged)
        dr_f = rs.process_event(forged)
        assert dp_f.tier.value == dr_f["tier"] == "block", (dp_f.to_dict(), dr_f)

        # 3. Cross-IP cohort campaign sharing rare JA4 across 3 distinct IPs with bad signals
        last_py = last_rs = None
        for idx, ip in enumerate(["198.51.100.201", "198.51.100.202", "198.51.100.203"]):
            cev = _ev(
                ts=t0 + 20 + idx,
                client_ip=ip,
                tls_ja4="t13d9999h2_bot_cohort",
                path=f"/site{idx}/.env",
                status=404,
            )
            last_py = py.process_event(cev)
            last_rs = rs.process_event(cev)
        assert last_py is not None and last_rs is not None
        assert "DISTRIBUTED_CAMPAIGN_COHORT" in {r.code for r in last_py.reasons}
        assert "DISTRIBUTED_CAMPAIGN_COHORT" in {r["code"] for r in last_rs["reasons"]}
    finally:
        rs.close()


def test_differential_clean_svg_and_json_dotkey_bodies_allowed() -> None:
    model_dir = REPO_ROOT / "models" / "payload_v12"
    cfg: dict[str, Any] = {}
    if model_dir.is_dir():
        cfg["payload_ml"] = {"onnx_model_path": str(model_dir)}
    py, rs = _pair(cfg)
    try:
        e_svg = _ev(
            method="POST",
            path="/upload/svg",
            headers={"host": "app.example.com", "content-type": "image/svg+xml"},
            body='<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><circle cx="5" cy="5" r="4"/></svg>',
        )
        e_json = _ev(
            method="POST",
            path="/api/v1/config",
            headers={"host": "app.example.com", "content-type": "application/json"},
            body='{"user":{"profile":{"theme":"dark"}}}',
        )
        for ev in (e_svg, e_json):
            dp = py.process_event(ev)
            dr = rs.process_event(ev)
            assert dp.tier.value == dr["tier"] == "allow", (ev.path, dp.to_dict(), dr)
    finally:
        rs.close()


def test_live_mtawaf_rs_reload_dry_run_enforce_rejects_escalation() -> None:
    rs_bin = _require_rust_bin()
    grpc_port = _free_port()
    metrics_port = _free_port()

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        cfg_file = td_p / "config.yaml"
        cfg_data = {
            "shadow_mode": False,
            "state_db_path": str(td_p / "state.sqlite"),
            "body_limits": {"mode": "log", "default_kib": 1},
            "policy": {
                "enforce_tiers": ["step_up", "throttle", "block"],
                "block_score_threshold": 0.9,
                "throttle_score_threshold": 0.8,
                "step_up_score_threshold": 0.7,
                "alert_score_threshold": 0.6,
                "watch_score_threshold": 0.5,
            },
            "ext_proc": {
                "grpc_host": "127.0.0.1",
                "grpc_port": grpc_port,
                "metrics_host": "127.0.0.1",
                "metrics_port": metrics_port,
                "config_reload_interval_sec": 0.25,
                "reload_dry_run_mode": "enforce",
                "reload_max_benign_escalations": 0,
                "emit_stdout": False,
            },
        }
        cfg_file.write_text(yaml.safe_dump(cfg_data), encoding="utf-8")

        proc = subprocess.Popen(
            [str(rs_bin), "ext-proc", "--config", str(cfg_file), "--quiet"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            _wait_ready(f"http://127.0.0.1:{metrics_port}/readyz")
            t = get_ext_proc_types()
            with grpc.insecure_channel(f"127.0.0.1:{grpc_port}") as ch:
                proc_rpc = ch.stream_stream(
                    "/envoy.service.ext_proc.v3.ExternalProcessor/Process",
                    request_serializer=t["ProcessingRequest"].SerializeToString,
                    response_deserializer=t["ProcessingResponse"].FromString,
                )
                # Earn regular client status on 203.0.113.50 with 10 clean 200 responses
                for i in range(10):
                    hm_ok = t["HeaderMap"]()
                    for k, v in {
                        ":method": "GET",
                        ":authority": "app.example.com",
                        ":path": f"/api/v1/item-{i}",
                        "x-forwarded-for": "203.0.113.50",
                    }.items():
                        hv = hm_ok.headers.add()
                        hv.key = k
                        hv.raw_value = v.encode("utf-8")
                    _ = list(
                        proc_rpc(
                            iter([
                                t["ProcessingRequest"](request_headers=t["HttpHeaders"](headers=hm_ok, end_of_stream=True)),
                                t["ProcessingRequest"](
                                    response_headers=t["HttpHeaders"](
                                        headers=t["HeaderMap"](
                                            headers=[t["HeaderValue"](key=":status", raw_value=b"200")]
                                        ),
                                        end_of_stream=True,
                                    )
                                ),
                            ]),
                            timeout=3.0,
                        )
                    )

                # Send a benign regular request with a body over the log-mode limit
                # (score 0.45: Allow under watch=0.5, recorded as is_benign=True)
                hm = t["HeaderMap"]()
                for k, v in {
                    ":method": "POST",
                    ":authority": "app.example.com",
                    ":path": "/api/v1/ok",
                    "content-type": "application/json",
                    "x-forwarded-for": "203.0.113.50",
                }.items():
                    hv = hm.headers.add()
                    hv.key = k
                    hv.raw_value = v.encode("utf-8")
                res_big = list(
                    proc_rpc(
                        iter([
                            t["ProcessingRequest"](request_headers=t["HttpHeaders"](headers=hm, end_of_stream=False)),
                            t["ProcessingRequest"](
                                request_body=t["HttpBody"](body=b'{"a":"' + b"x" * 2000 + b'"}', end_of_stream=True)
                            ),
                        ]),
                        timeout=3.0,
                    )
                )
                assert all(r.WhichOneof("response") != "immediate_response" for r in res_big), res_big

            # Mutate thresholds aggressively so the benign regular request escalates from allow -> block
            cfg_data["policy"]["watch_score_threshold"] = 0.01
            cfg_data["policy"]["alert_score_threshold"] = 0.02
            cfg_data["policy"]["step_up_score_threshold"] = 0.03
            cfg_data["policy"]["throttle_score_threshold"] = 0.05
            cfg_data["policy"]["block_score_threshold"] = 0.4
            cfg_file.write_text(yaml.safe_dump(cfg_data), encoding="utf-8")

            deadline = time.monotonic() + 4.0
            rejected = False
            while time.monotonic() < deadline:
                _, metrics = _http_get(f"http://127.0.0.1:{metrics_port}/metrics")
                if "mtawaf_config_reload_dry_run_rejected_total 1" in metrics:
                    rejected = True
                    break
                time.sleep(0.1)
            assert rejected, f"Expected dry-run enforce rejection, got metrics:\n{metrics}"
        finally:
            proc.terminate()
            proc.wait(timeout=5.0)


def test_differential_v064_wcp_canonicalization_verifiers_and_arbitration() -> None:
    model_dir = REPO_ROOT / "models" / "payload_v12"
    cfg: dict[str, Any] = {}
    if model_dir.is_dir():
        cfg["payload_ml"] = {"onnx_model_path": str(model_dir)}
    py, rs = _pair(cfg)
    try:
        # 1. Universal canonicalization & WCP-class verifiers (all must block identically)
        evasions = [
            ("GET", "/search", "p=%fc%80%80%80%80%ae%fc%80%80%80%80%ae%c0/etc%c0/passwd", {}),
            ("GET", "/search", "p=..%01%c0%5C..%01%c0%5Cetc%c0%5Cissue", {}),
            ("GET", "/search", "p=..%01%c1%1cetc%c1%1cissue", {}),
            ("GET", "/search", "p=..%01%u2215..%01%u2215etc%u2215issue", {}),
            ("GET", "/search", "p=%uff0e%uff0e/etc/issue", {}),
            ("GET", "/search", "p=..%010x2f..%010x2fetc0x2fpasswd", {}),
            ("GET", "/search", "p=..%010x5cwindows0x5csystem320x5cdrivers0x5cetc0x5chosts", {}),
            ("GET", "/search", "p=$u/bin$u/cat$u $u/etc$u/passwd$u", {}),
            ("GET", "/xml", "p=<?xml version=\"1.0\" encoding=\"UTF-7\"?>+ADwAIQ-DOCTYPE foo+AFs +ADwAIQ-ELEMENT foo ANY +AD4+", {}),
            ("GET", "/file", r"p=\\::1\c$\users\default\ntuser.dat", {}),
            ("GET", "/xss", "p=confirm?.(document?.cookie)", {}),
        ]
        if model_dir.is_dir():
            for method, path, query, hdrs in evasions:
                ev = _ev(method=method, path=path, query=query, headers={"host": "app.example.com", **hdrs})
                dp = py.process_event(ev)
                dr = rs.process_event(ev)
                assert dp.tier.value == dr["tier"] == "block", (query, dp.to_dict(), dr)

        # 2. Multiline benign GraphQL GET from a fresh client IP must NOT trigger CRLF header injection
        ev_gql_ml = _ev(
            client_ip="198.51.100.99",
            method="GET",
            path="/graphql",
            query="query=query+GetItem+%7B%0A++item(id:+1)+%7B%0A++++name%0A++++price%0A++%7D%0A%7D",
        )
        assert py.process_event(ev_gql_ml).tier.value == rs.process_event(ev_gql_ml)["tier"] == "allow"

        # 3. Shellshock in a query arg blocks (payload model)
        if model_dir.is_dir():
            ev_sh = _ev(method="GET", path="/", query="p=()%20%7B%20:%3B%20%7D%3B%20echo%20hi")
            assert py.process_event(ev_sh).tier.value == rs.process_event(ev_sh)["tier"] == "block"

        # 4. Malformed UTF-7 port in a URL arg must never crash and must agree between Python & Rust
        ev_bad_port = _ev(method="GET", path="/", query="p=http://evil.test:1337+ACI/x")
        dp_bp = py.process_event(ev_bad_port)
        dr_bp = rs.process_event(ev_bad_port)
        assert dp_bp.tier.value == dr_bp["tier"], (dp_bp.to_dict(), dr_bp)
        assert dp_bp.risk_score == pytest.approx(dr_bp["risk_score"], abs=0.05)

        if model_dir.is_dir():
            # 5. Benign JSON cookies, Client-Hints args and GraphQL GETs stay allowed
            for ev in [
                _ev(client_ip="203.0.113.11", host="shop.example.org", path="/account", headers={"host": "shop.example.org", "cookie": 'consent={"v":2,"ads":false}'}),
                _ev(client_ip="203.0.113.12", host="shop.example.org", path="/account", headers={"host": "shop.example.org", "cookie": 'prefs={"lang":"en","tz":"UTC","theme":"light"}'}),
                _ev(client_ip="203.0.113.13", path="/g/collect", query="v=2&uab=Google%2520Chrome"),
                _ev(client_ip="203.0.113.14", path="/graphql", query="query=query+GetConfig+%7B+config+%7B+siteName+%7D+%7D"),
            ]:
                assert py.process_event(ev).tier.value == rs.process_event(ev)["tier"] == "allow", (ev.path, ev.query, ev.headers)
    finally:
        rs.close()


def test_batched_ffi_and_native_cli_replay(tmp_path: Path) -> None:
    """Verify batched FFI (`process_batch`) and native `mtawaf-rs replay-jsonl`/`replay-nginx` parity."""
    from mtawaf.eval.replay import run_jsonl_replay, run_nginx_replay

    _require_rust_lib()
    rs_bin = _require_rust_bin()

    events = [
        _ev(ts=1_760_000_000.0 + i, client_ip="198.51.100.10", path=f"/api/items/{i % 5}", status=200)
        for i in range(20)
    ] + [
        _ev(
            ts=1_760_000_050.0,
            client_ip="203.0.113.88",
            path="/search",
            query="q=1' UNION SELECT password FROM users--",
        ),
        _ev(
            ts=1_760_000_051.0,
            client_ip="203.0.113.89",
            path="/admin",
            headers={"host": "app.example.com", "x-original-url": "/admin/secret"},
        ),
    ]

    rs_single = NativeMtawafPipeline({"state_db_path": ":memory:"})
    rs_batch = NativeMtawafPipeline({"state_db_path": ":memory:"})
    try:
        single_out = [rs_single.process_event(ev) for ev in events]
        batch_full = list(rs_batch.process_batch(events, chunk_size=7))
        assert len(batch_full) == len(single_out)
        for s_rec, b_rec in zip(single_out, batch_full):
            assert b_rec["tier"] == s_rec["tier"]
            assert b_rec["intended_tier"] == s_rec["intended_tier"]
            assert b_rec["risk_score"] == pytest.approx(s_rec["risk_score"], abs=1e-6)
            assert {r["code"] for r in b_rec.get("reasons", [])} == {r["code"] for r in s_rec.get("reasons", [])}
    finally:
        rs_single.close()
        rs_batch.close()

    # Fast summary path (min_full_tier="alert") omits explain on allow events while keeping full dict on alerts
    rs_fast = NativeMtawafPipeline({"state_db_path": ":memory:"})
    try:
        fast_out = list(rs_fast.process_batch(events, min_full_tier="alert", chunk_size=5))
        assert "explain" not in fast_out[0]
        assert fast_out[0]["intended_tier"] == "allow"
        assert fast_out[-1]["intended_tier"] == "block"
        assert "explain" in fast_out[-1]
    finally:
        rs_fast.close()

    # Native `mtawaf-rs replay-jsonl` parity vs Python `run_jsonl_replay`
    jsonl_p = tmp_path / "access.jsonl"
    lines = []
    for ev in events:
        lines.append(
            json.dumps(
                {
                    "ts": ev.ts,
                    "client_ip": ev.client_ip,
                    "method": ev.method,
                    "host": ev.host,
                    "path": f"{ev.path}?{ev.query}" if ev.query else ev.path,
                    "status": ev.status,
                    "bytes_sent": 256,
                    "user_agent": ev.user_agent,
                    "headers": ev.headers,
                }
            )
        )
    jsonl_p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    py_rep = run_jsonl_replay(str(jsonl_p), warmup_frac=0.25, verbose=False, engine="python")
    proc = subprocess.run(
        [str(rs_bin), "replay-jsonl", "--access-log", str(jsonl_p), "--warmup-frac", "0.25", "--quiet"],
        check=True,
        capture_output=True,
        text=True,
    )
    rs_rep = json.loads(proc.stdout)
    assert rs_rep["engine"] == "rust"
    assert rs_rep["total_events"] == py_rep["total_events"]
    assert rs_rep["evaluated_events"] == py_rep["evaluated_events"]
    assert rs_rep["tier_by_client_kind"] == py_rep["tier_by_client_kind"]
    assert rs_rep["regular_or_internal_flagged"] == py_rep["regular_or_internal_flagged"]

    # Native `mtawaf-rs replay-nginx` parity vs Python `run_nginx_replay`
    nginx_p = tmp_path / "nginx.log"
    nginx_lines = [
        f'time="2026-01-02T03:04:{i:02d}Z" src="198.51.100.10" host="app.example.com" request="GET /api/items/{i % 5} HTTP/1.1" status="200" bytes_out="256" agent="Mozilla/5.0"'
        for i in range(25)
    ] + [
        f'time="2026-01-02T03:05:{i:02d}Z" src="203.0.113.77" host="app.example.com" request="GET /probe-{i} HTTP/1.1" status="404" bytes_out="64" agent="curl/8.0"'
        for i in range(25)
    ]
    nginx_p.write_text("\n".join(nginx_lines) + "\n", encoding="utf-8")
    py_ng = run_nginx_replay([str(nginx_p)], warmup_frac=0.25, verbose=False, engine="python")
    proc_ng = subprocess.run(
        [str(rs_bin), "replay-nginx", str(nginx_p), "--warmup-frac", "0.25", "--quiet"],
        check=True,
        capture_output=True,
        text=True,
    )
    rs_ng = json.loads(proc_ng.stdout)
    assert rs_ng["total_events"] == py_ng["total_events"]
    assert rs_ng["evaluated_events"] == py_ng["evaluated_events"]
    assert rs_ng["tier_by_client_kind"] == py_ng["tier_by_client_kind"]
    assert rs_ng["regular_or_internal_flagged"] == py_ng["regular_or_internal_flagged"]


