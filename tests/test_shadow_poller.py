"""Unit and HTTP integration tests for Live Shadow Mode and bounded state."""

from __future__ import annotations

import gzip
import io
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtawaf.adapters.victorialogs import VictoriaLogsClient
from mtawaf.cli import main as cli_main
from mtawaf.engines.ueba import UebaStore
from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.shadow import ShadowConfig, ShadowPoller
from mtawaf.sidecar import create_server


def test_ueba_store_lru_eviction_and_kv(tmp_path):
    db_path = tmp_path / "ueba.sqlite"
    store = UebaStore(str(db_path), flush_every=100, max_cached_actors=128)

    for i in range(150):
        prof = store.get_actor(f"actor:u{i}")
        prof.event_count = i + 1
        prof.last_country = "CH"
        store.save_actor(prof)

    # Evicted early entries must still be persisted to SQLite and reloadable
    assert len(store._cache) <= 128
    reloaded = store.get_actor("actor:u0")
    assert reloaded.event_count == 1
    assert reloaded.last_country == "CH"

    store.set_kv("shadow_watermark_ts", "1730000123.500")
    assert store.get_kv("shadow_watermark_ts") == "1730000123.500"
    store.checkpoint_wal()
    store.close()

    store2 = UebaStore(str(db_path), max_cached_actors=128)
    assert store2.get_kv("shadow_watermark_ts") == "1730000123.500"
    assert store2.get_actor("actor:u5").event_count == 6
    store2.close()


def test_shadow_poller_dedup_coraza_correlation_and_ocsf(tmp_path):
    t0 = 1_730_000_000.0
    queries_seen: list[tuple[int, str]] = []

    class FakeClient:
        def ensure_connected(self) -> None:
            return

        def close(self) -> None:
            return

        def query(self, tenant: int, logsql: str, timeout: float = 120.0):
            queries_seen.append((tenant, logsql))
            if "status_code:>=200" in logsql:
                return [{"client.address": "198.51.100.10", "server.address": "app.example.org", "n": 15}]
            return []

        def query_stream(self, tenant: int, logsql: str, timeout: float = 120.0):
            queries_seen.append((tenant, logsql))
            if tenant == 1:
                # Regular user warmup event + overlap attack event
                yield {
                    "_time": t0 - 60.0,
                    "client.address": "198.51.100.10",
                    "server.address": "app.example.org",
                    "http.request.method": "GET",
                    "url.path": "/home",
                    "http.response.status_code": 200,
                    "request_id": "req-warm-1",
                }
                yield {
                    "_time": t0 + 2.0,
                    "client.address": "203.0.113.55",
                    "server.address": "app.example.org",
                    "http.request.method": "GET",
                    "url.full": "/search?q=%27%20UNION%20SELECT%201--",
                    "http.response.status_code": 403,
                    "request_id": "req-atk-1",
                }
            else:
                yield {
                    "_time": t0 + 2.0,
                    "k8s.pod.name": "public-1",
                    "_msg": (
                        '[wasm] wasm log coraza: [client "203.0.113.55"] Coraza: Warning. SQLi '
                        '[id "942100"] [msg "SQL Injection"] [tag "paranoia-level/1"] '
                        '[uri "/search?q=1"] [unique_id "req-atk-1"]\n'
                        '[wasm] wasm log coraza: [client "203.0.113.55"] Coraza: Access denied '
                        '(phase 2). [id "10110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] '
                        '[data "app.example.org"] [uri "/search?q=1"] [unique_id "req-atk-1"]'
                    ),
                }

    out_buf = io.StringIO()
    findings_file = tmp_path / "findings.jsonl"
    ckpt_file = tmp_path / "ckpt.json"

    pipeline = MtawafPipeline(PolicyConfig(shadow_mode=True))
    poller = ShadowPoller(
        pipeline,
        FakeClient(),  # type: ignore[arg-type]
        ShadowConfig(
            poll_interval_sec=5.0,
            lag_sec=5.0,
            overlap_sec=5.0,
            warmup_minutes=10,
            min_emit_tier="alert",
            output_format="ocsf",
            findings_file=str(findings_file),
            checkpoint_file=str(ckpt_file),
            metrics_port=0,
            access_tenants=(1,),
            coraza_tenant=0,
            verbose=False,
        ),
        out_stream=out_buf,
    )

    # Warmup at t0 + 10 -> end_ts = t0 + 5; req-atk-1 at t0 + 2 is in overlap [t0, t0+5]
    poller.warmup(now_ts=t0 + 10.0)
    assert poller.readiness() == (True, "ok")
    assert ("198.51.100.10", "app.example.org") in poller.regular_set

    # Poll 1 at t0 + 20 -> window [t0, t0 + 15] with only req-atk-1 in that window
    class FakeClientPoll1(FakeClient):
        def query_stream(self, tenant: int, logsql: str, timeout: float = 120.0):
            queries_seen.append((tenant, logsql))
            if tenant == 1:
                yield {
                    "_time": t0 + 2.0,
                    "client.address": "203.0.113.55",
                    "server.address": "app.example.org",
                    "http.request.method": "GET",
                    "url.full": "/search?q=%27%20UNION%20SELECT%201--",
                    "http.response.status_code": 403,
                    "request_id": "req-atk-1",
                }
            else:
                yield {
                    "_time": t0 + 2.0,
                    "k8s.pod.name": "public-1",
                    "_msg": (
                        '[wasm] wasm log coraza: [client "203.0.113.55"] Coraza: Warning. SQLi '
                        '[id "942100"] [msg "SQL Injection"] [tag "paranoia-level/1"] '
                        '[uri "/search?q=1"] [unique_id "req-atk-1"]\n'
                        '[wasm] wasm log coraza: [client "203.0.113.55"] Coraza: Access denied '
                        '(phase 2). [id "10110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] '
                        '[data "app.example.org"] [uri "/search?q=1"] [unique_id "req-atk-1"]'
                    ),
                }

    poller.client = FakeClientPoll1()  # type: ignore[assignment]
    res1 = poller.poll_once(now_ts=t0 + 20.0)
    assert res1["events_scored"] == 0

    # Now simulate a brand-new attack at t0 + 16, polled at t0 + 25 and again with overlap at t0 + 30
    class FakeClient2(FakeClient):
        def query_stream(self, tenant: int, logsql: str, timeout: float = 120.0):
            queries_seen.append((tenant, logsql))
            if tenant == 1:
                yield {
                    "_time": t0 + 16.0,
                    "client.address": "203.0.113.77",
                    "server.address": "app.example.org",
                    "http.request.method": "GET",
                    "url.full": "/search?q=%27%20OR%201%3D1--",
                    "http.response.status_code": 403,
                    "request_id": "req-atk-2",
                }
            else:
                yield {
                    "_time": t0 + 16.5,
                    "k8s.pod.name": "public-1",
                    "_msg": (
                        '[wasm] wasm log coraza: [client "203.0.113.77"] Coraza: Warning. SQLi '
                        '[id "942100"] [msg "SQL Injection"] [tag "paranoia-level/1"] '
                        '[uri "/search?q=1"] [unique_id "req-atk-2"]\n'
                        '[wasm] wasm log coraza: [client "203.0.113.77"] Coraza: Access denied '
                        '(phase 2). [id "10110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] '
                        '[data "app.example.org"] [uri "/search?q=1"] [unique_id "req-atk-2"]'
                    ),
                }

    poller.client = FakeClient2()  # type: ignore[assignment]
    res2 = poller.poll_once(now_ts=t0 + 25.0)
    assert res2["events_scored"] == 1
    assert res2["findings_emitted"] == 1
    assert res2["coraza_attached"] == 1

    # Overlapping poll must NOT double-score or double-emit req-atk-2
    res3 = poller.poll_once(now_ts=t0 + 30.0)
    assert res3["events_scored"] == 0
    assert res3["findings_emitted"] == 0

    lines = [json.loads(line) for line in out_buf.getvalue().strip().splitlines()]
    assert len(lines) == 1
    assert lines[0]["class_uid"] == 2004
    assert lines[0]["action"] == "allow"  # shadow_mode=True never enforces
    assert lines[0]["severity"] == "Critical"
    assert findings_file.read_text(encoding="utf-8").strip() != ""
    assert json.loads(ckpt_file.read_text(encoding="utf-8"))["watermark_ts"] == t0 + 25.0
    poller.close()


def test_sidecar_readyz_and_disabled_scoring():
    pipeline = MtawafPipeline(PolicyConfig(shadow_mode=True))
    state = {"ready": False, "detail": "warming up"}
    srv = create_server(
        pipeline,
        host="127.0.0.1",
        port=0,
        ready_fn=lambda: (state["ready"], state["detail"]),
        extra_metrics_fn=lambda: "mtawaf_shadow_ready 1\n",
        enable_scoring_endpoints=False,
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz")
            assert False, "expected 503 before ready"
        except urllib.error.HTTPError as e:
            assert e.code == 503

        state["ready"] = True
        state["detail"] = "ok"
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz") as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["ready"] is True

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics") as resp:
            body = resp.read().decode("utf-8")
            assert "mtawaf_events_total" in body
            assert "mtawaf_payload_ml_inspected_total" in body
            assert "mtawaf_shadow_ready 1" in body

        req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/score", data=b"{}", method="POST")
        try:
            urllib.request.urlopen(req)
            assert False, "expected 404 when scoring endpoints disabled"
        except urllib.error.HTTPError as e:
            assert e.code == 404
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


def test_cli_shadow_mock_victorialogs_http_e2e(tmp_path):
    import time

    now = time.time()
    seen_queries: list[str] = []
    state = {"warmup_done": False}

    class MockVLHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            q = urllib.parse.parse_qs(body).get("query", [""])[0]
            seen_queries.append(q)
            tenant = self.headers.get("AccountID", "0")

            rows: list[dict] = []
            if "| stats by" in q:
                if tenant == "1" and "status_code:>=200" in q:
                    rows.append({"client.address": "198.51.100.10", "server.address": "app.example.org", "n": 20})
            elif "_time:[" in q:
                if not state["warmup_done"]:
                    if "Coraza:" in q:
                        state["warmup_done"] = True
                elif tenant == "1":
                    rows.append(
                        {
                            "_time": now - 4.0,
                            "client.address": "203.0.113.88",
                            "server.address": "app.example.org",
                            "http.request.method": "GET",
                            "url.full": "/search?q=%27%20UNION%20SELECT%201--",
                            "http.response.status_code": 403,
                            "request_id": "e2e-atk-1",
                        }
                    )
                elif tenant == "0" and "Coraza:" in q:
                    rows.append(
                        {
                            "_time": now - 4.0,
                            "k8s.pod.name": "public-1",
                            "_msg": (
                                '[wasm] wasm log coraza: [client "203.0.113.88"] Coraza: Warning. SQLi '
                                '[id "942100"] [msg "SQL Injection"] [tag "paranoia-level/1"] '
                                '[uri "/search?q=1"] [unique_id "e2e-atk-1"]'
                            ),
                        }
                    )
                    rows.append(
                        {
                            "_time": now - 4.0,
                            "k8s.pod.name": "public-1",
                            "_msg": (
                                '[wasm] wasm log coraza: [client "203.0.113.88"] Coraza: Access denied '
                                '[id "10110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] '
                                '[data "app.example.org"] [uri "/search?q=1"] [unique_id "e2e-atk-1"]'
                            ),
                        }
                    )

            raw = ("\n".join(json.dumps(r) for r in rows) + ("\n" if rows else "")).encode("utf-8")
            gz = gzip.compress(raw)
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(gz)))
            self.end_headers()
            self.wfile.write(gz)

    vl_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockVLHandler)
    vl_port = vl_srv.server_address[1]
    vl_thread = threading.Thread(target=vl_srv.serve_forever, daemon=True)
    vl_thread.start()

    findings_out = tmp_path / "shadow_findings.jsonl"
    state_db = tmp_path / "shadow_state.sqlite"
    try:
        rc = cli_main(
            [
                "shadow",
                "--url",
                f"http://127.0.0.1:{vl_port}",
                "--warmup-minutes",
                "5",
                "--poll-interval",
                "0.1",
                "--lag-sec",
                "5.0",
                "--overlap-sec",
                "5.0",
                "--max-polls",
                "2",
                "--metrics-port",
                "0",
                "--state-db",
                str(state_db),
                "--findings-file",
                str(findings_out),
                "--no-stdout",
                "--quiet",
            ]
        )
        assert rc == 0
        assert any("_time:[" in q for q in seen_queries)
        assert findings_out.exists()
        emitted = [json.loads(line) for line in findings_out.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(emitted) == 1
        assert emitted[0]["class_uid"] == 2004
    finally:
        vl_srv.shutdown()
        vl_srv.server_close()
        vl_thread.join(timeout=2.0)
