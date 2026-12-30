"""Offline unit tests for VictoriaLogs adapter, streaming, and CLI precedence."""

import io
import pytest

from mtawaf.adapters.victorialogs import VictoriaLogsClient, fetch_victorialogs_events
from mtawaf.cli import _resolve_vl_connection


def test_cli_kubeconfig_overrides_yaml_url():
    url, kc = _resolve_vl_connection(
        cli_url=None,
        cli_kubeconfig="/tmp/prod.kubeconfig",
        cfg_url="http://127.0.0.1:9428",
    )
    assert url is None
    assert kc == "/tmp/prod.kubeconfig"

    url2, kc2 = _resolve_vl_connection(
        cli_url="http://localhost:9999",
        cli_kubeconfig="/tmp/prod.kubeconfig",
        cfg_url="http://127.0.0.1:9428",
    )
    assert url2 == "http://localhost:9999"
    assert kc2 is None


def test_fetch_victorialogs_events_builds_narrow_streaming_queries():
    queries_seen: list[tuple[int, str]] = []

    class FakeClient:
        def query(self, tenant: int, logsql: str, timeout: float = 120.0) -> list[dict]:
            queries_seen.append((tenant, logsql))
            if "status_code:>=200" in logsql:
                return [{"client.address": "198.51.100.10", "server.address": "app.example.org", "n": 10}]
            return []

        def query_stream(self, tenant: int, logsql: str, timeout: float = 120.0):
            queries_seen.append((tenant, logsql))
            if tenant == 1:
                yield {
                    "_time": "2026-12-24T12:00:00Z",
                    "client.address": "198.51.100.10",
                    "server.address": "app.example.org",
                    "http.request.method": "GET",
                    "url.path": "/whats-new",
                    "http.response.status_code": 200,
                    "request_id": "r-1",
                }
                yield {
                    "_time": "2026-12-24T12:00:05Z",
                    "client.address": "203.0.113.77",
                    "server.address": "app.example.org",
                    "http.request.method": "GET",
                    "url.full": "/search?q=1%27+UNION+SELECT",
                    "http.response.status_code": 200,
                    "request_id": "r-2",
                }
            else:
                yield {
                    "_time": "2026-12-24T12:00:05Z",
                    "k8s.pod.name": "public-1",
                    "_msg": (
                        '[wasm] wasm log coraza: [client "203.0.113.77"] Coraza: Warning. SQLi '
                        '[id "942100"] [msg "SQL Injection"] [tag "paranoia-level/1"] '
                        '[uri "/search?q=1"] [unique_id "r-2"]'
                    ),
                }

    events = fetch_victorialogs_events(
        FakeClient(),  # type: ignore[arg-type]
        hours=2,
        limit=1000,
        public_only=True,
        access_tenants=[1],
        coraza_tenant=0,
        internal_cidrs=["10.0.0.0/8"],
        verbose=False,
    )

    assert len(events) == 2
    assert events[0].client_kind == "regular"
    assert events[1].client_kind == "other"
    assert events[1].coraza.total_score == 5

    access_q = next(q for _, q in queries_seen if "| fields _time, client.address" in q)
    assert "_time:2h" in access_q
    assert "gateway.pod:public*" in access_q
    assert "| fields " in access_q
    assert "| limit 1000" in access_q

    # Custom cluster/query overrides propagate cleanly
    queries_seen.clear()
    fetch_victorialogs_events(
        FakeClient(),  # type: ignore[arg-type]
        hours=1,
        access_tenants=[0],
        coraza_tenant=0,
        ingress_query="app:=edge-proxy",
        coraza_query='app:=coraza-waf "ModSecurity:"',
        verbose=False,
    )
    assert any("app:=edge-proxy" in q for _, q in queries_seen)
    assert any('app:=coraza-waf "ModSecurity:"' in q for _, q in queries_seen)


def test_port_forward_timeout_raises_clean_error(monkeypatch):
    class HangingProc:
        def __init__(self, *args, **kwargs):
            self.stdout = io.StringIO("")
            self.stderr = io.StringIO("Unable to connect to the server: dial tcp: i/o timeout\n")

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/kubectl")
    monkeypatch.setattr("subprocess.Popen", HangingProc)
    monkeypatch.setattr("select.select", lambda streams, *_: ([streams[-1]], [], []))

    with pytest.raises(RuntimeError, match="Unable to connect to the server"):
        VictoriaLogsClient(kubeconfig="/tmp/fake.kubeconfig", verbose=False, port_forward_timeout=0.5)


def test_jsonl_replay_warmup_and_grouped_report(tmp_path):
    import json
    from mtawaf.eval.replay import format_replay_report, run_jsonl_replay

    access_p = tmp_path / "access.jsonl"
    rows = []
    t = 1_730_000_000.0
    for i in range(25):
        rows.append(json.dumps({"ts": t + i, "client_ip": "198.51.100.10", "method": "GET", "host": "app.example.org", "path": "/whats-new", "status": 200}))
    for i in range(22):
        rows.append(json.dumps({"ts": t + 100 + i, "client_ip": "203.0.113.99", "method": "GET", "host": "app.example.org", "path": f"/probe_{i}", "status": 404}))
    access_p.write_text("\n".join(rows) + "\n", encoding="utf-8")

    rep = run_jsonl_replay(str(access_p), warmup_frac=0.25, verbose=False)
    assert rep["warmup_events"] > 0
    assert rep["evaluated_events"] < rep["total_events"]
    assert rep["new_detections_beyond_coraza_pl1"] > 0
    txt = format_replay_report(rep)
    assert "Top New Findings (other clients, grouped):" in txt
