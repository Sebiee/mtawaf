"""Tests for Coraza log parsing, Envoy JSON parsing, and route/PII normalization."""

from mtawaf.adapters.coraza import CorazaCorrelator, group_coraza_lines, parse_coraza_line
from mtawaf.adapters.envoy_jsonl import parse_envoy_record
from mtawaf.normalizer import extract_payload_leaves, is_static_asset, normalize_route, redact_pii


def test_normalize_route_and_static():
    assert normalize_route("/api/v1/orders/12345;jsessionid=ABC") == ("/api/v1/orders/{id}", "12345")
    assert normalize_route("/users/550e8400-e29b-41d4-a716-446655440000/profile") == (
        "/users/{id}/profile",
        "550e8400-e29b-41d4-a716-446655440000",
    )
    assert is_static_asset("GET", "/assets/main.js", "")
    assert not is_static_asset("GET", "/page.html;x.js", "")
    assert not is_static_asset("GET", "/assets/main.js", "v=1")


def test_redact_pii_preserves_exploits():
    clean = redact_pii("Authorization: Bearer supersecret_token_value_123456 ssn=123-45-6789")
    assert "REDACTED_SECRET" in clean
    assert "REDACTED_SSN" in clean

    sqli = "Bearer ' UNION SELECT password FROM users--"
    assert "UNION SELECT" in redact_pii(sqli)


def test_coraza_parse_group_and_correlate():
    l1 = (
        '[wasm] wasm log coraza envoyextensionpolicy/gateway/waf-public/wasm/0: [client "198.51.100.5"] '
        'Coraza: Warning. SQL Injection [file "@owasp_crs/REQUEST-942.conf"] [id "942100"] '
        '[msg "SQL Injection"] [data "1\' UNION SELECT"] [tag "paranoia-level/1"] [tag "attack-sqli"] '
        '[uri "/search?q=1"] [unique_id "req-1"]'
    )
    l2 = (
        '[wasm] wasm log coraza envoyextensionpolicy/gateway/waf-public/wasm/0: [client "198.51.100.5"] '
        'Coraza: Warning. CRS score 5 [id "10100"] [msg "waf: CRS score 5"] [data "app.example.org:443"] '
        '[uri "/search?q=1"] [unique_id "req-1"]'
    )
    parsed = parse_coraza_line(l1)
    assert parsed is not None and parsed["id"] == 942100

    grouped = group_coraza_lines([("2026-12-24T10:00:00Z", "p1", l1), ("2026-12-24T10:00:00Z", "p1", l2)])
    assert len(grouped) == 1
    assert grouped[0]["score"] == 5
    assert grouped[0]["host"] == "app.example.org"

    ev = parse_envoy_record(
        {
            "start_time": "2026-12-24T10:00:00Z",
            "client_ip": "198.51.100.5",
            "method": "GET",
            "host": "app.example.org",
            "path": "/search?q=1",
            "request_id": "req-1",
        }
    )
    attached = CorazaCorrelator(grouped).attach([ev])
    assert attached == 1
    assert ev.coraza.total_score == 5
    assert ev.coraza.matched_rules[0][0] == 942100

    leaves = extract_payload_leaves(ev)
    assert any("ARGS_GET:q" in z for z, _ in leaves)
