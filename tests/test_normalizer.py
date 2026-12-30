"""Tests for route/PII normalization."""

from mtawaf.normalizer import is_static_asset, normalize_route, redact_pii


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
