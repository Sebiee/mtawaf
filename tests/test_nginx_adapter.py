"""Unit tests for the generic Nginx access log adapter (logfmt + combined + .gz)."""

from __future__ import annotations

import gzip

from mtawaf.adapters.nginx import load_nginx_events, parse_nginx_line
from mtawaf.eval.replay import run_nginx_replay


def test_parse_nginx_logfmt_and_combined():
    logfmt = (
        'time="1791842413.827" scheme="https" port="8443" src="203.0.113.10" '
        'host="tickets.example.org" request="GET /api/v1/tickets?page=2 HTTP/2.0" '
        'status="200" bytes_in="56" bytes_out="4096" request_time="0.015" '
        'agent="Mozilla/5.0"'
    )
    ev = parse_nginx_line(logfmt)
    assert ev is not None
    assert ev.ts == 1791842413.827
    assert ev.client_ip == "203.0.113.10"
    assert ev.host == "tickets.example.org"
    assert ev.method == "GET"
    assert ev.path == "/api/v1/tickets"
    assert ev.query == "page=2"
    assert ev.status == 200
    assert ev.bytes_sent == 4096
    assert abs(ev.duration_ms - 15.0) < 0.01

    combined = (
        '198.51.100.5 - alice [13/Oct/2026:10:00:00 +0000] '
        '"POST /api/v1/login HTTP/1.1" 401 512 "-" "curl/8.0"'
    )
    ev2 = parse_nginx_line(combined, default_host="tickets.example.org")
    assert ev2 is not None
    assert ev2.client_ip == "198.51.100.5"
    assert ev2.actor_id == "alice"
    assert ev2.method == "POST"
    assert ev2.path == "/api/v1/login"
    assert ev2.status == 401
    assert ev2.bytes_sent == 512


def test_load_nginx_gz_host_filter_and_replay(tmp_path):
    p1 = tmp_path / "access.log"
    p2 = tmp_path / "access.log.1.gz"

    t0 = 1_791_000_000.0
    lines_p1 = []
    # Regular client on target host
    for i in range(15):
        lines_p1.append(
            f'time="{t0 + i}" src="198.51.100.10" host="tickets.example.org" '
            f'request="GET /tickets HTTP/2.0" status="200" bytes_out="1024" agent="Mozilla/5.0"'
        )
    # Other host noise (must be filtered out when host="tickets.example.org")
    lines_p1.append(
        f'time="{t0 + 20}" src="203.0.113.99" host="other.example.org" '
        f'request="GET /.env HTTP/1.1" status="404" bytes_out="128" agent="scan"'
    )
    p1.write_text("\n".join(lines_p1) + "\n", encoding="utf-8")

    # Attacker in rotated .gz file doing 404 fuzzing on target host
    lines_p2 = [
        f'time="{t0 + 50 + i}" src="203.0.113.77" host="tickets.example.org" '
        f'request="GET /probe_{i} HTTP/1.1" status="404" bytes_out="128" agent="ffuf"'
        for i in range(25)
    ]
    with gzip.open(p2, "wt", encoding="utf-8") as fh:
        fh.write("\n".join(lines_p2) + "\n")

    evs = load_nginx_events([str(tmp_path / "access.log*")], host="tickets.example.org", verbose=False)
    assert len(evs) == 40
    assert all(e.host == "tickets.example.org" for e in evs)
    assert evs[0].client_kind == "regular"
    assert evs[-1].client_kind == "other"

    rep = run_nginx_replay([str(tmp_path / "access.log*")], host="tickets.example.org", warmup_frac=0.25, verbose=False)
    assert rep["new_detections_beyond_coraza_pl1"] > 0
