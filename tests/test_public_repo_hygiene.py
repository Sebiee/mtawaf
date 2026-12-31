"""Guard against leaking local paths, non-documentation IPs, or private org data."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SKIP_FILES = {
    "native/mtawaf-rs/Cargo.lock",
    "src/mtawaf/engines/capability_gbdt_v1.json",
    "tests/test_public_repo_hygiene.py",
}

_LOCAL_HOME_RE = re.compile(r"(?:/home/[a-zA-Z0-9._-]+/|/Users/[a-zA-Z0-9._-]+/)")
_CH_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+ch\b", re.I)
_IPV4_RE = re.compile(
    r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![0-9.])"
)

_SAFE_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
_SAFE_PUBLIC_IPS = {
    "1.1.1.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "1.2.3.4",
    "168.63.129.16",
    "100.100.100.200",
    "255.255.255.255",
}


def _tracked_files() -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(_REPO_ROOT), "ls-files", "--cached", "--others", "--exclude-standard"],
        text=True,
    )
    return [
        p
        for p in out.splitlines()
        if p and p not in _SKIP_FILES and not p.startswith("models/")
    ]


def test_no_local_home_paths_or_non_doc_ips_or_ch_domains() -> None:
    violations: list[str] = []
    for rel in _tracked_files():
        p = _REPO_ROOT / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if _LOCAL_HOME_RE.search(line):
                violations.append(f"{rel}:{lineno}: local home path")
            for dom in _CH_DOMAIN_RE.findall(line):
                violations.append(f"{rel}:{lineno}: .ch domain {dom}")
            for ip_s in _IPV4_RE.findall(line):
                if ip_s in _SAFE_PUBLIC_IPS or ip_s.endswith(".0.0.0"):
                    continue
                ip = ipaddress.ip_address(ip_s)
                if not any(ip in net for net in _SAFE_NETS):
                    violations.append(f"{rel}:{lineno}: non-documentation IPv4 {ip_s}")
    assert not violations, "Public repo hygiene violations:\n" + "\n".join(violations[:40])
