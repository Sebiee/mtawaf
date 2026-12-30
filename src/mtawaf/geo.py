"""Geolocation, ASN, VPN/datacenter lookup, and Haversine distance utilities."""

from __future__ import annotations

import gzip
import ipaddress
import math
import shutil
import sys
import urllib.request
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from mtawaf.schema import GeoInfo

DEFAULT_VPN_DC_ASNS: frozenset[int] = frozenset(
    {
        13335,   # Cloudflare
        16509,   # AWS
        14618,   # AWS
        15169,   # Google Cloud
        396982,  # Google Cloud Platform
        8075,    # Azure
        14061,   # DigitalOcean
        24940,   # Hetzner
        16276,   # OVH
        20473,   # Vultr
        9009,    # M247
        212238,  # Datacamp
        31898,   # Oracle Cloud
        45102,   # Alibaba Cloud
        63949,   # Linode/Akamai
    }
)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two WGS84 coordinates."""
    r = 6371.0
    p1 = math.radians(lat1)
    p2 = math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * (math.sin(dl / 2.0) ** 2)
    return 2.0 * r * math.asin(min(1.0, math.sqrt(a)))


class GeoResolver:
    """Base interface for IP -> GeoInfo resolution."""

    def resolve(self, ip: str) -> GeoInfo | None:
        return None


class StaticGeoResolver(GeoResolver):
    """Offline IP/CIDR table resolver for tests, synthetic benchmarks, and overrides."""

    def __init__(
        self,
        entries: dict[str, GeoInfo] | None = None,
        cidr_entries: list[tuple[str, GeoInfo]] | None = None,
        vpn_asns: Iterable[int] = DEFAULT_VPN_DC_ASNS,
    ) -> None:
        self._exact: dict[str, GeoInfo] = dict(entries or {})
        self._cidrs: list[tuple[ipaddress._BaseNetwork, GeoInfo]] = []
        self._vpn_asns = frozenset(vpn_asns)
        for cidr, info in cidr_entries or []:
            self._cidrs.append((ipaddress.ip_network(cidr, strict=False), info))

    def add_ip(self, ip: str, info: GeoInfo) -> None:
        if info.asn is not None and info.asn in self._vpn_asns:
            info.is_vpn_or_dc = True
        self._exact[ip] = info

    def resolve(self, ip: str) -> GeoInfo | None:
        if ip in self._exact:
            return self._exact[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, info in self._cidrs:
            if addr in net:
                return info
        return None


def _normalize_public_ip(ip: str) -> str | None:
    """Normalize IPv4-mapped IPv6 and return None for private/loopback/reserved IPs."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
        return None
    return str(addr)


class MaxMindGeoResolver(GeoResolver):
    """Fast cached MMDB resolver (supports both MaxMind GeoLite2 and DB-IP Lite)."""

    def __init__(
        self,
        city_mmdb: str | None = None,
        asn_mmdb: str | None = None,
        vpn_asns: Iterable[int] = DEFAULT_VPN_DC_ASNS,
        fallback: GeoResolver | None = None,
        cache_size: int = 32768,
    ) -> None:
        self._city_reader: Any = None
        self._asn_reader: Any = None
        self._backend: str = "none"
        self._vpn_asns = frozenset(vpn_asns)
        self._fallback = fallback
        self._cache_size = max(0, int(cache_size))
        self._cache: OrderedDict[str, GeoInfo | None] = OrderedDict()
        self.lookups: int = 0
        self.cache_hits: int = 0

        if not city_mmdb and not asn_mmdb:
            return

        # Primary: maxminddb C/pure-Python reader (works with MaxMind GeoLite2 AND DB-IP Lite)
        try:
            import maxminddb  # type: ignore

            if city_mmdb and Path(city_mmdb).exists():
                self._city_reader = maxminddb.open_database(str(city_mmdb))
            if asn_mmdb and Path(asn_mmdb).exists():
                self._asn_reader = maxminddb.open_database(str(asn_mmdb))
            if self._city_reader is not None or self._asn_reader is not None:
                self._backend = "maxminddb"
                return
        except Exception:
            self._city_reader = None
            self._asn_reader = None

        # Fallback: geoip2
        try:
            import geoip2.database  # type: ignore

            if city_mmdb and Path(city_mmdb).exists():
                self._city_reader = geoip2.database.Reader(str(city_mmdb))
            if asn_mmdb and Path(asn_mmdb).exists():
                self._asn_reader = geoip2.database.Reader(str(asn_mmdb))
            if self._city_reader is not None or self._asn_reader is not None:
                self._backend = "geoip2"
        except Exception:
            self._city_reader = None
            self._asn_reader = None

    @property
    def is_loaded(self) -> bool:
        return self._city_reader is not None or self._asn_reader is not None

    def _lookup_uncached(self, norm_ip: str) -> GeoInfo | None:
        country = ""
        city = ""
        lat = None
        lon = None
        asn = None
        org = ""

        if self._backend == "maxminddb":
            if self._city_reader is not None:
                try:
                    rec = self._city_reader.get(norm_ip)
                    if isinstance(rec, dict):
                        country = str((rec.get("country") or {}).get("iso_code") or "")
                        names = (rec.get("city") or {}).get("names") or {}
                        city = str(names.get("en") or "")
                        loc = rec.get("location") or {}
                        lat = loc.get("latitude")
                        lon = loc.get("longitude")
                except Exception:
                    pass
            if self._asn_reader is not None:
                try:
                    rec = self._asn_reader.get(norm_ip)
                    if isinstance(rec, dict):
                        asn_val = rec.get("autonomous_system_number")
                        if asn_val is not None:
                            asn = int(asn_val)
                        org = str(rec.get("autonomous_system_organization") or "")
                except Exception:
                    pass
        elif self._backend == "geoip2":
            if self._city_reader is not None:
                try:
                    resp = self._city_reader.city(norm_ip)
                    country = resp.country.iso_code or ""
                    city = resp.city.name or ""
                    lat = resp.location.latitude
                    lon = resp.location.longitude
                except Exception:
                    pass
            if self._asn_reader is not None:
                try:
                    resp = self._asn_reader.asn(norm_ip)
                    asn = resp.autonomous_system_number
                    org = resp.autonomous_system_organization or ""
                except Exception:
                    pass

        if not country and asn is None:
            return self._fallback.resolve(norm_ip) if self._fallback else None
        return GeoInfo(
            country=country,
            city=city,
            lat=lat,
            lon=lon,
            asn=asn,
            org=org,
            is_vpn_or_dc=(asn in self._vpn_asns) if asn is not None else False,
        )

    def resolve(self, ip: str) -> GeoInfo | None:
        if not self.is_loaded:
            return self._fallback.resolve(ip) if self._fallback else None
        norm_ip = _normalize_public_ip(ip)
        if norm_ip is None:
            return self._fallback.resolve(ip) if self._fallback else None

        self.lookups += 1
        if self._cache_size > 0 and norm_ip in self._cache:
            self._cache.move_to_end(norm_ip)
            self.cache_hits += 1
            return self._cache[norm_ip]

        info = self._lookup_uncached(norm_ip)
        if self._cache_size > 0:
            if len(self._cache) >= self._cache_size:
                self._cache.popitem(last=False)
            self._cache[norm_ip] = info
        return info

    def close(self) -> None:
        if self._city_reader is not None:
            self._city_reader.close()
        if self._asn_reader is not None:
            self._asn_reader.close()


def download_dbip_lite(out_dir: str | Path, verbose: bool = True) -> dict[str, Path]:
    """Download free CC-BY DB-IP Lite City + ASN MMDBs into out_dir (no API key needed)."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    # Try current month then previous month in case current month isn't published yet
    ym_candidates: list[str] = [f"{now.year:04d}-{now.month:02d}"]
    prev_y, prev_m = (now.year - 1, 12) if now.month == 1 else (now.year, now.month - 1)
    ym_candidates.append(f"{prev_y:04d}-{prev_m:02d}")

    out_paths: dict[str, Path] = {}
    for kind in ("city", "asn"):
        target = dest / f"{kind}.mmdb"
        tmp = dest / f"{kind}.mmdb.tmp"
        downloaded = False
        for ym in ym_candidates:
            url = f"https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"
            if verbose:
                print(f"[mtawaf] Downloading {url}...", file=sys.stderr, flush=True)
            req = urllib.request.Request(url, headers={"User-Agent": "mtawaf/0.1"})
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    with gzip.GzipFile(fileobj=resp) as gz, open(tmp, "wb") as fh:
                        shutil.copyfileobj(gz, fh)
                tmp.replace(target)
                out_paths[kind] = target
                downloaded = True
                break
            except Exception as exc:
                if tmp.exists():
                    tmp.unlink()
                if verbose:
                    print(f"[mtawaf]   skip {ym} ({exc})", file=sys.stderr, flush=True)
        if not downloaded:
            raise RuntimeError(f"Failed to download DB-IP Lite {kind} MMDB from {ym_candidates}")

    # Quick sanity-check with MaxMindGeoResolver
    res = MaxMindGeoResolver(city_mmdb=str(out_paths["city"]), asn_mmdb=str(out_paths["asn"]))
    try:
        if not res.is_loaded:
            raise RuntimeError("Downloaded MMDBs could not be opened by maxminddb")
    finally:
        res.close()
    return out_paths
