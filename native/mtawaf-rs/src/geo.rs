//! Geolocation, ASN, datacenter detection, and Haversine matching `src/mtawaf/geo.py`.

use crate::mmdb::MmdbReader;
use crate::schema::GeoInfo;
use ahash::{AHashSet, RandomState};
use ipnet::IpNet;
use lru::LruCache;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const DEFAULT_VPN_DC_ASNS: &[u32] = &[
    13335,  // Cloudflare
    16509,  // Amazon AWS
    14618,  // Amazon AWS
    15169,  // Google Cloud
    396982, // Google Cloud Platform
    8075,   // Microsoft Azure
    14061,  // DigitalOcean
    24940,  // Hetzner
    16276,  // OVH
    20473,  // Vultr
    9009,   // M247
    212238, // Datacamp
    31898,  // Oracle Cloud
    45102,  // Alibaba Cloud
    63949,  // Linode / Akamai
];

#[inline]
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const R: f64 = 6371.0;
    let p1 = lat1.to_radians();
    let p2 = lat2.to_radians();
    let dp = (lat2 - lat1).to_radians();
    let dl = (lon2 - lon1).to_radians();
    let a = (dp * 0.5).sin().powi(2) + p1.cos() * p2.cos() * (dl * 0.5).sin().powi(2);
    2.0 * R * a.sqrt().min(1.0).asin()
}

/// Exact Python `ipaddress.is_global` parity (rejects private, loopback, link-local,
/// CGNAT `100.64.0.0/10`, unspecified `0.0.0.0/8`, TEST-NETs, benchmark, reserved, multicast).
#[inline]
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_ipv4(v4);
            }
            is_global_ipv6(v6)
        }
    }
}

#[inline]
pub fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let u = u32::from_be_bytes(o);
    // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12
    if o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
    {
        return false;
    }
    // 192.0.0.0/24 (except 192.0.0.9 and 192.0.0.10)
    if (u & 0xffff_ff00) == 0xc000_0000 && u != 0xc000_0009 && u != 0xc000_000a {
        return false;
    }
    // 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24
    if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return false;
    }
    // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255 broadcast
    if o[0] >= 224 {
        return false;
    }
    true
}

#[inline]
pub fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // ::, ::1, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, 2001::/23, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return false;
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0 {
        return false;
    }
    true
}

#[inline]
pub fn normalize_public_ip(raw_ip: &str) -> Option<IpAddr> {
    let s = raw_ip.trim();
    if s.is_empty() {
        return None;
    }
    let addr: IpAddr = s.parse().ok()?;
    let norm = match addr {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    };
    if is_global_ip(norm) {
        Some(norm)
    } else {
        None
    }
}

pub enum GeoResolver {
    Static(StaticGeoResolver),
    MaxMind(MaxMindGeoResolver),
}

impl GeoResolver {
    #[inline]
    pub fn resolve(&self, raw_ip: &str) -> Option<GeoInfo> {
        match self {
            GeoResolver::Static(s) => s.resolve(raw_ip),
            GeoResolver::MaxMind(m) => m.resolve(raw_ip),
        }
    }

    #[inline]
    pub fn is_loaded(&self) -> bool {
        match self {
            GeoResolver::Static(_) => true,
            GeoResolver::MaxMind(m) => m.is_loaded(),
        }
    }
}

#[derive(Default)]
pub struct StaticGeoResolver {
    exact: HashMap<String, GeoInfo>,
    cidrs: Vec<(IpNet, GeoInfo)>,
    vpn_asns: AHashSet<u32>,
}

impl StaticGeoResolver {
    pub fn new(vpn_asns: &[u32]) -> Self {
        let mut s = AHashSet::new();
        for &a in vpn_asns {
            s.insert(a);
        }
        Self {
            exact: HashMap::new(),
            cidrs: Vec::new(),
            vpn_asns: s,
        }
    }

    pub fn add_ip(&mut self, ip: &str, mut info: GeoInfo) {
        if let Some(asn) = info.asn {
            if self.vpn_asns.contains(&asn) {
                info.is_vpn_or_dc = true;
            }
        }
        self.exact.insert(ip.to_string(), info);
    }

    pub fn add_cidr(&mut self, cidr: &str, mut info: GeoInfo) {
        if let Ok(net) = cidr.parse::<IpNet>() {
            if let Some(asn) = info.asn {
                if self.vpn_asns.contains(&asn) {
                    info.is_vpn_or_dc = true;
                }
            }
            self.cidrs.push((net, info));
        }
    }

    pub fn resolve(&self, raw_ip: &str) -> Option<GeoInfo> {
        if let Some(hit) = self.exact.get(raw_ip) {
            return Some(hit.clone());
        }
        if !self.cidrs.is_empty() {
            if let Ok(addr) = raw_ip.parse::<IpAddr>() {
                for (net, info) in &self.cidrs {
                    if net.contains(&addr) {
                        return Some(info.clone());
                    }
                }
            }
        }
        None
    }
}

const GEO_SHARDS: usize = 32;

pub struct MaxMindGeoResolver {
    city: Option<MmdbReader>,
    asn: Option<MmdbReader>,
    vpn_asns: AHashSet<u32>,
    fallback: Option<StaticGeoResolver>,
    caches: Vec<Mutex<LruCache<IpAddr, Option<Arc<GeoInfo>>, RandomState>>>,
    pub lookups: AtomicU64,
    pub cache_hits: AtomicU64,
}

impl MaxMindGeoResolver {
    pub fn open(
        city_mmdb: Option<&str>,
        asn_mmdb: Option<&str>,
        vpn_asns: &[u32],
        cache_size: usize,
        fallback: Option<StaticGeoResolver>,
    ) -> Self {
        let city = city_mmdb
            .filter(|p| !p.is_empty())
            .and_then(|p| MmdbReader::open(p).ok());
        let asn = asn_mmdb
            .filter(|p| !p.is_empty())
            .and_then(|p| MmdbReader::open(p).ok());
        let mut vpn = AHashSet::new();
        for &a in vpn_asns {
            vpn.insert(a);
        }
        let per_shard = NonZeroUsize::new((cache_size / GEO_SHARDS).max(64)).unwrap();
        let caches = (0..GEO_SHARDS)
            .map(|_| Mutex::new(LruCache::with_hasher(per_shard, RandomState::new())))
            .collect();
        Self {
            city,
            asn,
            vpn_asns: vpn,
            fallback,
            caches,
            lookups: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_loaded(&self) -> bool {
        self.city.is_some() || self.asn.is_some()
    }

    pub fn resolve(&self, raw_ip: &str) -> Option<GeoInfo> {
        if !self.is_loaded() {
            return self.fallback.as_ref().and_then(|f| f.resolve(raw_ip));
        }
        let Some(norm_ip) = normalize_public_ip(raw_ip) else {
            return self.fallback.as_ref().and_then(|f| f.resolve(raw_ip));
        };
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let shard_idx = match norm_ip {
            IpAddr::V4(v4) => (u32::from_be_bytes(v4.octets()) as usize) & (GEO_SHARDS - 1),
            IpAddr::V6(v6) => (u128::from_be_bytes(v6.octets()) as usize) & (GEO_SHARDS - 1),
        };
        {
            let mut cache = self.caches[shard_idx].lock();
            if let Some(hit) = cache.get(&norm_ip) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return hit.as_deref().cloned();
            }
        }

        let (country, city, lat, lon) = self
            .city
            .as_ref()
            .and_then(|r| r.lookup_city(norm_ip))
            .unwrap_or_default();
        let (asn_num, org) = self
            .asn
            .as_ref()
            .and_then(|r| r.lookup_asn(norm_ip))
            .unwrap_or_default();

        let result = if country.is_empty() && asn_num.is_none() {
            let ns = norm_ip.to_string();
            self.fallback
                .as_ref()
                .and_then(|f| f.resolve(&ns))
                .map(Arc::new)
        } else {
            let is_vpn = asn_num.map_or(false, |a| self.vpn_asns.contains(&a));
            Some(Arc::new(GeoInfo {
                country,
                city,
                lat,
                lon,
                asn: asn_num,
                org,
                is_vpn_or_dc: is_vpn,
            }))
        };
        let out = result.as_deref().cloned();
        self.caches[shard_idx].lock().put(norm_ip, result);
        out
    }
}
