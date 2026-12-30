//! Zero-copy memory-mapped MaxMind / DB-IP `.mmdb` v2 binary-trie reader.
//! Supports 24-bit, 28-bit, and 32-bit record sizes with precomputed IPv4-in-IPv6 start node.

use std::fs::File;
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::ptr;

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

pub struct MmdbReader {
    ptr: *const u8,
    len: usize,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    node_byte_size: usize,
    data_section_offset: usize,
    ipv4_start_node: u32,
}

// SAFETY: Immutable read-only mmap region.
unsafe impl Send for MmdbReader {}
unsafe impl Sync for MmdbReader {}

impl Drop for MmdbReader {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum MmdbVal<'a> {
    Str(&'a str),
    Double(f64),
    Float(f32),
    Uint(u64),
    Int(i32),
    Bool(bool),
    Map(usize, usize),   // (offset_after_header, count)
    Array(usize, usize), // (offset_after_header, count)
    Other,
}

impl MmdbReader {
    pub fn open(path: &str) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("open mmdb {path}: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("stat mmdb {path}: {e}"))?;
        let len = meta.len() as usize;
        if len < 32 {
            return Err(format!("mmdb {path} too small ({len} bytes)"));
        }
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!("mmap failed for {path}"));
        }
        let ptr = ptr as *const u8;
        let data = unsafe { std::slice::from_raw_parts(ptr, len) };

        let marker_pos = find_last_marker(data, METADATA_MARKER).ok_or_else(|| {
            unsafe { libc::munmap(ptr as *mut libc::c_void, len) };
            format!("mmdb metadata marker not found in {path}")
        })?;
        let meta_off = marker_pos + METADATA_MARKER.len();
        let meta_slice = &data[meta_off..];

        let mut node_count: u32 = 0;
        let mut record_size: u16 = 0;
        let mut ip_version: u16 = 0;
        if let Ok((MmdbVal::Map(mut pos, count), _)) = decode_at(meta_slice, 0) {
            for _ in 0..count {
                let Ok((k, p1)) = decode_at(meta_slice, pos) else { break };
                let Ok((v, p2)) = decode_at(meta_slice, p1) else { break };
                let Ok(next_pos) = skip_value(meta_slice, v.clone(), p2) else { break };
                pos = next_pos;
                if let MmdbVal::Str(ks) = k {
                    match ks {
                        "node_count" => {
                            if let MmdbVal::Uint(n) = v {
                                node_count = n as u32;
                            }
                        }
                        "record_size" => {
                            if let MmdbVal::Uint(n) = v {
                                record_size = n as u16;
                            }
                        }
                        "ip_version" => {
                            if let MmdbVal::Uint(n) = v {
                                ip_version = n as u16;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if node_count == 0 || !matches!(record_size, 24 | 28 | 32) {
            unsafe { libc::munmap(ptr as *mut libc::c_void, len) };
            return Err(format!(
                "unsupported mmdb header in {path}: node_count={node_count} record_size={record_size}"
            ));
        }
        let node_byte_size = (record_size as usize * 2) / 8;
        let search_tree_size = node_count as usize * node_byte_size;
        let data_section_offset = search_tree_size + 16;
        if data_section_offset >= len {
            unsafe { libc::munmap(ptr as *mut libc::c_void, len) };
            return Err(format!("mmdb truncated in {path}"));
        }

        let mut reader = Self {
            ptr,
            len,
            node_count,
            record_size,
            ip_version,
            node_byte_size,
            data_section_offset,
            ipv4_start_node: 0,
        };
        if ip_version == 6 {
            let mut node: u32 = 0;
            for _ in 0..96 {
                if node >= node_count {
                    break;
                }
                node = reader.read_node(node, 0);
            }
            reader.ipv4_start_node = node;
        }
        Ok(reader)
    }

    #[inline]
    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    #[inline]
    fn data_section(&self) -> &[u8] {
        &self.bytes()[self.data_section_offset..]
    }

    #[inline]
    fn read_node(&self, node: u32, bit: u8) -> u32 {
        let base = node as usize * self.node_byte_size;
        let b = self.bytes();
        match self.record_size {
            24 => {
                let off = base + (bit as usize) * 3;
                ((b[off] as u32) << 16) | ((b[off + 1] as u32) << 8) | (b[off + 2] as u32)
            }
            28 => {
                if bit == 0 {
                    let mid = ((b[base + 3] as u32) & 0xf0) << 20;
                    mid | ((b[base] as u32) << 16) | ((b[base + 1] as u32) << 8) | (b[base + 2] as u32)
                } else {
                    let mid = ((b[base + 3] as u32) & 0x0f) << 24;
                    mid | ((b[base + 4] as u32) << 16) | ((b[base + 5] as u32) << 8) | (b[base + 6] as u32)
                }
            }
            32 => {
                let off = base + (bit as usize) * 4;
                u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
            }
            _ => self.node_count,
        }
    }

    fn lookup_data_offset(&self, ip: IpAddr) -> Option<usize> {
        let (octets, bits, mut node): ([u8; 16], usize, u32) = match ip {
            IpAddr::V4(v4) => {
                let mut arr = [0u8; 16];
                arr[..4].copy_from_slice(&v4.octets());
                (arr, 32, self.ipv4_start_node)
            }
            IpAddr::V6(v6) => {
                if self.ip_version == 4 {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        let mut arr = [0u8; 16];
                        arr[..4].copy_from_slice(&v4.octets());
                        (arr, 32, 0)
                    } else {
                        return None;
                    }
                } else {
                    (v6.octets(), 128, 0)
                }
            }
        };

        for i in 0..bits {
            if node >= self.node_count {
                break;
            }
            let bit = (octets[i >> 3] >> (7 - (i & 7))) & 1;
            node = self.read_node(node, bit);
        }
        if node == self.node_count {
            return None;
        }
        if node > self.node_count {
            let off = (node - self.node_count) as usize - 16;
            if self.data_section_offset + off < self.len {
                return Some(off);
            }
        }
        None
    }

    #[inline]
    fn map_get(&self, map_off: usize, count: usize, key: &str) -> Option<(usize, MmdbVal<'_>)> {
        let ds = self.data_section();
        let mut pos = map_off;
        for _ in 0..count {
            let (k_val, p1) = decode_at(ds, pos).ok()?;
            let k_resolved = self.resolve_str(ds, k_val);
            let val_start = p1;
            let (v_raw, p2) = decode_at(ds, p1).ok()?;
            if k_resolved == Some(key) {
                return Some((val_start, v_raw));
            }
            pos = skip_value(ds, v_raw, p2).ok()?;
        }
        None
    }

    #[inline]
    fn resolve_str<'a>(&'a self, _ds: &'a [u8], v: MmdbVal<'a>) -> Option<&'a str> {
        match v {
            MmdbVal::Str(s) => Some(s),
            _ => None,
        }
    }

    #[inline]
    fn follow_ptr<'a>(&'a self, off: usize) -> Option<(MmdbVal<'a>, usize)> {
        let ds = self.data_section();
        decode_at(ds, off).ok()
    }

    pub fn lookup_city(&self, ip: IpAddr) -> Option<(String, String, Option<f64>, Option<f64>)> {
        let root_off = self.lookup_data_offset(ip)?;
        let (MmdbVal::Map(m_off, m_cnt), _) = self.follow_ptr(root_off)? else {
            return None;
        };
        let mut country = String::new();
        let mut city = String::new();
        let mut lat = None;
        let mut lon = None;

        if let Some((_, MmdbVal::Map(co_off, co_cnt))) = self.map_get(m_off, m_cnt, "country") {
            if let Some((_, MmdbVal::Str(s))) = self.map_get(co_off, co_cnt, "iso_code") {
                country = s.to_string();
            }
        }
        if let Some((_, MmdbVal::Map(ci_off, ci_cnt))) = self.map_get(m_off, m_cnt, "city") {
            if let Some((_, MmdbVal::Map(n_off, n_cnt))) = self.map_get(ci_off, ci_cnt, "names") {
                if let Some((_, MmdbVal::Str(s))) = self.map_get(n_off, n_cnt, "en") {
                    city = s.to_string();
                }
            }
        }
        if let Some((_, MmdbVal::Map(loc_off, loc_cnt))) = self.map_get(m_off, m_cnt, "location") {
            if let Some((_, v)) = self.map_get(loc_off, loc_cnt, "latitude") {
                lat = val_to_f64(&v);
            }
            if let Some((_, v)) = self.map_get(loc_off, loc_cnt, "longitude") {
                lon = val_to_f64(&v);
            }
        }
        Some((country, city, lat, lon))
    }

    pub fn lookup_asn(&self, ip: IpAddr) -> Option<(Option<u32>, String)> {
        let root_off = self.lookup_data_offset(ip)?;
        let (MmdbVal::Map(m_off, m_cnt), _) = self.follow_ptr(root_off)? else {
            return None;
        };
        let asn = self
            .map_get(m_off, m_cnt, "autonomous_system_number")
            .and_then(|(_, v)| match v {
                MmdbVal::Uint(n) => Some(n as u32),
                MmdbVal::Int(n) if n >= 0 => Some(n as u32),
                _ => None,
            });
        let org = self
            .map_get(m_off, m_cnt, "autonomous_system_organization")
            .and_then(|(_, v)| match v {
                MmdbVal::Str(s) => Some(s.to_string()),
                _ => None,
            })
            .unwrap_or_default();
        Some((asn, org))
    }
}

#[inline]
fn val_to_f64(v: &MmdbVal<'_>) -> Option<f64> {
    match *v {
        MmdbVal::Double(d) => Some(d),
        MmdbVal::Float(f) => Some(f as f64),
        MmdbVal::Uint(u) => Some(u as f64),
        MmdbVal::Int(i) => Some(i as f64),
        _ => None,
    }
}

fn find_last_marker(data: &[u8], marker: &[u8]) -> Option<usize> {
    let start = data.len().saturating_sub(131_072);
    let hay = &data[start..];
    hay.windows(marker.len())
        .rposition(|w| w == marker)
        .map(|pos| start + pos)
}

#[inline]
fn read_size(ds: &[u8], base_size: usize, pos: &mut usize) -> Result<usize, ()> {
    if base_size < 29 {
        Ok(base_size)
    } else if base_size == 29 {
        let b = *ds.get(*pos).ok_or(())? as usize;
        *pos += 1;
        Ok(29 + b)
    } else if base_size == 30 {
        let b0 = *ds.get(*pos).ok_or(())? as usize;
        let b1 = *ds.get(*pos + 1).ok_or(())? as usize;
        *pos += 2;
        Ok(285 + ((b0 << 8) | b1))
    } else {
        let b0 = *ds.get(*pos).ok_or(())? as usize;
        let b1 = *ds.get(*pos + 1).ok_or(())? as usize;
        let b2 = *ds.get(*pos + 2).ok_or(())? as usize;
        *pos += 3;
        Ok(65821 + ((b0 << 16) | (b1 << 8) | b2))
    }
}

#[inline]
fn read_uint_be(ds: &[u8], pos: usize, size: usize) -> Result<u64, ()> {
    if pos + size > ds.len() || size > 8 {
        return Err(());
    }
    let mut v: u64 = 0;
    for &b in &ds[pos..pos + size] {
        v = (v << 8) | (b as u64);
    }
    Ok(v)
}

fn decode_at(ds: &[u8], mut pos: usize) -> Result<(MmdbVal<'_>, usize), ()> {
    decode_at_depth(ds, &mut pos, 0).map(|v| (v, pos))
}

fn decode_at_depth<'a>(ds: &'a [u8], pos: &mut usize, depth: u8) -> Result<MmdbVal<'a>, ()> {
    if depth > 8 {
        return Err(());
    }
    let ctrl = *ds.get(*pos).ok_or(())?;
    *pos += 1;
    let mut typ = (ctrl >> 5) & 0x07;
    if typ == 1 {
        // Pointer
        let psize = (ctrl >> 3) & 0x03;
        let ptr_off = match psize {
            0 => {
                let b0 = *ds.get(*pos).ok_or(())? as usize;
                *pos += 1;
                (((ctrl & 0x07) as usize) << 8) | b0
            }
            1 => {
                let b0 = *ds.get(*pos).ok_or(())? as usize;
                let b1 = *ds.get(*pos + 1).ok_or(())? as usize;
                *pos += 2;
                ((((ctrl & 0x07) as usize) << 16) | (b0 << 8) | b1) + 2048
            }
            2 => {
                let b0 = *ds.get(*pos).ok_or(())? as usize;
                let b1 = *ds.get(*pos + 1).ok_or(())? as usize;
                let b2 = *ds.get(*pos + 2).ok_or(())? as usize;
                *pos += 3;
                ((((ctrl & 0x07) as usize) << 24) | (b0 << 16) | (b1 << 8) | b2) + 526336
            }
            _ => {
                let b0 = *ds.get(*pos).ok_or(())? as usize;
                let b1 = *ds.get(*pos + 1).ok_or(())? as usize;
                let b2 = *ds.get(*pos + 2).ok_or(())? as usize;
                let b3 = *ds.get(*pos + 3).ok_or(())? as usize;
                *pos += 4;
                (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
            }
        };
        let mut target = ptr_off;
        return decode_at_depth(ds, &mut target, depth + 1);
    }

    if typ == 0 {
        let ext = *ds.get(*pos).ok_or(())?;
        *pos += 1;
        typ = ext + 7;
    }
    let size = read_size(ds, (ctrl & 0x1f) as usize, pos)?;
    match typ {
        2 => {
            let end = (*pos).checked_add(size).ok_or(())?;
            let slice = ds.get(*pos..end).ok_or(())?;
            *pos = end;
            let s = std::str::from_utf8(slice).map_err(|_| ())?;
            Ok(MmdbVal::Str(s))
        }
        3 => {
            if size != 8 || *pos + 8 > ds.len() {
                return Err(());
            }
            let b: [u8; 8] = ds[*pos..*pos + 8].try_into().map_err(|_| ())?;
            *pos += 8;
            Ok(MmdbVal::Double(f64::from_be_bytes(b)))
        }
        4 => {
            *pos = (*pos).checked_add(size).ok_or(())?;
            Ok(MmdbVal::Other)
        }
        5 | 6 | 9 | 10 => {
            let v = if size <= 8 {
                read_uint_be(ds, *pos, size)?
            } else {
                0
            };
            *pos = (*pos).checked_add(size).ok_or(())?;
            Ok(MmdbVal::Uint(v))
        }
        7 => {
            let start = *pos;
            Ok(MmdbVal::Map(start, size))
        }
        8 => {
            let v = if size <= 4 {
                read_uint_be(ds, *pos, size)? as i32
            } else {
                0
            };
            *pos = (*pos).checked_add(size).ok_or(())?;
            Ok(MmdbVal::Int(v))
        }
        11 => {
            let start = *pos;
            Ok(MmdbVal::Array(start, size))
        }
        14 => Ok(MmdbVal::Bool(size != 0)),
        15 => {
            if size != 4 || *pos + 4 > ds.len() {
                return Err(());
            }
            let b: [u8; 4] = ds[*pos..*pos + 4].try_into().map_err(|_| ())?;
            *pos += 4;
            Ok(MmdbVal::Float(f32::from_be_bytes(b)))
        }
        _ => {
            *pos = (*pos).checked_add(size).ok_or(())?;
            Ok(MmdbVal::Other)
        }
    }
}

fn skip_value(ds: &[u8], val: MmdbVal<'_>, pos: usize) -> Result<usize, ()> {
    skip_value_depth(ds, val, pos, 0)
}

fn skip_value_depth(ds: &[u8], val: MmdbVal<'_>, mut pos: usize, depth: u8) -> Result<usize, ()> {
    if depth > 16 {
        return Err(());
    }
    match val {
        MmdbVal::Map(m_off, count) => {
            // Check whether `val` came via pointer: if pos != m_off, caller already advanced past pointer!
            if pos != m_off {
                return Ok(pos);
            }
            for _ in 0..count {
                let (k, p1) = decode_at(ds, pos)?;
                pos = skip_value_depth(ds, k, p1, depth + 1)?;
                let (v, p2) = decode_at(ds, pos)?;
                pos = skip_value_depth(ds, v, p2, depth + 1)?;
            }
            Ok(pos)
        }
        MmdbVal::Array(a_off, count) => {
            if pos != a_off {
                return Ok(pos);
            }
            for _ in 0..count {
                let (v, p1) = decode_at(ds, pos)?;
                pos = skip_value_depth(ds, v, p1, depth + 1)?;
            }
            Ok(pos)
        }
        _ => Ok(pos),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_city_and_asn_mmdb_lookup() {
        let city_p = std::env::var("MTAWAF_TEST_CITY_MMDB").unwrap_or_else(|_| "data/geoip/city.mmdb".into());
        let asn_p = std::env::var("MTAWAF_TEST_ASN_MMDB").unwrap_or_else(|_| "data/geoip/asn.mmdb".into());
        if !std::path::Path::new(&city_p).exists() || !std::path::Path::new(&asn_p).exists() {
            return;
        }
        let city = MmdbReader::open(&city_p).expect("open city.mmdb");
        let asn = MmdbReader::open(&asn_p).expect("open asn.mmdb");

        let ip_g: IpAddr = "8.8.8.8".parse().unwrap();
        let (cc2, _, _, _) = city.lookup_city(ip_g).expect("lookup city 8.8.8.8");
        assert_eq!(cc2, "US");
        let (num2, _) = asn.lookup_asn(ip_g).expect("lookup asn 8.8.8.8");
        assert_eq!(num2, Some(15169));

        let ip_cf: IpAddr = "1.1.1.1".parse().unwrap();
        let (num3, _) = asn.lookup_asn(ip_cf).expect("lookup asn 1.1.1.1");
        assert_eq!(num3, Some(13335));
    }
}
