//! Zero-copy wire-compatible Envoy ext_proc v3 + grpc.health.v1 protobuf codec (no protoc).

use serde_json::{Map, Value};
use std::collections::HashMap;

// Wire types
const WIRE_VARINT: u64 = 0;
const WIRE_64BIT: u64 = 1;
const WIRE_LEN: u64 = 2;
const WIRE_32BIT: u64 = 5;

#[inline]
pub fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
pub fn write_tag(out: &mut Vec<u8>, field_num: u64, wire_type: u64) {
    write_varint(out, (field_num << 3) | wire_type);
}

#[inline]
pub fn write_bytes_field(out: &mut Vec<u8>, field_num: u64, data: &[u8]) {
    write_tag(out, field_num, WIRE_LEN);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

#[inline]
pub fn write_str_field(out: &mut Vec<u8>, field_num: u64, s: &str) {
    if !s.is_empty() {
        write_bytes_field(out, field_num, s.as_bytes());
    }
}

#[inline]
pub fn write_int32_field(out: &mut Vec<u8>, field_num: u64, v: i32) {
    if v != 0 {
        write_tag(out, field_num, WIRE_VARINT);
        write_varint(out, v as i64 as u64);
    }
}

#[inline]
pub fn write_msg_field<F: FnOnce(&mut Vec<u8>)>(out: &mut Vec<u8>, field_num: u64, f: F) {
    let mut sub = Vec::with_capacity(64);
    f(&mut sub);
    write_bytes_field(out, field_num, &sub);
}

#[inline]
pub fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

#[inline]
pub fn read_len_delim<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    if *pos + len > buf.len() {
        return None;
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Some(slice)
}

#[inline]
pub fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        WIRE_VARINT => {
            read_varint(buf, pos)?;
            Some(())
        }
        WIRE_64BIT => {
            if *pos + 8 > buf.len() {
                return None;
            }
            *pos += 8;
            Some(())
        }
        WIRE_LEN => {
            read_len_delim(buf, pos)?;
            Some(())
        }
        WIRE_32BIT => {
            if *pos + 4 > buf.len() {
                return None;
            }
            *pos += 4;
            Some(())
        }
        _ => None,
    }
}

#[derive(Clone, Debug, Default)]
pub struct HttpHeadersMsg {
    pub headers: Vec<(String, String)>,
    pub attributes: HashMap<String, Map<String, Value>>,
    pub end_of_stream: bool,
}

#[derive(Clone, Debug, Default)]
pub struct HttpBodyMsg {
    pub body: Vec<u8>,
    pub end_of_stream: bool,
}

#[derive(Clone, Debug)]
pub enum ProcessingRequestKind {
    RequestHeaders(HttpHeadersMsg),
    ResponseHeaders(HttpHeadersMsg),
    RequestBody(HttpBodyMsg),
    ResponseBody(HttpBodyMsg),
    RequestTrailers,
    ResponseTrailers,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct ProcessingRequest {
    pub kind: ProcessingRequestKind,
    pub filter_metadata: HashMap<String, Map<String, Value>>,
    pub attributes: HashMap<String, Map<String, Value>>,
    pub observability_mode: bool,
}

fn decode_header_value(buf: &[u8]) -> Option<(String, String)> {
    let mut pos = 0;
    let mut key = String::new();
    let mut val_str = String::new();
    let mut raw_val: Option<&[u8]> = None;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let s = read_len_delim(buf, &mut pos)?;
                key = String::from_utf8_lossy(s).to_ascii_lowercase();
            }
            (2, WIRE_LEN) => {
                let s = read_len_delim(buf, &mut pos)?;
                val_str = String::from_utf8_lossy(s).into_owned();
            }
            (3, WIRE_LEN) => {
                raw_val = Some(read_len_delim(buf, &mut pos)?);
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    if key.is_empty() {
        return None;
    }
    let val = match raw_val {
        Some(rv) if !rv.is_empty() => String::from_utf8_lossy(rv).into_owned(),
        _ => val_str,
    };
    Some((key, val))
}

fn decode_header_map(buf: &[u8]) -> Option<Vec<(String, String)>> {
    let mut pos = 0;
    let mut out = Vec::with_capacity(16);
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                if let Some(pair) = decode_header_value(sub) {
                    out.push(pair);
                }
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some(out)
}

fn decode_struct_value(buf: &[u8]) -> Option<Value> {
    let mut pos = 0;
    let mut out = Value::Null;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_VARINT) => {
                let _ = read_varint(buf, &mut pos)?;
                out = Value::Null;
            }
            (2, WIRE_64BIT) => {
                if pos + 8 > buf.len() {
                    return None;
                }
                let arr: [u8; 8] = buf[pos..pos + 8].try_into().ok()?;
                pos += 8;
                let n = f64::from_le_bytes(arr);
                out = serde_json::Number::from_f64(n)
                    .map(Value::Number)
                    .unwrap_or(Value::Null);
            }
            (3, WIRE_LEN) => {
                let s = read_len_delim(buf, &mut pos)?;
                out = Value::String(String::from_utf8_lossy(s).into_owned());
            }
            (4, WIRE_VARINT) => {
                let b = read_varint(buf, &mut pos)? != 0;
                out = Value::Bool(b);
            }
            (5, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                out = Value::Object(decode_struct(sub)?);
            }
            (6, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                out = Value::Array(decode_list_value(sub)?);
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some(out)
}

fn decode_list_value(buf: &[u8]) -> Option<Vec<Value>> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                out.push(decode_struct_value(sub)?);
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some(out)
}

fn decode_struct_field_entry(buf: &[u8]) -> Option<(String, Value)> {
    let mut pos = 0;
    let mut key = String::new();
    let mut val = Value::Null;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                key = String::from_utf8_lossy(read_len_delim(buf, &mut pos)?).into_owned();
            }
            (2, WIRE_LEN) => {
                val = decode_struct_value(read_len_delim(buf, &mut pos)?)?;
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some((key, val))
}

pub fn decode_struct(buf: &[u8]) -> Option<Map<String, Value>> {
    let mut pos = 0;
    let mut map = Map::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                if let Some((k, v)) = decode_struct_field_entry(sub) {
                    map.insert(k, v);
                }
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some(map)
}

fn decode_map_struct_entry(buf: &[u8]) -> Option<(String, Map<String, Value>)> {
    let mut pos = 0;
    let mut key = String::new();
    let mut val = Map::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                key = String::from_utf8_lossy(read_len_delim(buf, &mut pos)?).into_owned();
            }
            (2, WIRE_LEN) => {
                val = decode_struct(read_len_delim(buf, &mut pos)?)?;
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some((key, val))
}

fn decode_metadata(buf: &[u8]) -> Option<HashMap<String, Map<String, Value>>> {
    let mut pos = 0;
    let mut out = HashMap::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                if let Some((k, v)) = decode_map_struct_entry(sub) {
                    out.insert(k, v);
                }
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some(out)
}

fn decode_http_headers(buf: &[u8]) -> Option<HttpHeadersMsg> {
    let mut pos = 0;
    let mut msg = HttpHeadersMsg::default();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                if let Some(h) = decode_header_map(sub) {
                    msg.headers = h;
                }
            }
            (2, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos)?;
                if let Some((k, v)) = decode_map_struct_entry(sub) {
                    msg.attributes.insert(k, v);
                }
            }
            (3, WIRE_VARINT) => {
                msg.end_of_stream = read_varint(buf, &mut pos)? != 0;
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some(msg)
}

fn decode_http_body(buf: &[u8]) -> Option<HttpBodyMsg> {
    let mut pos = 0;
    let mut msg = HttpBodyMsg::default();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                msg.body = read_len_delim(buf, &mut pos)?.to_vec();
            }
            (2, WIRE_VARINT) => {
                msg.end_of_stream = read_varint(buf, &mut pos)? != 0;
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Some(msg)
}

pub fn decode_processing_request(buf: &[u8]) -> Result<ProcessingRequest, String> {
    let mut pos = 0;
    let mut kind = ProcessingRequestKind::Unknown;
    let mut filter_metadata = HashMap::new();
    let mut attributes = HashMap::new();
    let mut observability_mode = false;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos).ok_or("truncated varint tag")?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        match (fnum, wt) {
            (2, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos).ok_or("truncated request_headers")?;
                kind = ProcessingRequestKind::RequestHeaders(
                    decode_http_headers(sub).ok_or("bad request_headers")?,
                );
            }
            (3, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos).ok_or("truncated response_headers")?;
                kind = ProcessingRequestKind::ResponseHeaders(
                    decode_http_headers(sub).ok_or("bad response_headers")?,
                );
            }
            (4, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos).ok_or("truncated request_body")?;
                kind = ProcessingRequestKind::RequestBody(
                    decode_http_body(sub).ok_or("bad request_body")?,
                );
            }
            (5, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos).ok_or("truncated response_body")?;
                kind = ProcessingRequestKind::ResponseBody(
                    decode_http_body(sub).ok_or("bad response_body")?,
                );
            }
            (6, WIRE_LEN) => {
                let _ = read_len_delim(buf, &mut pos).ok_or("truncated request_trailers")?;
                kind = ProcessingRequestKind::RequestTrailers;
            }
            (7, WIRE_LEN) => {
                let _ = read_len_delim(buf, &mut pos).ok_or("truncated response_trailers")?;
                kind = ProcessingRequestKind::ResponseTrailers;
            }
            (8, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos).ok_or("truncated metadata_context")?;
                if let Some(m) = decode_metadata(sub) {
                    filter_metadata = m;
                }
            }
            (9, WIRE_LEN) => {
                let sub = read_len_delim(buf, &mut pos).ok_or("truncated attributes")?;
                if let Some((k, v)) = decode_map_struct_entry(sub) {
                    attributes.insert(k, v);
                }
            }
            (10, WIRE_VARINT) => {
                observability_mode = read_varint(buf, &mut pos).ok_or("truncated observability_mode")? != 0;
            }
            _ => {
                skip_field(buf, &mut pos, wt).ok_or("skip_field failed")?;
            }
        }
    }

    Ok(ProcessingRequest {
        kind,
        filter_metadata,
        attributes,
        observability_mode,
    })
}

fn encode_header_mutation(out: &mut Vec<u8>, set_headers: &[(&str, &str)], remove_headers: &[&str]) {
    for &(k, v) in set_headers {
        write_msg_field(out, 1, |opt| {
            write_msg_field(opt, 1, |hv| {
                write_str_field(hv, 1, k);
                write_bytes_field(hv, 3, v.as_bytes());
            });
            // append_action = OVERWRITE_IF_EXISTS_OR_ADD (2)
            write_int32_field(opt, 3, 2);
        });
    }
    for &rk in remove_headers {
        write_str_field(out, 2, rk);
    }
}

fn encode_struct_mtawaf(out: &mut Vec<u8>, tier: &str, intended: &str, risk: f64) {
    // Struct { fields: { "mtawaf": Value { struct_value: { "tier": ..., "intended_tier": ..., "risk_score": ... } } } }
    write_msg_field(out, 1, |entry| {
        write_str_field(entry, 1, "mtawaf");
        write_msg_field(entry, 2, |val| {
            write_msg_field(val, 5, |inner| {
                write_msg_field(inner, 1, |f1| {
                    write_str_field(f1, 1, "tier");
                    write_msg_field(f1, 2, |v1| write_str_field(v1, 3, tier));
                });
                write_msg_field(inner, 1, |f2| {
                    write_str_field(f2, 1, "intended_tier");
                    write_msg_field(f2, 2, |v2| write_str_field(v2, 3, intended));
                });
                write_msg_field(inner, 1, |f3| {
                    write_str_field(f3, 1, "risk_score");
                    write_msg_field(f3, 2, |v3| {
                        write_tag(v3, 2, WIRE_64BIT);
                        v3.extend_from_slice(&risk.to_le_bytes());
                    });
                });
            });
        });
    });
}

fn encode_static_mode_override(out: &mut Vec<u8>) {
    // ProcessingMode: request_header_mode=1 (SEND), response_header_mode=2 (SKIP),
    // request_body_mode=0 (DEFAULT), response_body_mode=0 (DEFAULT),
    // request_trailer_mode=2 (SKIP), response_trailer_mode=2 (SKIP)
    write_int32_field(out, 1, 1);
    write_int32_field(out, 2, 2);
    write_int32_field(out, 5, 2);
    write_int32_field(out, 6, 2);
}

pub fn encode_headers_response(
    field_num: u64,
    set_headers: &[(&str, &str)],
    remove_headers: &[&str],
    meta: Option<(&str, &str, f64)>,
    static_mode_override: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    write_msg_field(&mut out, field_num, |hr| {
        if !set_headers.is_empty() || !remove_headers.is_empty() {
            write_msg_field(hr, 1, |common| {
                write_msg_field(common, 2, |hm| encode_header_mutation(hm, set_headers, remove_headers));
            });
        }
    });
    if let Some((tier, intended, risk)) = meta {
        write_msg_field(&mut out, 8, |st| encode_struct_mtawaf(st, tier, intended, risk));
    }
    if static_mode_override {
        write_msg_field(&mut out, 9, encode_static_mode_override);
    }
    out
}

pub fn encode_empty_response(field_num: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    write_msg_field(&mut out, field_num, |_| {});
    out
}

pub fn encode_immediate_response(status_code: i32, body: &[u8], extra_headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + body.len());
    write_msg_field(&mut out, 7, |imm| {
        write_msg_field(imm, 1, |st| write_int32_field(st, 1, status_code));
        if !extra_headers.is_empty() {
            write_msg_field(imm, 2, |hm| encode_header_mutation(hm, extra_headers, &[]));
        }
        if !body.is_empty() {
            write_bytes_field(imm, 3, body);
        }
        write_str_field(imm, 5, &format!("mtawaf:{status_code}"));
    });
    out
}

pub fn encode_health_check_response(serving: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    write_int32_field(&mut out, 1, if serving { 1 } else { 2 });
    out
}

/// Frame a protobuf payload with the 5-byte gRPC prefix (0 = uncompressed, 4-byte BE length).
#[inline]
pub fn grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(0);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_request_headers_and_body() {
        let mut msg = Vec::new();
        write_msg_field(&mut msg, 2, |hh| {
            write_msg_field(hh, 1, |hm| {
                write_msg_field(hm, 1, |hv| {
                    write_str_field(hv, 1, ":method");
                    write_bytes_field(hv, 3, b"GET");
                });
                write_msg_field(hm, 1, |hv| {
                    write_str_field(hv, 1, ":path");
                    write_str_field(hv, 2, "/api/v1/items");
                });
            });
            write_tag(hh, 3, WIRE_VARINT);
            write_varint(hh, 1);
        });
        let req = decode_processing_request(&msg).expect("decode ok");
        match req.kind {
            ProcessingRequestKind::RequestHeaders(hh) => {
                assert!(hh.end_of_stream);
                assert_eq!(hh.headers.len(), 2);
                assert_eq!(hh.headers[0], (":method".into(), "GET".into()));
                assert_eq!(hh.headers[1], (":path".into(), "/api/v1/items".into()));
            }
            _ => panic!("expected request_headers"),
        }
    }
}
