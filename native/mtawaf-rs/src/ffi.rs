//! C-ABI FFI surface for `libmtawaf_rs.so` (used by Python differential parity tests).

use crate::pipeline::{event_from_json_value, MtawafPipeline};
use crate::policy::PolicyConfig;
use crate::schema::DecisionTier;
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::ptr;

pub struct MtawafHandle {
    pipeline: MtawafPipeline,
}

fn cstr_to_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(p).to_str().ok() }
    }
}

fn string_to_c(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new(r#"{"error":"nul byte in output"}"#).unwrap())
        .into_raw()
}

fn err_json(msg: &str) -> *mut c_char {
    string_to_c(json!({"error": msg}).to_string())
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_new(cfg_yaml_or_json: *const c_char) -> *mut MtawafHandle {
    let raw = match cstr_to_str(cfg_yaml_or_json) {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => "{}",
    };
    let cfg = if Path::new(raw).is_file() {
        match PolicyConfig::from_yaml_file(Path::new(raw), None, false) {
            Ok(c) => c,
            Err(_) => return ptr::null_mut(),
        }
    } else {
        let yaml_val: serde_yaml::Value = match serde_yaml::from_str(raw) {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };
        match PolicyConfig::from_yaml_value(&yaml_val, String::new(), 0, false) {
            Ok(c) => c,
            Err(_) => return ptr::null_mut(),
        }
    };
    match MtawafPipeline::new(cfg) {
        Ok(pipeline) => Box::into_raw(Box::new(MtawafHandle { pipeline })),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_free(handle: *mut MtawafHandle) {
    if !handle.is_null() {
        let h = unsafe { Box::from_raw(handle) };
        h.pipeline.checkpoint(None);
    }
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_str_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_reload(handle: *mut MtawafHandle, cfg_yaml_or_path: *const c_char) -> c_int {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    let Some(raw) = cstr_to_str(cfg_yaml_or_path) else {
        return -2;
    };
    let cfg = if Path::new(raw).is_file() {
        match PolicyConfig::from_yaml_file(Path::new(raw), None, true) {
            Ok(c) => c,
            Err(_) => return -3,
        }
    } else {
        let yaml_val: serde_yaml::Value = match serde_yaml::from_str(raw) {
            Ok(v) => v,
            Err(_) => return -4,
        };
        match PolicyConfig::from_yaml_value(&yaml_val, String::new(), 0, true) {
            Ok(c) => c,
            Err(_) => return -5,
        }
    };
    if h.pipeline.reload_config(cfg).is_ok() { 0 } else { -6 }
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_calibrate_benign(handle: *mut MtawafHandle, events_json: *const c_char) -> c_int {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    let Some(s) = cstr_to_str(events_json) else {
        return -2;
    };
    let trimmed = s.trim();
    let mut events = Vec::new();
    if trimmed.starts_with('[') {
        let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) else {
            return -3;
        };
        events.reserve(arr.len());
        for v in &arr {
            events.push(event_from_json_value(v));
        }
    } else {
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(l) else {
                return -3;
            };
            events.push(event_from_json_value(&v));
        }
    }
    h.pipeline.calibrate_benign(&mut events);
    events.len() as c_int
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_process_event(handle: *mut MtawafHandle, event_json: *const c_char) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return err_json("null handle");
    };
    let Some(s) = cstr_to_str(event_json) else {
        return err_json("null event_json");
    };
    let v: Value = match serde_json::from_str(s) {
        Ok(val) => val,
        Err(e) => return err_json(&format!("bad json: {e}")),
    };
    let mut ev = event_from_json_value(&v);
    let dec = h.pipeline.process_event(&mut ev);
    string_to_c(dec.to_dict().to_string())
}

/// Process a batch of events (NDJSON or JSON array) in one FFI crossing.
/// When `min_full_tier` is non-empty (e.g. `"alert"`), decisions below that intended tier
/// serialize via `Decision::to_fast_replay_summary()` (omitting `explain` and `safe_log_snippet`).
#[no_mangle]
pub extern "C" fn mtawaf_rs_process_batch(
    handle: *mut MtawafHandle,
    events_ndjson: *const c_char,
    min_full_tier: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return err_json("null handle");
    };
    let Some(s) = cstr_to_str(events_ndjson) else {
        return err_json("null events_ndjson");
    };
    let min_tier: Option<DecisionTier> = cstr_to_str(min_full_tier)
        .filter(|t| !t.trim().is_empty())
        .and_then(DecisionTier::from_str_name);

    let trimmed = s.trim();
    if trimmed.is_empty() {
        return string_to_c(String::new());
    }
    let mut out = String::with_capacity(trimmed.len().min(65_536));
    let mut emit_dec = |val: &Value| {
        let mut ev = event_from_json_value(val);
        let dec = h.pipeline.process_event(&mut ev);
        let rec = match min_tier {
            Some(thr) if dec.intended_tier < thr => dec.to_fast_replay_summary(),
            _ => dec.to_dict(),
        };
        if !out.is_empty() {
            out.push('\n');
        }
        if let Ok(line) = serde_json::to_string(&rec) {
            out.push_str(&line);
        } else {
            out.push_str("{}");
        }
    };

    if trimmed.starts_with('[') {
        let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) else {
            return err_json("bad json array");
        };
        for item in &arr {
            emit_dec(item);
        }
    } else {
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let Ok(val) = serde_json::from_str::<Value>(l) else {
                return err_json("bad json line");
            };
            emit_dec(&val);
        }
    }
    string_to_c(out)
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_evaluate_request(handle: *mut MtawafHandle, event_json: *const c_char) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return err_json("null handle");
    };
    let Some(s) = cstr_to_str(event_json) else {
        return err_json("null event_json");
    };
    let v: Value = match serde_json::from_str(s) {
        Ok(val) => val,
        Err(e) => return err_json(&format!("bad json: {e}")),
    };
    let mut ev = event_from_json_value(&v);
    let dec = h.pipeline.evaluate_request(&mut ev, None, 0.0);
    string_to_c(dec.to_dict().to_string())
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_observe_response(
    handle: *mut MtawafHandle,
    event_json: *const c_char,
    status: c_int,
    bytes_sent: u64,
    resp_headers_json: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return err_json("null handle");
    };
    let Some(s) = cstr_to_str(event_json) else {
        return err_json("null event_json");
    };
    let v: Value = match serde_json::from_str(s) {
        Ok(val) => val,
        Err(e) => return err_json(&format!("bad json: {e}")),
    };
    let hdrs: Option<Vec<(String, String)>> = cstr_to_str(resp_headers_json)
        .and_then(|hs| serde_json::from_str::<Value>(hs).ok())
        .and_then(|hv| match hv {
            Value::Object(m) => Some(
                m.into_iter()
                    .filter_map(|(k, v)| v.as_str().map(|sv| (k.to_ascii_lowercase(), sv.to_string())))
                    .collect(),
            ),
            _ => None,
        });
    let mut ev = event_from_json_value(&v);
    let dec = h
        .pipeline
        .observe_response(&mut ev, status as i32, bytes_sent as i64, hdrs.as_deref());
    string_to_c(dec.to_dict().to_string())
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_observe_response_body(
    handle: *mut MtawafHandle,
    event_json: *const c_char,
    body_ptr: *const u8,
    body_len: usize,
    content_type: *const c_char,
    content_encoding: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return err_json("null handle");
    };
    let Some(s) = cstr_to_str(event_json) else {
        return err_json("null event_json");
    };
    let v: Value = match serde_json::from_str(s) {
        Ok(val) => val,
        Err(e) => return err_json(&format!("bad json: {e}")),
    };
    let raw_body: &[u8] = if body_ptr.is_null() || body_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(body_ptr, body_len) }
    };
    let ct = cstr_to_str(content_type).unwrap_or("");
    let ce = cstr_to_str(content_encoding).unwrap_or("");
    let mut ev = event_from_json_value(&v);
    let dec = h.pipeline.observe_response_body(&mut ev, raw_body, ct, ce);
    string_to_c(dec.to_dict().to_string())
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_observe_upstream_block(
    handle: *mut MtawafHandle,
    event_json: *const c_char,
    status: c_int,
) -> c_int {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    let Some(s) = cstr_to_str(event_json) else {
        return -2;
    };
    let Ok(v) = serde_json::from_str::<Value>(s) else {
        return -3;
    };
    let mut ev = event_from_json_value(&v);
    h.pipeline.observe_upstream_block(&mut ev, status as i32);
    0
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_observe_self_block(
    handle: *mut MtawafHandle,
    event_json: *const c_char,
    status: c_int,
) -> c_int {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    let Some(s) = cstr_to_str(event_json) else {
        return -2;
    };
    let Ok(v) = serde_json::from_str::<Value>(s) else {
        return -3;
    };
    let mut ev = event_from_json_value(&v);
    h.pipeline.observe_self_block(&mut ev, status as i32);
    0
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_checkpoint(handle: *mut MtawafHandle) -> c_int {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    h.pipeline.checkpoint(None);
    0
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_sweep_expired(handle: *mut MtawafHandle, now_ts: f64) -> c_int {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    h.pipeline.sweep_expired(now_ts) as c_int
}

#[no_mangle]
pub extern "C" fn mtawaf_rs_metrics(handle: *mut MtawafHandle) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return err_json("null handle");
    };
    string_to_c(h.pipeline.prometheus_metrics())
}
