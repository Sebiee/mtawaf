//! Zero-dependency dynamic loader for ONNX Runtime C API (`libonnxruntime.so`).
//! Uses the empirically verified `OrtApi` vtable slots for API version 17 (ORT 1.17–1.32+).

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, OnceLock};

#[repr(C)]
struct OrtApiBase {
    get_api: extern "C" fn(u32) -> *const *const c_void,
    get_version_string: extern "C" fn() -> *const c_char,
}

type FnGetErrorMessage = extern "C" fn(*const c_void) -> *const c_char;
type FnCreateEnv = extern "C" fn(c_int, *const c_char, *mut *mut c_void) -> *mut c_void;
type FnCreateSession = extern "C" fn(*mut c_void, *const c_char, *const c_void, *mut *mut c_void) -> *mut c_void;
type FnRun = extern "C" fn(
    *mut c_void,
    *const c_void,
    *const *const c_char,
    *const *const c_void,
    usize,
    *const *const c_char,
    usize,
    *mut *mut c_void,
) -> *mut c_void;
type FnCreateSessionOptions = extern "C" fn(*mut *mut c_void) -> *mut c_void;
type FnSetSessionExecutionMode = extern "C" fn(*mut c_void, c_int) -> *mut c_void;
type FnSetSessionGraphOpt = extern "C" fn(*mut c_void, c_int) -> *mut c_void;
type FnSetThreads = extern "C" fn(*mut c_void, c_int) -> *mut c_void;
type FnSessionGetInputTypeInfo = extern "C" fn(*const c_void, usize, *mut *mut c_void) -> *mut c_void;
type FnCreateTensorWithData = extern "C" fn(
    *const c_void,
    *mut c_void,
    usize,
    *const i64,
    usize,
    c_int,
    *mut *mut c_void,
) -> *mut c_void;
type FnGetTensorMutableData = extern "C" fn(*mut c_void, *mut *mut c_void) -> *mut c_void;
type FnCastTypeInfoToTensorInfo = extern "C" fn(*const c_void, *mut *const c_void) -> *mut c_void;
type FnGetDimensionsCount = extern "C" fn(*const c_void, *mut usize) -> *mut c_void;
type FnGetDimensions = extern "C" fn(*const c_void, *mut i64, usize) -> *mut c_void;
type FnCreateCpuMemoryInfo = extern "C" fn(c_int, c_int, *mut *mut c_void) -> *mut c_void;
type FnRelease = extern "C" fn(*mut c_void);

const ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT: c_int = 1;
const ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64: c_int = 7;
const ORT_DEVICE_ALLOCATOR: c_int = 0;
const ORT_MEM_TYPE_DEFAULT: c_int = 0;
const ORT_ENABLE_ALL: c_int = 99;
const ORT_SEQUENTIAL: c_int = 0;
const ORT_LOGGING_LEVEL_ERROR: c_int = 3;

type FnSessionOptToggle = extern "C" fn(*mut c_void) -> *mut c_void;

struct OrtApiFns {
    _lib_handle: *mut c_void,
    env: *mut c_void,
    mem_info: *mut c_void,
    get_error_message: FnGetErrorMessage,
    create_session: FnCreateSession,
    run: FnRun,
    create_session_options: FnCreateSessionOptions,
    set_exec_mode: FnSetSessionExecutionMode,
    disable_mem_pattern: FnSessionOptToggle,
    disable_cpu_mem_arena: FnSessionOptToggle,
    set_graph_opt: FnSetSessionGraphOpt,
    set_intra_threads: FnSetThreads,
    set_inter_threads: FnSetThreads,
    session_get_input_type_info: FnSessionGetInputTypeInfo,
    create_tensor: FnCreateTensorWithData,
    get_tensor_data: FnGetTensorMutableData,
    cast_to_tensor_info: FnCastTypeInfoToTensorInfo,
    get_dims_count: FnGetDimensionsCount,
    get_dims: FnGetDimensions,
    release_env: FnRelease,
    release_status: FnRelease,
    release_mem_info: FnRelease,
    release_session: FnRelease,
    release_value: FnRelease,
    release_type_info: FnRelease,
    release_session_options: FnRelease,
}

// SAFETY: OrtEnv, OrtMemoryInfo, and OrtApi function pointers are thread-safe.
unsafe impl Send for OrtApiFns {}
unsafe impl Sync for OrtApiFns {}

impl Drop for OrtApiFns {
    fn drop(&mut self) {
        if !self.mem_info.is_null() {
            (self.release_mem_info)(self.mem_info);
        }
        if !self.env.is_null() {
            (self.release_env)(self.env);
        }
    }
}

static ORT_GLOBAL: OnceLock<Result<Arc<OrtApiFns>, String>> = OnceLock::new();

fn candidate_ort_paths(explicit: Option<&str>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = explicit {
        if !p.is_empty() {
            out.push(PathBuf::from(p));
        }
    }
    if let Ok(p) = std::env::var("MTAWAF_ORT_DYLIB_PATH") {
        if !p.is_empty() {
            out.push(PathBuf::from(p));
        }
    }
    out.push(PathBuf::from("/usr/local/lib/libonnxruntime.so"));
    out.push(PathBuf::from("/usr/local/lib/libonnxruntime.so.1"));
    out.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/libonnxruntime.so"));
    out.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/libonnxruntime.so.1"));
    out.push(PathBuf::from("libonnxruntime.so"));
    out.push(PathBuf::from("libonnxruntime.so.1"));

    // Scan /usr/local/lib for versioned libonnxruntime.so.* (e.g. symlinked in container image).
    if let Ok(files) = std::fs::read_dir("/usr/local/lib") {
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if name == "libonnxruntime.so" || name.starts_with("libonnxruntime.so.") {
                out.push(f.path());
            }
        }
    }

    // Probe Python onnxruntime package (container /opt/venv and dev .venv convenience).
    for base in &[
        PathBuf::from("/opt/venv/lib"),
        PathBuf::from(".venv/lib"),
    ] {
        if let Ok(entries) = std::fs::read_dir(base) {
            for ent in entries.flatten() {
                let capi = ent.path().join("site-packages/onnxruntime/capi");
                if let Ok(files) = std::fs::read_dir(&capi) {
                    for f in files.flatten() {
                        let name = f.file_name().to_string_lossy().into_owned();
                        if name.starts_with("libonnxruntime.so.") {
                            out.push(f.path());
                        }
                    }
                }
            }
        }
    }
    out
}

unsafe fn load_ort_api(explicit: Option<&str>) -> Result<Arc<OrtApiFns>, String> {
    let mut lib_handle: *mut c_void = ptr::null_mut();
    let mut last_err = String::from("libonnxruntime.so not found");
    for cand in candidate_ort_paths(explicit) {
        let cs = match CString::new(cand.to_string_lossy().as_bytes()) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let h = libc::dlopen(cs.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if !h.is_null() {
            lib_handle = h;
            break;
        }
        let err = libc::dlerror();
        if !err.is_null() {
            last_err = CStr::from_ptr(err).to_string_lossy().into_owned();
        }
    }
    if lib_handle.is_null() {
        return Err(last_err);
    }

    let sym = libc::dlsym(lib_handle, b"OrtGetApiBase\0".as_ptr() as *const c_char);
    if sym.is_null() {
        return Err("OrtGetApiBase symbol missing".to_string());
    }
    let get_base: extern "C" fn() -> *const OrtApiBase = std::mem::transmute(sym);
    let base = get_base();
    if base.is_null() {
        return Err("OrtGetApiBase returned null".to_string());
    }
    let vt = ((*base).get_api)(17);
    if vt.is_null() {
        return Err("OrtApi v17 returned null".to_string());
    }

    macro_rules! slot {
        ($idx:expr, $ty:ty) => {
            std::mem::transmute::<*const c_void, $ty>(*vt.add($idx))
        };
    }

    let get_error_message = slot!(2, FnGetErrorMessage);
    let create_env = slot!(3, FnCreateEnv);
    let create_session = slot!(7, FnCreateSession);
    let run = slot!(9, FnRun);
    let create_session_options = slot!(10, FnCreateSessionOptions);
    let set_exec_mode = slot!(13, FnSetSessionExecutionMode);
    let disable_mem_pattern = slot!(17, FnSessionOptToggle);
    let disable_cpu_mem_arena = slot!(19, FnSessionOptToggle);
    let set_graph_opt = slot!(23, FnSetSessionGraphOpt);
    let set_intra_threads = slot!(24, FnSetThreads);
    let set_inter_threads = slot!(25, FnSetThreads);
    let session_get_input_type_info = slot!(33, FnSessionGetInputTypeInfo);
    let create_tensor = slot!(49, FnCreateTensorWithData);
    let get_tensor_data = slot!(51, FnGetTensorMutableData);
    let cast_to_tensor_info = slot!(55, FnCastTypeInfoToTensorInfo);
    let get_dims_count = slot!(61, FnGetDimensionsCount);
    let get_dims = slot!(62, FnGetDimensions);
    let create_cpu_mem_info = slot!(69, FnCreateCpuMemoryInfo);
    let release_env = slot!(92, FnRelease);
    let release_status = slot!(93, FnRelease);
    let release_mem_info = slot!(94, FnRelease);
    let release_session = slot!(95, FnRelease);
    let release_value = slot!(96, FnRelease);
    let release_type_info = slot!(98, FnRelease);
    let release_session_options = slot!(100, FnRelease);

    let mut env: *mut c_void = ptr::null_mut();
    let st = create_env(ORT_LOGGING_LEVEL_ERROR, b"mtawaf\0".as_ptr() as *const c_char, &mut env);
    if !st.is_null() {
        let msg = CStr::from_ptr(get_error_message(st)).to_string_lossy().into_owned();
        release_status(st);
        return Err(format!("CreateEnv failed: {msg}"));
    }

    let mut mem_info: *mut c_void = ptr::null_mut();
    let st = create_cpu_mem_info(ORT_DEVICE_ALLOCATOR, ORT_MEM_TYPE_DEFAULT, &mut mem_info);
    if !st.is_null() {
        let msg = CStr::from_ptr(get_error_message(st)).to_string_lossy().into_owned();
        release_status(st);
        release_env(env);
        return Err(format!("CreateCpuMemoryInfo failed: {msg}"));
    }

    Ok(Arc::new(OrtApiFns {
        _lib_handle: lib_handle,
        env,
        mem_info,
        get_error_message,
        create_session,
        run,
        create_session_options,
        set_exec_mode,
        disable_mem_pattern,
        disable_cpu_mem_arena,
        set_graph_opt,
        set_intra_threads,
        set_inter_threads,
        session_get_input_type_info,
        create_tensor,
        get_tensor_data,
        cast_to_tensor_info,
        get_dims_count,
        get_dims,
        release_env,
        release_status,
        release_mem_info,
        release_session,
        release_value,
        release_type_info,
        release_session_options,
    }))
}

pub struct OrtSession {
    api: Arc<OrtApiFns>,
    session: *mut c_void,
    pub dynamic_seq: bool,
}

// SAFETY: OrtSession::Run is thread-safe for concurrent immutable inference calls.
unsafe impl Send for OrtSession {}
unsafe impl Sync for OrtSession {}

impl Drop for OrtSession {
    fn drop(&mut self) {
        if !self.session.is_null() {
            (self.api.release_session)(self.session);
        }
    }
}

impl OrtSession {
    pub fn load(model_path: &Path, intra_threads: usize, ort_lib_path: Option<&str>) -> Result<Self, String> {
        let api = ORT_GLOBAL
            .get_or_init(|| unsafe { load_ort_api(ort_lib_path) })
            .clone()?;

        let mut opts: *mut c_void = ptr::null_mut();
        unsafe {
            let st = (api.create_session_options)(&mut opts);
            if !st.is_null() {
                let msg = CStr::from_ptr((api.get_error_message)(st)).to_string_lossy().into_owned();
                (api.release_status)(st);
                return Err(format!("CreateSessionOptions failed: {msg}"));
            }
            let _ = (api.set_intra_threads)(opts, intra_threads.max(1) as c_int);
            let _ = (api.set_inter_threads)(opts, 1);
            let _ = (api.set_exec_mode)(opts, ORT_SEQUENTIAL);
            let _ = (api.set_graph_opt)(opts, ORT_ENABLE_ALL);
            let enable_arena = std::env::var("MTAWAF_ORT_DISABLE_ARENA")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
                .unwrap_or(false)
                || std::env::var("MTAWAF_ORT_ENABLE_ARENA")
                    .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
                    .unwrap_or(false);
            if !enable_arena {
                let st_mp = (api.disable_mem_pattern)(opts);
                if !st_mp.is_null() {
                    (api.release_status)(st_mp);
                }
                let st_ar = (api.disable_cpu_mem_arena)(opts);
                if !st_ar.is_null() {
                    (api.release_status)(st_ar);
                }
            }

            let c_path = CString::new(model_path.to_string_lossy().as_bytes())
                .map_err(|_| "model path contains NUL".to_string())?;
            let mut session: *mut c_void = ptr::null_mut();
            let st = (api.create_session)(api.env, c_path.as_ptr(), opts, &mut session);
            (api.release_session_options)(opts);
            if !st.is_null() || session.is_null() {
                let msg = if !st.is_null() {
                    let s = CStr::from_ptr((api.get_error_message)(st)).to_string_lossy().into_owned();
                    (api.release_status)(st);
                    s
                } else {
                    "null session".to_string()
                };
                return Err(format!("CreateSession({}) failed: {msg}", model_path.display()));
            }

            // Detect whether axis 1 is dynamic (-1).
            let mut dynamic_seq = false;
            let mut ti: *mut c_void = ptr::null_mut();
            if (api.session_get_input_type_info)(session, 0, &mut ti).is_null() && !ti.is_null() {
                let mut tsi: *const c_void = ptr::null();
                if (api.cast_to_tensor_info)(ti, &mut tsi).is_null() && !tsi.is_null() {
                    let mut nd: usize = 0;
                    if (api.get_dims_count)(tsi, &mut nd).is_null() && nd >= 2 {
                        let mut dims = vec![0i64; nd];
                        if (api.get_dims)(tsi, dims.as_mut_ptr(), nd).is_null() {
                            dynamic_seq = dims[1] < 0;
                        }
                    }
                }
                (api.release_type_info)(ti);
            }

            Ok(Self {
                api,
                session,
                dynamic_seq,
            })
        }
    }

    /// Run `byte_ids: [batch, seq_len] (i64)` -> `logit: Vec<f32> [batch]`.
    pub fn run_logits(&self, data: &mut [i64], batch: usize, seq_len: usize) -> Result<Vec<f32>, String> {
        if batch == 0 || seq_len == 0 || data.len() < batch * seq_len {
            return Err("invalid tensor dimensions".to_string());
        }
        let shape = [batch as i64, seq_len as i64];
        let mut in_val: *mut c_void = ptr::null_mut();
        let out_val: *mut c_void;
        let in_names = [b"byte_ids\0".as_ptr() as *const c_char];
        let out_names = [b"logit\0".as_ptr() as *const c_char];

        unsafe {
            let st = (self.api.create_tensor)(
                self.api.mem_info,
                data.as_mut_ptr() as *mut c_void,
                batch * seq_len * std::mem::size_of::<i64>(),
                shape.as_ptr(),
                2,
                ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64,
                &mut in_val,
            );
            if !st.is_null() {
                let msg = CStr::from_ptr((self.api.get_error_message)(st)).to_string_lossy().into_owned();
                (self.api.release_status)(st);
                return Err(format!("CreateTensor failed: {msg}"));
            }

            let in_vals = [in_val as *const c_void];
            let mut out_vals = [ptr::null_mut::<c_void>()];
            let st = (self.api.run)(
                self.session,
                ptr::null(),
                in_names.as_ptr(),
                in_vals.as_ptr(),
                1,
                out_names.as_ptr(),
                1,
                out_vals.as_mut_ptr(),
            );
            (self.api.release_value)(in_val);
            if !st.is_null() {
                let msg = CStr::from_ptr((self.api.get_error_message)(st)).to_string_lossy().into_owned();
                (self.api.release_status)(st);
                return Err(format!("OrtRun failed: {msg}"));
            }
            out_val = out_vals[0];
            let mut out_ptr: *mut c_void = ptr::null_mut();
            let st = (self.api.get_tensor_data)(out_val, &mut out_ptr);
            if !st.is_null() || out_ptr.is_null() {
                if !st.is_null() {
                    (self.api.release_status)(st);
                }
                (self.api.release_value)(out_val);
                return Err("GetTensorMutableData failed".to_string());
            }
            let slice = std::slice::from_raw_parts(out_ptr as *const f32, batch);
            let res = slice.to_vec();
            (self.api.release_value)(out_val);
            Ok(res)
        }
    }

    /// Run `byte_ids: [batch, seq_len] (i64)` -> `(logit [batch], family_logits [batch*num_families], peak_offset [batch])`.
    pub fn run_logits_and_taxonomy(
        &self,
        data: &mut [i64],
        batch: usize,
        seq_len: usize,
        num_families: usize,
    ) -> Result<(Vec<f32>, Vec<f32>, Vec<i64>), String> {
        if batch == 0 || seq_len == 0 || num_families == 0 || data.len() < batch * seq_len {
            return Err("invalid tensor dimensions".to_string());
        }
        let shape = [batch as i64, seq_len as i64];
        let mut in_val: *mut c_void = ptr::null_mut();
        let in_names = [b"byte_ids\0".as_ptr() as *const c_char];
        let out_names = [
            b"logit\0".as_ptr() as *const c_char,
            b"family_logits\0".as_ptr() as *const c_char,
            b"peak_offset\0".as_ptr() as *const c_char,
        ];

        unsafe {
            let st = (self.api.create_tensor)(
                self.api.mem_info,
                data.as_mut_ptr() as *mut c_void,
                batch * seq_len * std::mem::size_of::<i64>(),
                shape.as_ptr(),
                2,
                ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64,
                &mut in_val,
            );
            if !st.is_null() {
                let msg = CStr::from_ptr((self.api.get_error_message)(st)).to_string_lossy().into_owned();
                (self.api.release_status)(st);
                return Err(format!("CreateTensor failed: {msg}"));
            }

            let in_vals = [in_val as *const c_void];
            let mut out_vals = [ptr::null_mut::<c_void>(); 3];
            let st = (self.api.run)(
                self.session,
                ptr::null(),
                in_names.as_ptr(),
                in_vals.as_ptr(),
                1,
                out_names.as_ptr(),
                3,
                out_vals.as_mut_ptr(),
            );
            (self.api.release_value)(in_val);
            if !st.is_null() {
                let msg = CStr::from_ptr((self.api.get_error_message)(st)).to_string_lossy().into_owned();
                (self.api.release_status)(st);
                return Err(format!("OrtRun(taxonomy) failed: {msg}"));
            }

            let mut p0: *mut c_void = ptr::null_mut();
            let mut p1: *mut c_void = ptr::null_mut();
            let mut p2: *mut c_void = ptr::null_mut();
            let s0 = (self.api.get_tensor_data)(out_vals[0], &mut p0);
            let s1 = (self.api.get_tensor_data)(out_vals[1], &mut p1);
            let s2 = (self.api.get_tensor_data)(out_vals[2], &mut p2);
            let ok = s0.is_null() && s1.is_null() && s2.is_null() && !p0.is_null() && !p1.is_null() && !p2.is_null();
            if !ok {
                for st_p in [s0, s1, s2] {
                    if !st_p.is_null() {
                        (self.api.release_status)(st_p);
                    }
                }
                for ov in out_vals {
                    if !ov.is_null() {
                        (self.api.release_value)(ov);
                    }
                }
                return Err("GetTensorMutableData(taxonomy) failed".to_string());
            }
            let logits = std::slice::from_raw_parts(p0 as *const f32, batch).to_vec();
            let fam_logits = std::slice::from_raw_parts(p1 as *const f32, batch * num_families).to_vec();
            let peaks = std::slice::from_raw_parts(p2 as *const i64, batch).to_vec();
            for ov in out_vals {
                (self.api.release_value)(ov);
            }
            Ok((logits, fam_logits, peaks))
        }
    }

    /// Run a 3D `f32` tensor `[d0, d1, d2]` -> `Vec<f32> [d0]` (e.g. `behavior_seq.onnx`).
    pub fn run_f32_3d(
        &self,
        input_name: &CStr,
        output_name: &CStr,
        data: &mut [f32],
        d0: usize,
        d1: usize,
        d2: usize,
    ) -> Result<Vec<f32>, String> {
        let total = d0 * d1 * d2;
        if d0 == 0 || d1 == 0 || d2 == 0 || data.len() < total {
            return Err("invalid 3D tensor dimensions".to_string());
        }
        let shape = [d0 as i64, d1 as i64, d2 as i64];
        let mut in_val: *mut c_void = ptr::null_mut();
        let in_names = [input_name.as_ptr()];
        let out_names = [output_name.as_ptr()];
        unsafe {
            let st = (self.api.create_tensor)(
                self.api.mem_info,
                data.as_mut_ptr() as *mut c_void,
                total * std::mem::size_of::<f32>(),
                shape.as_ptr(),
                3,
                ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT,
                &mut in_val,
            );
            if !st.is_null() {
                let msg = CStr::from_ptr((self.api.get_error_message)(st)).to_string_lossy().into_owned();
                (self.api.release_status)(st);
                return Err(format!("CreateTensor(f32_3d) failed: {msg}"));
            }
            let in_vals = [in_val as *const c_void];
            let mut out_vals = [ptr::null_mut::<c_void>()];
            let st = (self.api.run)(
                self.session,
                ptr::null(),
                in_names.as_ptr(),
                in_vals.as_ptr(),
                1,
                out_names.as_ptr(),
                1,
                out_vals.as_mut_ptr(),
            );
            (self.api.release_value)(in_val);
            if !st.is_null() {
                let msg = CStr::from_ptr((self.api.get_error_message)(st)).to_string_lossy().into_owned();
                (self.api.release_status)(st);
                return Err(format!("OrtRun(f32_3d) failed: {msg}"));
            }
            let out_val = out_vals[0];
            let mut out_ptr: *mut c_void = ptr::null_mut();
            let st = (self.api.get_tensor_data)(out_val, &mut out_ptr);
            if !st.is_null() || out_ptr.is_null() {
                if !st.is_null() {
                    (self.api.release_status)(st);
                }
                (self.api.release_value)(out_val);
                return Err("GetTensorMutableData(f32_3d) failed".to_string());
            }
            let res = std::slice::from_raw_parts(out_ptr as *const f32, d0).to_vec();
            (self.api.release_value)(out_val);
            Ok(res)
        }
    }
}
