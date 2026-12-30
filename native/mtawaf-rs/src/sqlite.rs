//! Safe RAII FFI bindings to `libsqlite3` + non-blocking async WAL persistence worker.
//!
//! Uses the exact same 5 tables and JSON payload schemas as Python `UebaStore`:
//! `actor_profiles`, `global_transitions`, `host_models`, `route_baselines`, `state_kv`.

use crossbeam_channel::{bounded, Sender};
use parking_lot::Mutex;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct Sqlite3Stmt {
    _private: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;
const SQLITE_TRANSIENT: isize = -1;

#[link(name = "sqlite3")]
extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut Sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut Sqlite3, ms: c_int) -> c_int;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: Option<extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_reset(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_clear_bindings(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut Sqlite3Stmt,
        idx: c_int,
        val: *const c_char,
        n: c_int,
        destructor: Option<extern "C" fn(*mut c_void)>,
    ) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut Sqlite3Stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, i_col: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: *mut Sqlite3Stmt, i_col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut Sqlite3Stmt, i_col: c_int) -> i64;
}

#[inline]
fn transient_dtor() -> Option<extern "C" fn(*mut c_void)> {
    // SAFETY: SQLITE_TRANSIENT (-1) is a sentinel recognized by sqlite3_bind_text.
    unsafe { std::mem::transmute::<isize, Option<extern "C" fn(*mut c_void)>>(SQLITE_TRANSIENT) }
}

struct RawDb {
    ptr: *mut Sqlite3,
}

// SAFETY: SQLite opened with SQLITE_OPEN_FULLMUTEX and always guarded by Mutex<RawDb>.
unsafe impl Send for RawDb {}

impl Drop for RawDb {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                sqlite3_close_v2(self.ptr);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

struct StmtGuard(*mut Sqlite3Stmt);

impl Drop for StmtGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                sqlite3_finalize(self.0);
            }
        }
    }
}

impl RawDb {
    fn open(path: &str) -> Result<Self, String> {
        let is_mem = path.is_empty() || path == ":memory:";
        if !is_mem {
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
        }
        let target = if is_mem { ":memory:" } else { path };
        let c_path = CString::new(target).map_err(|_| "sqlite path contains NUL".to_string())?;
        let mut raw: *mut Sqlite3 = ptr::null_mut();
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut raw,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                ptr::null(),
            )
        };
        if rc != SQLITE_OK || raw.is_null() {
            let msg = if !raw.is_null() {
                let s = unsafe { CStr::from_ptr(sqlite3_errmsg(raw)).to_string_lossy().into_owned() };
                unsafe { sqlite3_close_v2(raw) };
                s
            } else {
                format!("sqlite3_open_v2 failed (rc={rc})")
            };
            return Err(msg);
        }
        unsafe {
            sqlite3_busy_timeout(raw, 5000);
        }
        let db = Self { ptr: raw };
        if !is_mem {
            db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        }
        db.exec(
            "CREATE TABLE IF NOT EXISTS actor_profiles (\
                entity_key TEXT PRIMARY KEY, payload TEXT NOT NULL);\
             CREATE TABLE IF NOT EXISTS global_transitions (\
                host TEXT NOT NULL, prev_route TEXT NOT NULL, curr_route TEXT NOT NULL, cnt INTEGER NOT NULL,\
                PRIMARY KEY (host, prev_route, curr_route));\
             CREATE TABLE IF NOT EXISTS host_models (\
                host TEXT PRIMARY KEY, payload TEXT NOT NULL);\
             CREATE TABLE IF NOT EXISTS route_baselines (\
                host TEXT NOT NULL, route TEXT NOT NULL, payload TEXT NOT NULL,\
                PRIMARY KEY (host, route));\
             CREATE TABLE IF NOT EXISTS state_kv (\
                key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        Ok(db)
    }

    fn last_err(&self) -> String {
        unsafe { CStr::from_ptr(sqlite3_errmsg(self.ptr)).to_string_lossy().into_owned() }
    }

    fn exec(&self, sql: &str) -> Result<(), String> {
        let c_sql = CString::new(sql).map_err(|_| "sql contains NUL".to_string())?;
        let mut errmsg: *mut c_char = ptr::null_mut();
        let rc = unsafe { sqlite3_exec(self.ptr, c_sql.as_ptr(), None, ptr::null_mut(), &mut errmsg) };
        if rc != SQLITE_OK {
            let msg = if !errmsg.is_null() {
                let s = unsafe { CStr::from_ptr(errmsg).to_string_lossy().into_owned() };
                unsafe { sqlite3_free(errmsg as *mut c_void) };
                s
            } else {
                self.last_err()
            };
            return Err(msg);
        }
        Ok(())
    }

    fn prepare(&self, sql: &str) -> Result<StmtGuard, String> {
        let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.ptr,
                sql.as_ptr() as *const c_char,
                sql.len() as c_int,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(self.last_err());
        }
        Ok(StmtGuard(stmt))
    }

    fn bind_text(stmt: *mut Sqlite3Stmt, idx: c_int, val: &str) -> Result<(), String> {
        let rc = unsafe {
            sqlite3_bind_text(
                stmt,
                idx,
                val.as_ptr() as *const c_char,
                val.len() as c_int,
                transient_dtor(),
            )
        };
        if rc != SQLITE_OK {
            return Err(format!("sqlite3_bind_text failed (rc={rc})"));
        }
        Ok(())
    }

    fn col_string(stmt: *mut Sqlite3Stmt, col: c_int) -> String {
        let ptr = unsafe { sqlite3_column_text(stmt, col) };
        if ptr.is_null() {
            return String::new();
        }
        let len = unsafe { sqlite3_column_bytes(stmt, col) }.max(0) as usize;
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn apply_batch(&self, ops: &[DbOp]) -> Result<(), String> {
        if ops.is_empty() {
            return Ok(());
        }
        self.exec("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), String> {
            let s_actor = self.prepare("INSERT OR REPLACE INTO actor_profiles(entity_key, payload) VALUES (?, ?)")?;
            let s_host = self.prepare("INSERT OR REPLACE INTO host_models(host, payload) VALUES (?, ?)")?;
            let s_trans = self.prepare("INSERT OR REPLACE INTO global_transitions(host, prev_route, curr_route, cnt) VALUES (?, ?, ?, ?)")?;
            let s_rb = self.prepare("INSERT OR REPLACE INTO route_baselines(host, route, payload) VALUES (?, ?, ?)")?;
            let s_kv = self.prepare("INSERT OR REPLACE INTO state_kv(key, value) VALUES (?, ?)")?;

            let mut do_checkpoint = false;
            for op in ops {
                match op {
                    DbOp::Actor { key, payload } => unsafe {
                        sqlite3_reset(s_actor.0);
                        sqlite3_clear_bindings(s_actor.0);
                        Self::bind_text(s_actor.0, 1, key)?;
                        Self::bind_text(s_actor.0, 2, payload)?;
                        if sqlite3_step(s_actor.0) != SQLITE_DONE {
                            return Err(self.last_err());
                        }
                    },
                    DbOp::Host { host, payload } => unsafe {
                        sqlite3_reset(s_host.0);
                        sqlite3_clear_bindings(s_host.0);
                        Self::bind_text(s_host.0, 1, host)?;
                        Self::bind_text(s_host.0, 2, payload)?;
                        if sqlite3_step(s_host.0) != SQLITE_DONE {
                            return Err(self.last_err());
                        }
                    },
                    DbOp::Transition { host, prev, curr, cnt } => unsafe {
                        sqlite3_reset(s_trans.0);
                        sqlite3_clear_bindings(s_trans.0);
                        Self::bind_text(s_trans.0, 1, host)?;
                        Self::bind_text(s_trans.0, 2, prev)?;
                        Self::bind_text(s_trans.0, 3, curr)?;
                        sqlite3_bind_int64(s_trans.0, 4, *cnt);
                        if sqlite3_step(s_trans.0) != SQLITE_DONE {
                            return Err(self.last_err());
                        }
                    },
                    DbOp::RouteBaseline { host, route, payload } => unsafe {
                        sqlite3_reset(s_rb.0);
                        sqlite3_clear_bindings(s_rb.0);
                        Self::bind_text(s_rb.0, 1, host)?;
                        Self::bind_text(s_rb.0, 2, route)?;
                        Self::bind_text(s_rb.0, 3, payload)?;
                        if sqlite3_step(s_rb.0) != SQLITE_DONE {
                            return Err(self.last_err());
                        }
                    },
                    DbOp::Kv { key, value } => unsafe {
                        sqlite3_reset(s_kv.0);
                        sqlite3_clear_bindings(s_kv.0);
                        Self::bind_text(s_kv.0, 1, key)?;
                        Self::bind_text(s_kv.0, 2, value)?;
                        if sqlite3_step(s_kv.0) != SQLITE_DONE {
                            return Err(self.last_err());
                        }
                    },
                    DbOp::Flush(_) => {}
                    DbOp::Checkpoint(_) => {
                        do_checkpoint = true;
                    }
                    DbOp::Shutdown => {}
                }
            }
            if do_checkpoint {
                let _ = self.exec("COMMIT;");
                let _ = self.exec("PRAGMA wal_checkpoint(PASSIVE);");
                return Ok(());
            }
            self.exec("COMMIT;")
        })();
        if res.is_err() {
            let _ = self.exec("ROLLBACK;");
        }
        res
    }
}

pub enum DbOp {
    Actor { key: String, payload: String },
    Host { host: String, payload: String },
    Transition { host: String, prev: String, curr: String, cnt: i64 },
    RouteBaseline { host: String, route: String, payload: String },
    Kv { key: String, value: String },
    Flush(Sender<()>),
    Checkpoint(Sender<()>),
    Shutdown,
}

pub struct StateDb {
    is_memory: bool,
    db: Arc<Mutex<RawDb>>,
    tx: Option<Sender<DbOp>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl StateDb {
    pub fn open(path: &str) -> Result<Self, String> {
        let is_memory = path.is_empty() || path == ":memory:";
        let raw = RawDb::open(path)?;
        let db = Arc::new(Mutex::new(raw));
        if is_memory {
            return Ok(Self {
                is_memory: true,
                db,
                tx: None,
                worker: Mutex::new(None),
            });
        }
        let (tx, rx) = bounded::<DbOp>(16_384);
        let db_w = Arc::clone(&db);
        let handle = thread::Builder::new()
            .name("mtawaf-sqlite-writer".into())
            .spawn(move || {
                let mut batch: Vec<DbOp> = Vec::with_capacity(256);
                let mut ack_flushes: Vec<Sender<()>> = Vec::new();
                let mut ack_ckpts: Vec<Sender<()>> = Vec::new();
                loop {
                    let first = match rx.recv() {
                        Ok(op) => op,
                        Err(_) => break,
                    };
                    let mut shutdown = false;
                    fn push_op(
                        op: DbOp,
                        batch: &mut Vec<DbOp>,
                        ack_flushes: &mut Vec<Sender<()>>,
                        ack_ckpts: &mut Vec<Sender<()>>,
                        shutdown: &mut bool,
                    ) {
                        match op {
                            DbOp::Flush(s) => ack_flushes.push(s),
                            DbOp::Checkpoint(s) => {
                                let s2 = s.clone();
                                ack_ckpts.push(s);
                                batch.push(DbOp::Checkpoint(s2));
                            }
                            DbOp::Shutdown => *shutdown = true,
                            other => batch.push(other),
                        }
                    }
                    push_op(first, &mut batch, &mut ack_flushes, &mut ack_ckpts, &mut shutdown);
                    while batch.len() < 512 && !shutdown && ack_flushes.is_empty() && ack_ckpts.is_empty() {
                        match rx.try_recv() {
                            Ok(op) => push_op(op, &mut batch, &mut ack_flushes, &mut ack_ckpts, &mut shutdown),
                            Err(_) => break,
                        }
                    }
                    if !batch.is_empty() {
                        let guard = db_w.lock();
                        let _ = guard.apply_batch(&batch);
                        batch.clear();
                    } else if !ack_ckpts.is_empty() {
                        let guard = db_w.lock();
                        let _ = guard.exec("PRAGMA wal_checkpoint(PASSIVE);");
                    }
                    for s in ack_flushes.drain(..) {
                        let _ = s.send(());
                    }
                    for s in ack_ckpts.drain(..) {
                        let _ = s.send(());
                    }
                    if shutdown {
                        break;
                    }
                }
            })
            .map_err(|e| format!("failed spawning sqlite writer: {e}"))?;
        Ok(Self {
            is_memory: false,
            db,
            tx: Some(tx),
            worker: Mutex::new(Some(handle)),
        })
    }

    #[inline]
    pub fn is_memory(&self) -> bool {
        self.is_memory
    }

    pub fn get_actor(&self, entity_key: &str) -> Option<String> {
        let guard = self.db.lock();
        let stmt = guard.prepare("SELECT payload FROM actor_profiles WHERE entity_key = ?").ok()?;
        RawDb::bind_text(stmt.0, 1, entity_key).ok()?;
        let rc = unsafe { sqlite3_step(stmt.0) };
        if rc == SQLITE_ROW {
            Some(RawDb::col_string(stmt.0, 0))
        } else {
            None
        }
    }

    pub fn get_kv(&self, key: &str) -> Option<String> {
        let guard = self.db.lock();
        let stmt = guard.prepare("SELECT value FROM state_kv WHERE key = ?").ok()?;
        RawDb::bind_text(stmt.0, 1, key).ok()?;
        let rc = unsafe { sqlite3_step(stmt.0) };
        if rc == SQLITE_ROW {
            Some(RawDb::col_string(stmt.0, 0))
        } else {
            None
        }
    }

    pub fn set_kv_sync(&self, key: &str, value: &str) {
        let guard = self.db.lock();
        let _ = guard.apply_batch(&[DbOp::Kv {
            key: key.to_string(),
            value: value.to_string(),
        }]);
    }

    pub fn load_all_host_models(&self) -> Vec<(String, String)> {
        let guard = self.db.lock();
        let mut out = Vec::new();
        let Ok(stmt) = guard.prepare("SELECT host, payload FROM host_models") else {
            return out;
        };
        while unsafe { sqlite3_step(stmt.0) } == SQLITE_ROW {
            out.push((RawDb::col_string(stmt.0, 0), RawDb::col_string(stmt.0, 1)));
        }
        out
    }

    pub fn load_all_global_transitions(&self) -> Vec<(String, String, String, i64)> {
        let guard = self.db.lock();
        let mut out = Vec::new();
        let Ok(stmt) = guard.prepare("SELECT host, prev_route, curr_route, cnt FROM global_transitions") else {
            return out;
        };
        while unsafe { sqlite3_step(stmt.0) } == SQLITE_ROW {
            let h = RawDb::col_string(stmt.0, 0);
            let p = RawDb::col_string(stmt.0, 1);
            let c = RawDb::col_string(stmt.0, 2);
            let cnt = unsafe { sqlite3_column_int64(stmt.0, 3) };
            out.push((h, p, c, cnt));
        }
        out
    }

    pub fn load_all_route_baselines(&self) -> Vec<(String, String, String)> {
        let guard = self.db.lock();
        let mut out = Vec::new();
        let Ok(stmt) = guard.prepare("SELECT host, route, payload FROM route_baselines") else {
            return out;
        };
        while unsafe { sqlite3_step(stmt.0) } == SQLITE_ROW {
            out.push((
                RawDb::col_string(stmt.0, 0),
                RawDb::col_string(stmt.0, 1),
                RawDb::col_string(stmt.0, 2),
            ));
        }
        out
    }

    #[inline]
    pub fn enqueue(&self, op: DbOp) {
        if self.is_memory {
            return;
        }
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(op);
        }
    }

    pub fn write_batch_sync(&self, ops: &[DbOp]) {
        if self.is_memory || ops.is_empty() {
            return;
        }
        self.flush();
        let guard = self.db.lock();
        let _ = guard.apply_batch(ops);
    }

    pub fn flush(&self) {
        if self.is_memory {
            return;
        }
        if let Some(ref tx) = self.tx {
            let (ack_tx, ack_rx) = bounded(1);
            if tx.send(DbOp::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    pub fn checkpoint_wal(&self) {
        if self.is_memory {
            return;
        }
        if let Some(ref tx) = self.tx {
            let (ack_tx, ack_rx) = bounded(1);
            if tx.send(DbOp::Checkpoint(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }
}

impl Drop for StateDb {
    fn drop(&mut self) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(DbOp::Shutdown);
        }
        if let Some(h) = self.worker.lock().take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_roundtrip_and_wal_file() {
        let p = format!("/tmp/mtawaf_rs_sqlite_test_{}.sqlite", std::process::id());
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(format!("{p}-wal"));
        let _ = std::fs::remove_file(format!("{p}-shm"));
        {
            let db = StateDb::open(&p).expect("open sqlite");
            db.set_kv_sync("active_defense.secret_key", "abc123");
            db.enqueue(DbOp::Actor {
                key: "actor:alice".into(),
                payload: r#"{"event_count":7}"#.into(),
            });
            db.enqueue(DbOp::Host {
                host: "app.example".into(),
                payload: r#"{"n_events":12}"#.into(),
            });
            db.enqueue(DbOp::Transition {
                host: "app.example".into(),
                prev: "/".into(),
                curr: "/home".into(),
                cnt: 3,
            });
            db.enqueue(DbOp::RouteBaseline {
                host: "app.example".into(),
                route: "/api".into(),
                payload: r#"{"n":5}"#.into(),
            });
            db.checkpoint_wal();
            assert_eq!(db.get_kv("active_defense.secret_key").as_deref(), Some("abc123"));
            assert_eq!(db.get_actor("actor:alice").as_deref(), Some(r#"{"event_count":7}"#));
            assert_eq!(db.load_all_host_models().len(), 1);
            assert_eq!(db.load_all_global_transitions().len(), 1);
            assert_eq!(db.load_all_route_baselines().len(), 1);
        }
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(format!("{p}-wal"));
        let _ = std::fs::remove_file(format!("{p}-shm"));
    }
}
