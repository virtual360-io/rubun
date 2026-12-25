#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_sqlite.rs — Sanctioned SQLite3 Loadable Extension Installer (SIMD `LIKE`)
 *
 * Embeds the compiled `librubun_sqlite_ext.{dylib,so}` (NEON/SSE2/SWAR ASCII
 * case-insensitive `like` function), extracts it once per binary build into
 * TMPDIR (atomic write + rename), and loads it ONCE at boot via SQLite3's
 * official `enable_load_extension` + `load_extension` API on a probe `:memory:`
 * database. The extension registers `sqlite3_auto_extension` and returns
 * `SQLITE_OK_LOAD_PERMANENTLY`, so every subsequent `SQLite3::Database.new`
 * (including across forked test workers) gets SIMD `LIKE` inside C with zero
 * per-connection `dlopen()` or Ruby wrapper overhead.
 *
 * Automatically no-ops if SQLite3 is not loaded (e.g. PostgreSQL-only apps
 * like PostgreSQL-only apps) or if `RUBUN_DISABLE_SQLITE_LIKE=1` is set.
 * If `PRAGMA case_sensitive_like = ON/1/true` is executed on a connection,
 * falls back cleanly by not interfering or letting SQLite handle it.
 */

use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_void};
use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

thread_local! {
    static IN_DIRECT_STEP59: Cell<u32> = const { Cell::new(0) };
}
static mut ID_TH_SQ3_BHT_EXC59: ID = 0;

unsafe extern "C" fn rubun_sq3_direct_step_active59(_self: VALUE) -> VALUE {
    if IN_DIRECT_STEP59.with(|c| c.get()) > 0 {
        QTRUE
    } else {
        QFALSE
    }
}

/* ============================================================================
 * Wave 34: Portable Direct C libsqlite3 Statement Drain API
 *
 * Obtains the official `sqlite3_api_routines` dispatch table captured when
 * SQLite loads `rubun_sqlite_ext` (portable across statically-linked sqlite3
 * gems on macOS & Linux — zero hardcoded symbol linking!).
 *
 * A self-verifying boot-time `:memory:` probe dynamically confirms:
 *   - `RTYPEDDATA_TYPE(SQLite3::Statement)` pointer identity
 *   - `ctx->st` pointer at offset 0
 *   - `ctx->done_p` offset via `0 -> 0 -> 1 -> 0` state transitions across
 *     `step` / `step` / `reset!` and direct `pApi->step` / `column_*` checks
 *
 * Opt-out: `RUBUN_DISABLE_DIRECT_SQLITE=1`.
 * Automatically bails cleanly to Ruby if any DB defines custom Ruby SQLite
 * functions/collations/hooks/statement_timeout, if `Encoding.default_internal`
 * is set, or if `sqlite3_step` returns anything other than `SQLITE_ROW`/`DONE`.
 * ============================================================================ */

pub(crate) const SQLITE_OK: c_int = 0;
pub(crate) const SQLITE_ROW: c_int = 100;
pub(crate) const SQLITE_DONE: c_int = 101;
pub(crate) const SQLITE_INTEGER: c_int = 1;
pub(crate) const SQLITE_FLOAT: c_int = 2;
pub(crate) const SQLITE_TEXT: c_int = 3;
pub(crate) const SQLITE_BLOB: c_int = 4;
pub(crate) const SQLITE_NULL: c_int = 5;

#[repr(C)]
pub(crate) struct Sqlite3ApiRoutines {
    _pad0a: [*const c_void; 2],                                                   // 0..1
    pub bind_blob: Option<unsafe extern "C" fn(*mut c_void, c_int, *const c_void, c_int, *const c_void) -> c_int>, // 2
    pub bind_double: Option<unsafe extern "C" fn(*mut c_void, c_int, f64) -> c_int>, // 3
    _pad0c: [*const c_void; 1],                                                   // 4 (bind_int)
    pub bind_int64: Option<unsafe extern "C" fn(*mut c_void, c_int, i64) -> c_int>, // 5
    pub bind_null: Option<unsafe extern "C" fn(*mut c_void, c_int) -> c_int>,     // 6
    pub bind_parameter_count: Option<unsafe extern "C" fn(*mut c_void) -> c_int>, // 7
    _pad1a: [*const c_void; 2],                                                   // 8..9
    pub bind_text: Option<unsafe extern "C" fn(*mut c_void, c_int, *const c_char, c_int, *const c_void) -> c_int>, // 10
    _pad1b: [*const c_void; 8],                                                   // 11..18
    pub column_blob: Option<unsafe extern "C" fn(*mut c_void, c_int) -> *const c_void>, // 19
    pub column_bytes: Option<unsafe extern "C" fn(*mut c_void, c_int) -> c_int>,  // 20
    _pad2: [*const c_void; 1],                                                    // 21
    pub column_count: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,         // 22
    _pad3a: [*const c_void; 2],                                                   // 23..24
    pub column_decltype: Option<unsafe extern "C" fn(*mut c_void, c_int) -> *const c_char>, // 25
    _pad3b: [*const c_void; 1],                                                   // 26
    pub column_double: Option<unsafe extern "C" fn(*mut c_void, c_int) -> f64>,   // 27
    _pad4: [*const c_void; 1],                                                    // 28
    pub column_int64: Option<unsafe extern "C" fn(*mut c_void, c_int) -> i64>,    // 29
    pub column_name: Option<unsafe extern "C" fn(*mut c_void, c_int) -> *const c_char>, // 30
    _pad5: [*const c_void; 5],                                                    // 31..35
    pub column_text: Option<unsafe extern "C" fn(*mut c_void, c_int) -> *const u8>, // 36
    _pad6: [*const c_void; 1],                                                    // 37
    pub column_type: Option<unsafe extern "C" fn(*mut c_void, c_int) -> c_int>,   // 38
    pub column_value: Option<unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void>, // 39
    _pad7: [*const c_void; 12],                                                   // 40..51
    pub errcode: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,              // 52
    _pad8: [*const c_void; 24],                                                   // 53..76
    pub reset: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,                // 77
    _pad9: [*const c_void; 16],                                                   // 78..93
    pub step: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,                 // 94
    _pad10a: [*const c_void; 7],                                                  // 95..101
    pub value_blob: Option<unsafe extern "C" fn(*mut c_void) -> *const c_void>,   // 102
    pub value_bytes: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,          // 103
    _pad10b: [*const c_void; 1],                                                  // 104
    pub value_double: Option<unsafe extern "C" fn(*mut c_void) -> f64>,           // 105
    _pad10c: [*const c_void; 1],                                                  // 106
    pub value_int64: Option<unsafe extern "C" fn(*mut c_void) -> i64>,            // 107
    _pad10d: [*const c_void; 1],                                                  // 108
    pub value_text: Option<unsafe extern "C" fn(*mut c_void) -> *const u8>,       // 109
    _pad10e: [*const c_void; 3],                                                  // 110..112
    pub value_type: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,           // 113
    _pad10f: [*const c_void; 4],                                                  // 114..117
    pub clear_bindings: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,       // 118
    _pad11: [*const c_void; 34],                                                  // 119..152
    pub sql: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,          // 153
    _pad12: [*const c_void; 30],                                                  // 154..183
    pub stmt_busy: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,            // 184
    pub stmt_readonly: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,        // 185
}

static DIRECT_SQLITE_READY: AtomicBool = AtomicBool::new(false);
static ANY_DB_HAS_RB_CB: AtomicBool = AtomicBool::new(false);
static mut DIRECT_API: *const Sqlite3ApiRoutines = ptr::null();
static mut PROBED_STMT_TYPE: *const c_void = ptr::null();
static mut PROBED_DONE_OFFSET: usize = 0;

#[derive(Clone, Copy)]
pub(crate) struct DirectStmt {
    api: &'static Sqlite3ApiRoutines,
    st: *mut c_void,
    done_ptr: *mut c_int,
}

impl DirectStmt {
    #[inline(always)]
    pub(crate) unsafe fn step(&self) -> c_int {
        let prev = IN_DIRECT_STEP59.with(|c| {
            let p = c.get();
            c.set(p.wrapping_add(1));
            p
        });
        let rc = (self.api.step.unwrap_unchecked())(self.st);
        IN_DIRECT_STEP59.with(|c| c.set(prev));
        if rc != SQLITE_ROW && rc != SQLITE_DONE {
            let id_exc = ID_TH_SQ3_BHT_EXC59;
            if id_exc != 0 {
                let th = rb_thread_current();
                let exc = rb_thread_local_aref(th, id_exc);
                if !nil_p(exc) {
                    rb_thread_local_aset(th, id_exc, QNIL);
                    let _ = self.reset_and_clear_done();
                    rb_exc_raise(exc);
                }
            }
        }
        rc
    }
    #[inline(always)]
    pub(crate) unsafe fn column_count(&self) -> c_int {
        (self.api.column_count.unwrap_unchecked())(self.st)
    }
    #[inline(always)]
    pub(crate) unsafe fn column_type(&self, col: c_int) -> c_int {
        (self.api.column_type.unwrap_unchecked())(self.st, col)
    }
    #[inline(always)]
    pub(crate) unsafe fn column_int64(&self, col: c_int) -> i64 {
        (self.api.column_int64.unwrap_unchecked())(self.st, col)
    }
    #[inline(always)]
    pub(crate) unsafe fn column_double(&self, col: c_int) -> f64 {
        (self.api.column_double.unwrap_unchecked())(self.st, col)
    }
    #[inline(always)]
    pub(crate) unsafe fn column_text_bytes(&self, col: c_int) -> (*const u8, c_int) {
        let p = (self.api.column_text.unwrap_unchecked())(self.st, col);
        let n = (self.api.column_bytes.unwrap_unchecked())(self.st, col);
        (p, n)
    }
    #[inline(always)]
    pub(crate) unsafe fn column_blob_bytes(&self, col: c_int) -> (*const c_void, c_int) {
        let p = (self.api.column_blob.unwrap_unchecked())(self.st, col);
        let n = (self.api.column_bytes.unwrap_unchecked())(self.st, col);
        (p, n)
    }
    #[inline(always)]
    pub(crate) unsafe fn column_name(&self, col: c_int) -> *const c_char {
        (self.api.column_name.unwrap_unchecked())(self.st, col)
    }
    #[inline(always)]
    pub(crate) unsafe fn mark_done(&self) {
        *self.done_ptr = 1;
    }
    #[inline(always)]
    pub(crate) unsafe fn reset_and_clear_done(&self) -> c_int {
        let rc = (self.api.reset.unwrap_unchecked())(self.st);
        *self.done_ptr = 0;
        rc
    }
    #[inline(always)]
    pub(crate) unsafe fn bind_parameter_count(&self) -> c_int {
        (self.api.bind_parameter_count.unwrap_unchecked())(self.st)
    }
    #[inline(always)]
    pub(crate) unsafe fn clear_bindings(&self) -> c_int {
        (self.api.clear_bindings.unwrap_unchecked())(self.st)
    }
    #[inline(always)]
    pub(crate) unsafe fn bind_int64(&self, idx: c_int, val: i64) -> c_int {
        (self.api.bind_int64.unwrap_unchecked())(self.st, idx, val)
    }
    #[inline(always)]
    pub(crate) unsafe fn bind_double(&self, idx: c_int, val: f64) -> c_int {
        (self.api.bind_double.unwrap_unchecked())(self.st, idx, val)
    }
    #[inline(always)]
    pub(crate) unsafe fn bind_null(&self, idx: c_int) -> c_int {
        (self.api.bind_null.unwrap_unchecked())(self.st, idx)
    }
    #[inline(always)]
    pub(crate) unsafe fn bind_blob(&self, idx: c_int, bytes: &[u8]) -> c_int {
        let transient = (-1isize) as *const c_void;
        (self.api.bind_blob.unwrap_unchecked())(
            self.st,
            idx,
            bytes.as_ptr() as *const c_void,
            bytes.len() as c_int,
            transient,
        )
    }
    #[inline(always)]
    pub(crate) unsafe fn bind_text(&self, idx: c_int, bytes: &[u8]) -> c_int {
        // SQLITE_TRANSIENT == ((sqlite3_destructor_type)-1): SQLite copies the bytes safely.
        let transient = (-1isize) as *const c_void;
        (self.api.bind_text.unwrap_unchecked())(
            self.st,
            idx,
            bytes.as_ptr() as *const c_char,
            bytes.len() as c_int,
            transient,
        )
    }
    #[inline(always)]
    pub(crate) unsafe fn column_value(&self, col: c_int) -> *mut c_void {
        (self.api.column_value.unwrap_unchecked())(self.st, col)
    }
    #[inline(always)]
    pub(crate) unsafe fn value_type(&self, val: *mut c_void) -> c_int {
        (self.api.value_type.unwrap_unchecked())(val)
    }
    #[inline(always)]
    pub(crate) unsafe fn value_int64(&self, val: *mut c_void) -> i64 {
        (self.api.value_int64.unwrap_unchecked())(val)
    }
    #[inline(always)]
    pub(crate) unsafe fn value_double(&self, val: *mut c_void) -> f64 {
        (self.api.value_double.unwrap_unchecked())(val)
    }
    #[inline(always)]
    pub(crate) unsafe fn value_text_bytes(&self, val: *mut c_void) -> (*const u8, c_int) {
        let p = (self.api.value_text.unwrap_unchecked())(val);
        let n = (self.api.value_bytes.unwrap_unchecked())(val);
        (p, n)
    }
    #[inline(always)]
    pub(crate) unsafe fn value_blob_bytes(&self, val: *mut c_void) -> (*const c_void, c_int) {
        let p = (self.api.value_blob.unwrap_unchecked())(val);
        let n = (self.api.value_bytes.unwrap_unchecked())(val);
        (p, n)
    }
    #[inline(always)]
    pub(crate) unsafe fn column_names_rb(&self) -> VALUE {
        let ncols = self.column_count();
        let ary = rb_ary_new_capa(ncols as libc::c_long);
        let cn_fn = self.api.column_name.unwrap_unchecked();
        for i in 0..ncols {
            let p = cn_fn(self.st, i);
            let s = if p.is_null() {
                rb_utf8_str_new(c"".as_ptr(), 0)
            } else {
                let len = libc::strlen(p);
                rb_utf8_str_new(p, len as libc::c_long)
            };
            rb_obj_freeze(s);
            rb_ary_push(ary, s);
        }
        rb_obj_freeze(ary);
        ary
    }
    #[inline(always)]
    pub(crate) unsafe fn column_decltypes_rb(&self) -> VALUE {
        let ncols = self.column_count();
        let Some(dt_fn) = self.api.column_decltype else {
            return QNIL;
        };
        let ary = rb_ary_new_capa(ncols as libc::c_long);
        for i in 0..ncols {
            let p = dt_fn(self.st, i);
            if p.is_null() {
                rb_ary_push(ary, QNIL);
            } else {
                let len = libc::strlen(p);
                let s = rb_utf8_str_new(p, len as libc::c_long);
                rb_obj_freeze(s);
                rb_ary_push(ary, s);
            }
        }
        rb_obj_freeze(ary);
        ary
    }
    #[inline(always)]
    pub(crate) unsafe fn read_row_frozen_rb(&self, ncols: usize) -> VALUE {
        if ncols <= 64 {
            let mut buf = [QNIL; 64];
            for i in 0..ncols {
                buf[i] = self.column_value_rb(i as c_int);
            }
            let ary = rb_ary_new_from_values(ncols as libc::c_long, buf.as_ptr());
            rb_obj_freeze(ary);
            ary
        } else {
            let ary = rb_ary_new_capa(ncols as libc::c_long);
            for i in 0..ncols {
                rb_ary_push(ary, self.column_value_rb(i as c_int));
            }
            rb_obj_freeze(ary);
            ary
        }
    }
    #[inline(always)]
    pub(crate) unsafe fn column_value_rb(&self, col: c_int) -> VALUE {
        // Wave 36: Single `column_value` call (1 db mutex lock instead of 3!),
        // followed by 100% lock-free `sqlite3_value_*` reads.
        let v = self.column_value(col);
        if v.is_null() {
            return QNIL;
        }
        match self.value_type(v) {
            SQLITE_NULL => QNIL,
            SQLITE_INTEGER => {
                let n = self.value_int64(v);
                if n >= -(1i64 << 62) && n < (1i64 << 62) {
                    long2fix(n)
                } else {
                    rb_ll2inum(n)
                }
            }
            SQLITE_TEXT => {
                let (p, len) = self.value_text_bytes(v);
                let s = if p.is_null() || len <= 0 {
                    rb_utf8_str_new(c"".as_ptr(), 0)
                } else {
                    rb_utf8_str_new(p as *const c_char, len as libc::c_long)
                };
                rb_obj_freeze(s);
                s
            }
            SQLITE_FLOAT => rb_float_new(self.value_double(v)),
            SQLITE_BLOB => {
                let (p, len) = self.value_blob_bytes(v);
                let s = if p.is_null() || len <= 0 {
                    rb_str_new(c"".as_ptr(), 0)
                } else {
                    rb_str_new(p as *const c_char, len as libc::c_long)
                };
                rb_obj_freeze(s);
                s
            }
            _ => QNIL,
        }
    }
    /// Wave 61: Same as `column_value_rb`, but returns unfrozen (mutable) strings
    /// matching `sqlite3` gem `Statement#to_a` semantics for `Db._fetch_rows`.
    #[inline(always)]
    pub(crate) unsafe fn column_value_mutable_rb(&self, col: c_int) -> VALUE {
        let v = self.column_value(col);
        if v.is_null() {
            return QNIL;
        }
        match self.value_type(v) {
            SQLITE_NULL => QNIL,
            SQLITE_INTEGER => {
                let n = self.value_int64(v);
                if n >= -(1i64 << 62) && n < (1i64 << 62) {
                    long2fix(n)
                } else {
                    rb_ll2inum(n)
                }
            }
            SQLITE_TEXT => {
                let (p, len) = self.value_text_bytes(v);
                if p.is_null() || len <= 0 {
                    rb_utf8_str_new(c"".as_ptr(), 0)
                } else {
                    rb_utf8_str_new(p as *const c_char, len as libc::c_long)
                }
            }
            SQLITE_FLOAT => rb_float_new(self.value_double(v)),
            SQLITE_BLOB => {
                let (p, len) = self.value_blob_bytes(v);
                if p.is_null() || len <= 0 {
                    rb_str_new(c"".as_ptr(), 0)
                } else {
                    rb_str_new(p as *const c_char, len as libc::c_long)
                }
            }
            _ => QNIL,
        }
    }
}

#[inline]
pub(crate) unsafe fn direct_sqlite_stmt(stmt_rb: VALUE) -> Option<DirectStmt> {
    if !DIRECT_SQLITE_READY.load(Ordering::Relaxed)
        || ANY_DB_HAS_RB_CB.load(Ordering::Relaxed)
        || rubun_shim_has_default_internal_enc() != 0
    {
        return None;
    }
    if rubun_shim_typeddata_type(stmt_rb) != PROBED_STMT_TYPE {
        return None;
    }
    let ctx = rubun_shim_typeddata_data(stmt_rb) as *mut u8;
    if ctx.is_null() {
        return None;
    }
    let st = *(ctx as *const *mut c_void);
    let db = *(ctx.add(std::mem::size_of::<*mut c_void>()) as *const *mut c_void);
    if st.is_null() || db.is_null() {
        return None;
    }
    let done_ptr = ctx.add(PROBED_DONE_OFFSET) as *mut c_int;
    if *done_ptr != 0 {
        return None;
    }
    Some(DirectStmt {
        api: &*DIRECT_API,
        st,
        done_ptr,
    })
}

/// Like `direct_sqlite_stmt`, but also accepts statements whose `*done_ptr != 0`
/// and does not require `ANY_DB_HAS_RB_CB == false` (safe ONLY for non-stepping
/// in-memory `sqlite3_stmt` operations: `reset`, `clear_bindings`, `bind_*`).
#[inline]
pub(crate) unsafe fn direct_sqlite_stmt_any_done(stmt_rb: VALUE) -> Option<DirectStmt> {
    if !DIRECT_SQLITE_READY.load(Ordering::Relaxed)
        || rubun_shim_has_default_internal_enc() != 0
    {
        return None;
    }
    if rubun_shim_typeddata_type(stmt_rb) != PROBED_STMT_TYPE {
        return None;
    }
    let ctx = rubun_shim_typeddata_data(stmt_rb) as *mut u8;
    if ctx.is_null() {
        return None;
    }
    let st = *(ctx as *const *mut c_void);
    let db = *(ctx.add(std::mem::size_of::<*mut c_void>()) as *const *mut c_void);
    if st.is_null() || db.is_null() {
        return None;
    }
    let done_ptr = ctx.add(PROBED_DONE_OFFSET) as *mut c_int;
    Some(DirectStmt {
        api: &*DIRECT_API,
        st,
        done_ptr,
    })
}

#[inline]
pub(crate) fn direct_sqlite_ready() -> bool {
    DIRECT_SQLITE_READY.load(Ordering::Relaxed)
}

unsafe extern "C" fn rubun_sq3_mark_rb_cb(_self: VALUE) -> VALUE {
    ANY_DB_HAS_RB_CB.store(true, Ordering::Relaxed);
    QNIL
}

unsafe extern "C" fn rubun_sq3_probe_direct(_self: VALUE, stmt_rb: VALUE) -> VALUE {
    if std::env::var_os("RUBUN_DISABLE_DIRECT_SQLITE").is_some() {
        return QFALSE;
    }
    let Some(ext_path) = materialize_sqlite_ext() else {
        return QFALSE;
    };
    let mut cpath = Vec::with_capacity(ext_path.len() + 1);
    cpath.extend_from_slice(ext_path.as_bytes());
    cpath.push(0);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let handle = {
        let h = libc::dlopen(cpath.as_ptr() as *const c_char, libc::RTLD_NOLOAD | libc::RTLD_NOW);
        if h.is_null() {
            libc::dlopen(cpath.as_ptr() as *const c_char, libc::RTLD_NOW | libc::RTLD_LOCAL)
        } else {
            h
        }
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let handle: *mut c_void = ptr::null_mut();
    if handle.is_null() {
        return QFALSE;
    }
    let sym = libc::dlsym(handle, c"rubun_sqlite_ext_api".as_ptr());
    if sym.is_null() {
        return QFALSE;
    }
    let getter: unsafe extern "C" fn() -> *const Sqlite3ApiRoutines = std::mem::transmute(sym);
    let api_ptr = getter();
    if api_ptr.is_null() {
        return QFALSE;
    }
    let api = &*api_ptr;
    if api.step.is_none()
        || api.reset.is_none()
        || api.clear_bindings.is_none()
        || api.bind_blob.is_none()
        || api.bind_double.is_none()
        || api.bind_int64.is_none()
        || api.bind_null.is_none()
        || api.bind_text.is_none()
        || api.bind_parameter_count.is_none()
        || api.column_count.is_none()
        || api.column_type.is_none()
        || api.column_value.is_none()
        || api.column_int64.is_none()
        || api.column_double.is_none()
        || api.column_text.is_none()
        || api.column_bytes.is_none()
        || api.column_blob.is_none()
        || api.column_name.is_none()
        || api.value_type.is_none()
        || api.value_int64.is_none()
        || api.value_double.is_none()
        || api.value_text.is_none()
        || api.value_bytes.is_none()
        || api.value_blob.is_none()
        || api.stmt_readonly.is_none()
    {
        return QFALSE;
    }

    let dtype = rubun_shim_typeddata_type(stmt_rb);
    let ctx = rubun_shim_typeddata_data(stmt_rb) as *mut u8;
    if dtype.is_null() || ctx.is_null() {
        return QFALSE;
    }
    let st = *(ctx as *const *mut c_void);
    let db = *(ctx.add(std::mem::size_of::<*mut c_void>()) as *const *mut c_void);
    if st.is_null() || db.is_null() {
        return QFALSE;
    }
    // Verify SQLite statement is the exact probe SELECT 42 AS a, 'hello' AS b, 3.5 AS c, NULL AS d
    if (api.column_count.unwrap_unchecked())(st) != 4 {
        return QFALSE;
    }
    if (api.bind_parameter_count.unwrap_unchecked())(st) != 0 {
        return QFALSE;
    }
    if (api.stmt_readonly.unwrap_unchecked())(st) == 0 {
        return QFALSE;
    }
    let cname0 = (api.column_name.unwrap_unchecked())(st, 0);
    if cname0.is_null() || libc::strcmp(cname0, c"a".as_ptr()) != 0 {
        return QFALSE;
    }
    if let Some(dt_fn) = api.column_decltype {
        // Expression `SELECT 42 AS a` has NULL declared column type; sanity-check slot 25
        if !dt_fn(st, 0).is_null() {
            return QFALSE;
        }
    }

    // Dynamically discover done_p offset (expected: 2 * sizeof(void*) = 16 on 64-bit)
    let id_step = rb_intern(c"step".as_ptr());
    let id_reset = rb_intern(c"reset!".as_ptr());
    let id_done_p = rb_intern(c"done?".as_ptr());
    let ptr_sz = std::mem::size_of::<*mut c_void>();
    let candidate_offsets: [usize; 3] = [ptr_sz * 2, ptr_sz * 2 + 4, ptr_sz * 3];
    let mut snap0 = [0i32; 3];
    for (k, &off) in candidate_offsets.iter().enumerate() {
        snap0[k] = *(ctx.add(off) as *const c_int);
    }
    let row1 = rb_funcallv(stmt_rb, id_step, 0, ptr::null());
    if !exact_ary_p(row1) || rarray_len(row1) != 4 {
        return QFALSE;
    }
    let mut snap1 = [0i32; 3];
    for (k, &off) in candidate_offsets.iter().enumerate() {
        snap1[k] = *(ctx.add(off) as *const c_int);
    }
    let row2 = rb_funcallv(stmt_rb, id_step, 0, ptr::null());
    if !nil_p(row2) {
        return QFALSE;
    }
    let mut snap2 = [0i32; 3];
    for (k, &off) in candidate_offsets.iter().enumerate() {
        snap2[k] = *(ctx.add(off) as *const c_int);
    }
    let _ = rb_funcallv(stmt_rb, id_reset, 0, ptr::null());
    let mut snap3 = [0i32; 3];
    for (k, &off) in candidate_offsets.iter().enumerate() {
        snap3[k] = *(ctx.add(off) as *const c_int);
    }
    let mut found_off: Option<usize> = None;
    for (k, &off) in candidate_offsets.iter().enumerate() {
        if snap0[k] == 0 && snap1[k] == 0 && snap2[k] == 1 && snap3[k] == 0 {
            if found_off.is_some() {
                return QFALSE; // Ambiguous
            }
            found_off = Some(off);
        }
    }
    let Some(done_off) = found_off else {
        return QFALSE;
    };

    // Exercise direct C step + column_* + mark_done + reset end-to-end
    if (api.step.unwrap_unchecked())(st) != SQLITE_ROW {
        return QFALSE;
    }
    if (api.column_type.unwrap_unchecked())(st, 0) != SQLITE_INTEGER
        || (api.column_int64.unwrap_unchecked())(st, 0) != 42
    {
        return QFALSE;
    }
    if (api.column_type.unwrap_unchecked())(st, 1) != SQLITE_TEXT {
        return QFALSE;
    }
    let tp = (api.column_text.unwrap_unchecked())(st, 1);
    let tn = (api.column_bytes.unwrap_unchecked())(st, 1);
    if tp.is_null() || tn != 5 || std::slice::from_raw_parts(tp, 5) != b"hello" {
        return QFALSE;
    }
    if (api.column_type.unwrap_unchecked())(st, 2) != SQLITE_FLOAT
        || ((api.column_double.unwrap_unchecked())(st, 2) - 3.5).abs() > 1e-12
    {
        return QFALSE;
    }
    if (api.column_type.unwrap_unchecked())(st, 3) != SQLITE_NULL {
        return QFALSE;
    }
    // Wave 36: Also verify lock-free sqlite3_column_value + sqlite3_value_* slots end-to-end
    let v0 = (api.column_value.unwrap_unchecked())(st, 0);
    let v1 = (api.column_value.unwrap_unchecked())(st, 1);
    let v2 = (api.column_value.unwrap_unchecked())(st, 2);
    let v3 = (api.column_value.unwrap_unchecked())(st, 3);
    if v0.is_null() || v1.is_null() || v2.is_null() || v3.is_null() {
        return QFALSE;
    }
    if (api.value_type.unwrap_unchecked())(v0) != SQLITE_INTEGER
        || (api.value_int64.unwrap_unchecked())(v0) != 42
    {
        return QFALSE;
    }
    if (api.value_type.unwrap_unchecked())(v1) != SQLITE_TEXT {
        return QFALSE;
    }
    let vtp = (api.value_text.unwrap_unchecked())(v1);
    let vtn = (api.value_bytes.unwrap_unchecked())(v1);
    if vtp.is_null() || vtn != 5 || std::slice::from_raw_parts(vtp, 5) != b"hello" {
        return QFALSE;
    }
    if (api.value_type.unwrap_unchecked())(v2) != SQLITE_FLOAT
        || ((api.value_double.unwrap_unchecked())(v2) - 3.5).abs() > 1e-12
    {
        return QFALSE;
    }
    if (api.value_type.unwrap_unchecked())(v3) != SQLITE_NULL {
        return QFALSE;
    }
    if (api.step.unwrap_unchecked())(st) != SQLITE_DONE {
        return QFALSE;
    }
    *(ctx.add(done_off) as *mut c_int) = 1;
    if !rtest(rb_funcallv(stmt_rb, id_done_p, 0, ptr::null())) {
        return QFALSE;
    }
    let _ = (api.reset.unwrap_unchecked())(st);
    *(ctx.add(done_off) as *mut c_int) = 0;
    if rtest(rb_funcallv(stmt_rb, id_done_p, 0, ptr::null())) {
        return QFALSE;
    }

    DIRECT_API = api_ptr;
    PROBED_STMT_TYPE = dtype;
    PROBED_DONE_OFFSET = done_off;
    DIRECT_SQLITE_READY.store(true, Ordering::Release);
    QTRUE
}

static SQLITE_EXT_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/librubun_sqlite_ext.bin"));
static SQLITE_EXT_PATH: OnceLock<Option<String>> = OnceLock::new();

fn materialize_sqlite_ext() -> Option<&'static str> {
    SQLITE_EXT_PATH
        .get_or_init(|| {
            if std::env::var_os("RUBUN_DISABLE_SQLITE_LIKE").is_some() {
                return None;
            }
            if SQLITE_EXT_BYTES.is_empty() {
                return None;
            }
            // Compute FNV-1a 64-bit hash of extension bytes for filename
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in SQLITE_EXT_BYTES {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
            let tmp = std::env::temp_dir();

            #[cfg(unix)]
            let dir: PathBuf = {
                use std::os::unix::fs::{DirBuilderExt, MetadataExt};
                let euid = unsafe { libc::geteuid() };
                let candidate = tmp.join(format!("rubun_ext_u{}", euid));
                let _ = fs::DirBuilder::new().mode(0o700).create(&candidate);
                let trusted = match fs::symlink_metadata(&candidate) {
                    Ok(m) => m.is_dir() && m.uid() == euid && (m.mode() & 0o077) == 0,
                    Err(_) => false,
                };
                if trusted {
                    candidate
                } else {
                    // Untrusted/pre-created dir in /tmp: create an exclusive per-PID 0700 private dir.
                    let mut picked: Option<PathBuf> = None;
                    let pid = std::process::id();
                    for attempt in 0u32..32 {
                        let uniq = tmp.join(format!("rubun_ext_{}_{}_{:08x}", euid, pid, h as u32 ^ attempt));
                        if fs::DirBuilder::new().mode(0o700).create(&uniq).is_ok() {
                            if let Ok(m) = fs::symlink_metadata(&uniq) {
                                if m.is_dir() && m.uid() == euid && (m.mode() & 0o077) == 0 {
                                    picked = Some(uniq);
                                    break;
                                }
                            }
                        }
                    }
                    picked?
                }
            };
            #[cfg(not(unix))]
            let dir: PathBuf = tmp;

            let final_path: PathBuf = dir.join(format!("rubun_sqlite_ext_{:016x}.{}", h, ext));

            // Verify existing file strictly: no symlink, owned by euid, not group/world-writable, exact byte match!
            let existing_valid = {
                #[cfg(unix)]
                {
                    use std::io::Read;
                    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                    match fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&final_path)
                    {
                        Ok(mut f) => match f.metadata() {
                            Ok(m) if m.is_file()
                                && m.uid() == unsafe { libc::geteuid() }
                                && (m.mode() & 0o022) == 0
                                && m.len() == SQLITE_EXT_BYTES.len() as u64 =>
                            {
                                let mut buf = Vec::with_capacity(SQLITE_EXT_BYTES.len());
                                f.read_to_end(&mut buf).is_ok() && buf.as_slice() == SQLITE_EXT_BYTES
                            }
                            _ => false,
                        },
                        Err(_) => false,
                    }
                }
                #[cfg(not(unix))]
                {
                    fs::read(&final_path).map(|b| b.as_slice() == SQLITE_EXT_BYTES).unwrap_or(false)
                }
            };

            if !existing_valid {
                let stage_path = dir.join(format!(
                    "rubun_sqlite_ext_{:016x}_{}_{}.tmp",
                    h,
                    std::process::id(),
                    unsafe { libc::pthread_self() as usize }
                ));
                let write_ok = {
                    #[cfg(unix)]
                    {
                        use std::io::Write;
                        use std::os::unix::fs::OpenOptionsExt;
                        let _ = fs::remove_file(&stage_path);
                        match fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o700)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(&stage_path)
                        {
                            Ok(mut f) => f.write_all(SQLITE_EXT_BYTES).is_ok(),
                            Err(_) => false,
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        fs::write(&stage_path, SQLITE_EXT_BYTES).is_ok()
                    }
                };
                if !write_ok {
                    let _ = fs::remove_file(&stage_path);
                    return None;
                }
                if fs::rename(&stage_path, &final_path).is_err() {
                    let _ = fs::remove_file(&stage_path);
                    return None;
                }
                // Re-verify final_path after rename before returning for dlopen
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let ok = match fs::symlink_metadata(&final_path) {
                        Ok(m) => {
                            m.is_file()
                                && m.uid() == unsafe { libc::geteuid() }
                                && (m.mode() & 0o022) == 0
                                && m.len() == SQLITE_EXT_BYTES.len() as u64
                        }
                        Err(_) => false,
                    };
                    if !ok {
                        return None;
                    }
                }
            }
            final_path.to_str().map(|s| s.to_string())
        })
        .as_deref()
}

unsafe extern "C" fn rubun_rb_sqlite_ext_path(_self: VALUE) -> VALUE {
    match materialize_sqlite_ext() {
        Some(p) => rb_utf8_str_new(p.as_ptr() as *const libc::c_char, p.len() as libc::c_long),
        None => QNIL,
    }
}

pub unsafe fn rubun_install_fast_sqlite() {
    static mut INSTALLED: bool = false;
    if INSTALLED {
        return;
    }
    if std::env::var_os("RUBUN_DISABLE_SQLITE_LIKE").is_some() {
        INSTALLED = true;
        return;
    }
    let id_sq3 = rb_intern(c"SQLite3".as_ptr());
    if rb_const_defined_at(rb_cObject, id_sq3) == 0 || !nil_p(rb_autoload_p(rb_cObject, id_sq3)) {
        return;
    }
    let m_sq3 = rb_const_get_at(rb_cObject, id_sq3);
    let id_db = rb_intern(c"Database".as_ptr());
    if !rb_type_p(m_sq3, RUBY_T_MODULE)
        || rb_const_defined_at(m_sq3, id_db) == 0
        || !nil_p(rb_autoload_p(m_sq3, id_db))
    {
        return;
    }
    if materialize_sqlite_ext().is_none() {
        INSTALLED = true;
        return;
    }
    INSTALLED = true;

    ID_TH_SQ3_BHT_EXC59 = rb_intern(c"__rubun_sq3_bht_exc".as_ptr());

    let m_rubun = rb_define_module(c"Rubun".as_ptr());
    rb_define_singleton_method(
        m_rubun,
        c"__sqlite_ext_path".as_ptr(),
        rubun_rb_sqlite_ext_path as *const c_void,
        0,
    );
    rb_define_singleton_method(
        m_rubun,
        c"__sq3_probe_direct".as_ptr(),
        rubun_sq3_probe_direct as *const c_void,
        1,
    );
    rb_define_singleton_method(
        m_rubun,
        c"__sq3_mark_rb_cb".as_ptr(),
        rubun_sq3_mark_rb_cb as *const c_void,
        0,
    );
    rb_define_singleton_method(
        m_rubun,
        c"__sq3_direct_step_active?".as_ptr(),
        rubun_sq3_direct_step_active59 as *const c_void,
        0,
    );
    install_sqlite_conn_pool(m_rubun);

    let _ = ptr::null::<c_void>();
    rb_eval_string(
        cr#"if defined?(::SQLite3::Database) && !defined?(::Rubun::SqliteLikeInstalled)
  ::Rubun.const_set(:SqliteLikeInstalled, true)
  begin
    path = ::Rubun.__sqlite_ext_path
    if path
      # Load ONCE on a throwaway :memory: DB: rubun_sqlite3_like_init registers
      # sqlite3_auto_extension() and returns SQLITE_OK_LOAD_PERMANENTLY so every
      # future SQLite3::Database.new (including across forked workers) gets SIMD
      # LIKE in <1us inside C with zero per-connection dlopen() or Ruby wrapper!
      probe = ::SQLite3::Database.new(":memory:")
      begin
        if probe.respond_to?(:enable_load_extension) && probe.respond_to?(:load_extension)
          probe.enable_load_extension(true)
          probe.load_extension(path)
          probe.enable_load_extension(false)
          if defined?(::Db)
            # Self-verifying direct C libsqlite3 probe on the same :memory: DB (standalone Db runtime only)
            p_stmt = probe.prepare("SELECT 42 AS a, 'hello' AS b, 3.5 AS c, NULL AS d")
            begin
              ::Rubun.__sq3_probe_direct(p_stmt)
            ensure
              p_stmt.close rescue nil
            end
          end
        end
      ensure
        probe.close rescue nil
      end
      # Track if ANY SQLite3::Database registers custom Ruby callbacks/hooks/timeout (only when direct Db drain is active).
      # Stock `sqlite3/database.rb#busy_handler_timeout=` installs a non-raising sleep/deadline
      # busy_handler (returning false -> SQLITE_BUSY on timeout, handled safely by DirectStmt fallback),
      # so exempt stock busy_handler_timeout= while still guarding all custom user busy_handler blocks.
      if defined?(::Db) && !defined?(::Rubun::SqliteCallbackGuard)
        module ::Rubun::SqliteCallbackGuard
          if ::SQLite3::Database.method_defined?(:busy_handler_timeout=)
            _bht_loc = ::SQLite3::Database.instance_method(:busy_handler_timeout=).source_location
            if _bht_loc && _bht_loc[0].to_s.end_with?("sqlite3/database.rb")
              define_method(:busy_handler_timeout=) do |ms|
                timeout_seconds = ms.fdiv(1000)
                _prev = Thread.current[:__rubun_in_bht]
                Thread.current[:__rubun_in_bht] = true
                begin
                  busy_handler do |count|
                    begin
                      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                      if count.zero?
                        @timeout_deadline = now + timeout_seconds
                        true
                      elsif now > @timeout_deadline
                        false
                      else
                        sleep(0.001)
                        true
                      end
                    rescue ::Exception => e
                      if ::Rubun.__sq3_direct_step_active?
                        Thread.current[:__rubun_sq3_bht_exc] = e
                        false
                      else
                        raise e
                      end
                    end
                  end
                ensure
                  Thread.current[:__rubun_in_bht] = _prev
                end
              end
            end
          end
          %i[define_function define_function_with_flags define_aggregator define_aggregator2
             collation trace busy_handler progress_handler statement_timeout=
             wal_hook update_hook commit_hook rollback_hook].each do |m|
            next unless ::SQLite3::Database.method_defined?(m)
            if m == :busy_handler
              define_method(m) do |*a, **kw, &b|
                ::Rubun.__sq3_mark_rb_cb unless Thread.current[:__rubun_in_bht]
                kw.empty? ? super(*a, &b) : super(*a, **kw, &b)
              end
            else
              define_method(m) do |*a, **kw, &b|
                ::Rubun.__sq3_mark_rb_cb
                kw.empty? ? super(*a, &b) : super(*a, **kw, &b)
              end
            end
          end
        end
        ::SQLite3::Database.prepend(::Rubun::SqliteCallbackGuard)
      end
      # Also attach to any already-open ActiveRecord SQLite3 pool connections (no ObjectSpace heap scan!)
      if defined?(::ActiveRecord::Base) && ::ActiveRecord::Base.respond_to?(:connection_handler)
        ::ActiveRecord::Base.connection_handler.all_connection_pools.each do |pool|
          conns = pool.instance_variable_get(:@connections) rescue nil
          next unless conns.is_a?(Array)
          conns.each do |ar_conn|
            raw = ar_conn.instance_variable_get(:@raw_connection) rescue nil
            next unless raw.is_a?(::SQLite3::Database) && !(raw.closed? rescue true)
            begin
              raw.enable_load_extension(true)
              raw.load_extension(path)
            rescue StandardError
            ensure
              raw.enable_load_extension(false) rescue nil
            end
          end
        end
      end
    end
  rescue StandardError
  end
end
"#
        .as_ptr(),
    );
}

/* ============================================================================
 * POSIX-Inode-Verified, Fork-Safe SQLite3::Database Connection Recycler
 *
 * Avoids repeating SQLite file-open + WAL -shm mmap initialization (~350us) on
 * short-lived filesystem SQLite3::Database handles while preserving strict
 * semantic safety:
 *   - Verifies POSIX (st_dev, st_ino) on every checkout so deleted/replaced DB
 *     files never reuse stale handles.
 *   - Discards inherited handles across fork() (checks libc::getpid()).
 *   - Refuses pooling on :memory:, file: URIs, custom functions/collations/
 *     aggregators/traces/busy_handlers/extensions, open transactions, or
 *     TEMP/ATTACH/DETACH SQL statements.
 *   - Resets authorizer, results_as_hash, and busy_timeout on checkin, reports
 *     `closed? == true` while parked, drains matching paths on FileUtils.rm_rf,
 *     and closes all parked handles at process exit.
 * Opt-out: RUBUN_DISABLE_SQLITE_POOL=1.
 * ============================================================================ */

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: i64,
    mode: u32,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

struct ParkedSqlite {
    path: String,
    readonly: bool,
    ident: FileIdentity,
    pid: i32,
    db: VALUE,
    pin_slot: usize,
}

const SQ3_POOL_MAX: usize = 8;
const SQ3_POOL_PER_KEY: usize = 2;
static SQ3_POOL: Mutex<Vec<ParkedSqlite>> = Mutex::new(Vec::new());
static SQ3_POOL_LEN: AtomicUsize = AtomicUsize::new(0);
static mut SQ3_PIN_ARY: VALUE = QNIL;
static mut SQ3_PIN_USED: u8 = 0;
static mut ID_SQ3_ORIG_CLOSE: ID = 0;

unsafe fn sq3_pin_alloc(db: VALUE) -> Option<usize> {
    if nil_p(SQ3_PIN_ARY) {
        SQ3_PIN_ARY = rb_ary_new_capa(SQ3_POOL_MAX as libc::c_long);
        for _ in 0..SQ3_POOL_MAX {
            rb_ary_push(SQ3_PIN_ARY, QNIL);
        }
        rb_gc_register_mark_object(SQ3_PIN_ARY);
    }
    for slot in 0..SQ3_POOL_MAX {
        if (SQ3_PIN_USED & (1u8 << slot)) == 0 {
            SQ3_PIN_USED |= 1u8 << slot;
            rb_ary_store(SQ3_PIN_ARY, slot as libc::c_long, db);
            return Some(slot);
        }
    }
    None
}

unsafe fn sq3_pin_free(slot: usize) {
    if slot < SQ3_POOL_MAX {
        SQ3_PIN_USED &= !(1u8 << slot);
        if !nil_p(SQ3_PIN_ARY) {
            rb_ary_store(SQ3_PIN_ARY, slot as libc::c_long, QNIL);
        }
    }
}

#[inline]
unsafe fn stat_file_ident(path_bytes: &[u8]) -> Option<FileIdentity> {
    if path_bytes.is_empty() || path_bytes.contains(&0) {
        return None;
    }
    let mut cbuf = Vec::with_capacity(path_bytes.len() + 1);
    cbuf.extend_from_slice(path_bytes);
    cbuf.push(0);
    let mut st: libc::stat = std::mem::zeroed();
    if libc::stat(cbuf.as_ptr() as *const c_char, &mut st) != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    Some(FileIdentity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: st.st_size as i64,
        mode: st.st_mode as u32,
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: st.st_mtime_nsec as i64,
        ctime_sec: st.st_ctime as i64,
        ctime_nsec: st.st_ctime_nsec as i64,
    })
}

unsafe fn real_close_db(db: VALUE) {
    if !nil_p(db) && ID_SQ3_ORIG_CLOSE != 0 {
        let mut state: c_int = 0;
        unsafe extern "C" fn cb(v: VALUE) -> VALUE {
            rb_funcallv(v, ID_SQ3_ORIG_CLOSE, 0, ptr::null())
        }
        rb_protect(cb, db, &mut state);
        if state != 0 {
            rb_set_errinfo(QNIL);
        }
    }
}

pub unsafe fn drain_pool_for_prefix(prefix_bytes: &[u8]) {
    if SQ3_POOL_LEN.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Ok(prefix) = std::str::from_utf8(prefix_bytes) else {
        return;
    };
    if prefix.is_empty() {
        return;
    }
    let pid = libc::getpid();
    let mut to_close = Vec::new();
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        let mut i = 0;
        while i < pool.len() {
            let matches = pool[i].pid != pid
                || pool[i].path == prefix
                || pool[i].path.starts_with(prefix);
            if matches {
                let item = pool.remove(i);
                sq3_pin_free(item.pin_slot);
                if item.pid == pid {
                    to_close.push(item.db);
                }
            } else {
                i += 1;
            }
        }
        SQ3_POOL_LEN.store(pool.len(), Ordering::Relaxed);
    }
    for db in to_close {
        real_close_db(db);
    }
}

unsafe extern "C" fn rubun_sq3_checkout(_self: VALUE, path_v: VALUE, ro_v: VALUE) -> VALUE {
    if SQ3_POOL_LEN.load(Ordering::Relaxed) == 0 || !exact_str_p(path_v) {
        return QNIL;
    }
    let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
    let Ok(path_s) = std::str::from_utf8(pb) else {
        return QNIL;
    };
    let ro = rtest(ro_v);
    let cur_ident = stat_file_ident(pb);
    let pid = libc::getpid();
    let mut stale_to_close = Vec::new();
    let mut hit: VALUE = QNIL;
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        let mut i = 0;
        while i < pool.len() {
            if pool[i].pid != pid {
                let old = pool.remove(i);
                sq3_pin_free(old.pin_slot);
                continue;
            }
            if pool[i].path == path_s {
                let valid = cur_ident.is_some_and(|ci| pool[i].ident == ci);
                if !valid {
                    let old = pool.remove(i);
                    sq3_pin_free(old.pin_slot);
                    stale_to_close.push(old.db);
                    continue;
                }
                if nil_p(hit) && pool[i].readonly == ro {
                    let item = pool.remove(i);
                    sq3_pin_free(item.pin_slot);
                    hit = item.db;
                    continue;
                }
            }
            i += 1;
        }
        SQ3_POOL_LEN.store(pool.len(), Ordering::Relaxed);
    }
    for db in stale_to_close {
        real_close_db(db);
    }
    hit
}

unsafe extern "C" fn rubun_sq3_checkin(_self: VALUE, db: VALUE, path_v: VALUE, ro_v: VALUE) -> VALUE {
    if !exact_str_p(path_v) || nil_p(db) {
        return QFALSE;
    }
    let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
    let Ok(path_s) = std::str::from_utf8(pb) else {
        return QFALSE;
    };
    let Some(ident) = stat_file_ident(pb) else {
        return QFALSE;
    };
    let ro = rtest(ro_v);
    let pid = libc::getpid();
    let mut evicted = Vec::new();
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        // Drop any forked parent entries first
        let mut idx = 0;
        while idx < pool.len() {
            if pool[idx].pid != pid {
                let old = pool.remove(idx);
                sq3_pin_free(old.pin_slot);
            } else {
                idx += 1;
            }
        }
        let same_key = pool
            .iter()
            .filter(|e| e.ident.dev == ident.dev && e.ident.ino == ident.ino && e.readonly == ro)
            .count();
        if same_key >= SQ3_POOL_PER_KEY {
            return QFALSE;
        }
        while pool.len() >= SQ3_POOL_MAX {
            let old = pool.remove(0);
            sq3_pin_free(old.pin_slot);
            evicted.push(old.db);
        }
        let Some(pin_slot) = sq3_pin_alloc(db) else {
            return QFALSE;
        };
        pool.push(ParkedSqlite {
            path: path_s.to_string(),
            readonly: ro,
            ident,
            pid,
            db,
            pin_slot,
        });
        SQ3_POOL_LEN.store(pool.len(), Ordering::Relaxed);
    }
    for old in evicted {
        real_close_db(old);
    }
    QTRUE
}

unsafe extern "C" fn rubun_sq3_drain_all(_self: VALUE) -> VALUE {
    let pid = libc::getpid();
    let mut to_close = Vec::new();
    {
        let mut pool = SQ3_POOL.lock().unwrap();
        for item in pool.drain(..) {
            sq3_pin_free(item.pin_slot);
            if item.pid == pid {
                to_close.push(item.db);
            }
        }
        SQ3_POOL_LEN.store(0, Ordering::Relaxed);
    }
    for db in to_close {
        real_close_db(db);
    }
    QNIL
}

unsafe extern "C" fn rubun_sq3_drain_path(_self: VALUE, path_v: VALUE) -> VALUE {
    if exact_str_p(path_v) {
        let pb = std::slice::from_raw_parts(rstring_ptr(path_v), rstring_len(path_v) as usize);
        drain_pool_for_prefix(pb);
    }
    QNIL
}

unsafe extern "C" fn rubun_sq3_sql_is_dirty(_self: VALUE, sql_v: VALUE) -> VALUE {
    if !exact_str_p(sql_v) {
        return QFALSE;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(sql_v), rstring_len(sql_v) as usize);
    let len = bytes.len();
    if len < 4 {
        return QFALSE;
    }
    // Scan ASCII words case-insensitively. Any DDL/DML/transaction/TEMP/ATTACH/DETACH
    // or connection-scoped PRAGMA assignment marks the connection dirty so write/DDL
    // connections close immediately (flushing/checkpointing WAL) and only clean read
    // connections are recycled.
    let mut i = 0usize;
    let mut has_pragma = false;
    let mut has_eq = false;
    let mut pragma_safe = false;
    while i < len {
        let b = bytes[i];
        if b == b'=' {
            has_eq = true;
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let w = &bytes[start..i];
            match w.len() {
                4 if w.eq_ignore_ascii_case(b"temp") || w.eq_ignore_ascii_case(b"drop") => {
                    return QTRUE;
                }
                5 if w.eq_ignore_ascii_case(b"alter") || w.eq_ignore_ascii_case(b"begin") => {
                    return QTRUE;
                }
                6 if w.eq_ignore_ascii_case(b"insert")
                    || w.eq_ignore_ascii_case(b"update")
                    || w.eq_ignore_ascii_case(b"delete")
                    || w.eq_ignore_ascii_case(b"create")
                    || w.eq_ignore_ascii_case(b"vacuum")
                    || w.eq_ignore_ascii_case(b"commit")
                    || w.eq_ignore_ascii_case(b"attach")
                    || w.eq_ignore_ascii_case(b"detach") =>
                {
                    return QTRUE;
                }
                6 if w.eq_ignore_ascii_case(b"pragma") => {
                    has_pragma = true;
                }
                7 if w.eq_ignore_ascii_case(b"replace")
                    || w.eq_ignore_ascii_case(b"reindex")
                    || w.eq_ignore_ascii_case(b"analyze")
                    || w.eq_ignore_ascii_case(b"release") =>
                {
                    return QTRUE;
                }
                8 if w.eq_ignore_ascii_case(b"rollback") => return QTRUE,
                9 if w.eq_ignore_ascii_case(b"temporary")
                    || w.eq_ignore_ascii_case(b"savepoint") =>
                {
                    return QTRUE;
                }
                12 if has_pragma
                    && (w.eq_ignore_ascii_case(b"journal_mode")
                        || w.eq_ignore_ascii_case(b"busy_timeout")) =>
                {
                    pragma_safe = true;
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }
    if has_pragma && has_eq && !pragma_safe {
        return QTRUE;
    }
    QFALSE
}

unsafe fn install_sqlite_conn_pool(m_rubun: VALUE) {
    if std::env::var_os("RUBUN_DISABLE_SQLITE_POOL").is_some() {
        return;
    }
    ID_SQ3_ORIG_CLOSE = rb_intern(c"_rubun_sq3_real_close!".as_ptr());
    rb_define_singleton_method(m_rubun, c"__sq3_checkout".as_ptr(), rubun_sq3_checkout as *const c_void, 2);
    rb_define_singleton_method(m_rubun, c"__sq3_checkin".as_ptr(), rubun_sq3_checkin as *const c_void, 3);
    rb_define_singleton_method(m_rubun, c"__sq3_drain_all".as_ptr(), rubun_sq3_drain_all as *const c_void, 0);
    rb_define_singleton_method(m_rubun, c"__sq3_drain_path".as_ptr(), rubun_sq3_drain_path as *const c_void, 1);
    rb_define_singleton_method(m_rubun, c"__sq3_sql_is_dirty".as_ptr(), rubun_sq3_sql_is_dirty as *const c_void, 1);

    rb_eval_string(
        cr#"if defined?(::SQLite3::Database) && !defined?(::Rubun::SqlitePoolInstalled)
  ::Rubun.const_set(:SqlitePoolInstalled, true)

  # Extended ONLY onto short-lived poolable SQLite3::Database instances created via
  # SQLite3::Database.new(path[, readonly:, results_as_hash:]).
  # Long-lived connections (e.g. ActiveRecord pool connections opened with flags:)
  # are never extended and incur zero wrapper overhead.
  module ::Rubun::SqlitePooledInstance
    def closed?
      return true if @__rubun_sq3_pooled
      super
    end

    def authorizer=(val)
      @__rubun_sq3_auth_set = !val.nil?
      super
    end

    def _rubun_sq3_real_close!
      @__rubun_sq3_pooled = false
      @__rubun_sq3_dirty = true
      close
    end

    ruby2_keywords def execute(sql, *args, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      if !@__rubun_sq3_dirty && sql.is_a?(String) && ::Rubun.__sq3_sql_is_dirty(sql)
        @__rubun_sq3_dirty = true
      end
      super
    end

    def prepare(sql, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      if !@__rubun_sq3_dirty && sql.is_a?(String) && ::Rubun.__sq3_sql_is_dirty(sql)
        @__rubun_sq3_dirty = true
      end
      super
    end

    ruby2_keywords def execute_batch(sql, *args, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      @__rubun_sq3_dirty = true
      super
    end

    ruby2_keywords def execute_batch2(sql, *args, &block)
      raise ::ArgumentError, "prepare called on a closed database" if @__rubun_sq3_pooled
      @__rubun_sq3_dirty = true
      super
    end

    %i[define_function define_function_with_flags define_aggregator define_aggregator2
       collation trace busy_handler progress_handler statement_timeout=
       extended_result_codes= load_extension enable_load_extension serialize deserialize
       wal_hook update_hook commit_hook rollback_hook].each do |m|
      next unless ::SQLite3::Database.method_defined?(m)
      define_method(m) do |*a, **kw, &b|
        @__rubun_sq3_dirty = true
        kw.empty? ? super(*a, &b) : super(*a, **kw, &b)
      end
    end

    def close
      return nil if @__rubun_sq3_pooled
      if @__rubun_sq3_path && !@__rubun_sq3_dirty && !super_closed_check? && !transaction_active? && total_changes == 0
        begin
          if @__rubun_sq3_auth_set
            self.authorizer = nil
          end
          self.results_as_hash = false if @results_as_hash
          self.busy_timeout = 0
          @__rubun_sq3_pooled = true
          if ::Rubun.__sq3_checkin(self, @__rubun_sq3_path, @__rubun_sq3_ro)
            ::Rubun.__sq3_ensure_unlink_drain!
            return nil
          end
          @__rubun_sq3_pooled = false
        rescue StandardError
          @__rubun_sq3_pooled = false
        end
      end
      super
    end

    private

    def super_closed_check?
      # Temporarily bypass our own closed? override by checking pooled flag is false here
      closed?
    end
  end

  module ::Rubun::SqliteNewPool
    def new(file, *args, **kwargs, &blk)
      if self.equal?(::SQLite3::Database) && args.empty? && file.is_a?(String) &&
         !file.empty? && file != ":memory:" && !file.start_with?("file:")
        poolable_kw = kwargs.empty? ||
          kwargs.keys.all? { |k| k == :readonly || k == :results_as_hash }
        if poolable_kw
          ro = !!kwargs[:readonly]
          db = ::Rubun.__sq3_checkout(file, ro)
          if db
            db.results_as_hash = !!kwargs[:results_as_hash]
            db.instance_variable_set(:@__rubun_sq3_pooled, false)
            db.instance_variable_set(:@__rubun_sq3_dirty, false)
            if blk
              begin
                return yield(db)
              ensure
                db.close
              end
            end
            return db
          end
          db = kwargs.empty? ? super(file) : super(file, **kwargs)
          db.extend(::Rubun::SqlitePooledInstance)
          db.instance_variable_set(:@__rubun_sq3_path, file.dup.freeze)
          db.instance_variable_set(:@__rubun_sq3_ro, ro)
          db.instance_variable_set(:@__rubun_sq3_dirty, false)
          db.instance_variable_set(:@__rubun_sq3_pooled, false)
          if blk
            begin
              return yield(db)
            ensure
              db.close
            end
          end
          return db
        end
      end
      if kwargs.empty?
        super(file, *args, &blk)
      else
        super(file, *args, **kwargs, &blk)
      end
    end
  end
  ::SQLite3::Database.singleton_class.prepend(::Rubun::SqliteNewPool)

  module ::Rubun::FileUnlinkDrain
    def unlink(*paths)
      paths.each { |p| ::Rubun.__sq3_drain_path(p.to_s) if p }
      super
    end
    def delete(*paths)
      paths.each { |p| ::Rubun.__sq3_drain_path(p.to_s) if p }
      super
    end
  end
  ::Rubun.define_singleton_method(:__sq3_ensure_unlink_drain!) do
    return if @__rubun_sq3_unlink_installed
    @__rubun_sq3_unlink_installed = true
    ::File.singleton_class.prepend(::Rubun::FileUnlinkDrain)
  end

  at_exit { ::Rubun.__sq3_drain_all }
end
"#
        .as_ptr(),
    );
}
