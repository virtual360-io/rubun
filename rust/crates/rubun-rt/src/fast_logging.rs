#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case, dead_code, unused_variables, static_mut_refs)]

//! Wave 4 Native Rust Accelerators for Rails Logging & SQL Instrumentation Hot Paths:
//!   1. ActiveSupport::BroadcastLogger (zero-alloc 1-sink fast path for debug/info/warn/error/fatal/add/debug?/level)
//!   2. ActiveRecord::LogSubscriber#sql (zero-regex byte scanner, single-buffer formatting, 100% exact parity)
//!   3. ActiveRecord::RuntimeRegistry.call (direct IES + Stats ivar updates, zero kwarg hash alloc)
//!   4. ActiveSupport::Notifications::Event#start! & #finish! (direct clock_gettime + ivar writes)

use crate::core_rt::*;
use crate::rails_rt::{
    id_ivar_inspection_filter, rubun_cParamFilter, rubun_ies_aref, rubun_logger_add,
    rubun_ltsl_level, rubun_mIES, rubun_mLTSL, rubun_pf_filter_param,
};
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::mem;
use std::ptr;

static mut id_ivar_broadcasts: ID = 0;
static mut id_ivar_level_bl: ID = 0;
static mut id_ivar_payload: ID = 0;
static mut id_ivar_time: ID = 0;
static mut id_ivar_end: ID = 0;
static mut id_ivar_cpu_start: ID = 0;
static mut id_ivar_cpu_finish: ID = 0;
static mut id_ivar_gc_start: ID = 0;
static mut id_ivar_gc_finish: ID = 0;
static mut id_ivar_alloc_start: ID = 0;
static mut id_ivar_alloc_finish: ID = 0;
static mut id_ivar_attr_name: ID = 0;
static mut id_ivar_attr_type: ID = 0;
static mut id_ivar_sql_runtime: ID = 0;
static mut id_ivar_async_sql_runtime: ID = 0;
static mut id_ivar_queries_count: ID = 0;
static mut id_ivar_cached_queries_count: ID = 0;

static mut id_cvar_colorize_logging: ID = 0;
static mut id_verbose_query_logs: ID = 0;
static mut id_binary_p: ID = 0;
static mut id_value_m: ID = 0;
static mut id_value_for_db_m: ID = 0;
static mut id_name_m: ID = 0;
static mut id_logger_m: ID = 0;
static mut id_level_m: ID = 0;
static mut id_debug_m: ID = 0;
static mut id_info_m: ID = 0;
static mut id_warn_m: ID = 0;
static mut id_error_m: ID = 0;
static mut id_fatal_m: ID = 0;
static mut id_unknown_m: ID = 0;
static mut id_add_m: ID = 0;
static mut id_log_m: ID = 0;
static mut id_debug_p: ID = 0;
static mut id_info_p: ID = 0;
static mut id_warn_p: ID = 0;
static mut id_error_p: ID = 0;
static mut id_fatal_p: ID = 0;
static mut id_gc_total_time: ID = 0;
static mut id_gc_stat: ID = 0;

static mut id_orig_bl_debug: ID = 0;
static mut id_orig_bl_info: ID = 0;
static mut id_orig_bl_warn: ID = 0;
static mut id_orig_bl_error: ID = 0;
static mut id_orig_bl_fatal: ID = 0;
static mut id_orig_bl_unknown: ID = 0;
static mut id_orig_bl_add: ID = 0;
static mut id_orig_bl_log: ID = 0;
static mut id_orig_bl_lshift: ID = 0;
static mut id_orig_bl_debug_p: ID = 0;
static mut id_orig_bl_info_p: ID = 0;
static mut id_orig_bl_warn_p: ID = 0;
static mut id_orig_bl_error_p: ID = 0;
static mut id_orig_bl_fatal_p: ID = 0;
static mut id_orig_bl_level: ID = 0;
static mut id_orig_ar_ls_sql: ID = 0;
static mut id_orig_rr_call: ID = 0;

static mut sym_name: VALUE = QNIL;
static mut sym_sql: VALUE = QNIL;
static mut sym_cached: VALUE = QNIL;
static mut sym_async: VALUE = QNIL;
static mut sym_lock_wait: VALUE = QNIL;
static mut sym_binds: VALUE = QNIL;
static mut sym_type_casted_binds: VALUE = QNIL;
static mut sym_ar_runtime: VALUE = QNIL;
static mut sym_total_allocated_objects: VALUE = QNIL;

static mut c_Logger: VALUE = QNIL;
static mut c_ASLogger: VALUE = QNIL;
static mut c_BroadcastLogger: VALUE = QNIL;
static mut m_TaggedLogging: VALUE = QNIL;
static mut c_ASLogSubscriber: VALUE = QNIL;
static mut c_ARLogSubscriber: VALUE = QNIL;
static mut m_ActiveRecord: VALUE = QNIL;
static mut c_AMAttribute: VALUE = QNIL;
static mut c_RRStats: VALUE = QNIL;
static mut m_GC: VALUE = QNIL;
static mut has_gc_total_time: bool = false;
static mut has_gc_alloc_stat: bool = false;
static mut has_cvar_colorize: bool = false;
static mut has_orig_logger_add: bool = false;

// Known non-binary ActiveModel::Type classes (fast pointer check skips attr.type.binary?)
static mut non_binary_types: [VALUE; 12] = [QNIL; 12];
static mut non_binary_types_len: usize = 0;

fn rt_skipped_logging(name: &str) -> bool {
    if let Ok(val) = std::env::var("RUBUN_SKIP_RT") {
        for part in val.split(',') {
            if part.trim() == name {
                return true;
            }
        }
    }
    false
}

#[inline]
unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline]
unsafe fn is_std_logger_exact(obj: VALUE) -> bool {
    if special_const_p(obj) {
        return false;
    }
    let rc = rbasic_class(obj);
    if rc == c_ASLogger || rc == c_Logger {
        return true;
    }
    if !nil_p(m_TaggedLogging) {
        let oc = rb_obj_class(obj);
        if (oc == c_ASLogger || oc == c_Logger) && rtest(rb_obj_is_kind_of(obj, m_TaggedLogging)) {
            return true;
        }
    }
    false
}

#[inline]
unsafe fn std_logger_level_val(logger: VALUE) -> VALUE {
    if !nil_p(rubun_mLTSL) && rtest(rb_obj_is_kind_of(logger, rubun_mLTSL)) {
        rubun_ltsl_level(logger)
    } else {
        rb_ivar_get(logger, id_ivar_level_bl)
    }
}

#[inline]
unsafe fn fast_logger_allows(logger: VALUE, sev: i64, pred_id: ID) -> bool {
    if nil_p(logger) {
        return false;
    }
    if !special_const_p(logger) {
        let rc = rbasic_class(logger);
        if rc == c_BroadcastLogger {
            let bcs = rb_ivar_get(logger, id_ivar_broadcasts);
            if rb_type_p(bcs, RUBY_T_ARRAY) {
                let len = rarray_len(bcs);
                if len == 0 {
                    return false;
                }
                if len == 1 {
                    let b0 = rarray_aref(bcs, 0);
                    if is_std_logger_exact(b0) {
                        let lv = std_logger_level_val(b0);
                        if fixnum_p(lv) {
                            return fix2long(lv) <= sev;
                        }
                    }
                    return rtest(rb_funcallv(b0, pred_id, 0, ptr::null()));
                }
            }
        } else if is_std_logger_exact(logger) {
            let lv = std_logger_level_val(logger);
            if fixnum_p(lv) {
                return fix2long(lv) <= sev;
            }
        }
    }
    rtest(rb_funcallv(logger, pred_id, 0, ptr::null()))
}

/* ── 1. ActiveSupport::BroadcastLogger Fast Path ────────────────────────── */

#[inline]
unsafe fn bl_pred_impl(self_val: VALUE, sev: i64, pred_id: ID, orig_id: ID) -> VALUE {
    let bcs = rb_ivar_get(self_val, id_ivar_broadcasts);
    if rb_type_p(bcs, RUBY_T_ARRAY) {
        let len = rarray_len(bcs);
        if len == 0 {
            return QFALSE;
        }
        if len == 1 {
            let b0 = rarray_aref(bcs, 0);
            if is_std_logger_exact(b0) {
                let lv = std_logger_level_val(b0);
                if fixnum_p(lv) {
                    return if fix2long(lv) <= sev { QTRUE } else { QFALSE };
                }
            }
            return if rtest(rb_funcallv(b0, pred_id, 0, ptr::null())) {
                QTRUE
            } else {
                QFALSE
            };
        }
    }
    rb_funcallv(self_val, orig_id, 0, ptr::null())
}

unsafe extern "C" fn rubun_bl_debug_p(self_val: VALUE) -> VALUE {
    bl_pred_impl(self_val, 0, id_debug_p, id_orig_bl_debug_p)
}
unsafe extern "C" fn rubun_bl_info_p(self_val: VALUE) -> VALUE {
    bl_pred_impl(self_val, 1, id_info_p, id_orig_bl_info_p)
}
unsafe extern "C" fn rubun_bl_warn_p(self_val: VALUE) -> VALUE {
    bl_pred_impl(self_val, 2, id_warn_p, id_orig_bl_warn_p)
}
unsafe extern "C" fn rubun_bl_error_p(self_val: VALUE) -> VALUE {
    bl_pred_impl(self_val, 3, id_error_p, id_orig_bl_error_p)
}
unsafe extern "C" fn rubun_bl_fatal_p(self_val: VALUE) -> VALUE {
    bl_pred_impl(self_val, 4, id_fatal_p, id_orig_bl_fatal_p)
}

unsafe extern "C" fn rubun_bl_level(self_val: VALUE) -> VALUE {
    let bcs = rb_ivar_get(self_val, id_ivar_broadcasts);
    if rb_type_p(bcs, RUBY_T_ARRAY) && rarray_len(bcs) == 1 {
        let b0 = rarray_aref(bcs, 0);
        if is_std_logger_exact(b0) {
            return std_logger_level_val(b0);
        }
        return rb_funcallv(b0, id_level_m, 0, ptr::null());
    }
    rb_funcallv(self_val, id_orig_bl_level, 0, ptr::null())
}

#[inline]
unsafe fn bl_log_level_impl(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
    sev: i64,
    method_id: ID,
    orig_id: ID,
) -> VALUE {
    let bcs = rb_ivar_get(self_val, id_ivar_broadcasts);
    if rb_type_p(bcs, RUBY_T_ARRAY) {
        let len = rarray_len(bcs);
        if len == 0 {
            return QNIL;
        }
        if len == 1 {
            let b0 = rarray_aref(bcs, 0);
            if argc <= 1 && is_std_logger_exact(b0) {
                let lv = std_logger_level_val(b0);
                if fixnum_p(lv) && sev < fix2long(lv) {
                    return QTRUE;
                }
                if has_orig_logger_add {
                    let prog = if argc == 1 { *argv } else { QNIL };
                    let mut a3 = [int2fix(sev as c_long), QNIL, prog];
                    return rubun_logger_add(3, a3.as_mut_ptr(), b0);
                }
            }
            return rb_funcall_passing_block(b0, method_id, argc, argv as *const VALUE);
        }
    }
    rb_funcall_passing_block(self_val, orig_id, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_bl_debug(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    bl_log_level_impl(argc, argv, self_val, 0, id_debug_m, id_orig_bl_debug)
}
unsafe extern "C" fn rubun_bl_info(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    bl_log_level_impl(argc, argv, self_val, 1, id_info_m, id_orig_bl_info)
}
unsafe extern "C" fn rubun_bl_warn(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    bl_log_level_impl(argc, argv, self_val, 2, id_warn_m, id_orig_bl_warn)
}
unsafe extern "C" fn rubun_bl_error(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    bl_log_level_impl(argc, argv, self_val, 3, id_error_m, id_orig_bl_error)
}
unsafe extern "C" fn rubun_bl_fatal(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    bl_log_level_impl(argc, argv, self_val, 4, id_fatal_m, id_orig_bl_fatal)
}
unsafe extern "C" fn rubun_bl_unknown(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    bl_log_level_impl(argc, argv, self_val, 5, id_unknown_m, id_orig_bl_unknown)
}

unsafe extern "C" fn rubun_bl_add(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let bcs = rb_ivar_get(self_val, id_ivar_broadcasts);
    if rb_type_p(bcs, RUBY_T_ARRAY) {
        let len = rarray_len(bcs);
        if len == 0 {
            return QNIL;
        }
        if len == 1 {
            let b0 = rarray_aref(bcs, 0);
            if has_orig_logger_add && is_std_logger_exact(b0) {
                return rubun_logger_add(argc, argv, b0);
            }
            return rb_funcall_passing_block(b0, id_add_m, argc, argv as *const VALUE);
        }
    }
    rb_funcall_passing_block(self_val, id_orig_bl_add, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_bl_log(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let bcs = rb_ivar_get(self_val, id_ivar_broadcasts);
    if rb_type_p(bcs, RUBY_T_ARRAY) {
        let len = rarray_len(bcs);
        if len == 0 {
            return QNIL;
        }
        if len == 1 {
            let b0 = rarray_aref(bcs, 0);
            if has_orig_logger_add && is_std_logger_exact(b0) {
                return rubun_logger_add(argc, argv, b0);
            }
            return rb_funcall_passing_block(b0, id_log_m, argc, argv as *const VALUE);
        }
    }
    rb_funcall_passing_block(self_val, id_orig_bl_log, argc, argv as *const VALUE)
}

unsafe extern "C" fn rubun_bl_lshift(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    let bcs = rb_ivar_get(self_val, id_ivar_broadcasts);
    if rb_type_p(bcs, RUBY_T_ARRAY) {
        let len = rarray_len(bcs);
        if len == 0 {
            return QNIL;
        }
        if len == 1 {
            let b0 = rarray_aref(bcs, 0);
            return rb_funcall_passing_block(b0, rubun_id_lshift, argc, argv as *const VALUE);
        }
    }
    rb_funcall_passing_block(self_val, id_orig_bl_lshift, argc, argv as *const VALUE)
}

/* ── 2. ActiveRecord::LogSubscriber#sql Native Fast Path ────────────────── */

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | 0x0b)
}

#[inline]
fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn contains_for_update_ci(hay: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"for update";
    if hay.len() < NEEDLE.len() {
        return false;
    }
    let last = hay.len() - NEEDLE.len();
    let mut i = 0;
    while i <= last {
        if (hay[i] | 0x20) == b'f'
            && (hay[i + 1] | 0x20) == b'o'
            && (hay[i + 2] | 0x20) == b'r'
            && hay[i + 3] == b' '
            && (hay[i + 4] | 0x20) == b'u'
            && (hay[i + 5] | 0x20) == b'p'
            && (hay[i + 6] | 0x20) == b'd'
            && (hay[i + 7] | 0x20) == b'a'
            && (hay[i + 8] | 0x20) == b't'
            && (hay[i + 9] | 0x20) == b'e'
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Exact zero-regex equivalent of Rails 8.1 ActiveRecord::LogSubscriber#sql_color(sql).
/// Returns None only if non-ASCII word boundary requires regex fallback.
#[inline]
fn sql_color_ansi(sql: &[u8]) -> Option<&'static [u8]> {
    let mut i = 0;
    let n = sql.len();
    while i < n && is_ascii_ws(sql[i]) {
        i += 1;
    }
    if i < n && sql[i] >= 0x80 {
        return None;
    }
    let start = i;
    while i < n && is_ascii_word(sql[i]) {
        i += 1;
    }
    if i < n && sql[i] >= 0x80 {
        return None;
    }
    let word_ok = i > start && (i == n || is_ascii_ws(sql[i]));
    if word_ok {
        let w = &sql[start..i];
        match w.len() {
            4 if w.eq_ignore_ascii_case(b"lock") => return Some(b"\x1b[37m"),
            6 if w.eq_ignore_ascii_case(b"select") => {
                return Some(if contains_for_update_ci(sql) {
                    b"\x1b[37m"
                } else {
                    b"\x1b[34m"
                });
            }
            6 if w.eq_ignore_ascii_case(b"insert") => return Some(b"\x1b[32m"),
            6 if w.eq_ignore_ascii_case(b"update") => return Some(b"\x1b[33m"),
            6 if w.eq_ignore_ascii_case(b"delete") => return Some(b"\x1b[31m"),
            8 if w.eq_ignore_ascii_case(b"rollback") => return Some(b"\x1b[31m"),
            _ => {}
        }
    }
    // Fallback check: /transaction\s*\Z/i
    let mut end = n;
    while end > 0 && is_ascii_ws(sql[end - 1]) {
        end -= 1;
    }
    if end >= 11 && sql[end - 11..end].eq_ignore_ascii_case(b"transaction") {
        Some(b"\x1b[36m")
    } else {
        Some(b"\x1b[35m")
    }
}

#[inline]
unsafe fn append_inspect_val(buf: &mut Vec<u8>, v: VALUE) {
    if nil_p(v) {
        buf.extend_from_slice(b"nil");
        return;
    }
    if v == QTRUE {
        buf.extend_from_slice(b"true");
        return;
    }
    if v == QFALSE {
        buf.extend_from_slice(b"false");
        return;
    }
    if fixnum_p(v) {
        use std::io::Write;
        let _ = write!(buf, "{}", fix2long(v));
        return;
    }
    if exact_str_p(v) {
        let sl = std::slice::from_raw_parts(rstring_ptr(v) as *const u8, rstring_len(v) as usize);
        let mut simple_ascii = true;
        for &b in sl {
            if b < 0x20 || b >= 0x7f || b == b'"' || b == b'\\' || b == b'#' {
                simple_ascii = false;
                break;
            }
        }
        if simple_ascii {
            buf.push(b'"');
            buf.extend_from_slice(sl);
            buf.push(b'"');
            return;
        }
    }
    let ins = rb_inspect(v);
    if rb_type_p(ins, RUBY_T_STRING) {
        let sl =
            std::slice::from_raw_parts(rstring_ptr(ins) as *const u8, rstring_len(ins) as usize);
        buf.extend_from_slice(sl);
    }
}

#[inline]
unsafe fn is_known_non_binary_type(ty: VALUE) -> bool {
    if special_const_p(ty) {
        return false;
    }
    let c = rbasic_class(ty);
    for i in 0..non_binary_types_len {
        if non_binary_types[i] == c {
            return true;
        }
    }
    false
}

unsafe extern "C" fn rubun_ar_ls_sql(self_val: VALUE, event: VALUE) -> VALUE {
    // 1. Respect ActiveRecord.verbose_query_logs by falling back when enabled
    if !nil_p(m_ActiveRecord) {
        let vql = rb_funcallv(m_ActiveRecord, id_verbose_query_logs, 0, ptr::null());
        if rtest(vql) {
            return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event);
        }
    }

    // 2. Check logger & debug? early (avoids ALL formatting if logger is nil or > DEBUG)
    let logger = if !nil_p(rubun_cARBase) {
        rb_funcallv(rubun_cARBase, id_logger_m, 0, ptr::null())
    } else {
        rb_funcallv(self_val, id_logger_m, 0, ptr::null())
    };
    if !fast_logger_allows(logger, 0, id_debug_p) {
        return QNIL;
    }

    // 3. Extract @payload hash
    let payload = rb_ivar_get(event, id_ivar_payload);
    if !exact_hash_p(payload) {
        return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event);
    }

    // 4. IGNORE_PAYLOAD_NAMES = ["SCHEMA", "EXPLAIN"]
    let pname = rb_hash_lookup2(payload, sym_name, QNIL);
    let mut name_is_blank_or_sql = false;
    let name_bytes: &[u8] = if rb_type_p(pname, RUBY_T_STRING) {
        let sl = std::slice::from_raw_parts(
            rstring_ptr(pname) as *const u8,
            rstring_len(pname) as usize,
        );
        if sl == b"SCHEMA" || sl == b"EXPLAIN" {
            return QNIL;
        }
        if sl == b"SQL" || sl.iter().all(|&b| is_ascii_ws(b)) {
            name_is_blank_or_sql = true;
        }
        sl
    } else if nil_p(pname) || pname == QFALSE {
        name_is_blank_or_sql = true;
        b""
    } else {
        return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event);
    };

    // 5. Async queries are rare -> fallback for exact lock_wait formatting
    if rtest(rb_hash_lookup2(payload, sym_async, QNIL)) {
        return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event);
    }

    let sql_val = rb_hash_lookup2(payload, sym_sql, QNIL);
    if !rb_type_p(sql_val, RUBY_T_STRING) {
        return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event);
    }
    let sql_bytes = std::slice::from_raw_parts(
        rstring_ptr(sql_val) as *const u8,
        rstring_len(sql_val) as usize,
    );

    // 6. Compute event.duration = @end - @time (in ms)
    let ev_time = rb_ivar_get(event, id_ivar_time);
    let ev_end = rb_ivar_get(event, id_ivar_end);
    if nil_p(ev_time) || nil_p(ev_end) {
        return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event);
    }
    let dur = rb_num2dbl(ev_end) - rb_num2dbl(ev_time);
    let mut dur_r = (dur * 10.0).round() / 10.0;
    if dur_r == 0.0 {
        dur_r = 0.0; // avoid -0.0
    }

    let colorize = if has_cvar_colorize && !nil_p(c_ASLogSubscriber) {
        rtest(rb_cvar_get(c_ASLogSubscriber, id_cvar_colorize_logging))
    } else {
        true
    };

    let sql_ansi = if colorize {
        match sql_color_ansi(sql_bytes) {
            Some(c) => c,
            None => return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event),
        }
    } else {
        b""
    };

    let cached = rtest(rb_hash_lookup2(payload, sym_cached, QNIL));

    // 7. Single-buffer formatting of "  #{name}  #{sql}#{binds}"
    let mut buf: Vec<u8> = Vec::with_capacity(sql_bytes.len() + name_bytes.len() + 128);
    buf.extend_from_slice(b"  ");
    if colorize {
        buf.extend_from_slice(b"\x1b[1m");
        buf.extend_from_slice(if name_is_blank_or_sql {
            b"\x1b[35m"
        } else {
            b"\x1b[36m"
        });
    }
    if cached {
        buf.extend_from_slice(b"CACHE ");
    }
    buf.extend_from_slice(name_bytes);
    {
        use std::io::Write;
        let _ = write!(buf, " ({:.1}ms)", dur_r);
    }
    if colorize {
        buf.extend_from_slice(b"\x1b[0m");
    }
    buf.extend_from_slice(b"  ");
    if colorize {
        buf.extend_from_slice(b"\x1b[1m");
        buf.extend_from_slice(sql_ansi);
    }
    buf.extend_from_slice(sql_bytes);
    if colorize {
        buf.extend_from_slice(b"\x1b[0m");
    }

    // 8. Optional binds formatting
    let binds_val = rb_hash_lookup2(payload, sym_binds, QNIL);
    if rb_type_p(binds_val, RUBY_T_ARRAY) {
        let blen = rarray_len(binds_val);
        if blen > 0 {
            let mut casted = rb_hash_lookup2(payload, sym_type_casted_binds, QNIL);
            if !rb_type_p(casted, RUBY_T_ARRAY) {
                if rb_respond_to(casted, rubun_id_call) != 0 {
                    casted = rb_funcallv(casted, rubun_id_call, 0, ptr::null());
                }
            }
            if !rb_type_p(casted, RUBY_T_ARRAY) {
                return rb_funcallv(self_val, id_orig_ar_ls_sql, 1, &event);
            }
            let clen = rarray_len(casted);
            let flt = if !nil_p(rubun_cARBase) && !nil_p(rubun_cParamFilter) {
                let f = rb_attr_get(rubun_cARBase, id_ivar_inspection_filter);
                if !special_const_p(f) && rbasic_class(f) == rubun_cParamFilter {
                    f
                } else {
                    QNIL
                }
            } else {
                QNIL
            };

            buf.extend_from_slice(b"  [");
            for i in 0..blen {
                if i > 0 {
                    buf.extend_from_slice(b", ");
                }
                let attr = rarray_aref(binds_val, i);
                let raw_val = if i < clen {
                    rarray_aref(casted, i)
                } else {
                    QNIL
                };

                let is_am_attr = !nil_p(c_AMAttribute)
                    && !special_const_p(attr)
                    && rtest(rb_obj_is_kind_of(attr, c_AMAttribute));

                let attr_name_for_filter = if is_am_attr {
                    rb_ivar_get(attr, id_ivar_attr_name)
                } else if rb_respond_to(attr, id_name_m) != 0 {
                    rb_funcallv(attr, id_name_m, 0, ptr::null())
                } else if rb_type_p(attr, RUBY_T_ARRAY) && i < rarray_len(attr) {
                    let sub = rarray_aref(attr, i);
                    if rb_respond_to(sub, id_name_m) != 0 {
                        rb_funcallv(sub, id_name_m, 0, ptr::null())
                    } else {
                        QNIL
                    }
                } else {
                    QNIL
                };

                let mut val = if !nil_p(flt) {
                    rubun_pf_filter_param(flt, attr_name_for_filter, raw_val)
                } else {
                    raw_val
                };

                let render_name = if is_am_attr {
                    let ty = rb_ivar_get(attr, id_ivar_attr_type);
                    if !is_known_non_binary_type(ty)
                        && !nil_p(ty)
                        && rtest(rb_funcallv(ty, id_binary_p, 0, ptr::null()))
                    {
                        let av = rb_funcallv(attr, id_value_m, 0, ptr::null());
                        if rtest(av) {
                            let vdb = rb_funcallv(attr, id_value_for_db_m, 0, ptr::null());
                            let vs = rb_funcallv(vdb, rubun_id_to_s, 0, ptr::null());
                            let bsz = if rb_type_p(vs, RUBY_T_STRING) {
                                rstring_len(vs)
                            } else {
                                0
                            };
                            let s = format!("<{} bytes of binary data>", bsz);
                            val = rb_utf8_str_new(s.as_ptr() as *const c_char, s.len() as c_long);
                        }
                    }
                    attr_name_for_filter
                } else if rb_type_p(attr, RUBY_T_ARRAY) {
                    if rarray_len(attr) > 0 {
                        let first = rarray_aref(attr, 0);
                        if !nil_p(first) && rb_respond_to(first, id_name_m) != 0 {
                            rb_funcallv(first, id_name_m, 0, ptr::null())
                        } else {
                            QNIL
                        }
                    } else {
                        QNIL
                    }
                } else {
                    QNIL
                };

                buf.push(b'[');
                append_inspect_val(&mut buf, render_name);
                buf.extend_from_slice(b", ");
                append_inspect_val(&mut buf, val);
                buf.push(b']');
            }
            buf.push(b']');
        }
    }

    let msg = rb_utf8_str_new(buf.as_ptr() as *const c_char, buf.len() as c_long);
    let mut a1 = [msg];
    if !special_const_p(logger) && rbasic_class(logger) == c_BroadcastLogger {
        rubun_bl_debug(1, a1.as_mut_ptr(), logger);
    } else if has_orig_logger_add && is_std_logger_exact(logger) {
        let mut a3 = [int2fix(0), QNIL, msg];
        rubun_logger_add(3, a3.as_mut_ptr(), logger);
    } else {
        rb_funcallv(logger, id_debug_m, 1, &msg);
    }
    QNIL
}

/* ── 3. ActiveRecord::RuntimeRegistry.call Fast Path ────────────────────── */

#[inline(always)]
unsafe fn rubun_rr_record_f64(payload: VALUE, runtime: f64) -> Option<VALUE> {
    if nil_p(rubun_mIES) || !exact_hash_p(payload) || nil_p(c_RRStats) {
        return None;
    }
    let stats = rubun_ies_aref(rubun_mIES, sym_ar_runtime);
    if special_const_p(stats) || rbasic_class(stats) != c_RRStats {
        return None;
    }
    let qname = rb_hash_lookup2(payload, sym_name, QNIL);
    let skip_count = if rb_type_p(qname, RUBY_T_STRING) {
        let sl = std::slice::from_raw_parts(
            rstring_ptr(qname) as *const u8,
            rstring_len(qname) as usize,
        );
        sl == b"TRANSACTION" || sl == b"SCHEMA"
    } else {
        false
    };
    if !skip_count {
        let qc = rb_ivar_get(stats, id_ivar_queries_count);
        if fixnum_p(qc) {
            rb_ivar_set(stats, id_ivar_queries_count, long2fix(fix2long(qc) + 1));
        }
        if rtest(rb_hash_lookup2(payload, sym_cached, QNIL)) {
            let cqc = rb_ivar_get(stats, id_ivar_cached_queries_count);
            if fixnum_p(cqc) {
                rb_ivar_set(
                    stats,
                    id_ivar_cached_queries_count,
                    long2fix(fix2long(cqc) + 1),
                );
            }
        }
    }
    if rtest(rb_hash_lookup2(payload, sym_async, QNIL)) {
        let lw = rb_hash_lookup2(payload, sym_lock_wait, QNIL);
        if !nil_p(lw) {
            let cur_a = rb_ivar_get(stats, id_ivar_async_sql_runtime);
            let next_a = rb_num2dbl(cur_a) + (runtime - rb_num2dbl(lw));
            rb_ivar_set(stats, id_ivar_async_sql_runtime, rb_float_new(next_a));
        }
    }
    let cur_r = rb_ivar_get(stats, id_ivar_sql_runtime);
    let next_r = rb_num2dbl(cur_r) + runtime;
    let res = rb_float_new(next_r);
    rb_ivar_set(stats, id_ivar_sql_runtime, res);
    Some(res)
}

unsafe extern "C" fn rubun_rr_call(
    self_val: VALUE,
    _name: VALUE,
    start: VALUE,
    finish: VALUE,
    _id: VALUE,
    payload: VALUE,
) -> VALUE {
    let runtime = (rb_num2dbl(finish) - rb_num2dbl(start)) * 1000.0;
    if let Some(res) = rubun_rr_record_f64(payload, runtime) {
        return res;
    }
    let a5 = [_name, start, finish, _id, payload];
    rb_funcallv(self_val, id_orig_rr_call, 5, a5.as_ptr())
}

/* ── 4. ActiveSupport::Notifications::Event#start! & #finish! ───────────── */

#[inline(always)]
unsafe fn now_mono_ms() -> VALUE {
    let mut ts: libc::timespec = mem::zeroed();
    libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    rb_float_new((ts.tv_sec as f64) * 1000.0 + (ts.tv_nsec as f64) * 1e-6)
}

#[inline(always)]
unsafe fn now_cpu_ms() -> VALUE {
    let mut ts: libc::timespec = mem::zeroed();
    libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts);
    rb_float_new((ts.tv_sec as f64) * 1000.0 + (ts.tv_nsec as f64) * 1e-6)
}

unsafe extern "C" fn rubun_event_start_bang(self_val: VALUE) -> VALUE {
    let t = now_mono_ms();
    let cpu = now_cpu_ms();
    let gc_t = if has_gc_total_time {
        rb_funcallv(m_GC, id_gc_total_time, 0, ptr::null())
    } else {
        int2fix(0)
    };
    let alloc = if has_gc_alloc_stat {
        rb_ull2inum(rb_gc_stat(sym_total_allocated_objects) as u64)
    } else {
        int2fix(0)
    };
    rb_ivar_set(self_val, id_ivar_time, t);
    rb_ivar_set(self_val, id_ivar_cpu_start, cpu);
    rb_ivar_set(self_val, id_ivar_gc_start, gc_t);
    rb_ivar_set(self_val, id_ivar_alloc_start, alloc);
    alloc
}

unsafe extern "C" fn rubun_event_finish_bang(self_val: VALUE) -> VALUE {
    let cpu = now_cpu_ms();
    let gc_t = if has_gc_total_time {
        rb_funcallv(m_GC, id_gc_total_time, 0, ptr::null())
    } else {
        int2fix(0)
    };
    let t = now_mono_ms();
    let alloc = if has_gc_alloc_stat {
        rb_ull2inum(rb_gc_stat(sym_total_allocated_objects) as u64)
    } else {
        int2fix(0)
    };
    rb_ivar_set(self_val, id_ivar_cpu_finish, cpu);
    rb_ivar_set(self_val, id_ivar_gc_finish, gc_t);
    rb_ivar_set(self_val, id_ivar_end, t);
    rb_ivar_set(self_val, id_ivar_alloc_finish, alloc);
    alloc
}

/* ── 5. Wave 5: Fanout::Handle, MonotonicTimedGroup, EventObjectGroup ───── */

static mut id_ivar_fo_name: ID = 0;
static mut id_ivar_fo_id: ID = 0;
static mut id_ivar_fo_payload: ID = 0;
static mut id_ivar_fo_groups: ID = 0;
static mut id_ivar_fo_state: ID = 0;
static mut id_ivar_fo_listeners: ID = 0;
static mut id_ivar_fo_start_time: ID = 0;
static mut id_ivar_fo_event: ID = 0;
static mut id_start_m: ID = 0;
static mut id_finish_m: ID = 0;
static mut id_call_m: ID = 0;
static mut id_exceptions_m_fl: ID = 0;
static mut id_orig_handle_start: ID = 0;
static mut id_orig_handle_finish_wv: ID = 0;
static mut id_orig_mtg_start: ID = 0;
static mut id_orig_mtg_finish: ID = 0;
static mut id_orig_eog_start: ID = 0;
static mut id_orig_eog_finish: ID = 0;
static mut sym_initialized: VALUE = QNIL;
static mut sym_started: VALUE = QNIL;
static mut sym_finished: VALUE = QNIL;
static mut c_FanoutHandle: VALUE = QNIL;
static mut c_FanoutMTG: VALUE = QNIL;
static mut c_FanoutTG: VALUE = QNIL;
static mut c_FanoutEG: VALUE = QNIL;
static mut c_FanoutEOG: VALUE = QNIL;
static mut id_now_fl: ID = 0;
static mut c_NotifEvent: VALUE = QNIL;
static mut c_InstrSubErr_fl: VALUE = QNIL;

#[repr(C)]
struct GroupCallCtx {
    target: VALUE,
    mid: ID,
    argc: c_int,
    argv: [VALUE; 5],
}

unsafe extern "C" fn rubun_group_call_cb(arg: VALUE) -> VALUE {
    let ctx = &*(arg as *const GroupCallCtx);
    rb_funcallv(ctx.target, ctx.mid, ctx.argc, ctx.argv.as_ptr())
}

#[inline]
unsafe fn handle_protect_err(exceptions: &mut VALUE, state: c_int) {
    let err = rb_errinfo();
    if nil_p(err) {
        rb_jump_tag(state);
    }
    rb_set_errinfo(QNIL);
    if nil_p(*exceptions) {
        *exceptions = rb_ary_new();
    }
    if !nil_p(c_InstrSubErr_fl) && rtest(rb_obj_is_kind_of(err, c_InstrSubErr_fl)) {
        let sub = rb_funcallv(err, id_exceptions_m_fl, 0, ptr::null());
        if rb_type_p(sub, RUBY_T_ARRAY) {
            rb_ary_concat(*exceptions, sub);
        } else {
            rb_ary_push(*exceptions, err);
        }
    } else {
        rb_ary_push(*exceptions, err);
    }
}

#[inline]
unsafe fn finish_exceptions(exceptions: VALUE) {
    if !nil_p(exceptions) {
        if rarray_len(exceptions) == 1 {
            rb_exc_raise(rarray_aref(exceptions, 0));
        } else if !nil_p(c_InstrSubErr_fl) {
            let exc = rb_funcallv(c_InstrSubErr_fl, rubun_id_new, 1, &exceptions);
            rb_exc_raise(exc);
        }
    }
}

unsafe extern "C" fn rubun_handle_start(self_val: VALUE) -> VALUE {
    let st = rb_attr_get(self_val, id_ivar_fo_state);
    if st != sym_initialized {
        return rb_funcallv(self_val, id_orig_handle_start, 0, ptr::null());
    }
    rb_ivar_set(self_val, id_ivar_fo_state, sym_started);
    let groups = rb_attr_get(self_val, id_ivar_fo_groups);
    if !rb_type_p(groups, RUBY_T_ARRAY) {
        return groups;
    }
    let n = rarray_len(groups);
    if n == 0 {
        return groups;
    }
    let name = rb_attr_get(self_val, id_ivar_fo_name);
    let id = rb_attr_get(self_val, id_ivar_fo_id);
    let payload = rb_attr_get(self_val, id_ivar_fo_payload);
    if n == 1 {
        let g = rarray_aref(groups, 0);
        let gcls = rbasic_class(g);
        if gcls == c_FanoutEOG {
            rubun_eog_start(g, name, id, payload);
        } else if gcls == c_FanoutMTG {
            rubun_mtg_start(g, name, id, payload);
        } else {
            let a3 = [name, id, payload];
            rb_funcallv(g, id_start_m, 3, a3.as_ptr());
        }
        return groups;
    }
    let mut exceptions = QNIL;
    let mut i: isize = 0;
    while i < n {
        let g = rarray_aref(groups, i);
        let ctx = GroupCallCtx {
            target: g,
            mid: id_start_m,
            argc: 3,
            argv: [name, id, payload, QNIL, QNIL],
        };
        let mut state: c_int = 0;
        rb_protect(rubun_group_call_cb, (&ctx as *const GroupCallCtx) as VALUE, &mut state);
        if state != 0 {
            handle_protect_err(&mut exceptions, state);
        }
        i += 1;
    }
    finish_exceptions(exceptions);
    groups
}

unsafe extern "C" fn rubun_handle_finish_wv(
    self_val: VALUE,
    name: VALUE,
    id: VALUE,
    payload: VALUE,
) -> VALUE {
    let st = rb_attr_get(self_val, id_ivar_fo_state);
    if st != sym_started {
        let a3 = [name, id, payload];
        return rb_funcallv(self_val, id_orig_handle_finish_wv, 3, a3.as_ptr());
    }
    rb_ivar_set(self_val, id_ivar_fo_state, sym_finished);
    let groups = rb_attr_get(self_val, id_ivar_fo_groups);
    if !rb_type_p(groups, RUBY_T_ARRAY) {
        return groups;
    }
    let n = rarray_len(groups);
    if n == 0 {
        return groups;
    }
    if n == 1 {
        let g = rarray_aref(groups, 0);
        let gcls = rbasic_class(g);
        if gcls == c_FanoutEOG {
            rubun_eog_finish(g, name, id, payload);
        } else if gcls == c_FanoutMTG {
            rubun_mtg_finish(g, name, id, payload);
        } else {
            let a3 = [name, id, payload];
            rb_funcallv(g, id_finish_m, 3, a3.as_ptr());
        }
        return groups;
    }
    let mut exceptions = QNIL;
    let mut i: isize = 0;
    while i < n {
        let g = rarray_aref(groups, i);
        let ctx = GroupCallCtx {
            target: g,
            mid: id_finish_m,
            argc: 3,
            argv: [name, id, payload, QNIL, QNIL],
        };
        let mut state: c_int = 0;
        rb_protect(rubun_group_call_cb, (&ctx as *const GroupCallCtx) as VALUE, &mut state);
        if state != 0 {
            handle_protect_err(&mut exceptions, state);
        }
        i += 1;
    }
    finish_exceptions(exceptions);
    groups
}

unsafe extern "C" fn rubun_handle_finish(self_val: VALUE) -> VALUE {
    let name = rb_attr_get(self_val, id_ivar_fo_name);
    let id = rb_attr_get(self_val, id_ivar_fo_id);
    let payload = rb_attr_get(self_val, id_ivar_fo_payload);
    rubun_handle_finish_wv(self_val, name, id, payload)
}

#[inline(always)]
unsafe fn now_mono_sec() -> VALUE {
    let mut ts: libc::timespec = mem::zeroed();
    libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    rb_float_new((ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9)
}

unsafe extern "C" fn rubun_mtg_start(
    self_val: VALUE,
    _name: VALUE,
    _id: VALUE,
    _payload: VALUE,
) -> VALUE {
    let t = now_mono_sec();
    rb_ivar_set(self_val, id_ivar_fo_start_time, t);
    t
}

unsafe extern "C" fn rubun_mtg_finish(
    self_val: VALUE,
    name: VALUE,
    id: VALUE,
    payload: VALUE,
) -> VALUE {
    let stop_t = now_mono_sec();
    let start_t = rb_attr_get(self_val, id_ivar_fo_start_time);
    let ls = rb_attr_get(self_val, id_ivar_fo_listeners);
    if !rb_type_p(ls, RUBY_T_ARRAY) {
        let a3 = [name, id, payload];
        return rb_funcallv(self_val, id_orig_mtg_finish, 3, a3.as_ptr());
    }
    let n = rarray_len(ls);
    if n == 0 {
        return ls;
    }
    if n == 1 {
        let l = rarray_aref(ls, 0);
        let a5 = [name, start_t, stop_t, id, payload];
        rb_funcallv(l, id_call_m, 5, a5.as_ptr());
        return ls;
    }
    let mut exceptions = QNIL;
    let mut i: isize = 0;
    while i < n {
        let l = rarray_aref(ls, i);
        let ctx = GroupCallCtx {
            target: l,
            mid: id_call_m,
            argc: 5,
            argv: [name, start_t, stop_t, id, payload],
        };
        let mut state: c_int = 0;
        rb_protect(rubun_group_call_cb, (&ctx as *const GroupCallCtx) as VALUE, &mut state);
        if state != 0 {
            handle_protect_err(&mut exceptions, state);
        }
        i += 1;
    }
    finish_exceptions(exceptions);
    ls
}

unsafe extern "C" fn rubun_eog_start(
    self_val: VALUE,
    name: VALUE,
    id: VALUE,
    payload: VALUE,
) -> VALUE {
    if !nil_p(c_NotifEvent) && rbasic_class(self_val) == c_FanoutEOG {
        let a5 = [name, QNIL, QNIL, id, payload];
        let evt = rb_funcallv(c_NotifEvent, rubun_id_new, 5, a5.as_ptr());
        rb_ivar_set(self_val, id_ivar_fo_event, evt);
        return rubun_event_start_bang(evt);
    }
    let a3 = [name, id, payload];
    rb_funcallv(self_val, id_orig_eog_start, 3, a3.as_ptr())
}

unsafe extern "C" fn rubun_eog_finish(
    self_val: VALUE,
    name: VALUE,
    id: VALUE,
    payload: VALUE,
) -> VALUE {
    let evt = rb_attr_get(self_val, id_ivar_fo_event);
    let ls = rb_attr_get(self_val, id_ivar_fo_listeners);
    if !special_const_p(evt) && rbasic_class(evt) == c_NotifEvent && rb_type_p(ls, RUBY_T_ARRAY) {
        rb_ivar_set(evt, id_ivar_payload, payload);
        rubun_event_finish_bang(evt);
        let n = rarray_len(ls);
        if n == 0 {
            return ls;
        }
        if n == 1 {
            let s = rarray_aref(ls, 0);
            rb_funcallv(s, id_call_m, 1, &evt);
            return ls;
        }
        let mut exceptions = QNIL;
        let mut i: isize = 0;
        while i < n {
            let s = rarray_aref(ls, i);
            let ctx = GroupCallCtx {
                target: s,
                mid: id_call_m,
                argc: 1,
                argv: [evt, QNIL, QNIL, QNIL, QNIL],
            };
            let mut state: c_int = 0;
            rb_protect(rubun_group_call_cb, (&ctx as *const GroupCallCtx) as VALUE, &mut state);
            if state != 0 {
                handle_protect_err(&mut exceptions, state);
            }
            i += 1;
        }
        finish_exceptions(exceptions);
        return ls;
    }
    let a3 = [name, id, payload];
    rb_funcallv(self_val, id_orig_eog_finish, 3, a3.as_ptr())
}

/* ── 6. ActiveSupport::Notifications::Instrumenter#instrument Fast Path ─── */

static mut c_ASInstrumenter: VALUE = QNIL;
static mut c_ASFanout: VALUE = QNIL;
static mut c_SubMonotonicTimed: VALUE = QNIL;
static mut m_ARRuntimeRegistry: VALUE = QNIL;
static mut m_AS_fl: VALUE = QNIL;
static mut c_ASEventReporter: VALUE = QNIL;
static mut c_ARStructEventSub: VALUE = QNIL;
static mut c_AVStructEventSub: VALUE = QNIL;
static mut c_ACStructEventSub: VALUE = QNIL;
static mut c_ARBase_fl: VALUE = QNIL;
static mut val_lvl_chk_debug: VALUE = QUNDEF;
static mut val_lvl_chk_info: VALUE = QUNDEF;
static mut val_lvl_chk_error: VALUE = QUNDEF;
static mut id_ivar_inst_notifier: ID = 0;
static mut id_ivar_inst_id: ID = 0;
static mut id_ivar_fo_groups_for: ID = 0;
static mut id_ivar_cm_backend_fl: ID = 0;
static mut id_ivar_sub_delegate: ID = 0;
static mut id_ivar_event_reporter: ID = 0;
static mut id_ivar_er_subscribers: ID = 0;
static mut id_ivar_event_levels: ID = 0;
static mut id_silenced_p_fl: ID = 0;
static mut id_orig_inst_instrument: ID = 0;
static mut id_message_m_fl: ID = 0;
static mut sym_exception: VALUE = QNIL;
static mut sym_exception_object: VALUE = QNIL;

#[inline(always)]
unsafe fn rubun_is_ar_runtime_registry(l: VALUE) -> bool {
    if nil_p(m_ARRuntimeRegistry) {
        return false;
    }
    if l == m_ARRuntimeRegistry {
        return true;
    }
    !special_const_p(l)
        && !nil_p(c_SubMonotonicTimed)
        && rbasic_class(l) == c_SubMonotonicTimed
        && rb_attr_get(l, id_ivar_sub_delegate) == m_ARRuntimeRegistry
}

#[inline(always)]
unsafe fn rubun_delegate_is_silenced(s: VALUE, name: VALUE) -> bool {
    if !special_const_p(s) {
        let rc = rbasic_class(s);
        // Fast Case A: Rails 8.1 StructuredEventSubscriber with 0 EventReporter subscribers (3ns!)
        if (rc == c_ARStructEventSub || rc == c_AVStructEventSub || rc == c_ACStructEventSub)
            && !nil_p(m_AS_fl)
            && !nil_p(c_ASEventReporter)
        {
            let er = rb_attr_get(m_AS_fl, id_ivar_event_reporter);
            if !special_const_p(er) && rbasic_class(er) == c_ASEventReporter {
                let subs = rb_attr_get(er, id_ivar_er_subscribers);
                if rb_type_p(subs, RUBY_T_ARRAY) && rarray_len(subs) == 0 {
                    return true;
                }
            }
        }
        // Fast Case B: ActiveRecord::LogSubscriber with logger nil or level above event threshold (~10ns!)
        if rc == c_ARLogSubscriber && !nil_p(c_ARBase_fl) {
            let logger = rb_funcallv(c_ARBase_fl, id_logger_m, 0, ptr::null());
            if nil_p(logger) {
                return true;
            }
            let ev_levels = rb_attr_get(s, id_ivar_event_levels);
            if exact_hash_p(ev_levels) {
                let chk = rb_hash_lookup2(ev_levels, name, QUNDEF);
                if chk == QUNDEF || nil_p(chk) {
                    return false;
                }
                if chk == val_lvl_chk_debug {
                    return !fast_logger_allows(logger, 0, id_debug_p);
                }
                if chk == val_lvl_chk_info {
                    return !fast_logger_allows(logger, 1, id_info_p);
                }
                if chk == val_lvl_chk_error {
                    return !fast_logger_allows(logger, 3, id_error_p);
                }
            }
        }
    }
    rtest(rb_funcallv(s, id_silenced_p_fl, 1, &name))
}

#[inline(always)]
unsafe fn rubun_all_silenced(sil: VALUE, name: VALUE) -> bool {
    if rhash_empty_p(sil) {
        return true;
    }
    if rhash_size(sil) == 1 && !nil_p(c_FanoutEOG) {
        let subs = rb_hash_lookup2(sil, c_FanoutEOG, QUNDEF);
        if subs != QUNDEF && rb_type_p(subs, RUBY_T_ARRAY) {
            let n = rarray_len(subs);
            let mut i: isize = 0;
            while i < n {
                if !rubun_delegate_is_silenced(rarray_aref(subs, i), name) {
                    return false;
                }
                i += 1;
            }
            return true;
        }
    }
    false
}

#[inline(always)]
unsafe fn now_mono_secs_f64() -> f64 {
    let mut ts: libc::timespec = mem::zeroed();
    libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    (ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9
}

unsafe extern "C" fn rubun_inst_yield_cb(payload: VALUE) -> VALUE {
    rb_yield(payload)
}

#[cold]
#[inline(never)]
unsafe fn rubun_instrumenter_with_eg(
    self_val: VALUE,
    name: VALUE,
    payload: VALUE,
    grps: VALUE,
    gsz: usize,
    has_mtg: bool,
    mtg_l: VALUE,
    has_tg: bool,
    tg_l: VALUE,
    matched_groups: usize,
) -> VALUE {
    static mut ivc_inst_id_eg: RubunIvarCache = RubunIvarCache::new();
    let eg_l = if !nil_p(c_FanoutEG) {
        rb_hash_lookup2(grps, c_FanoutEG, QUNDEF)
    } else {
        QUNDEF
    };
    if eg_l == QUNDEF || !rb_type_p(eg_l, RUBY_T_ARRAY) || matched_groups + 1 != gsz {
        return QUNDEF;
    }
    let n_mtg = if has_mtg { rarray_len(mtg_l) } else { 0 };
    let n_tg = if has_tg { rarray_len(tg_l) } else { 0 };
    let n_eg = rarray_len(eg_l);
    if n_mtg == 0 && n_tg == 0 && n_eg == 0 {
        return rb_yield(payload);
    }
    let inst_id = rubun_ivar_get_ic(
        ptr::addr_of_mut!(ivc_inst_id_eg),
        self_val,
        id_ivar_inst_id,
    );
    if n_eg > 0 {
        let a3 = [name, inst_id, payload];
        let mut i: isize = 0;
        while i < n_eg {
            let l = rarray_aref(eg_l, i);
            rb_funcallv(l, id_start_m, 3, a3.as_ptr());
            i += 1;
        }
    }
    let t0_mono = if n_mtg > 0 { now_mono_secs_f64() } else { 0.0 };
    let t0_wall = if n_tg > 0 {
        rb_funcallv(rb_cTime, id_now_fl, 0, ptr::null())
    } else {
        QNIL
    };
    let mut state: c_int = 0;
    let ret = rb_protect(rubun_inst_yield_cb, payload, &mut state);
    let t1_mono = if n_mtg > 0 { now_mono_secs_f64() } else { 0.0 };
    let t1_wall = if n_tg > 0 {
        rb_funcallv(rb_cTime, id_now_fl, 0, ptr::null())
    } else {
        QNIL
    };
    let saved_err = if state != 0 { rb_errinfo() } else { QNIL };
    if state != 0 {
        let exc = saved_err;
        if !nil_p(exc) && rtest(rb_obj_is_kind_of(exc, rb_eException)) {
            let cls_name = rb_class_name(rb_obj_class(exc));
            let msg = rb_funcallv(exc, id_message_m_fl, 0, ptr::null());
            let arr = rb_ary_new_capa(2);
            rb_ary_push(arr, cls_name);
            rb_ary_push(arr, msg);
            if exact_hash_p(payload) {
                rb_hash_aset(payload, sym_exception, arr);
                rb_hash_aset(payload, sym_exception_object, exc);
            } else {
                let a2 = [sym_exception, arr];
                rb_funcallv(payload, rubun_id_aset, 2, a2.as_ptr());
                let a2b = [sym_exception_object, exc];
                rb_funcallv(payload, rubun_id_aset, 2, a2b.as_ptr());
            }
        }
    }
    let mut exceptions = QNIL;
    let total_subs = n_mtg + n_tg + n_eg;
    if n_mtg > 0 {
        let mut st_v = QUNDEF;
        let mut fn_v = QUNDEF;
        let mut i: isize = 0;
        while i < n_mtg {
            let l = rarray_aref(mtg_l, i);
            if rubun_is_ar_runtime_registry(l)
                && rubun_rr_record_f64(payload, (t1_mono - t0_mono) * 1000.0).is_some()
            {
                i += 1;
                continue;
            }
            if st_v == QUNDEF {
                st_v = rb_float_new(t0_mono);
                fn_v = rb_float_new(t1_mono);
            }
            let ctx = GroupCallCtx {
                target: l,
                mid: id_call_m,
                argc: 5,
                argv: [name, st_v, fn_v, inst_id, payload],
            };
            let mut lstate: c_int = 0;
            rb_protect(
                rubun_group_call_cb,
                (&ctx as *const GroupCallCtx) as VALUE,
                &mut lstate,
            );
            if lstate != 0 {
                handle_protect_err(&mut exceptions, lstate);
            }
            i += 1;
        }
    }
    if n_tg > 0 {
        let mut i: isize = 0;
        while i < n_tg {
            let l = rarray_aref(tg_l, i);
            let ctx = GroupCallCtx {
                target: l,
                mid: id_call_m,
                argc: 5,
                argv: [name, t0_wall, t1_wall, inst_id, payload],
            };
            let mut lstate: c_int = 0;
            rb_protect(
                rubun_group_call_cb,
                (&ctx as *const GroupCallCtx) as VALUE,
                &mut lstate,
            );
            if lstate != 0 {
                handle_protect_err(&mut exceptions, lstate);
            }
            i += 1;
        }
    }
    if n_eg > 0 {
        if total_subs == 1 {
            let l0 = rarray_aref(eg_l, 0);
            let a3 = [name, inst_id, payload];
            rb_funcallv(l0, id_finish_m, 3, a3.as_ptr());
        } else {
            let mut i: isize = 0;
            while i < n_eg {
                let l = rarray_aref(eg_l, i);
                let ctx = GroupCallCtx {
                    target: l,
                    mid: id_finish_m,
                    argc: 3,
                    argv: [name, inst_id, payload, QNIL, QNIL],
                };
                let mut lstate: c_int = 0;
                rb_protect(
                    rubun_group_call_cb,
                    (&ctx as *const GroupCallCtx) as VALUE,
                    &mut lstate,
                );
                if lstate != 0 {
                    handle_protect_err(&mut exceptions, lstate);
                }
                i += 1;
            }
        }
    }
    finish_exceptions(exceptions);
    if state != 0 {
        rb_set_errinfo(saved_err);
        rb_jump_tag(state);
    }
    ret
}

unsafe extern "C" fn rubun_instrumenter_instrument(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    static mut ivc_notifier: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_groups_for: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_backend: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_inst_id: RubunIvarCache = RubunIvarCache::new();

    if argc >= 1
        && argc <= 2
        && rb_block_given_p() != 0
        && rbasic_class(self_val) == c_ASInstrumenter
    {
        let notifier = rubun_ivar_get_ic(
            ptr::addr_of_mut!(ivc_notifier),
            self_val,
            id_ivar_inst_notifier,
        );
        if !special_const_p(notifier) && rbasic_class(notifier) == c_ASFanout {
            let gf_cm = rubun_ivar_get_ic(
                ptr::addr_of_mut!(ivc_groups_for),
                notifier,
                id_ivar_fo_groups_for,
            );
            if !special_const_p(gf_cm) {
                let backend = rubun_ivar_get_ic(
                    ptr::addr_of_mut!(ivc_backend),
                    gf_cm,
                    id_ivar_cm_backend_fl,
                );
                if exact_hash_p(backend) {
                    let name = *argv;
                    let pair = rb_hash_lookup2(backend, name, QUNDEF);
                    if pair != QUNDEF && rb_type_p(pair, RUBY_T_ARRAY) && rarray_len(pair) == 2 {
                        let sil = rarray_aref(pair, 0);
                        let grps = rarray_aref(pair, 1);
                        if exact_hash_p(sil) && exact_hash_p(grps) && rubun_all_silenced(sil, name) {
                            let payload = if argc == 2 {
                                *argv.offset(1)
                            } else {
                                rb_hash_new()
                            };
                            // Fast path 0: zero subscribers -> pure yield (zero Handle/ensure/time!)
                            if rhash_empty_p(grps) {
                                return rb_yield(payload);
                            }
                            // Fast path 1 & 2: MonotonicTimedGroup, TimedGroup, or MonotonicTimedGroup + TimedGroup!
                            let gsz = rhash_size(grps);
                            let mtg_l = if !nil_p(c_FanoutMTG) {
                                rb_hash_lookup2(grps, c_FanoutMTG, QUNDEF)
                            } else {
                                QUNDEF
                            };
                            let tg_l = if !nil_p(c_FanoutTG) {
                                rb_hash_lookup2(grps, c_FanoutTG, QUNDEF)
                            } else {
                                QUNDEF
                            };
                            let has_mtg = mtg_l != QUNDEF && rb_type_p(mtg_l, RUBY_T_ARRAY);
                            let has_tg = tg_l != QUNDEF && rb_type_p(tg_l, RUBY_T_ARRAY);
                            let matched_groups = (if has_mtg { 1 } else { 0 }) + (if has_tg { 1 } else { 0 });
                            if matched_groups > 0 && matched_groups == gsz {
                                let n_mtg = if has_mtg { rarray_len(mtg_l) } else { 0 };
                                let n_tg = if has_tg { rarray_len(tg_l) } else { 0 };
                                if n_mtg == 0 && n_tg == 0 {
                                    return rb_yield(payload);
                                }
                                let t0_mono = if n_mtg > 0 { now_mono_secs_f64() } else { 0.0 };
                                let t0_wall = if n_tg > 0 {
                                    rb_funcallv(rb_cTime, id_now_fl, 0, ptr::null())
                                } else {
                                    QNIL
                                };
                                let mut state: c_int = 0;
                                let ret = rb_protect(rubun_inst_yield_cb, payload, &mut state);
                                let t1_mono = if n_mtg > 0 { now_mono_secs_f64() } else { 0.0 };
                                let t1_wall = if n_tg > 0 {
                                    rb_funcallv(rb_cTime, id_now_fl, 0, ptr::null())
                                } else {
                                    QNIL
                                };
                                let saved_err = if state != 0 { rb_errinfo() } else { QNIL };
                                if state != 0 {
                                    let exc = saved_err;
                                    if !nil_p(exc)
                                        && rtest(rb_obj_is_kind_of(exc, rb_eException))
                                    {
                                        let cls_name = rb_class_name(rb_obj_class(exc));
                                        let msg = rb_funcallv(
                                            exc,
                                            id_message_m_fl,
                                            0,
                                            ptr::null(),
                                        );
                                        let arr = rb_ary_new_capa(2);
                                        rb_ary_push(arr, cls_name);
                                        rb_ary_push(arr, msg);
                                        if exact_hash_p(payload) {
                                            rb_hash_aset(payload, sym_exception, arr);
                                            rb_hash_aset(payload, sym_exception_object, exc);
                                        } else {
                                            let a2 = [sym_exception, arr];
                                            rb_funcallv(payload, rubun_id_aset, 2, a2.as_ptr());
                                            let a2b = [sym_exception_object, exc];
                                            rb_funcallv(
                                                payload,
                                                rubun_id_aset,
                                                2,
                                                a2b.as_ptr(),
                                            );
                                        }
                                    }
                                }
                                let mut exceptions = QNIL;
                                let mut inst_id = QUNDEF;
                                let total_subs = n_mtg + n_tg;
                                // Dispatch MonotonicTimedGroup subscribers
                                if n_mtg > 0 {
                                    let mut dispatched_sole = false;
                                    if n_mtg == 1 && n_tg == 0 {
                                        let l0 = rarray_aref(mtg_l, 0);
                                        if rubun_is_ar_runtime_registry(l0)
                                            && rubun_rr_record_f64(payload, (t1_mono - t0_mono) * 1000.0).is_some()
                                        {
                                            dispatched_sole = true;
                                        }
                                    }
                                    if !dispatched_sole {
                                        let mut st_v = QUNDEF;
                                        let mut fn_v = QUNDEF;
                                        let mut i: isize = 0;
                                        while i < n_mtg {
                                            let l = rarray_aref(mtg_l, i);
                                            if rubun_is_ar_runtime_registry(l)
                                                && rubun_rr_record_f64(payload, (t1_mono - t0_mono) * 1000.0).is_some()
                                            {
                                                i += 1;
                                                continue;
                                            }
                                            if inst_id == QUNDEF {
                                                inst_id = rubun_ivar_get_ic(
                                                    ptr::addr_of_mut!(ivc_inst_id),
                                                    self_val,
                                                    id_ivar_inst_id,
                                                );
                                            }
                                            if st_v == QUNDEF {
                                                st_v = rb_float_new(t0_mono);
                                                fn_v = rb_float_new(t1_mono);
                                            }
                                            if total_subs == 1 {
                                                let a5 = [name, st_v, fn_v, inst_id, payload];
                                                rb_funcallv(l, id_call_m, 5, a5.as_ptr());
                                            } else {
                                                let ctx = GroupCallCtx {
                                                    target: l,
                                                    mid: id_call_m,
                                                    argc: 5,
                                                    argv: [name, st_v, fn_v, inst_id, payload],
                                                };
                                                let mut lstate: c_int = 0;
                                                rb_protect(
                                                    rubun_group_call_cb,
                                                    (&ctx as *const GroupCallCtx) as VALUE,
                                                    &mut lstate,
                                                );
                                                if lstate != 0 {
                                                    handle_protect_err(&mut exceptions, lstate);
                                                }
                                            }
                                            i += 1;
                                        }
                                    }
                                }
                                // Dispatch TimedGroup subscribers
                                if n_tg > 0 {
                                    if inst_id == QUNDEF {
                                        inst_id = rubun_ivar_get_ic(
                                            ptr::addr_of_mut!(ivc_inst_id),
                                            self_val,
                                            id_ivar_inst_id,
                                        );
                                    }
                                    if total_subs == 1 {
                                        let l0 = rarray_aref(tg_l, 0);
                                        let a5 = [name, t0_wall, t1_wall, inst_id, payload];
                                        rb_funcallv(l0, id_call_m, 5, a5.as_ptr());
                                    } else {
                                        let mut i: isize = 0;
                                        while i < n_tg {
                                            let l = rarray_aref(tg_l, i);
                                            let ctx = GroupCallCtx {
                                                target: l,
                                                mid: id_call_m,
                                                argc: 5,
                                                argv: [name, t0_wall, t1_wall, inst_id, payload],
                                            };
                                            let mut lstate: c_int = 0;
                                            rb_protect(
                                                rubun_group_call_cb,
                                                (&ctx as *const GroupCallCtx) as VALUE,
                                                &mut lstate,
                                            );
                                            if lstate != 0 {
                                                handle_protect_err(&mut exceptions, lstate);
                                            }
                                            i += 1;
                                        }
                                    }
                                }
                                finish_exceptions(exceptions);
                                if state != 0 {
                                    rb_set_errinfo(saved_err);
                                    rb_jump_tag(state);
                                }
                                return ret;
                            } else {
                                let eg_ret = rubun_instrumenter_with_eg(
                                    self_val,
                                    name,
                                    payload,
                                    grps,
                                    gsz,
                                    has_mtg,
                                    mtg_l,
                                    has_tg,
                                    tg_l,
                                    matched_groups,
                                );
                                if eg_ret != QUNDEF {
                                    return eg_ret;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_inst_instrument,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

/* ── Installer ──────────────────────────────────────────────────────────── */

unsafe fn install_alias_and_def(
    klass: VALUE,
    orig_id: ID,
    name_c: *const c_char,
    func: *const c_void,
    arity: c_int,
) {
    let mid = rb_intern(name_c);
    if !rubun_orig_installed(klass, orig_id) && rb_method_boundp(klass, mid, 0) != 0 {
        let prev = rubun_installing;
        rubun_installing = 1;
        rubun_alias_once(klass, orig_id, mid);
        rb_define_method(klass, name_c, func, arity);
        rubun_installing = prev;
    }
}

pub unsafe fn rubun_install_fast_logging() {
    static mut INIT_IDS: bool = false;
    if !INIT_IDS {
        INIT_IDS = true;
        id_ivar_broadcasts = rb_intern(c"@broadcasts".as_ptr());
        id_ivar_level_bl = rb_intern(c"@level".as_ptr());
        id_ivar_payload = rb_intern(c"@payload".as_ptr());
        id_ivar_time = rb_intern(c"@time".as_ptr());
        id_ivar_end = rb_intern(c"@end".as_ptr());
        id_ivar_cpu_start = rb_intern(c"@cpu_time_start".as_ptr());
        id_ivar_cpu_finish = rb_intern(c"@cpu_time_finish".as_ptr());
        id_ivar_gc_start = rb_intern(c"@gc_time_start".as_ptr());
        id_ivar_gc_finish = rb_intern(c"@gc_time_finish".as_ptr());
        id_ivar_alloc_start = rb_intern(c"@allocation_count_start".as_ptr());
        id_ivar_alloc_finish = rb_intern(c"@allocation_count_finish".as_ptr());
        id_ivar_attr_name = rb_intern(c"@name".as_ptr());
        id_ivar_attr_type = rb_intern(c"@type".as_ptr());
        id_ivar_sql_runtime = rb_intern(c"@sql_runtime".as_ptr());
        id_ivar_async_sql_runtime = rb_intern(c"@async_sql_runtime".as_ptr());
        id_ivar_queries_count = rb_intern(c"@queries_count".as_ptr());
        id_ivar_cached_queries_count = rb_intern(c"@cached_queries_count".as_ptr());

        id_cvar_colorize_logging = rb_intern(c"@@colorize_logging".as_ptr());
        id_verbose_query_logs = rb_intern(c"verbose_query_logs".as_ptr());
        id_binary_p = rb_intern(c"binary?".as_ptr());
        id_value_m = rb_intern(c"value".as_ptr());
        id_value_for_db_m = rb_intern(c"value_for_database".as_ptr());
        id_name_m = rb_intern(c"name".as_ptr());
        id_logger_m = rb_intern(c"logger".as_ptr());
        id_level_m = rb_intern(c"level".as_ptr());
        id_debug_m = rb_intern(c"debug".as_ptr());
        id_info_m = rb_intern(c"info".as_ptr());
        id_warn_m = rb_intern(c"warn".as_ptr());
        id_error_m = rb_intern(c"error".as_ptr());
        id_fatal_m = rb_intern(c"fatal".as_ptr());
        id_unknown_m = rb_intern(c"unknown".as_ptr());
        id_add_m = rb_intern(c"add".as_ptr());
        id_log_m = rb_intern(c"log".as_ptr());
        id_debug_p = rb_intern(c"debug?".as_ptr());
        id_info_p = rb_intern(c"info?".as_ptr());
        id_warn_p = rb_intern(c"warn?".as_ptr());
        id_error_p = rb_intern(c"error?".as_ptr());
        id_fatal_p = rb_intern(c"fatal?".as_ptr());
        id_gc_total_time = rb_intern(c"total_time".as_ptr());
        id_gc_stat = rb_intern(c"stat".as_ptr());

        id_orig_bl_debug = rb_intern(c"_rubun_orig_bl_debug".as_ptr());
        id_orig_bl_info = rb_intern(c"_rubun_orig_bl_info".as_ptr());
        id_orig_bl_warn = rb_intern(c"_rubun_orig_bl_warn".as_ptr());
        id_orig_bl_error = rb_intern(c"_rubun_orig_bl_error".as_ptr());
        id_orig_bl_fatal = rb_intern(c"_rubun_orig_bl_fatal".as_ptr());
        id_orig_bl_unknown = rb_intern(c"_rubun_orig_bl_unknown".as_ptr());
        id_orig_bl_add = rb_intern(c"_rubun_orig_bl_add".as_ptr());
        id_orig_bl_log = rb_intern(c"_rubun_orig_bl_log".as_ptr());
        id_orig_bl_lshift = rb_intern(c"_rubun_orig_bl_lshift".as_ptr());
        id_orig_bl_debug_p = rb_intern(c"_rubun_orig_bl_debug_p".as_ptr());
        id_orig_bl_info_p = rb_intern(c"_rubun_orig_bl_info_p".as_ptr());
        id_orig_bl_warn_p = rb_intern(c"_rubun_orig_bl_warn_p".as_ptr());
        id_orig_bl_error_p = rb_intern(c"_rubun_orig_bl_error_p".as_ptr());
        id_orig_bl_fatal_p = rb_intern(c"_rubun_orig_bl_fatal_p".as_ptr());
        id_orig_bl_level = rb_intern(c"_rubun_orig_bl_level".as_ptr());
        id_orig_ar_ls_sql = rb_intern(c"_rubun_orig_ar_ls_sql".as_ptr());
        id_orig_rr_call = rb_intern(c"_rubun_orig_rr_call".as_ptr());
        id_ivar_fo_name = rb_intern(c"@name".as_ptr());
        id_ivar_fo_id = rb_intern(c"@id".as_ptr());
        id_ivar_fo_payload = rb_intern(c"@payload".as_ptr());
        id_ivar_fo_groups = rb_intern(c"@groups".as_ptr());
        id_ivar_fo_state = rb_intern(c"@state".as_ptr());
        id_ivar_fo_listeners = rb_intern(c"@listeners".as_ptr());
        id_ivar_fo_start_time = rb_intern(c"@start_time".as_ptr());
        id_ivar_fo_event = rb_intern(c"@event".as_ptr());
        id_start_m = rb_intern(c"start".as_ptr());
        id_finish_m = rb_intern(c"finish".as_ptr());
        id_call_m = rb_intern(c"call".as_ptr());
        id_exceptions_m_fl = rb_intern(c"exceptions".as_ptr());
        id_orig_handle_start = rb_intern(c"_rubun_orig_handle_start".as_ptr());
        id_orig_handle_finish_wv = rb_intern(c"_rubun_orig_handle_finish_wv".as_ptr());
        id_orig_mtg_start = rb_intern(c"_rubun_orig_mtg_start".as_ptr());
        id_orig_mtg_finish = rb_intern(c"_rubun_orig_mtg_finish".as_ptr());
        id_orig_eog_start = rb_intern(c"_rubun_orig_eog_start".as_ptr());
        id_orig_eog_finish = rb_intern(c"_rubun_orig_eog_finish".as_ptr());

        sym_initialized = id2sym(rb_intern(c"initialized".as_ptr()));
        sym_started = id2sym(rb_intern(c"started".as_ptr()));
        sym_finished = id2sym(rb_intern(c"finished".as_ptr()));

        sym_name = id2sym(rb_intern(c"name".as_ptr()));
        sym_sql = id2sym(rb_intern(c"sql".as_ptr()));
        sym_cached = id2sym(rb_intern(c"cached".as_ptr()));
        sym_async = id2sym(rb_intern(c"async".as_ptr()));
        sym_lock_wait = id2sym(rb_intern(c"lock_wait".as_ptr()));
        sym_binds = id2sym(rb_intern(c"binds".as_ptr()));
        sym_type_casted_binds = id2sym(rb_intern(c"type_casted_binds".as_ptr()));
        sym_ar_runtime = id2sym(rb_intern(c"active_record_runtime".as_ptr()));
        sym_total_allocated_objects = id2sym(rb_intern(c"total_allocated_objects".as_ptr()));
        sym_exception = id2sym(rb_intern(c"exception".as_ptr()));
        sym_exception_object = id2sym(rb_intern(c"exception_object".as_ptr()));
        id_ivar_inst_notifier = rb_intern(c"@notifier".as_ptr());
        id_ivar_inst_id = rb_intern(c"@id".as_ptr());
        id_ivar_fo_groups_for = rb_intern(c"@groups_for".as_ptr());
        id_ivar_cm_backend_fl = rb_intern(c"@backend".as_ptr());
        id_ivar_sub_delegate = rb_intern(c"@delegate".as_ptr());
        id_ivar_event_reporter = rb_intern(c"@event_reporter".as_ptr());
        id_ivar_er_subscribers = rb_intern(c"@subscribers".as_ptr());
        id_ivar_event_levels = rb_intern(c"@event_levels".as_ptr());
        id_silenced_p_fl = rb_intern(c"silenced?".as_ptr());
        id_orig_inst_instrument = rb_intern(c"_rubun_orig_inst_instrument".as_ptr());
        id_message_m_fl = rb_intern(c"message".as_ptr());
        id_now_fl = rb_intern(c"now".as_ptr());

        rubun_pin_static(ptr::addr_of_mut!(c_Logger));
        rubun_pin_static(ptr::addr_of_mut!(c_ASLogger));
        rubun_pin_static(ptr::addr_of_mut!(c_BroadcastLogger));
        rubun_pin_static(ptr::addr_of_mut!(m_TaggedLogging));
        rubun_pin_static(ptr::addr_of_mut!(c_ASLogSubscriber));
        rubun_pin_static(ptr::addr_of_mut!(c_ARLogSubscriber));
        rubun_pin_static(ptr::addr_of_mut!(m_ActiveRecord));
        rubun_pin_static(ptr::addr_of_mut!(c_AMAttribute));
        rubun_pin_static(ptr::addr_of_mut!(c_RRStats));
        rubun_pin_static(ptr::addr_of_mut!(m_GC));
        for i in 0..12 {
            rubun_pin_static(ptr::addr_of_mut!(non_binary_types[i]));
        }
        rubun_pin_static(ptr::addr_of_mut!(c_FanoutHandle));
        rubun_pin_static(ptr::addr_of_mut!(c_FanoutMTG));
        rubun_pin_static(ptr::addr_of_mut!(c_FanoutTG));
        rubun_pin_static(ptr::addr_of_mut!(c_FanoutEG));
        rubun_pin_static(ptr::addr_of_mut!(c_FanoutEOG));
        rubun_pin_static(ptr::addr_of_mut!(c_NotifEvent));
        rubun_pin_static(ptr::addr_of_mut!(c_InstrSubErr_fl));
        rubun_pin_static(ptr::addr_of_mut!(c_ASInstrumenter));
        rubun_pin_static(ptr::addr_of_mut!(c_ASFanout));
        rubun_pin_static(ptr::addr_of_mut!(c_SubMonotonicTimed));
        rubun_pin_static(ptr::addr_of_mut!(m_ARRuntimeRegistry));
        rubun_pin_static(ptr::addr_of_mut!(m_AS_fl));
        rubun_pin_static(ptr::addr_of_mut!(c_ASEventReporter));
        rubun_pin_static(ptr::addr_of_mut!(c_ARStructEventSub));
        rubun_pin_static(ptr::addr_of_mut!(c_AVStructEventSub));
        rubun_pin_static(ptr::addr_of_mut!(c_ACStructEventSub));
        rubun_pin_static(ptr::addr_of_mut!(c_ARBase_fl));
        rubun_pin_static(ptr::addr_of_mut!(val_lvl_chk_debug));
        rubun_pin_static(ptr::addr_of_mut!(val_lvl_chk_info));
        rubun_pin_static(ptr::addr_of_mut!(val_lvl_chk_error));

        let id_gc = rb_intern(c"GC".as_ptr());
        if const_ready(rb_cObject, id_gc) {
            m_GC = rb_const_get_at(rb_cObject, id_gc);
            has_gc_total_time = rb_respond_to(m_GC, id_gc_total_time) != 0;
            has_gc_alloc_stat = rb_respond_to(m_GC, id_gc_stat) != 0;
        }
    }

    let id_logger = rb_intern(c"Logger".as_ptr());
    if const_ready(rb_cObject, id_logger) {
        c_Logger = rb_const_get_at(rb_cObject, id_logger);
        let id_orig_la = rb_intern(c"_rubun_orig_logger_add".as_ptr());
        has_orig_logger_add = rb_method_boundp(c_Logger, id_orig_la, 0) != 0;
    }

    let id_as = rb_intern(c"ActiveSupport".as_ptr());
    if const_ready(rb_cObject, id_as) {
        let m_as = rb_const_get_at(rb_cObject, id_as);
        if rb_type_p(m_as, RUBY_T_MODULE) {
            m_AS_fl = m_as;
            let id_er = rb_intern(c"EventReporter".as_ptr());
            if const_ready(m_as, id_er) {
                let c_er = rb_const_get_at(m_as, id_er);
                if rb_type_p(c_er, RUBY_T_CLASS) {
                    c_ASEventReporter = c_er;
                }
            }
            let id_ls = rb_intern(c"LogSubscriber".as_ptr());
            if val_lvl_chk_debug == QUNDEF && const_ready(m_as, id_ls) {
                let c_ls = rb_const_get_at(m_as, id_ls);
                let id_lc = rb_intern(c"LEVEL_CHECKS".as_ptr());
                if rb_type_p(c_ls, RUBY_T_CLASS) && const_ready(c_ls, id_lc) {
                    let lc = rb_const_get_at(c_ls, id_lc);
                    if exact_hash_p(lc) {
                        val_lvl_chk_debug = rb_hash_lookup2(lc, id2sym(id_debug_m), QUNDEF);
                        val_lvl_chk_info = rb_hash_lookup2(lc, id2sym(id_info_m), QUNDEF);
                        val_lvl_chk_error = rb_hash_lookup2(lc, id2sym(id_error_m), QUNDEF);
                    }
                }
            }
            let id_asl = rb_intern(c"Logger".as_ptr());
            if const_ready(m_as, id_asl) {
                c_ASLogger = rb_const_get_at(m_as, id_asl);
            }
            let id_tl = rb_intern(c"TaggedLogging".as_ptr());
            if const_ready(m_as, id_tl) {
                m_TaggedLogging = rb_const_get_at(m_as, id_tl);
            }
            let id_ls = rb_intern(c"LogSubscriber".as_ptr());
            if const_ready(m_as, id_ls) {
                let c_ls = rb_const_get_at(m_as, id_ls);
                if rb_type_p(c_ls, RUBY_T_CLASS) {
                    c_ASLogSubscriber = c_ls;
                    has_cvar_colorize = rtest(rb_cvar_defined(c_ls, id_cvar_colorize_logging));
                }
            }

            // 1. ActiveSupport::BroadcastLogger (works in BOTH YJIT=off and YJIT=on!)
            let id_bl = rb_intern(c"BroadcastLogger".as_ptr());
            if !rt_skipped_logging("broadcast_logger") && const_ready(m_as, id_bl) {
                let c_bl = rb_const_get_at(m_as, id_bl);
                if rb_type_p(c_bl, RUBY_T_CLASS) {
                    c_BroadcastLogger = c_bl;
                    install_alias_and_def(c_bl, id_orig_bl_debug_p, c"debug?".as_ptr(), rubun_bl_debug_p as *const c_void, 0);
                    install_alias_and_def(c_bl, id_orig_bl_info_p, c"info?".as_ptr(), rubun_bl_info_p as *const c_void, 0);
                    install_alias_and_def(c_bl, id_orig_bl_warn_p, c"warn?".as_ptr(), rubun_bl_warn_p as *const c_void, 0);
                    install_alias_and_def(c_bl, id_orig_bl_error_p, c"error?".as_ptr(), rubun_bl_error_p as *const c_void, 0);
                    install_alias_and_def(c_bl, id_orig_bl_fatal_p, c"fatal?".as_ptr(), rubun_bl_fatal_p as *const c_void, 0);
                    install_alias_and_def(c_bl, id_orig_bl_level, c"level".as_ptr(), rubun_bl_level as *const c_void, 0);
                    install_alias_and_def(c_bl, id_orig_bl_debug, c"debug".as_ptr(), rubun_bl_debug as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_info, c"info".as_ptr(), rubun_bl_info as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_warn, c"warn".as_ptr(), rubun_bl_warn as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_error, c"error".as_ptr(), rubun_bl_error as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_fatal, c"fatal".as_ptr(), rubun_bl_fatal as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_unknown, c"unknown".as_ptr(), rubun_bl_unknown as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_add, c"add".as_ptr(), rubun_bl_add as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_log, c"log".as_ptr(), rubun_bl_log as *const c_void, -1);
                    install_alias_and_def(c_bl, id_orig_bl_lshift, c"<<".as_ptr(), rubun_bl_lshift as *const c_void, -1);
                }
            }

            // 4. ActiveSupport::Notifications::Event#start! & #finish!
            let id_notif = rb_intern(c"Notifications".as_ptr());
            if !rt_skipped_logging("event_start_finish") && const_ready(m_as, id_notif) {
                let m_notif = rb_const_get_at(m_as, id_notif);
                let id_evt = rb_intern(c"Event".as_ptr());
                if rb_type_p(m_notif, RUBY_T_MODULE) && const_ready(m_notif, id_evt) {
                    let c_evt = rb_const_get_at(m_notif, id_evt);
                    let id_orig_es = rb_intern(c"_rubun_orig_evt_start_bang".as_ptr());
                    let id_orig_ef = rb_intern(c"_rubun_orig_evt_finish_bang".as_ptr());
                    if rb_type_p(c_evt, RUBY_T_CLASS) {
                        c_NotifEvent = c_evt;
                        install_alias_and_def(c_evt, id_orig_es, c"start!".as_ptr(), rubun_event_start_bang as *const c_void, 0);
                        install_alias_and_def(c_evt, id_orig_ef, c"finish!".as_ptr(), rubun_event_finish_bang as *const c_void, 0);
                    }
                }
                let id_ise = rb_intern(c"InstrumentationSubscriberError".as_ptr());
                if rb_type_p(m_notif, RUBY_T_MODULE) && const_ready(m_notif, id_ise) {
                    c_InstrSubErr_fl = rb_const_get_at(m_notif, id_ise);
                }
                let id_fo = rb_intern(c"Fanout".as_ptr());
                if !rt_skipped_logging("fanout_groups") && rb_type_p(m_notif, RUBY_T_MODULE) && const_ready(m_notif, id_fo) {
                    let c_fo = rb_const_get_at(m_notif, id_fo);
                    if rb_type_p(c_fo, RUBY_T_CLASS) {
                        c_ASFanout = c_fo;
                        let id_subs = rb_intern(c"Subscribers".as_ptr());
                        if const_ready(c_fo, id_subs) {
                            let m_subs = rb_const_get_at(c_fo, id_subs);
                            let id_mt_sub = rb_intern(c"MonotonicTimed".as_ptr());
                            if rb_type_p(m_subs, RUBY_T_MODULE) && const_ready(m_subs, id_mt_sub) {
                                c_SubMonotonicTimed = rb_const_get_at(m_subs, id_mt_sub);
                            }
                        }
                        let id_h = rb_intern(c"Handle".as_ptr());
                        if const_ready(c_fo, id_h) {
                            let c_h = rb_const_get_at(c_fo, id_h);
                            if rb_type_p(c_h, RUBY_T_CLASS) {
                                c_FanoutHandle = c_h;
                                let id_ofin = rb_intern(c"_rubun_orig_handle_finish".as_ptr());
                                install_alias_and_def(c_h, id_orig_handle_start, c"start".as_ptr(), rubun_handle_start as *const c_void, 0);
                                install_alias_and_def(c_h, id_ofin, c"finish".as_ptr(), rubun_handle_finish as *const c_void, 0);
                                install_alias_and_def(c_h, id_orig_handle_finish_wv, c"finish_with_values".as_ptr(), rubun_handle_finish_wv as *const c_void, 3);
                            }
                        }
                        let id_mtg = rb_intern(c"MonotonicTimedGroup".as_ptr());
                        if const_ready(c_fo, id_mtg) {
                            let c_mtg = rb_const_get_at(c_fo, id_mtg);
                            if rb_type_p(c_mtg, RUBY_T_CLASS) {
                                c_FanoutMTG = c_mtg;
                                install_alias_and_def(c_mtg, id_orig_mtg_start, c"start".as_ptr(), rubun_mtg_start as *const c_void, 3);
                                install_alias_and_def(c_mtg, id_orig_mtg_finish, c"finish".as_ptr(), rubun_mtg_finish as *const c_void, 3);
                            }
                        }
                        let id_tg = rb_intern(c"TimedGroup".as_ptr());
                        if const_ready(c_fo, id_tg) {
                            let c_tg = rb_const_get_at(c_fo, id_tg);
                            if rb_type_p(c_tg, RUBY_T_CLASS) {
                                c_FanoutTG = c_tg;
                            }
                        }
                        let id_eg = rb_intern(c"EventedGroup".as_ptr());
                        if const_ready(c_fo, id_eg) {
                            let c_eg = rb_const_get_at(c_fo, id_eg);
                            if rb_type_p(c_eg, RUBY_T_CLASS) {
                                c_FanoutEG = c_eg;
                            }
                        }
                        let id_eog = rb_intern(c"EventObjectGroup".as_ptr());
                        if const_ready(c_fo, id_eog) {
                            let c_eog = rb_const_get_at(c_fo, id_eog);
                            if rb_type_p(c_eog, RUBY_T_CLASS) {
                                c_FanoutEOG = c_eog;
                                install_alias_and_def(c_eog, id_orig_eog_start, c"start".as_ptr(), rubun_eog_start as *const c_void, 3);
                                install_alias_and_def(c_eog, id_orig_eog_finish, c"finish".as_ptr(), rubun_eog_finish as *const c_void, 3);
                            }
                        }
                    }
                }
                let id_inst = rb_intern(c"Instrumenter".as_ptr());
                if !rt_skipped_logging("instrumenter") && rb_type_p(m_notif, RUBY_T_MODULE) && const_ready(m_notif, id_inst) {
                    let c_inst = rb_const_get_at(m_notif, id_inst);
                    if rb_type_p(c_inst, RUBY_T_CLASS) {
                        c_ASInstrumenter = c_inst;
                        install_alias_and_def(c_inst, id_orig_inst_instrument, c"instrument".as_ptr(), rubun_instrumenter_instrument as *const c_void, -1);
                    }
                }
            }
        }
    }

    // Cache ActiveModel::Attribute + built-in non-binary Type classes
    let id_am = rb_intern(c"ActiveModel".as_ptr());
    if const_ready(rb_cObject, id_am) {
        let m_am = rb_const_get_at(rb_cObject, id_am);
        if rb_type_p(m_am, RUBY_T_MODULE) {
            let id_attr = rb_intern(c"Attribute".as_ptr());
            if const_ready(m_am, id_attr) {
                c_AMAttribute = rb_const_get_at(m_am, id_attr);
            }
            let id_type = rb_intern(c"Type".as_ptr());
            if non_binary_types_len == 0 && const_ready(m_am, id_type) {
                let m_ty = rb_const_get_at(m_am, id_type);
                if rb_type_p(m_ty, RUBY_T_MODULE) {
                    for cname in [
                        c"String", c"Integer", c"BigInteger", c"Boolean", c"Float",
                        c"DateTime", c"Date", c"Time", c"Decimal", c"Value", c"ImmutableString",
                    ] {
                        let cid = rb_intern(cname.as_ptr());
                        if const_ready(m_ty, cid) && non_binary_types_len < non_binary_types.len() {
                            non_binary_types[non_binary_types_len] = rb_const_get_at(m_ty, cid);
                            non_binary_types_len += 1;
                        }
                    }
                }
            }
        }
    }

    // 2 & 3. ActiveRecord::LogSubscriber#sql & ActiveRecord::RuntimeRegistry.call
    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if const_ready(rb_cObject, id_ar) {
        let m_ar = rb_const_get_at(rb_cObject, id_ar);
        if rb_type_p(m_ar, RUBY_T_MODULE) {
            m_ActiveRecord = m_ar;
            let id_ar_base = rb_intern(c"Base".as_ptr());
            if const_ready(m_ar, id_ar_base) {
                let c_arb = rb_const_get_at(m_ar, id_ar_base);
                if rb_type_p(c_arb, RUBY_T_CLASS) {
                    c_ARBase_fl = c_arb;
                }
            }
            let id_ses = rb_intern(c"StructuredEventSubscriber".as_ptr());
            if const_ready(m_ar, id_ses) {
                let c_ses = rb_const_get_at(m_ar, id_ses);
                if rb_type_p(c_ses, RUBY_T_CLASS) {
                    c_ARStructEventSub = c_ses;
                }
            }
            let id_av = rb_intern(c"ActionView".as_ptr());
            if const_ready(rb_cObject, id_av) {
                let m_av = rb_const_get_at(rb_cObject, id_av);
                if rb_type_p(m_av, RUBY_T_MODULE) && const_ready(m_av, id_ses) {
                    let c_ses = rb_const_get_at(m_av, id_ses);
                    if rb_type_p(c_ses, RUBY_T_CLASS) {
                        c_AVStructEventSub = c_ses;
                    }
                }
            }
            let id_ac = rb_intern(c"ActionController".as_ptr());
            if const_ready(rb_cObject, id_ac) {
                let m_ac = rb_const_get_at(rb_cObject, id_ac);
                if rb_type_p(m_ac, RUBY_T_MODULE) && const_ready(m_ac, id_ses) {
                    let c_ses = rb_const_get_at(m_ac, id_ses);
                    if rb_type_p(c_ses, RUBY_T_CLASS) {
                        c_ACStructEventSub = c_ses;
                    }
                }
            }
            let id_ar_ls = rb_intern(c"LogSubscriber".as_ptr());
            if !rt_skipped_logging("ar_log_sql") && const_ready(m_ar, id_ar_ls) {
                let c_ar_ls = rb_const_get_at(m_ar, id_ar_ls);
                if rb_type_p(c_ar_ls, RUBY_T_CLASS) {
                    c_ARLogSubscriber = c_ar_ls;
                    install_alias_and_def(
                        c_ar_ls,
                        id_orig_ar_ls_sql,
                        c"sql".as_ptr(),
                        rubun_ar_ls_sql as *const c_void,
                        1,
                    );
                }
            }
            let id_rr = rb_intern(c"RuntimeRegistry".as_ptr());
            if !rt_skipped_logging("ar_runtime_registry") && const_ready(m_ar, id_rr) {
                let m_rr = rb_const_get_at(m_ar, id_rr);
                if rb_type_p(m_rr, RUBY_T_MODULE) {
                    m_ARRuntimeRegistry = m_rr;
                    let id_stats = rb_intern(c"Stats".as_ptr());
                    if const_ready(m_rr, id_stats) {
                        c_RRStats = rb_const_get_at(m_rr, id_stats);
                    }
                    let s_rr = rb_singleton_class(m_rr);
                    install_alias_and_def(
                        s_rr,
                        id_orig_rr_call,
                        c"call".as_ptr(),
                        rubun_rr_call as *const c_void,
                        5,
                    );
                }
            }
        }
    }
}
