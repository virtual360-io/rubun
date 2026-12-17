#![allow(
    non_camel_case_types,
    non_upper_case_globals,
    non_snake_case,
    dead_code,
    unused_variables,
    static_mut_refs
)]

/*
 * fast_wave13.rs — ActiveRecord SQLite3 / Hydration / LazyAttributeSet /
 *                  Encryption / Commonmarker / Direct AOT ERB Partial (Wave 13)
 *
 * 100% general Rails 8.1 & Ruby ecosystem guarded accelerators designed to cut
 * 35%–70% of ActiveRecord + HTML/ERB CPU under +YJIT while preserving exact
 * Rails semantics, multi-thread safety, and GC compaction safety:
 *
 *   1. SQLite3Adapter#perform_query — prepared SELECT metadata & Result cache
 *      (eliminates per-query stmt.columns, stmt.types, type_map.lookup,
 *       String interning, @column_indexes and @types_hash rebuilds)
 *   2. ActiveRecord::Querying#_load_from_sql — single-loop C batch hydrator
 *      (eliminates 10-layer init_internals super-chain, indexed_rows array,
 *       column_types.reject, and empty Notifications overhead)
 *   3. ActiveModel::LazyAttributeSet#fetch_value — fast C attribute reader
 *      (direct @casted_values hit, direct IndexedRow index read, inline
 *       deserialization for Integer/String/Text/Float/Boolean/nil)
 *   4. ActiveRecord::Encryption::Encryptor#decrypt — 256-slot bounded C LRU
 *   5. Commonmarker.to_html — 256-slot bounded C LRU for pure Markdown->HTML
 *   6. ActionView::Helpers::RenderingHelper#render — direct AOT partial render
 */

use crate::core_rt::*;
use crate::erb_rt::{
    RubunErbStackLocals, erb_rails_logger_silent_debug, erb_render_listener_quiet_kind,
    rubun_erb_lookup_index_by_identifier, rubun_erb_render_partial_direct,
    rubun_erb_render_partial_into, rubun_erb_render_partial_into_stack, rubun_erb_uses_yield_idx,
};
use crate::fast_rails::{fast_skipped, rails_version_814, stock_method};
use crate::patch_rt::rubun_lookup_const_path;
use crate::ruby_ffi::*;
use libc::{c_char, c_int, c_long, c_void};
use std::ptr;

#[inline(always)]
unsafe fn const_ready(parent: VALUE, id: ID) -> bool {
    rb_const_defined_at(parent, id) != 0 && nil_p(rb_autoload_p(parent, id))
}

#[inline(always)]
unsafe fn pin_fstr(cstr: &'static std::ffi::CStr) -> VALUE {
    let s = rb_str_new_frozen(rb_utf8_str_new_cstr(cstr.as_ptr()));
    rubun_gc_pin(s);
    s
}

#[inline(always)]
fn fnv1a_bytes(mut h: u64, data: &[u8]) -> u64 {
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline(always)]
fn fnv1a_u64(mut h: u64, v: u64) -> u64 {
    h ^= v;
    h = h.wrapping_mul(0x100000001b3);
    h
}

#[inline(always)]
unsafe fn monotonic_secs() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    (ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9
}

static mut EMPTY_FROZEN_HASH: VALUE = QNIL;

/* ============================================================================
 * 1. SQLite3Adapter#perform_query — Prepared SELECT Metadata & Result Cache
 * ============================================================================ */

static mut c_SQLite3Adapter: VALUE = QNIL;
static mut c_SQLite3Stmt: VALUE = QNIL;
static mut c_SQLite3StmtPool: VALUE = QNIL;
static mut c_ARResult: VALUE = QNIL;
static mut c_ARResultIndexedRow: VALUE = QNIL;
static mut v_ARTypeDefaultVal: VALUE = QNIL;

static mut id_ivar_statements: ID = 0;
static mut id_ivar_pool_cache: ID = 0;
static mut id_ivar_pool_unprep: ID = 0;
static mut id_ivar_prepared_stmts: ID = 0;
static mut id_ivar_type_map: ID = 0;
static mut id_ivar_last_activity: ID = 0;
static mut id_ivar_verified: ID = 0;

static mut id_ivar_rubun_tm: ID = 0;
static mut id_ivar_rubun_cc: ID = 0;
static mut id_ivar_rubun_cols: ID = 0;
static mut id_ivar_rubun_tarr: ID = 0;
static mut id_ivar_rubun_thash: ID = 0;
static mut id_ivar_rubun_cidx: ID = 0;

static mut id_ar_columns: ID = 0;
static mut id_ar_rows: ID = 0;
static mut id_ar_hash_rows: ID = 0;
static mut id_ar_column_types: ID = 0;
static mut id_ar_types_hash: ID = 0;
static mut id_ar_column_indexes: ID = 0;
static mut id_ar_affected_rows: ID = 0;
static mut id_ar_row: ID = 0;

static mut id_m_reset_bang: ID = 0;
static mut id_m_bind_params: ID = 0;
static mut id_m_bind_param: ID = 0;
static mut id_m_step: ID = 0;
static mut id_m_column_count: ID = 0;
static mut id_m_columns: ID = 0;
static mut id_m_types: ID = 0;
static mut id_m_lookup: ID = 0;
static mut id_m_to_a: ID = 0;
static mut id_m_total_changes: ID = 0;
static mut id_m_changes: ID = 0;
static mut id_m_column_indexes: ID = 0;
static mut id_m_column_types: ID = 0;
static mut id_m_type_map: ID = 0;
static mut id_m_prepare: ID = 0;
static mut id_m_close: ID = 0;
static mut id_m_closed_p: ID = 0;
static mut id_m_shift: ID = 0;
static mut id_m_clear: ID = 0;
static mut id_orig_sp_clear: ID = 0;

static mut sym_prepare: VALUE = QNIL;
static mut sym_async: VALUE = QNIL;
static mut sym_allow_retry: VALUE = QNIL;
static mut sym_materialize_transactions: VALUE = QNIL;
static mut sym_notif_payload: VALUE = QNIL;
static mut sym_batch: VALUE = QNIL;
static mut sym_affected_rows: VALUE = QNIL;
static mut sym_row_count: VALUE = QNIL;
static mut sym_ar_runtime: VALUE = QNIL;
static mut sym_ar_instrumenter: VALUE = QNIL;

static mut fstr_sql_event: VALUE = QNIL;
static mut fstr_sql_default_name: VALUE = QNIL;

static mut id_orig_sqlite3_perform_query: ID = 0;
static mut id_orig_ar_select: ID = 0;
static mut id_orig_ar_internal_exec_query: ID = 0;
static mut id_orig_ar_cache_sql: ID = 0;

static mut LAST_ACT_TS: f64 = 0.0;
static mut LAST_ACT_VAL: VALUE = QNIL;
static mut SQLITE3_C_STEP_OK: bool = false;
static mut ASCII8BIT_ENC_IDX: c_int = -1;
static mut UTF8_ENC_IDX: c_int = -1;
static mut USASCII_ENC_IDX: c_int = -1;

// Wave 27: Fused SQLite3Adapter#select / #internal_exec_query / QueryCache#cache_sql state
static mut m_ActiveSupportMod: VALUE = QNIL;
static mut c_DateClass: VALUE = QNIL;
static mut DATE_CIVIL_C_OK: bool = false;
static mut id_m_civil: ID = 0;
static mut id_cvar_parse_json_times: ID = 0;

static mut c_ARBase: VALUE = QNIL;
static mut m_ARDBStmts: VALUE = QNIL;
static mut c_ARAbstractAdapter: VALUE = QNIL;
static mut m_ARSQLite3DBStmts: VALUE = QNIL;
static mut m_ARSQLite3Quoting: VALUE = QNIL;
static mut m_ARQuoting: VALUE = QNIL;
static mut m_ARQueryCacheMod: VALUE = QNIL;
static mut c_ARQueryCacheStore: VALUE = QNIL;
static mut c_ConcurrentAtomicFixnum: VALUE = QNIL;
static mut c_ARQueryAttribute: VALUE = QNIL;
static mut m_ARRuntimeRegistry: VALUE = QNIL;
static mut c_ARRuntimeStats: VALUE = QNIL;
static mut m_ASNullLock: VALUE = QNIL;
static mut c_Monitor: VALUE = QNIL;
static mut c_ASLoadInterlockMonitor: VALUE = QNIL;
static mut c_ASInstrumenter: VALUE = QNIL;
static mut c_NotifSubMonotonicTimed: VALUE = QNIL;
static mut c_NotifSubTimed: VALUE = QNIL;
static mut c_NotifSubEventObject: VALUE = QNIL;
static mut c_ARLogSubscriber: VALUE = QNIL;
static mut c_ARStructuredEventSub: VALUE = QNIL;
static mut c_ASBroadcastLogger: VALUE = QNIL;
static mut c_ASLogger: VALUE = QNIL;
static mut m_ASLoggerThreadSafeLevel: VALUE = QNIL;
static mut c_ASEvent: VALUE = QNIL;
static mut m_GCModule: VALUE = QNIL;
static mut EMPTY_FROZEN_ARY: VALUE = QNIL;
static mut EMPTY_TC_PROC: VALUE = QNIL;
static mut VERIFIED_LG_CLASS: VALUE = QNIL;
static mut VERIFIED_LG_EPOCH: u64 = u64::MAX;
static mut CACHED_AR_LOGGER: VALUE = QNIL;
static mut CACHED_AR_LOGGER_EPOCH: u64 = u64::MAX;
static mut CACHED_AR_LOGGER_HOOKED: bool = false;
static mut id_orig_ar_class_attr_logger_eq: ID = 0;
static mut id_m_level: ID = 0;

static mut id_ivar_raw_connection: ID = 0;
static mut id_ivar_lock: ID = 0;
static mut id_ivar_tx_manager: ID = 0;
static mut id_ivar_tx_stack: ID = 0;
static mut id_ivar_has_unmat_tx: ID = 0;
static mut id_ivar_query_transformers: ID = 0;
static mut id_ivar_pinned: ID = 0;
static mut id_ivar_query_cache: ID = 0;
static mut id_ivar_qc_version: ID = 0;
static mut id_ivar_qc_current_version: ID = 0;
static mut id_ivar_qc_map: ID = 0;
static mut id_ivar_qc_max_size: ID = 0;
static mut id_ivar_qc_enabled: ID = 0;
static mut id_ivar_atomic_value: ID = 0;
static mut id_ivar_qa_type: ID = 0;
static mut id_ivar_qa_vbtc: ID = 0;
static mut id_ivar_qa_vfd: ID = 0;
static mut id_ivar_type_limit: ID = 0;
static mut id_ivar_inst_notifier: ID = 0;
static mut id_ivar_inst_id: ID = 0;
static mut id_ivar_sub_delegate: ID = 0;
static mut id_ivar_sub_silenceable: ID = 0;
static mut id_ivar_sub_can_publish_event: ID = 0;
static mut id_ivar_event_reporter: ID = 0;
static mut id_ivar_er_subscribers: ID = 0;
static mut id_ivar_broadcasts: ID = 0;
static mut id_ivar_level: ID = 0;
static mut id_ivar_local_level_key: ID = 0;
static mut id_ivar_rr_sql_runtime: ID = 0;
static mut id_ivar_rr_queries_count: ID = 0;
static mut id_ivar_rr_cached_queries_count: ID = 0;

// Exact 11 ivars of ActiveSupport::Notifications::Event (Ruby 4.0 shape order)
static mut id_ev_name: ID = 0;
static mut id_ev_payload: ID = 0;
static mut id_ev_time: ID = 0;
static mut id_ev_transaction_id: ID = 0;
static mut id_ev_end: ID = 0;
static mut id_ev_cpu_start: ID = 0;
static mut id_ev_cpu_finish: ID = 0;
static mut id_ev_alloc_start: ID = 0;
static mut id_ev_alloc_finish: ID = 0;
static mut id_ev_gc_start: ID = 0;
static mut id_ev_gc_finish: ID = 0;

static mut sym_sql_k: VALUE = QNIL;
static mut sym_name_k: VALUE = QNIL;
static mut sym_binds_k: VALUE = QNIL;
static mut sym_tc_binds_k: VALUE = QNIL;
static mut sym_connection_k: VALUE = QNIL;
static mut sym_transaction_k: VALUE = QNIL;
static mut sym_cached_k: VALUE = QNIL;
static mut sym_total_allocated_objects: VALUE = QNIL;
static mut sym_as_notif_registry: VALUE = QNIL;
static mut sym_identifier_k: VALUE = QNIL;
static mut sym_layout_k: VALUE = QNIL;
static mut sym_cache_hit_k: VALUE = QNIL;
static mut sym_exception_k: VALUE = QNIL;
static mut sym_exception_object_k: VALUE = QNIL;

static mut id_m_mon_enter: ID = 0;
static mut id_m_mon_exit: ID = 0;
static mut id_m_silenced_p: ID = 0;
static mut id_m_all_listeners_for: ID = 0;
static mut id_m_message: ID = 0;
static mut id_m_logger: ID = 0;
static mut id_m_stats: ID = 0;
static mut id_m_dup: ID = 0;
static mut id_m_call: ID = 0;
static mut id_m_total_time: ID = 0;
static mut id_m_instrumenter: ID = 0;
static mut id_m_instrument: ID = 0;
static mut id_m_cache_notif_info_result: ID = 0;
static mut id_m_source_location: ID = 0;
static mut id_m_perform_query: ID = 0;
static mut id_m_raw_execute: ID = 0;
static mut id_m_preprocess_query: ID = 0;
static mut id_m_handle_warnings: ID = 0;
static mut id_m_log: ID = 0;
static mut id_m_with_raw_connection: ID = 0;
static mut id_m_cast_result: ID = 0;
static mut id_m_write_query_p: ID = 0;
static mut id_m_type_cast: ID = 0;
static mut id_m_type_casted_binds: ID = 0;
static mut id_m_query_cache: ID = 0;
static mut id_m_compute_if_absent: ID = 0;
static mut id_m_initialize_copy: ID = 0;

static mut SQLITE3_FUSED_CHECKED_EPOCH: u64 = u64::MAX;
static mut SQLITE3_FUSED_VALID: bool = false;
static mut SQLITE3_QC_CHECKED_EPOCH: u64 = u64::MAX;
static mut SQLITE3_QC_VALID: bool = false;

const UNPREP_CACHE_LIMIT: usize = 256;
const SQL_NOTIF_NONE: u8 = 0;
const SQL_NOTIF_RR_ONLY: u8 = 1;
const SQL_NOTIF_FAST_SUBS: u8 = 2;
const SQL_NOTIF_OTHER: u8 = 3;

#[inline(always)]
unsafe fn realtime_timespec() -> libc::timespec {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
    ts
}

#[inline(always)]
unsafe fn thread_cpu_ms() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts);
    (ts.tv_sec as f64) * 1000.0 + (ts.tv_nsec as f64) * 1e-6
}

unsafe extern "C" fn empty_tc_proc_cb(
    _yielded: VALUE,
    _cb_arg: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    rb_ary_new()
}

unsafe extern "C" fn lazy_tc_binds_proc_cb(
    _yielded: VALUE,
    cb_arg: VALUE,
    _argc: c_int,
    _argv: *const VALUE,
    _blockarg: VALUE,
) -> VALUE {
    let adapter = rarray_aref(cb_arg, 0);
    let binds = rarray_aref(cb_arg, 1);
    rb_funcallv(adapter, id_m_type_casted_binds, 1, &binds)
}

#[inline]
unsafe fn cached_monotonic_float(now: f64) -> VALUE {
    if nil_p(LAST_ACT_VAL) || (now - LAST_ACT_TS) >= 0.05 || now < LAST_ACT_TS {
        LAST_ACT_TS = now;
        LAST_ACT_VAL = rb_float_new(now);
    }
    LAST_ACT_VAL
}

unsafe fn c_method_owned_p(klass: VALUE, mid: ID) -> bool {
    if rb_method_boundp(klass, mid, 0) == 0 {
        return false;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(klass, id_m_instance_method, 1, &sym);
    rb_funcallv(um, id_m_owner, 0, ptr::null()) == klass
        && nil_p(rb_funcallv(um, id_m_source_location, 0, ptr::null()))
}

#[inline]
unsafe fn resolved_method_owner(klass: VALUE, mid: ID) -> VALUE {
    if rb_method_boundp(klass, mid, 0) == 0 {
        return QNIL;
    }
    let sym = id2sym(mid);
    let um = rb_funcallv(klass, id_m_instance_method, 1, &sym);
    rb_funcallv(um, id_m_owner, 0, ptr::null())
}

#[inline(always)]
unsafe fn sql_is_pure_select(sql: VALUE) -> bool {
    let len = rstring_len(sql) as usize;
    if len < 8 {
        return false;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(sql), len);
    let mut i = 0usize;
    while i < len && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    let rest = &bytes[i..];
    rest.len() >= 7
        && (rest[0] | 0x20) == b's'
        && (rest[1] | 0x20) == b'e'
        && (rest[2] | 0x20) == b'l'
        && (rest[3] | 0x20) == b'e'
        && (rest[4] | 0x20) == b'c'
        && (rest[5] | 0x20) == b't'
        && matches!(rest[6], b' ' | b'\t' | b'\n' | b'\r')
        && !rest.contains(&b';')
}

#[inline(always)]
unsafe fn sql_is_cacheable_read_select(sql: VALUE) -> bool {
    let len = rstring_len(sql) as usize;
    if len < 8 || len > 8192 {
        return false;
    }
    let bytes = std::slice::from_raw_parts(rstring_ptr(sql), len);
    // Skip leading ASCII whitespace
    let mut i = 0usize;
    while i < len && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    let rest = &bytes[i..];
    let is_select = rest.len() >= 7
        && (rest[0] | 0x20) == b's'
        && (rest[1] | 0x20) == b'e'
        && (rest[2] | 0x20) == b'l'
        && (rest[3] | 0x20) == b'e'
        && (rest[4] | 0x20) == b'c'
        && (rest[5] | 0x20) == b't'
        && matches!(rest[6], b' ' | b'\t' | b'\n' | b'\r');
    let is_with = rest.len() >= 5
        && (rest[0] | 0x20) == b'w'
        && (rest[1] | 0x20) == b'i'
        && (rest[2] | 0x20) == b't'
        && (rest[3] | 0x20) == b'h'
        && matches!(rest[4], b' ' | b'\t' | b'\n' | b'\r');
    if !is_select && !is_with {
        return false;
    }
    !rest.contains(&b';')
}

unsafe extern "C" fn unprep_close_each_cb(_k: VALUE, stmt: VALUE, _arg: VALUE) -> c_int {
    if !special_const_p(stmt) && rbasic_class(stmt) == c_SQLite3Stmt {
        if !rtest(rb_funcallv(stmt, id_m_closed_p, 0, ptr::null())) {
            let _ = rb_funcallv(stmt, id_m_close, 0, ptr::null());
        }
    }
    ST_CONTINUE
}

unsafe extern "C" fn rubun_sp_clear(self_val: VALUE) -> VALUE {
    let unprep = rb_attr_get(self_val, id_ivar_pool_unprep);
    if exact_hash_p(unprep) {
        let pid_v = int2fix(libc::getpid() as i64);
        let ucache = rb_hash_lookup2(unprep, pid_v, QUNDEF);
        if exact_hash_p(ucache) {
            rb_hash_foreach(ucache, unprep_close_each_cb, QNIL);
            rb_funcallv(ucache, id_m_clear, 0, ptr::null());
        }
    }
    rb_funcallv(self_val, id_orig_sp_clear, 0, ptr::null())
}

#[inline]
unsafe fn sqlite3_lookup_or_prepare_stmt(
    adapter: VALUE,
    raw_conn: VALUE,
    sql: VALUE,
    prepare: bool,
) -> VALUE {
    let stmts = rb_attr_get(adapter, id_ivar_statements);
    if special_const_p(stmts) || rbasic_class(stmts) != c_SQLite3StmtPool {
        return QUNDEF;
    }
    let pid_v = int2fix(libc::getpid() as i64);
    if prepare {
        let cache = rb_attr_get(stmts, id_ivar_pool_cache);
        if exact_hash_p(cache) {
            let pid_cache = rb_hash_lookup2(cache, pid_v, QUNDEF);
            if exact_hash_p(pid_cache) {
                let stmt = rb_hash_lookup2(pid_cache, sql, QUNDEF);
                if !special_const_p(stmt) && rbasic_class(stmt) == c_SQLite3Stmt {
                    return stmt;
                }
            }
        }
        return QUNDEF;
    }
    if rb_attr_get(adapter, id_ivar_prepared_stmts) == QTRUE && sql_is_cacheable_read_select(sql) {
        let mut unprep = rb_attr_get(stmts, id_ivar_pool_unprep);
        if !exact_hash_p(unprep) {
            unprep = rb_hash_new();
            rb_ivar_set(stmts, id_ivar_pool_unprep, unprep);
        }
        let mut ucache = rb_hash_lookup2(unprep, pid_v, QUNDEF);
        if !exact_hash_p(ucache) {
            ucache = rb_hash_new();
            rb_hash_aset(unprep, pid_v, ucache);
        }
        let stmt = rb_hash_lookup2(ucache, sql, QUNDEF);
        if !special_const_p(stmt) && rbasic_class(stmt) == c_SQLite3Stmt {
            return stmt;
        }
        let prepared = rb_funcallv(raw_conn, id_m_prepare, 1, &sql);
        if !special_const_p(prepared) && rbasic_class(prepared) == c_SQLite3Stmt {
            while (rhash_size(ucache) as usize) >= UNPREP_CACHE_LIMIT {
                let pair = rb_funcallv(ucache, id_m_shift, 0, ptr::null());
                if exact_ary_p(pair) && rarray_len(pair) >= 2 {
                    let old = rarray_aref(pair, 1);
                    if !special_const_p(old)
                        && rbasic_class(old) == c_SQLite3Stmt
                        && !rtest(rb_funcallv(old, id_m_closed_p, 0, ptr::null()))
                    {
                        let _ = rb_funcallv(old, id_m_close, 0, ptr::null());
                    }
                } else {
                    break;
                }
            }
            let fsql = rb_str_new_frozen(sql);
            rb_hash_aset(ucache, fsql, prepared);
            return prepared;
        }
    }
    QUNDEF
}

#[inline(never)]
unsafe fn sqlite3_build_stmt_meta(stmt: VALUE, cur_tm: VALUE) -> bool {
    let cc_v = rb_funcallv(stmt, id_m_column_count, 0, ptr::null());
    if !fixnum_p(cc_v) || fix2long(cc_v) <= 0 {
        rb_ivar_set(stmt, id_ivar_rubun_cc, int2fix(0));
        rb_ivar_set(stmt, id_ivar_rubun_tm, cur_tm);
        return false;
    }
    let raw_cols = rb_funcallv(stmt, id_m_columns, 0, ptr::null());
    let raw_types = rb_funcallv(stmt, id_m_types, 0, ptr::null());
    if !exact_ary_p(raw_cols) || !exact_ary_p(raw_types) {
        return false;
    }
    let ncols = rarray_len(raw_cols);
    let ntypes = rarray_len(raw_types);
    let cols = rb_ary_new_capa(ncols as c_long);
    let types_arr = rb_ary_new_capa(ntypes as c_long);
    let col_idx = rb_hash_new();
    let types_hash = rb_hash_new();
    for i in 0..ncols {
        let c = rarray_aref(raw_cols, i);
        let fc = if exact_str_p(c) {
            rb_str_new_frozen(c)
        } else {
            c
        };
        rb_ary_push(cols, fc);
        rb_hash_aset(col_idx, fc, int2fix(i as i64));
    }
    for i in 0..ntypes {
        let t = rarray_aref(raw_types, i);
        let lt = rb_funcallv(cur_tm, id_m_lookup, 1, &t);
        rb_ary_push(types_arr, lt);
    }
    for i in 0..ncols {
        let fc = rarray_aref(cols, i);
        let lt = if i < ntypes {
            let v = rarray_aref(types_arr, i);
            if rtest(v) { v } else { v_ARTypeDefaultVal }
        } else {
            v_ARTypeDefaultVal
        };
        rb_hash_aset(types_hash, fc, lt);
        rb_hash_aset(types_hash, int2fix(i as i64), lt);
    }
    rb_obj_freeze(cols);
    rb_obj_freeze(types_arr);
    rb_obj_freeze(col_idx);
    rb_obj_freeze(types_hash);
    let col_idx = canonicalize_col_idx(cols, col_idx);

    rb_ivar_set(stmt, id_ivar_rubun_cols, cols);
    rb_ivar_set(stmt, id_ivar_rubun_tarr, types_arr);
    rb_ivar_set(stmt, id_ivar_rubun_thash, types_hash);
    rb_ivar_set(stmt, id_ivar_rubun_cidx, col_idx);
    rb_ivar_set(stmt, id_ivar_rubun_cc, cc_v);
    rb_ivar_set(stmt, id_ivar_rubun_tm, cur_tm);
    true
}

#[inline]
unsafe fn sqlite3_ensure_stmt_meta(adapter: VALUE, stmt: VALUE) -> bool {
    let mut cur_tm = rb_attr_get(adapter, id_ivar_type_map);
    if nil_p(cur_tm) {
        cur_tm = rb_funcallv(adapter, id_m_type_map, 0, ptr::null());
    }
    if special_const_p(cur_tm) {
        return false;
    }
    let cached_tm = rb_attr_get(stmt, id_ivar_rubun_tm);
    let cached_cc = rb_attr_get(stmt, id_ivar_rubun_cc);
    if cached_tm == cur_tm && fixnum_p(cached_cc) {
        return fix2long(cached_cc) > 0;
    }
    sqlite3_build_stmt_meta(stmt, cur_tm)
}

#[inline]
unsafe fn sqlite3_is_direct_bind_scalar(v: VALUE) -> bool {
    nil_p(v)
        || fixnum_p(v)
        || flonum_p(v)
        || exact_str_p(v)
        || rb_type_p(v, RUBY_T_FLOAT)
        || rb_type_p(v, RUBY_T_BIGNUM)
}

#[inline]
unsafe fn sqlite3_bind_and_step(
    stmt: VALUE,
    tc_ptr: *const VALUE,
    tc_len: usize,
    fallback_tc_ary: VALUE,
) -> VALUE {
    rb_funcallv(stmt, id_m_reset_bang, 0, ptr::null());
    if tc_len > 0 {
        let mut all_scalar = SQLITE3_C_STEP_OK;
        if all_scalar {
            for i in 0..tc_len {
                if !sqlite3_is_direct_bind_scalar(*tc_ptr.add(i)) {
                    all_scalar = false;
                    break;
                }
            }
        }
        if all_scalar {
            for i in 0..tc_len {
                let args = [int2fix((i + 1) as i64), *tc_ptr.add(i)];
                rb_funcallv(stmt, id_m_bind_param, 2, args.as_ptr());
            }
        } else {
            let ary = if exact_ary_p(fallback_tc_ary) {
                fallback_tc_ary
            } else {
                let a = rb_ary_new_capa(tc_len as c_long);
                for i in 0..tc_len {
                    rb_ary_push(a, *tc_ptr.add(i));
                }
                a
            };
            rb_funcallv(stmt, id_m_bind_params, 1, &ary);
        }
    }
    if SQLITE3_C_STEP_OK {
        let rows = rb_ary_new();
        loop {
            let row = rb_funcallv(stmt, id_m_step, 0, ptr::null());
            if nil_p(row) {
                break;
            }
            rb_ary_push(rows, row);
        }
        rows
    } else {
        rb_funcallv(stmt, id_m_to_a, 0, ptr::null())
    }
}

#[inline]
unsafe fn sqlite3_alloc_ar_result(stmt: VALUE, rows: VALUE, affected: VALUE) -> VALUE {
    let cols = rb_attr_get(stmt, id_ivar_rubun_cols);
    let tarr = rb_attr_get(stmt, id_ivar_rubun_tarr);
    let thash = rb_attr_get(stmt, id_ivar_rubun_thash);
    let cidx = rb_attr_get(stmt, id_ivar_rubun_cidx);

    // Exact 7-ivar Ruby 4.0 shape order for ActiveRecord::Result
    let res = rb_obj_alloc(c_ARResult);
    rb_ivar_set(res, id_ar_columns, cols);
    rb_ivar_set(res, id_ar_rows, rows);
    rb_ivar_set(res, id_ar_hash_rows, QNIL);
    rb_ivar_set(res, id_ar_column_types, tarr);
    rb_ivar_set(res, id_ar_types_hash, thash);
    rb_ivar_set(res, id_ar_column_indexes, cidx);
    rb_ivar_set(res, id_ar_affected_rows, affected);
    res
}

#[inline]
unsafe fn fast_dup_ar_result(orig: VALUE) -> VALUE {
    if !special_const_p(orig) && rbasic_class(orig) == c_ARResult && rb_ivar_count(orig) == 7 {
        let rows = rb_attr_get(orig, id_ar_rows);
        if exact_ary_p(rows) {
            let res = rb_obj_alloc(c_ARResult);
            rb_ivar_set(res, id_ar_columns, rb_attr_get(orig, id_ar_columns));
            rb_ivar_set(res, id_ar_rows, rb_ary_dup(rows));
            rb_ivar_set(res, id_ar_hash_rows, QNIL);
            rb_ivar_set(res, id_ar_column_types, rb_attr_get(orig, id_ar_column_types));
            rb_ivar_set(res, id_ar_types_hash, rb_attr_get(orig, id_ar_types_hash));
            rb_ivar_set(res, id_ar_column_indexes, rb_attr_get(orig, id_ar_column_indexes));
            rb_ivar_set(res, id_ar_affected_rows, rb_attr_get(orig, id_ar_affected_rows));
            return res;
        }
    }
    rb_funcallv(orig, id_m_dup, 0, ptr::null())
}

unsafe extern "C" fn rubun_sqlite3_perform_query(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc == 5
        && rb_keyword_given_p() != 0
        && rbasic_class(self_val) == c_SQLite3Adapter
    {
        let raw_conn = *argv;
        let sql = *argv.add(1);
        let binds = *argv.add(2);
        let tc_binds = *argv.add(3);
        let kw = *argv.add(4);
        if exact_str_p(sql) && exact_hash_p(kw) {
            let prepare = rb_hash_lookup2(kw, sym_prepare, QNIL);
            let batch = rb_hash_lookup2(kw, sym_batch, QFALSE);
            let payload = rb_hash_lookup2(kw, sym_notif_payload, QNIL);
            if (batch == QFALSE || nil_p(batch)) && exact_hash_p(payload) {
                let stmt = sqlite3_lookup_or_prepare_stmt(
                    self_val,
                    raw_conn,
                    sql,
                    prepare == QTRUE,
                );
                if stmt != QUNDEF && sqlite3_ensure_stmt_meta(self_val, stmt) {
                    let is_pure_sel = sql_is_pure_select(sql);
                    let tc_before = if is_pure_sel {
                        QNIL
                    } else {
                        rb_funcallv(raw_conn, id_m_total_changes, 0, ptr::null())
                    };
                    let has_binds = !nil_p(binds) && !(exact_ary_p(binds) && rarray_len(binds) == 0);
                    let rows = if has_binds && exact_ary_p(tc_binds) {
                        let tc_len = rarray_len(tc_binds) as usize;
                        sqlite3_bind_and_step(stmt, rarray_const_ptr(tc_binds), tc_len, tc_binds)
                    } else if has_binds {
                        rb_funcallv(stmt, id_m_reset_bang, 0, ptr::null());
                        rb_funcallv(stmt, id_m_bind_params, 1, &tc_binds);
                        sqlite3_bind_and_step(stmt, ptr::null(), 0, QNIL)
                    } else {
                        sqlite3_bind_and_step(stmt, ptr::null(), 0, QNIL)
                    };
                    let affected = if is_pure_sel {
                        int2fix(0)
                    } else {
                        let tc_after = rb_funcallv(raw_conn, id_m_total_changes, 0, ptr::null());
                        if tc_after != tc_before {
                            rb_funcallv(raw_conn, id_m_changes, 0, ptr::null())
                        } else {
                            int2fix(0)
                        }
                    };

                    let res = sqlite3_alloc_ar_result(stmt, rows, affected);

                    // verified!
                    rb_ivar_set(self_val, id_ivar_last_activity, cached_monotonic_float(monotonic_secs()));
                    rb_ivar_set(self_val, id_ivar_verified, QTRUE);

                    let row_cnt = if exact_ary_p(rows) {
                        int2fix(rarray_len(rows) as i64)
                    } else {
                        int2fix(0)
                    };
                    rb_hash_aset(payload, sym_affected_rows, affected);
                    rb_hash_aset(payload, sym_row_count, row_cnt);
                    return res;
                }
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_sqlite3_perform_query,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

/* ── Wave 27/28: Fused SQLite3Adapter#select / #internal_exec_query & QueryCache#cache_sql ── */

#[inline]
unsafe fn sqlite3_fused_epoch_now() -> u64 {
    rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch)
}

#[inline(never)]
unsafe fn sqlite3_fused_reverify(cur_ep: u64) -> bool {
    let ok = !nil_p(c_SQLite3Adapter)
        && !nil_p(m_ARDBStmts)
        && !nil_p(c_ARAbstractAdapter)
        && !nil_p(m_ARSQLite3DBStmts)
        && !nil_p(m_ARSQLite3Quoting)
        && !nil_p(m_ARQuoting)
        && resolved_method_owner(c_SQLite3Adapter, id_m_raw_execute) == m_ARDBStmts
        && resolved_method_owner(c_SQLite3Adapter, id_m_preprocess_query) == m_ARDBStmts
        && resolved_method_owner(c_SQLite3Adapter, id_m_handle_warnings) == m_ARDBStmts
        && resolved_method_owner(c_SQLite3Adapter, id_m_log) == c_ARAbstractAdapter
        && resolved_method_owner(c_SQLite3Adapter, id_m_with_raw_connection) == c_ARAbstractAdapter
        && resolved_method_owner(c_SQLite3Adapter, id_m_cast_result) == m_ARSQLite3DBStmts
        && resolved_method_owner(c_SQLite3Adapter, id_m_write_query_p) == m_ARSQLite3DBStmts
        && resolved_method_owner(c_SQLite3Adapter, id_m_type_cast) == m_ARSQLite3Quoting
        && resolved_method_owner(c_SQLite3Adapter, id_m_type_casted_binds) == m_ARQuoting
        && resolved_method_owner(c_SQLite3Adapter, id_m_perform_query) == m_ARSQLite3DBStmts
        && c_method_owned_p(m_ARSQLite3DBStmts, id_m_perform_query)
        && stock_method(m_ARDBStmts, id_m_raw_execute, b"/abstract/database_statements.rb")
        && stock_method(m_ARDBStmts, id_m_preprocess_query, b"/abstract/database_statements.rb")
        && stock_method(m_ARDBStmts, id_m_handle_warnings, b"/abstract/database_statements.rb")
        && stock_method(c_ARAbstractAdapter, id_m_log, b"/abstract_adapter.rb")
        && stock_method(c_ARAbstractAdapter, id_m_with_raw_connection, b"/abstract_adapter.rb")
        && stock_method(m_ARSQLite3DBStmts, id_m_cast_result, b"/sqlite3/database_statements.rb")
        && stock_method(m_ARSQLite3DBStmts, id_m_write_query_p, b"/sqlite3/database_statements.rb")
        && (stock_method(m_ARSQLite3Quoting, id_m_type_cast, b"/sqlite3/quoting.rb")
            || c_method_owned_p(m_ARSQLite3Quoting, id_m_type_cast))
        && stock_method(m_ARQuoting, id_m_type_casted_binds, b"/abstract/quoting.rb")
        && c_method_owned_p(c_SQLite3Stmt, id_m_reset_bang)
        && c_method_owned_p(c_SQLite3Stmt, id_m_bind_param)
        && c_method_owned_p(c_SQLite3Stmt, id_m_step);
    SQLITE3_C_STEP_OK = ok;
    SQLITE3_FUSED_VALID = ok;
    SQLITE3_FUSED_CHECKED_EPOCH = cur_ep;
    ok
}

#[inline]
unsafe fn sqlite3_fused_fast_ok() -> bool {
    let ep = sqlite3_fused_epoch_now();
    if ep == SQLITE3_FUSED_CHECKED_EPOCH {
        SQLITE3_FUSED_VALID
    } else {
        sqlite3_fused_reverify(ep)
    }
}

#[inline]
unsafe fn sqlite3_qc_epoch_now() -> u64 {
    rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch)
}

#[inline(never)]
unsafe fn sqlite3_qc_reverify(cur_ep: u64) -> bool {
    let ok = !nil_p(c_SQLite3Adapter)
        && !nil_p(m_ARQueryCacheMod)
        && !nil_p(c_ARQueryCacheStore)
        && !nil_p(c_ConcurrentAtomicFixnum)
        && resolved_method_owner(c_SQLite3Adapter, id_m_query_cache) == m_ARQueryCacheMod
        && stock_method(m_ARQueryCacheMod, id_m_query_cache, b"/abstract/query_cache.rb")
        && stock_method(c_ARQueryCacheStore, id_m_compute_if_absent, b"/abstract/query_cache.rb")
        && stock_method(c_ARResult, id_m_initialize_copy, b"/active_record/result.rb");
    SQLITE3_QC_VALID = ok;
    SQLITE3_QC_CHECKED_EPOCH = cur_ep;
    ok
}

#[inline]
unsafe fn sqlite3_qc_fast_ok() -> bool {
    let ep = sqlite3_qc_epoch_now();
    if ep == SQLITE3_QC_CHECKED_EPOCH {
        SQLITE3_QC_VALID
    } else {
        sqlite3_qc_reverify(ep)
    }
}

#[inline]
unsafe fn as_logger_silenced_debug(lg: VALUE) -> bool {
    if special_const_p(lg) || nil_p(c_ASLogger) {
        return false;
    }
    let raw_cls = rbasic_class(lg);
    if raw_cls != c_ASLogger && rb_obj_class(lg) != c_ASLogger {
        return false;
    }
    let ep = rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch);
    if VERIFIED_LG_CLASS != raw_cls || VERIFIED_LG_EPOCH != ep {
        if nil_p(m_ASLoggerThreadSafeLevel)
            || resolved_method_owner(raw_cls, id_m_level) != m_ASLoggerThreadSafeLevel
        {
            return false;
        }
        VERIFIED_LG_CLASS = raw_cls;
        VERIFIED_LG_EPOCH = ep;
    }
    let llk = rb_attr_get(lg, id_ivar_local_level_key);
    if !nil_p(llk) {
        let local_lvl = crate::rails_rt::rubun_ies_lookup_raw(llk);
        if local_lvl != QUNDEF && !nil_p(local_lvl) {
            return fixnum_p(local_lvl) && fix2long(local_lvl) > 0;
        }
    }
    let lvl = rb_attr_get(lg, id_ivar_level);
    fixnum_p(lvl) && fix2long(lvl) > 0
}

unsafe extern "C" fn rubun_ar_class_attr_logger_eq(self_val: VALUE, val: VALUE) -> VALUE {
    if self_val == c_ARBase {
        CACHED_AR_LOGGER = QNIL;
        CACHED_AR_LOGGER_EPOCH = u64::MAX;
    }
    rb_funcallv(self_val, id_orig_ar_class_attr_logger_eq, 1, &val)
}

#[inline]
unsafe fn ar_log_subscriber_silenced_fast() -> i8 {
    // Returns: 1 = definitely silenced, 0 = definitely active, -1 = unknown (call silenced?)
    if nil_p(c_ARBase) {
        return -1;
    }
    let ep = rubun_mixin_epoch.wrapping_add(rubun_rt_guard_epoch);
    let lg = if CACHED_AR_LOGGER_HOOKED && CACHED_AR_LOGGER_EPOCH == ep {
        CACHED_AR_LOGGER
    } else {
        let v = rb_funcallv(c_ARBase, id_m_logger, 0, ptr::null());
        if CACHED_AR_LOGGER_HOOKED {
            CACHED_AR_LOGGER = v;
            CACHED_AR_LOGGER_EPOCH = ep;
        }
        v
    };
    if nil_p(lg) {
        return 1;
    }
    if special_const_p(lg) {
        return -1;
    }
    let lcls = rb_obj_class(lg);
    if lcls == c_ASLogger {
        return if as_logger_silenced_debug(lg) { 1 } else { 0 };
    }
    if lcls == c_ASBroadcastLogger {
        let bcasts = rb_attr_get(lg, id_ivar_broadcasts);
        if !exact_ary_p(bcasts) {
            return -1;
        }
        let n = rarray_len(bcasts);
        for i in 0..n {
            if !as_logger_silenced_debug(rarray_aref(bcasts, i)) {
                return -1;
            }
        }
        return 1;
    }
    -1
}

struct SqlNotifPlan {
    mode: u8,
    has_rr: bool,
    ev_cnt: usize,
    ev_delegates: [VALUE; 4],
    timed_cnt: usize,
    timed_delegates: [VALUE; 4],
    mono_cnt: usize,
    mono_delegates: [VALUE; 4],
    inst: VALUE,
    notif: VALUE,
}

#[inline]
unsafe fn fanout_lookup_listeners(notif: VALUE, event_name: VALUE) -> VALUE {
    let alf = rb_attr_get(notif, id_ivar_notif_all_listeners);
    if !special_const_p(alf) {
        let mut backend = rb_attr_get(alf, id_ivar_cm_backend);
        if !exact_hash_p(backend) && !special_const_p(backend) {
            backend = rb_attr_get(backend, id_ivar_cm_backend);
        }
        if exact_hash_p(backend) {
            let ls = rb_hash_lookup2(backend, event_name, QUNDEF);
            if ls != QUNDEF {
                return ls;
            }
        }
    }
    rb_funcallv(notif, id_m_all_listeners_for, 1, &event_name)
}

// 1-slot Fanout#@all_listeners_for["sql.active_record"] classification cache.
// Fanout#all_listeners_for allocates a fresh immutable Array on every subscribe/unsubscribe
// (clear_cache deletes the entry), so exact Array VALUE identity guarantees identical listeners.
static mut CACHED_SQL_SUBS: VALUE = QNIL;
static mut CACHED_SQL_HAS_RR: bool = false;
static mut CACHED_SQL_HAS_AR_LS: bool = false;
static mut CACHED_SQL_HAS_AR_SES: bool = false;
static mut CACHED_SQL_EV_CNT: usize = 0;
static mut CACHED_SQL_EV_IDX: [u8; 4] = [0; 4];
static mut CACHED_SQL_TIMED_CNT: usize = 0;
static mut CACHED_SQL_TIMED_IDX: [u8; 4] = [0; 4];
static mut CACHED_SQL_MONO_CNT: usize = 0;
static mut CACHED_SQL_MONO_IDX: [u8; 4] = [0; 4];

#[inline]
unsafe fn as_event_reporter_empty() -> bool {
    if nil_p(m_ActiveSupportMod) {
        return false;
    }
    let er = rb_attr_get(m_ActiveSupportMod, id_ivar_event_reporter);
    if special_const_p(er) {
        return false;
    }
    let er_subs = rb_attr_get(er, id_ivar_er_subscribers);
    exact_ary_p(er_subs) && rarray_len(er_subs) == 0
}

#[inline(never)]
unsafe fn sql_notif_classify(plan: &mut SqlNotifPlan) -> u8 {
    plan.mode = SQL_NOTIF_OTHER;
    plan.has_rr = false;
    plan.ev_cnt = 0;
    plan.timed_cnt = 0;
    plan.mono_cnt = 0;
    plan.inst = QNIL;
    plan.notif = QNIL;

    if nil_p(m_ASNotifications) || nil_p(c_NotifFanout) {
        return SQL_NOTIF_OTHER;
    }
    let notif = rb_attr_get(m_ASNotifications, id_ivar_notif_notifier);
    if special_const_p(notif) || rbasic_class(notif) != c_NotifFanout {
        return SQL_NOTIF_OTHER;
    }
    plan.notif = notif;
    // Reject if IsolatedExecutionState[:active_record_instrumenter] uses a custom instrumenter/notifier
    let inst = crate::rails_rt::rubun_ies_lookup_raw(sym_ar_instrumenter);
    if inst != QUNDEF && !nil_p(inst) {
        if special_const_p(inst)
            || rbasic_class(inst) != c_ASInstrumenter
            || rb_attr_get(inst, id_ivar_inst_notifier) != notif
        {
            return SQL_NOTIF_OTHER;
        }
        plan.inst = inst;
    }
    // Wave 29: Read Fanout#@all_listeners_for["sql.active_record"] directly so unrelated regex
    // subscribers in @other_subscribers (e.g. render_template/layout regexes) do not disable us!
    let subs = fanout_lookup_listeners(notif, fstr_sql_event);
    if subs == QUNDEF || nil_p(subs) {
        plan.mode = SQL_NOTIF_NONE;
        return SQL_NOTIF_NONE;
    }
    if !exact_ary_p(subs) {
        return SQL_NOTIF_OTHER;
    }
    // O(1) fast hit when the immutable Fanout listener array is unchanged
    if subs == CACHED_SQL_SUBS {
        if CACHED_SQL_HAS_AR_LS && ar_log_subscriber_silenced_fast() != 1 {
            return SQL_NOTIF_OTHER;
        }
        if CACHED_SQL_HAS_AR_SES && !as_event_reporter_empty() {
            return SQL_NOTIF_OTHER;
        }
        plan.has_rr = CACHED_SQL_HAS_RR;
        plan.ev_cnt = CACHED_SQL_EV_CNT;
        for j in 0..plan.ev_cnt {
            let s = rarray_aref(subs, CACHED_SQL_EV_IDX[j] as isize);
            plan.ev_delegates[j] = rb_attr_get(s, id_ivar_sub_delegate);
        }
        plan.timed_cnt = CACHED_SQL_TIMED_CNT;
        for j in 0..plan.timed_cnt {
            let s = rarray_aref(subs, CACHED_SQL_TIMED_IDX[j] as isize);
            plan.timed_delegates[j] = rb_attr_get(s, id_ivar_sub_delegate);
        }
        plan.mono_cnt = CACHED_SQL_MONO_CNT;
        for j in 0..plan.mono_cnt {
            let s = rarray_aref(subs, CACHED_SQL_MONO_IDX[j] as isize);
            plan.mono_delegates[j] = rb_attr_get(s, id_ivar_sub_delegate);
        }
        plan.mode = if plan.ev_cnt > 0 || plan.timed_cnt > 0 || plan.mono_cnt > 0 {
            SQL_NOTIF_FAST_SUBS
        } else if plan.has_rr {
            SQL_NOTIF_RR_ONLY
        } else {
            SQL_NOTIF_NONE
        };
        return plan.mode;
    }
    let n = rarray_len(subs);
    if n == 0 {
        plan.mode = SQL_NOTIF_NONE;
        return SQL_NOTIF_NONE;
    }
    let mut cacheable = n <= 16;
    let mut has_ar_ls = false;
    let mut has_ar_ses = false;
    let mut ev_idx = [0u8; 4];
    let mut timed_idx = [0u8; 4];
    let mut mono_idx = [0u8; 4];
    for i in 0..n {
        let s = rarray_aref(subs, i);
        if special_const_p(s) {
            return SQL_NOTIF_OTHER;
        }
        let scls = rbasic_class(s);
        if scls == c_NotifSubMonotonicTimed {
            if rb_attr_get(s, id_ivar_sub_silenceable) == QTRUE {
                cacheable = false;
                if rtest(rb_funcallv(s, id_m_silenced_p, 1, &fstr_sql_event)) {
                    continue;
                }
            }
            let del = rb_attr_get(s, id_ivar_sub_delegate);
            if nil_p(m_ARRuntimeRegistry) {
                let v = rubun_lookup_const_path(c"ActiveRecord::RuntimeRegistry".as_ptr());
                if rb_type_p(v, RUBY_T_MODULE) {
                    m_ARRuntimeRegistry = v;
                    rubun_gc_pin(v);
                }
            }
            if nil_p(c_ARRuntimeStats) && !nil_p(m_ARRuntimeRegistry) {
                let v = rubun_lookup_const_path(c"ActiveRecord::RuntimeRegistry::Stats".as_ptr());
                if rb_type_p(v, RUBY_T_CLASS) {
                    c_ARRuntimeStats = v;
                    rubun_gc_pin(v);
                }
            }
            if !nil_p(m_ARRuntimeRegistry) && !nil_p(c_ARRuntimeStats) && del == m_ARRuntimeRegistry {
                plan.has_rr = true;
                continue;
            }
            if !special_const_p(del) && plan.mono_cnt < plan.mono_delegates.len() {
                mono_idx[plan.mono_cnt] = i as u8;
                plan.mono_delegates[plan.mono_cnt] = del;
                plan.mono_cnt += 1;
                continue;
            }
            return SQL_NOTIF_OTHER;
        }
        if !nil_p(c_NotifSubTimed) && scls == c_NotifSubTimed {
            if rb_attr_get(s, id_ivar_sub_silenceable) == QTRUE {
                cacheable = false;
                if rtest(rb_funcallv(s, id_m_silenced_p, 1, &fstr_sql_event)) {
                    continue;
                }
            }
            let del = rb_attr_get(s, id_ivar_sub_delegate);
            if !special_const_p(del) && plan.timed_cnt < plan.timed_delegates.len() {
                timed_idx[plan.timed_cnt] = i as u8;
                plan.timed_delegates[plan.timed_cnt] = del;
                plan.timed_cnt += 1;
                continue;
            }
            return SQL_NOTIF_OTHER;
        }
        if scls == c_NotifSubEventObject {
            let silenceable = rb_attr_get(s, id_ivar_sub_silenceable) == QTRUE;
            let del = rb_attr_get(s, id_ivar_sub_delegate);
            if silenceable {
                if !special_const_p(del) {
                    let dcls = rbasic_class(del);
                    if dcls == c_ARStructuredEventSub && !nil_p(m_ActiveSupportMod) {
                        if as_event_reporter_empty() {
                            has_ar_ses = true;
                            continue;
                        }
                    } else if dcls == c_ARLogSubscriber {
                        let ls = ar_log_subscriber_silenced_fast();
                        if ls == 1 {
                            has_ar_ls = true;
                            continue;
                        }
                        if ls == 0 {
                            return SQL_NOTIF_OTHER;
                        }
                    }
                }
                cacheable = false;
                if rtest(rb_funcallv(s, id_m_silenced_p, 1, &fstr_sql_event)) {
                    continue;
                }
                return SQL_NOTIF_OTHER;
            }
            // Non-silenceable EventObject subscriber (e.g. APM / request timing block subscriber)
            if !nil_p(c_ASEvent)
                && !nil_p(m_GCModule)
                && !special_const_p(del)
                && rb_attr_get(s, id_ivar_sub_can_publish_event) == QFALSE
                && plan.ev_cnt < plan.ev_delegates.len()
            {
                ev_idx[plan.ev_cnt] = i as u8;
                plan.ev_delegates[plan.ev_cnt] = del;
                plan.ev_cnt += 1;
                continue;
            }
            return SQL_NOTIF_OTHER;
        }
        return SQL_NOTIF_OTHER;
    }
    if cacheable {
        CACHED_SQL_SUBS = subs;
        CACHED_SQL_HAS_RR = plan.has_rr;
        CACHED_SQL_HAS_AR_LS = has_ar_ls;
        CACHED_SQL_HAS_AR_SES = has_ar_ses;
        CACHED_SQL_EV_CNT = plan.ev_cnt;
        CACHED_SQL_EV_IDX = ev_idx;
        CACHED_SQL_TIMED_CNT = plan.timed_cnt;
        CACHED_SQL_TIMED_IDX = timed_idx;
        CACHED_SQL_MONO_CNT = plan.mono_cnt;
        CACHED_SQL_MONO_IDX = mono_idx;
    }
    plan.mode = if plan.ev_cnt > 0 || plan.timed_cnt > 0 || plan.mono_cnt > 0 {
        SQL_NOTIF_FAST_SUBS
    } else if plan.has_rr {
        SQL_NOTIF_RR_ONLY
    } else {
        SQL_NOTIF_NONE
    };
    plan.mode
}

#[inline]
unsafe fn resolve_instrumenter_tid(inst_hint: VALUE, notif: VALUE) -> VALUE {
    let mut inst = inst_hint;
    if nil_p(inst) && !nil_p(notif) {
        let reg = crate::rails_rt::rubun_ies_lookup_raw(sym_as_notif_registry);
        if exact_hash_p(reg) {
            let v = rb_hash_lookup2(reg, notif, QUNDEF);
            if v != QUNDEF && !nil_p(v) {
                inst = v;
            }
        }
    }
    if nil_p(inst) {
        inst = rb_funcallv(m_ASNotifications, id_m_instrumenter, 0, ptr::null());
    }
    if !special_const_p(inst) && rbasic_class(inst) == c_ASInstrumenter {
        rb_attr_get(inst, id_ivar_inst_id)
    } else {
        QNIL
    }
}

#[inline]
unsafe fn build_as_notif_event(
    ev_name: VALUE,
    payload: VALUE,
    tid: VALUE,
    t0_ms: f64,
    t1_ms: f64,
    cpu0_ms: f64,
    cpu1_ms: f64,
    alloc0: usize,
    alloc1: usize,
    gc0: VALUE,
    gc1: VALUE,
) -> VALUE {
    let ev = rb_obj_alloc(c_ASEvent);
    rb_ivar_set(ev, id_ev_name, ev_name);
    rb_ivar_set(ev, id_ev_payload, payload);
    rb_ivar_set(ev, id_ev_time, rb_float_new(t0_ms));
    rb_ivar_set(ev, id_ev_transaction_id, tid);
    rb_ivar_set(ev, id_ev_end, rb_float_new(t1_ms));
    rb_ivar_set(ev, id_ev_cpu_start, rb_float_new(cpu0_ms));
    rb_ivar_set(ev, id_ev_cpu_finish, rb_float_new(cpu1_ms));
    rb_ivar_set(ev, id_ev_alloc_start, int2fix(alloc0 as i64));
    rb_ivar_set(ev, id_ev_alloc_finish, int2fix(alloc1 as i64));
    rb_ivar_set(ev, id_ev_gc_start, gc0);
    rb_ivar_set(ev, id_ev_gc_finish, gc1);
    ev
}

#[inline]
unsafe fn rr_record_sql(name: VALUE, dt_ms: f64, cached: bool) {
    let mut stats = crate::rails_rt::rubun_ies_lookup_raw(sym_ar_runtime);
    if stats == QUNDEF || nil_p(stats) || special_const_p(stats) || rbasic_class(stats) != c_ARRuntimeStats {
        stats = rb_funcallv(m_ARRuntimeRegistry, id_m_stats, 0, ptr::null());
        if special_const_p(stats) || rbasic_class(stats) != c_ARRuntimeStats {
            return;
        }
    }
    let mut skip_count = false;
    if exact_str_p(name) {
        let len = rstring_len(name) as usize;
        if len == 11 {
            let b = std::slice::from_raw_parts(rstring_ptr(name), 11);
            if b == b"TRANSACTION" {
                skip_count = true;
            }
        } else if len == 6 {
            let b = std::slice::from_raw_parts(rstring_ptr(name), 6);
            if b == b"SCHEMA" {
                skip_count = true;
            }
        }
    }
    if !skip_count {
        let qc = rb_attr_get(stats, id_ivar_rr_queries_count);
        if fixnum_p(qc) {
            rb_ivar_set(stats, id_ivar_rr_queries_count, int2fix(fix2long(qc) + 1));
        }
        if cached {
            let cqc = rb_attr_get(stats, id_ivar_rr_cached_queries_count);
            if fixnum_p(cqc) {
                rb_ivar_set(stats, id_ivar_rr_cached_queries_count, int2fix(fix2long(cqc) + 1));
            }
        }
    }
    let sr = rb_attr_get(stats, id_ivar_rr_sql_runtime);
    if rb_float_type_p(sr) {
        let next = rb_float_value(sr) + dt_ms;
        rb_ivar_set(stats, id_ivar_rr_sql_runtime, rb_float_new(next));
    }
}

#[inline]
unsafe fn sqlite3_type_cast_scalar(v: VALUE) -> VALUE {
    if nil_p(v)
        || fixnum_p(v)
        || flonum_p(v)
        || rb_type_p(v, RUBY_T_FLOAT)
        || rb_type_p(v, RUBY_T_BIGNUM)
    {
        return v;
    }
    if v == QTRUE {
        return int2fix(1);
    }
    if v == QFALSE {
        return int2fix(0);
    }
    if exact_str_p(v) {
        if rb_enc_get_index(v) != ASCII8BIT_ENC_IDX {
            return v;
        }
        return QUNDEF;
    }
    if symbol_p(v) {
        let s = rb_sym2str(v);
        if exact_str_p(s) && rb_enc_get_index(s) != ASCII8BIT_ENC_IDX {
            return s;
        }
        return QUNDEF;
    }
    QUNDEF
}

#[inline]
unsafe fn sqlite3_fast_type_cast_bind(b: VALUE) -> VALUE {
    let sc = sqlite3_type_cast_scalar(b);
    if sc != QUNDEF {
        return sc;
    }
    if !special_const_p(b) {
        if nil_p(c_ARQueryAttribute) {
            let v = rubun_lookup_const_path(c"ActiveRecord::Relation::QueryAttribute".as_ptr());
            if rb_type_p(v, RUBY_T_CLASS) {
                c_ARQueryAttribute = v;
                rubun_gc_pin(v);
            }
        }
    }
    if !special_const_p(b) && !nil_p(c_ARQueryAttribute) && rbasic_class(b) == c_ARQueryAttribute {
        if rtest(rb_ivar_defined(b, id_ivar_qa_vfd)) {
            return sqlite3_type_cast_scalar(rb_attr_get(b, id_ivar_qa_vfd));
        }
        let typ = rb_attr_get(b, id_ivar_qa_type);
        let vbtc = rb_attr_get(b, id_ivar_qa_vbtc);
        if special_const_p(typ) {
            return QUNDEF;
        }
        let tcls = rbasic_class(typ);
        if tcls == c_TypeSQLite3Int || tcls == c_TypeInt {
            if nil_p(vbtc) {
                return QNIL;
            }
            if fixnum_p(vbtc) {
                let lim = rb_attr_get(typ, id_ivar_type_limit);
                if nil_p(lim) || (fixnum_p(lim) && fix2long(lim) >= 8) {
                    return vbtc;
                }
                if fixnum_p(lim) && fix2long(lim) == 4 {
                    let n = fix2long(vbtc);
                    if (-2_147_483_648..=2_147_483_647).contains(&n) {
                        return vbtc;
                    }
                }
            }
            return QUNDEF;
        }
        if tcls == c_TypeString || tcls == c_TypeText {
            if nil_p(vbtc) {
                return QNIL;
            }
            if exact_str_p(vbtc) && rb_enc_get_index(vbtc) != ASCII8BIT_ENC_IDX {
                return vbtc;
            }
            return QUNDEF;
        }
        if tcls == c_TypeBoolean {
            if nil_p(vbtc) {
                return QNIL;
            }
            if vbtc == QTRUE {
                return int2fix(1);
            }
            if vbtc == QFALSE {
                return int2fix(0);
            }
            return QUNDEF;
        }
        if tcls == c_TypeFloat {
            if nil_p(vbtc) {
                return QNIL;
            }
            if flonum_p(vbtc) || rb_type_p(vbtc, RUBY_T_FLOAT) {
                return vbtc;
            }
            return QUNDEF;
        }
    }
    QUNDEF
}

struct FusedSqlite3Ctx {
    adapter: VALUE,
    raw_conn: VALUE,
    sql: VALUE,
    tc_ptr: *const VALUE,
    tc_len: usize,
    prepare: bool,
    t1: f64,
}

unsafe extern "C" fn fused_sqlite3_run_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut FusedSqlite3Ctx);
    let stmt = sqlite3_lookup_or_prepare_stmt(ctx.adapter, ctx.raw_conn, ctx.sql, ctx.prepare);
    if stmt == QUNDEF {
        return QUNDEF;
    }
    if !sqlite3_ensure_stmt_meta(ctx.adapter, stmt) {
        return QUNDEF;
    }
    let rows = sqlite3_bind_and_step(stmt, ctx.tc_ptr, ctx.tc_len, QNIL);
    let res = sqlite3_alloc_ar_result(stmt, rows, int2fix(0));
    let now = monotonic_secs();
    ctx.t1 = now;
    rb_ivar_set(ctx.adapter, id_ivar_last_activity, cached_monotonic_float(now));
    rb_ivar_set(ctx.adapter, id_ivar_verified, QTRUE);
    res
}

unsafe fn sqlite3_fused_exec_select(
    self_val: VALUE,
    sql: VALUE,
    name: VALUE,
    binds: VALUE,
    prepare: bool,
    allow_retry: VALUE,
    materialize_transactions: bool,
) -> VALUE {
    if rbasic_class(self_val) != c_SQLite3Adapter
        || !exact_str_p(sql)
        || !sql_is_pure_select(sql)
        || !sqlite3_fused_fast_ok()
    {
        return QUNDEF;
    }
    let qt = rb_attr_get(m_ActiveRecordMod, id_ivar_query_transformers);
    if !exact_ary_p(qt) || rarray_len(qt) != 0 {
        return QUNDEF;
    }
    let raw_conn = rb_attr_get(self_val, id_ivar_raw_connection);
    if nil_p(raw_conn) || rb_attr_get(self_val, id_ivar_verified) != QTRUE {
        return QUNDEF;
    }
    let tx_mgr = rb_attr_get(self_val, id_ivar_tx_manager);
    if materialize_transactions {
        if special_const_p(tx_mgr) || rtest(rb_attr_get(tx_mgr, id_ivar_has_unmat_tx)) {
            return QUNDEF;
        }
    }
    let lock = rb_attr_get(self_val, id_ivar_lock);
    let use_mon = if lock == m_ASNullLock {
        false
    } else if !special_const_p(lock)
        && (rbasic_class(lock) == c_Monitor || rbasic_class(lock) == c_ASLoadInterlockMonitor)
    {
        true
    } else {
        return QUNDEF;
    };

    // Wave 28/29: Classify notifications BEFORE casting binds so unsupported subscribers exit immediately!
    let mut plan = SqlNotifPlan {
        mode: SQL_NOTIF_OTHER,
        has_rr: false,
        ev_cnt: 0,
        ev_delegates: [QNIL; 4],
        timed_cnt: 0,
        timed_delegates: [QNIL; 4],
        mono_cnt: 0,
        mono_delegates: [QNIL; 4],
        inst: QNIL,
        notif: QNIL,
    };
    let notif_mode = sql_notif_classify(&mut plan);
    if notif_mode == SQL_NOTIF_OTHER {
        return QUNDEF;
    }
    // For active subscribers, require empty transaction stack so payload[:transaction] == nil is exact
    if notif_mode == SQL_NOTIF_FAST_SUBS {
        if special_const_p(tx_mgr) {
            return QUNDEF;
        }
        let stack = rb_attr_get(tx_mgr, id_ivar_tx_stack);
        if !exact_ary_p(stack) || rarray_len(stack) != 0 {
            return QUNDEF;
        }
    }

    let mut tc_buf: [VALUE; 32] = [QNIL; 32];
    let mut nbinds: usize = 0;
    if !nil_p(binds) {
        if !exact_ary_p(binds) {
            return QUNDEF;
        }
        let len = rarray_len(binds) as usize;
        if len > tc_buf.len() {
            return QUNDEF;
        }
        if len > 0 {
            let ptr = rarray_const_ptr(binds);
            for i in 0..len {
                let cv = sqlite3_fast_type_cast_bind(*ptr.add(i));
                if cv == QUNDEF {
                    return QUNDEF;
                }
                tc_buf[i] = cv;
            }
            nbinds = len;
        }
    }

    let need_mono = plan.has_rr || plan.ev_cnt > 0 || plan.mono_cnt > 0;
    let t0 = if need_mono { monotonic_secs() } else { 0.0 };
    let t0_rt = if plan.timed_cnt > 0 {
        realtime_timespec()
    } else {
        libc::timespec { tv_sec: 0, tv_nsec: 0 }
    };
    let (cpu0, alloc0, gc0) = if plan.ev_cnt > 0 {
        (
            thread_cpu_ms(),
            rb_gc_stat(sym_total_allocated_objects),
            rb_funcallv(m_GCModule, id_m_total_time, 0, ptr::null()),
        )
    } else {
        (0.0, 0, int2fix(0))
    };

    if use_mon {
        rb_funcallv(lock, id_m_mon_enter, 0, ptr::null());
    }
    let mut ctx = FusedSqlite3Ctx {
        adapter: self_val,
        raw_conn,
        sql,
        tc_ptr: tc_buf.as_ptr(),
        tc_len: nbinds,
        prepare,
        t1: t0,
    };
    let mut state: c_int = 0;
    let res = rb_protect(
        fused_sqlite3_run_cb,
        &mut ctx as *mut FusedSqlite3Ctx as VALUE,
        &mut state,
    );
    if use_mon {
        rb_funcallv(lock, id_m_mon_exit, 0, ptr::null());
    }
    if state != 0 {
        // Pure read-only SELECT: clear error and fall back to Rails for retries & StatementInvalid#set_query
        rb_set_errinfo(QNIL);
        return QUNDEF;
    }
    if res == QUNDEF {
        return QUNDEF;
    }
    if plan.has_rr {
        rr_record_sql(name, (ctx.t1 - t0) * 1000.0, false);
    }
    if notif_mode == SQL_NOTIF_FAST_SUBS {
        let t1_rt = if plan.timed_cnt > 0 {
            realtime_timespec()
        } else {
            libc::timespec { tv_sec: 0, tv_nsec: 0 }
        };
        let (cpu1, alloc1, gc1) = if plan.ev_cnt > 0 {
            (
                thread_cpu_ms(),
                rb_gc_stat(sym_total_allocated_objects),
                rb_funcallv(m_GCModule, id_m_total_time, 0, ptr::null()),
            )
        } else {
            (0.0, 0, int2fix(0))
        };
        let rows = rb_attr_get(res, id_ar_rows);
        let row_cnt = if exact_ary_p(rows) {
            int2fix(rarray_len(rows) as i64)
        } else {
            int2fix(0)
        };
        let tc_ary = if nbinds == 0 {
            EMPTY_FROZEN_ARY
        } else {
            let a = rb_ary_new_capa(nbinds as c_long);
            for i in 0..nbinds {
                rb_ary_push(a, tc_buf[i]);
            }
            a
        };
        let payload = rb_hash_new_capa(10);
        rb_hash_aset(payload, sym_sql_k, sql);
        rb_hash_aset(payload, sym_name_k, name);
        rb_hash_aset(payload, sym_binds_k, if nil_p(binds) { EMPTY_FROZEN_ARY } else { binds });
        rb_hash_aset(payload, sym_tc_binds_k, tc_ary);
        rb_hash_aset(payload, sym_async, QFALSE);
        rb_hash_aset(payload, sym_allow_retry, allow_retry);
        rb_hash_aset(payload, sym_connection_k, self_val);
        rb_hash_aset(payload, sym_transaction_k, QNIL);
        rb_hash_aset(payload, sym_affected_rows, int2fix(0));
        rb_hash_aset(payload, sym_row_count, row_cnt);
        let tid = resolve_instrumenter_tid(plan.inst, plan.notif);
        if plan.ev_cnt > 0 {
            let ev = build_as_notif_event(
                fstr_sql_event,
                payload,
                tid,
                t0 * 1000.0,
                ctx.t1 * 1000.0,
                cpu0,
                cpu1,
                alloc0,
                alloc1,
                gc0,
                gc1,
            );
            for i in 0..plan.ev_cnt {
                rb_funcallv(plan.ev_delegates[i], id_m_call, 1, &ev);
            }
        }
        if plan.timed_cnt > 0 {
            let t0_v = rb_time_timespec_new(&t0_rt, c_int::MAX);
            let t1_v = rb_time_timespec_new(&t1_rt, c_int::MAX);
            let targs = [fstr_sql_event, t0_v, t1_v, tid, payload];
            for i in 0..plan.timed_cnt {
                rb_funcallv(plan.timed_delegates[i], id_m_call, 5, targs.as_ptr());
            }
        }
        if plan.mono_cnt > 0 {
            let m0_v = rb_float_new(t0);
            let m1_v = rb_float_new(ctx.t1);
            let margs = [fstr_sql_event, m0_v, m1_v, tid, payload];
            for i in 0..plan.mono_cnt {
                rb_funcallv(plan.mono_delegates[i], id_m_call, 5, margs.as_ptr());
            }
        }
    }
    res
}

unsafe extern "C" fn rubun_sqlite3_select(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if argc >= 1 && argc <= 4 && rbasic_class(self_val) == c_SQLite3Adapter {
        let has_kw = rb_keyword_given_p() != 0;
        let pos = if has_kw { argc - 1 } else { argc };
        if pos >= 1 && pos <= 3 {
            let mut ok = true;
            let mut prepare = false;
            let mut allow_retry = QFALSE;
            if has_kw {
                let kw = *argv.add(pos as usize);
                if exact_hash_p(kw) {
                    let sz = rhash_size(kw);
                    let mut seen = 0usize;
                    let p_v = rb_hash_lookup2(kw, sym_prepare, QUNDEF);
                    if p_v != QUNDEF {
                        prepare = rtest(p_v);
                        seen += 1;
                    }
                    let a_v = rb_hash_lookup2(kw, sym_async, QUNDEF);
                    if a_v != QUNDEF {
                        if rtest(a_v) {
                            ok = false;
                        }
                        seen += 1;
                    }
                    let r_v = rb_hash_lookup2(kw, sym_allow_retry, QUNDEF);
                    if r_v != QUNDEF {
                        allow_retry = r_v;
                        seen += 1;
                    }
                    if seen != sz {
                        ok = false;
                    }
                } else {
                    ok = false;
                }
            }
            if ok {
                let sql = *argv;
                let name = if pos >= 2 { *argv.add(1) } else { QNIL };
                let binds = if pos >= 3 { *argv.add(2) } else { QNIL };
                let res =
                    sqlite3_fused_exec_select(self_val, sql, name, binds, prepare, allow_retry, true);
                if res != QUNDEF {
                    return res;
                }
            }
        }
    }
    rb_funcallv_kw(
        self_val,
        id_orig_ar_select,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_sqlite3_internal_exec_query(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if rb_block_given_p() == 0 && argc >= 1 && argc <= 4 && rbasic_class(self_val) == c_SQLite3Adapter {
        let has_kw = rb_keyword_given_p() != 0;
        let pos = if has_kw { argc - 1 } else { argc };
        if pos >= 1 && pos <= 3 {
            let mut ok = true;
            let mut prepare = false;
            let mut allow_retry = QFALSE;
            let mut mat_tx = true;
            if has_kw {
                let kw = *argv.add(pos as usize);
                if exact_hash_p(kw) {
                    let sz = rhash_size(kw);
                    let mut seen = 0usize;
                    let p_v = rb_hash_lookup2(kw, sym_prepare, QUNDEF);
                    if p_v != QUNDEF {
                        prepare = rtest(p_v);
                        seen += 1;
                    }
                    let a_v = rb_hash_lookup2(kw, sym_async, QUNDEF);
                    if a_v != QUNDEF {
                        if rtest(a_v) {
                            ok = false;
                        }
                        seen += 1;
                    }
                    let r_v = rb_hash_lookup2(kw, sym_allow_retry, QUNDEF);
                    if r_v != QUNDEF {
                        allow_retry = r_v;
                        seen += 1;
                    }
                    let m_v = rb_hash_lookup2(kw, sym_materialize_transactions, QUNDEF);
                    if m_v != QUNDEF {
                        mat_tx = rtest(m_v);
                        seen += 1;
                    }
                    if seen != sz {
                        ok = false;
                    }
                } else {
                    ok = false;
                }
            }
            if ok {
                let sql = *argv;
                let name = if pos >= 2 { *argv.add(1) } else { fstr_sql_default_name };
                let binds = if pos >= 3 { *argv.add(2) } else { QNIL };
                let res = sqlite3_fused_exec_select(
                    self_val,
                    sql,
                    name,
                    binds,
                    prepare,
                    allow_retry,
                    mat_tx,
                );
                if res != QUNDEF {
                    return res;
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_ar_internal_exec_query,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

struct QcRunCtx {
    qc: VALUE,
    map: VALUE,
    sql: VALUE,
    binds: VALUE,
    ver_val: VALUE,
    hit: bool,
}

unsafe extern "C" fn qc_run_cb(arg: VALUE) -> VALUE {
    let ctx = &mut *(arg as *mut QcRunCtx);
    let cur_ver = rb_attr_get(ctx.qc, id_ivar_qc_current_version);
    if cur_ver != ctx.ver_val {
        rb_hash_clear(ctx.map);
        rb_ivar_set(ctx.qc, id_ivar_qc_current_version, ctx.ver_val);
    }
    if !rtest(rb_attr_get(ctx.qc, id_ivar_qc_enabled)) {
        ctx.hit = false;
        return rb_yield(QNIL);
    }
    let binds_empty = rarray_len(ctx.binds) == 0;
    let map_sz = rhash_size(ctx.map);
    let mut key: VALUE = QUNDEF;
    if map_sz > 0 {
        key = if binds_empty {
            ctx.sql
        } else {
            let a = rb_ary_new_capa(2);
            rb_ary_push(a, ctx.sql);
            rb_ary_push(a, ctx.binds);
            a
        };
        let entry = rb_hash_lookup2(ctx.map, key, QUNDEF);
        if entry != QUNDEF && rtest(entry) {
            if rtest(rb_attr_get(ctx.qc, id_ivar_qc_max_size)) {
                rb_hash_delete(ctx.map, key);
                rb_hash_aset(ctx.map, key, entry);
            }
            ctx.hit = true;
            return entry;
        }
    }
    ctx.hit = false;
    let res = rb_yield(QNIL);
    if key == QUNDEF {
        key = if binds_empty {
            ctx.sql
        } else {
            let a = rb_ary_new_capa(2);
            rb_ary_push(a, ctx.sql);
            rb_ary_push(a, ctx.binds);
            a
        };
    }
    let existing = rb_hash_lookup2(ctx.map, key, QUNDEF);
    if existing == QUNDEF || !rtest(existing) {
        let max_sz = rb_attr_get(ctx.qc, id_ivar_qc_max_size);
        if fixnum_p(max_sz) && (rhash_size(ctx.map) as i64) >= fix2long(max_sz) {
            rb_funcallv(ctx.map, id_m_shift, 0, ptr::null());
        }
        rb_hash_aset(ctx.map, key, res);
        res
    } else {
        existing
    }
}

#[inline(never)]
unsafe fn qc_notify_hit_cold(
    self_val: VALUE,
    sql: VALUE,
    name: VALUE,
    binds: VALUE,
    res: VALUE,
    plan: &SqlNotifPlan,
) {
    if plan.mode == SQL_NOTIF_FAST_SUBS {
        let tx_mgr = rb_attr_get(self_val, id_ivar_tx_manager);
        let stack_empty = !special_const_p(tx_mgr) && {
            let st = rb_attr_get(tx_mgr, id_ivar_tx_stack);
            exact_ary_p(st) && rarray_len(st) == 0
        };
        if stack_empty {
            let rows = rb_attr_get(res, id_ar_rows);
            let row_cnt = if exact_ary_p(rows) {
                int2fix(rarray_len(rows) as i64)
            } else {
                int2fix(0)
            };
            let tc_proc = if rarray_len(binds) == 0 {
                EMPTY_TC_PROC
            } else {
                let pair = rb_ary_new_capa(2);
                rb_ary_push(pair, self_val);
                rb_ary_push(pair, binds);
                rb_proc_new(lazy_tc_binds_proc_cb, pair)
            };
            let payload = rb_hash_new_capa(8);
            rb_hash_aset(payload, sym_sql_k, sql);
            rb_hash_aset(payload, sym_binds_k, binds);
            rb_hash_aset(payload, sym_tc_binds_k, tc_proc);
            rb_hash_aset(payload, sym_name_k, name);
            rb_hash_aset(payload, sym_connection_k, self_val);
            rb_hash_aset(payload, sym_transaction_k, QNIL);
            rb_hash_aset(payload, sym_cached_k, QTRUE);
            rb_hash_aset(payload, sym_row_count, row_cnt);
            let tid = resolve_instrumenter_tid(plan.inst, plan.notif);
            let t_mono = if plan.ev_cnt > 0 || plan.mono_cnt > 0 {
                monotonic_secs()
            } else {
                0.0
            };
            if plan.ev_cnt > 0 {
                let t_ms = t_mono * 1000.0;
                let cpu_ms = thread_cpu_ms();
                let allocs = rb_gc_stat(sym_total_allocated_objects);
                let gc_t = rb_funcallv(m_GCModule, id_m_total_time, 0, ptr::null());
                let ev = build_as_notif_event(
                    fstr_sql_event,
                    payload,
                    tid,
                    t_ms,
                    t_ms,
                    cpu_ms,
                    cpu_ms,
                    allocs,
                    allocs,
                    gc_t,
                    gc_t,
                );
                for i in 0..plan.ev_cnt {
                    rb_funcallv(plan.ev_delegates[i], id_m_call, 1, &ev);
                }
            }
            if plan.timed_cnt > 0 {
                let ts = realtime_timespec();
                let t_v = rb_time_timespec_new(&ts, c_int::MAX);
                let targs = [fstr_sql_event, t_v, t_v, tid, payload];
                for i in 0..plan.timed_cnt {
                    rb_funcallv(plan.timed_delegates[i], id_m_call, 5, targs.as_ptr());
                }
            }
            if plan.mono_cnt > 0 {
                let m_v = rb_float_new(t_mono);
                let margs = [fstr_sql_event, m_v, m_v, tid, payload];
                for i in 0..plan.mono_cnt {
                    rb_funcallv(plan.mono_delegates[i], id_m_call, 5, margs.as_ptr());
                }
            }
            return;
        }
    }
    // Exotic subscriber (e.g. Timed/Evented) or open transaction: delegate notification cleanly to Rails
    let info_args = [sql, name, binds, res];
    let payload = rb_funcallv(self_val, id_m_cache_notif_info_result, 4, info_args.as_ptr());
    let inst_args = [fstr_sql_event, payload];
    rb_funcallv(m_ASNotifications, id_m_instrument, 2, inst_args.as_ptr());
}

unsafe extern "C" fn rubun_ar_cache_sql(
    self_val: VALUE,
    sql: VALUE,
    name: VALUE,
    binds: VALUE,
) -> VALUE {
    if rb_block_given_p() != 0
        && rbasic_class(self_val) == c_SQLite3Adapter
        && exact_ary_p(binds)
        && !rtest(rb_attr_get(self_val, id_ivar_pinned))
        && sqlite3_qc_fast_ok()
    {
        let qc = rb_attr_get(self_val, id_ivar_query_cache);
        if !special_const_p(qc) && rbasic_class(qc) == c_ARQueryCacheStore {
            let ver_obj = rb_attr_get(qc, id_ivar_qc_version);
            let map = rb_attr_get(qc, id_ivar_qc_map);
            let lock = rb_attr_get(self_val, id_ivar_lock);
            let lock_mode: i8 = if lock == m_ASNullLock {
                0
            } else if !special_const_p(lock)
                && (rbasic_class(lock) == c_Monitor
                    || rbasic_class(lock) == c_ASLoadInterlockMonitor)
            {
                1
            } else {
                -1
            };
            if lock_mode >= 0
                && !special_const_p(ver_obj)
                && rbasic_class(ver_obj) == c_ConcurrentAtomicFixnum
                && exact_hash_p(map)
            {
                let ver_val = rb_attr_get(ver_obj, id_ivar_atomic_value);
                if fixnum_p(ver_val) {
                    let mut ctx = QcRunCtx {
                        qc,
                        map,
                        sql,
                        binds,
                        ver_val,
                        hit: false,
                    };
                    let res = if lock_mode == 1 {
                        rb_funcallv(lock, id_m_mon_enter, 0, ptr::null());
                        let mut state: c_int = 0;
                        let r = rb_protect(
                            qc_run_cb,
                            &mut ctx as *mut QcRunCtx as VALUE,
                            &mut state,
                        );
                        rb_funcallv(lock, id_m_mon_exit, 0, ptr::null());
                        if state != 0 {
                            rb_jump_tag(state);
                        }
                        r
                    } else {
                        qc_run_cb(&mut ctx as *mut QcRunCtx as VALUE)
                    };
                    // Wave 28/29: ONLY classify/emit sql.active_record notifications on cache HIT!
                    if ctx.hit {
                        let mut plan = SqlNotifPlan {
                            mode: SQL_NOTIF_OTHER,
                            has_rr: false,
                            ev_cnt: 0,
                            ev_delegates: [QNIL; 4],
                            timed_cnt: 0,
                            timed_delegates: [QNIL; 4],
                            mono_cnt: 0,
                            mono_delegates: [QNIL; 4],
                            inst: QNIL,
                            notif: QNIL,
                        };
                        let mode = sql_notif_classify(&mut plan);
                        if mode == SQL_NOTIF_RR_ONLY {
                            rr_record_sql(name, 0.0, true);
                        } else if mode == SQL_NOTIF_FAST_SUBS {
                            if plan.has_rr {
                                rr_record_sql(name, 0.0, true);
                            }
                            qc_notify_hit_cold(self_val, sql, name, binds, res, &plan);
                        } else if mode == SQL_NOTIF_OTHER {
                            qc_notify_hit_cold(self_val, sql, name, binds, res, &plan);
                        }
                    }
                    return fast_dup_ar_result(res);
                }
            }
        }
    }
    let args = [sql, name, binds];
    rb_funcall_passing_block(self_val, id_orig_ar_cache_sql, 3, args.as_ptr())
}

/* ============================================================================
 * 2. ActiveRecord::Querying#_load_from_sql — Single-Loop C Batch Hydrator
 * ============================================================================ */

static mut m_ARQuerying: VALUE = QNIL;
static mut m_ARCore: VALUE = QNIL;
static mut m_ARPersistenceClassMethods: VALUE = QNIL;
static mut m_ARTouchLater: VALUE = QNIL;
static mut c_AMAttrSetBuilder: VALUE = QNIL;
static mut c_LazyAttrSet: VALUE = QNIL;
static mut m_ASNotifications: VALUE = QNIL;
static mut c_NotifFanout: VALUE = QNIL;

static mut id_orig_load_from_sql: ID = 0;
static mut id_m_init_with_attributes: ID = 0;
static mut id_m_init_internals: ID = 0;
static mut id_m_instantiate_instance_of: ID = 0;
static mut id_m_attributes_builder: ID = 0;
static mut id_m_attr_methods_gen_p: ID = 0;
static mut id_m_inheritance_column: ID = 0;
static mut id_m_primary_key: ID = 0;
static mut id_m_strict_loading_by_default: ID = 0;
static mut id_m_strict_loading_mode: ID = 0;
static mut id_m_dunder_callbacks: ID = 0;
static mut id_m_instance_method: ID = 0;
static mut id_m_owner: ID = 0;
static mut id_m_method: ID = 0;

static mut sym_find: VALUE = QNIL;
static mut sym_initialize: VALUE = QNIL;
static mut fstr_instantiation_event: VALUE = QNIL;

static mut id_ivar_cb_chain: ID = 0;
static mut id_ivar_builder_types: ID = 0;
static mut id_ivar_builder_defaults: ID = 0;
static mut id_ivar_notif_notifier: ID = 0;
static mut id_ivar_notif_all_listeners: ID = 0;
static mut id_ivar_notif_str_subs: ID = 0;
static mut id_ivar_notif_other_subs: ID = 0;
static mut id_ivar_cm_backend: ID = 0;

// Exact 7 ivars of ActiveModel::LazyAttributeSet
static mut id_las_attributes: ID = 0;
static mut id_las_values: ID = 0;
static mut id_las_types: ID = 0;
static mut id_las_additional_types: ID = 0;
static mut id_las_default_attributes: ID = 0;
static mut id_las_casted_values: ID = 0;
static mut id_las_materialized: ID = 0;

// Exact 24 ivars of ActiveRecord::Base (in exact Ruby 4.0 shape order!)
static mut id_arb_new_record: ID = 0;
static mut id_arb_attributes: ID = 0;
static mut id_arb_readonly: ID = 0;
static mut id_arb_prev_new_record: ID = 0;
static mut id_arb_destroyed: ID = 0;
static mut id_arb_marked_dest: ID = 0;
static mut id_arb_dest_by_assoc: ID = 0;
static mut id_arb_start_tx_state: ID = 0;
static mut id_arb_primary_key: ID = 0;
static mut id_arb_strict_loading: ID = 0;
static mut id_arb_strict_loading_mode: ID = 0;
static mut id_arb_trig_upd_cb: ID = 0;
static mut id_arb_trig_dest_cb: ID = 0;
static mut id_arb_mut_before_save: ID = 0;
static mut id_arb_mut_from_db: ID = 0;
static mut id_arb_touch_attr_names: ID = 0;
static mut id_arb_skip_dirty: ID = 0;
static mut id_arb_touch_record: ID = 0;
static mut id_arb_assoc_cache: ID = 0;
static mut id_arb_already_called: ID = 0;
static mut id_arb_last_tx_status: ID = 0;
static mut id_arb_committed_called: ID = 0;
static mut id_arb_new_before_commit: ID = 0;
static mut id_arb_defer_touch: ID = 0;

const AR_MODEL_CAP: usize = 64;

#[derive(Copy, Clone)]
struct ArModelSlot {
    epoch: u64,
    eligible: bool,
}

// GC-pinned Ruby Array storing 4 VALUEs per slot: [klass, attr_types, default_attrs, inh_col]
// Reading VALUEs back from this Ruby Array ensures GC marking AND GC.compact pointer updates!
static mut AR_MODEL_ROOTS: VALUE = QNIL;
static mut AR_MODEL_CACHE: [ArModelSlot; AR_MODEL_CAP] = [ArModelSlot {
    epoch: u64::MAX,
    eligible: false,
}; AR_MODEL_CAP];
static mut AR_MODEL_LEN: usize = 0;

#[inline(always)]
unsafe fn ar_model_global_epoch() -> u64 {
    rubun_const_epoch
        .wrapping_add(rubun_mixin_epoch)
        .wrapping_add(rubun_epoch_for_id(id_m_init_with_attributes))
        .wrapping_add(rubun_epoch_for_id(id_m_init_internals))
        .wrapping_add(rubun_epoch_for_id(id_m_instantiate_instance_of))
        .wrapping_add(rubun_epoch_for_id(id_m_attributes_builder))
}

#[inline(always)]
unsafe fn ar_instantiation_no_listeners() -> bool {
    if nil_p(m_ASNotifications) || nil_p(c_NotifFanout) {
        return false;
    }
    let notif = rb_attr_get(m_ASNotifications, id_ivar_notif_notifier);
    if special_const_p(notif) || rbasic_class(notif) != c_NotifFanout {
        return false;
    }
    let alf = rb_attr_get(notif, id_ivar_notif_all_listeners);
    if !special_const_p(alf) {
        let mut backend = rb_attr_get(alf, id_ivar_cm_backend);
        if !exact_hash_p(backend) && !special_const_p(backend) {
            backend = rb_attr_get(backend, id_ivar_cm_backend);
        }
        if exact_hash_p(backend) {
            let entry = rb_hash_lookup2(backend, fstr_instantiation_event, QUNDEF);
            if entry != QUNDEF {
                return exact_ary_p(entry) && rarray_len(entry) == 0;
            }
        }
    }
    // Cold check before first instrument() call: @other_subscribers empty and
    // @string_subscribers[@backend]["instantiation.active_record"] absent or empty
    let other = rb_attr_get(notif, id_ivar_notif_other_subs);
    if !exact_ary_p(other) || rarray_len(other) != 0 {
        return false;
    }
    let ssubs = rb_attr_get(notif, id_ivar_notif_str_subs);
    if special_const_p(ssubs) {
        return false;
    }
    let mut sb = rb_attr_get(ssubs, id_ivar_cm_backend);
    if !exact_hash_p(sb) && !special_const_p(sb) {
        sb = rb_attr_get(sb, id_ivar_cm_backend);
    }
    if !exact_hash_p(sb) {
        return false;
    }
    let e = rb_hash_lookup2(sb, fstr_instantiation_event, QUNDEF);
    e == QUNDEF || nil_p(e) || (exact_ary_p(e) && rarray_len(e) == 0)
}

unsafe fn ar_lookup_or_verify_model(klass: VALUE) -> Option<usize> {
    if nil_p(AR_MODEL_ROOTS) {
        AR_MODEL_ROOTS = rb_ary_new_capa((AR_MODEL_CAP * 4) as c_long);
        rubun_gc_pin(AR_MODEL_ROOTS);
    }
    let cur_ep = ar_model_global_epoch();
    let n = AR_MODEL_LEN;
    for i in 0..n {
        if rarray_aref(AR_MODEL_ROOTS, (i * 4) as isize) == klass && AR_MODEL_CACHE[i].epoch == cur_ep {
            return if AR_MODEL_CACHE[i].eligible { Some(i) } else { None };
        }
    }

    // Must already have attribute methods generated (else fall back once so Rails generates them!)
    if !rtest(rb_funcallv(klass, id_m_attr_methods_gen_p, 0, ptr::null())) {
        return None;
    }

    let mut eligible = false;
    let mut attr_types = QNIL;
    let mut default_attrs = QNIL;
    let mut inh_col = QNIL;

    let sym_iwa = id2sym(id_m_init_with_attributes);
    let sym_ii = id2sym(id_m_init_internals);
    let sym_iio = id2sym(id_m_instantiate_instance_of);

    if rb_method_boundp(klass, id_m_init_with_attributes, 0) != 0 {
        let m_iwa = rb_funcallv(klass, id_m_instance_method, 1, &sym_iwa);
        let m_ii = rb_funcallv(klass, id_m_instance_method, 1, &sym_ii);
        let m_iio = rb_funcallv(klass, id_m_method, 1, &sym_iio);
        if rb_funcallv(m_iwa, id_m_owner, 0, ptr::null()) == m_ARCore
            && rb_funcallv(m_ii, id_m_owner, 0, ptr::null()) == m_ARTouchLater
            && rb_funcallv(m_iio, id_m_owner, 0, ptr::null()) == m_ARPersistenceClassMethods
        {
            let builder = rb_funcallv(klass, id_m_attributes_builder, 0, ptr::null());
            if !special_const_p(builder) && rbasic_class(builder) == c_AMAttrSetBuilder {
                let t = rb_attr_get(builder, id_ivar_builder_types);
                let d = rb_attr_get(builder, id_ivar_builder_defaults);
                let ic = rb_funcallv(klass, id_m_inheritance_column, 0, ptr::null());
                if exact_hash_p(t) && !special_const_p(d) {
                    eligible = true;
                    attr_types = t;
                    default_attrs = d;
                    inh_col = ic;
                }
            }
        }
    }

    let slot_meta = ArModelSlot {
        epoch: cur_ep,
        eligible,
    };

    let mut target_slot = None;
    for i in 0..n {
        if rarray_aref(AR_MODEL_ROOTS, (i * 4) as isize) == klass {
            target_slot = Some(i);
            break;
        }
    }
    let idx = if let Some(i) = target_slot {
        i
    } else if n < AR_MODEL_CAP {
        AR_MODEL_LEN = n + 1;
        n
    } else {
        ((klass as usize) >> 4) & (AR_MODEL_CAP - 1)
    };
    AR_MODEL_CACHE[idx] = slot_meta;
    let base = (idx * 4) as c_long;
    rb_ary_store(AR_MODEL_ROOTS, base, klass);
    rb_ary_store(AR_MODEL_ROOTS, base + 1, attr_types);
    rb_ary_store(AR_MODEL_ROOTS, base + 2, default_attrs);
    rb_ary_store(AR_MODEL_ROOTS, base + 3, inh_col);
    if eligible { Some(idx) } else { None }
}

#[inline(always)]
unsafe fn ar_model_callbacks_empty(klass: VALUE) -> bool {
    let cbs = rb_funcallv(klass, id_m_dunder_callbacks, 0, ptr::null());
    if !exact_hash_p(cbs) {
        return false;
    }
    let find_cb = rb_hash_lookup2(cbs, sym_find, QNIL);
    if !nil_p(find_cb) {
        if special_const_p(find_cb) {
            return false;
        }
        let ary = rb_attr_get(find_cb, id_ivar_cb_chain);
        if !exact_ary_p(ary) || rarray_len(ary) != 0 {
            return false;
        }
    }
    let init_cb = rb_hash_lookup2(cbs, sym_initialize, QNIL);
    if !nil_p(init_cb) {
        if special_const_p(init_cb) {
            return false;
        }
        let ary = rb_attr_get(init_cb, id_ivar_cb_chain);
        if !exact_ary_p(ary) || rarray_len(ary) != 0 {
            return false;
        }
    }
    true
}

unsafe extern "C" fn rubun_ar_load_from_sql(self_val: VALUE, result_set: VALUE) -> VALUE {
    let has_blk = rb_block_given_p() != 0;
    if !special_const_p(result_set)
        && rbasic_class(result_set) == c_ARResult
        && rb_type_p(self_val, RUBY_T_CLASS)
    {
        let rows = rb_attr_get(result_set, id_ar_rows);
        if exact_ary_p(rows) {
            let nrows = rarray_len(rows);
            if nrows == 0 {
                return rb_ary_new();
            }
            if ar_instantiation_no_listeners() {
                if let Some(meta_slot) = ar_lookup_or_verify_model(self_val) {
                    if ar_model_callbacks_empty(self_val) {
                        let cols = rb_attr_get(result_set, id_ar_columns);
                        let mut col_idx = rb_attr_get(result_set, id_ar_column_indexes);
                        if exact_ary_p(cols) && !is_canonical_cidx(col_idx) {
                            let canon = canonicalize_col_idx(cols, col_idx);
                            if exact_hash_p(canon) {
                                col_idx = canon;
                            }
                        }
                        if !exact_hash_p(col_idx) {
                            col_idx = rb_funcallv(result_set, id_m_column_indexes, 0, ptr::null());
                        }
                        if exact_hash_p(col_idx) && exact_ary_p(cols) {
                            let meta_base = (meta_slot * 4) as isize;
                            let inh_col = rarray_aref(AR_MODEL_ROOTS, meta_base + 3);
                            // STI check: if inheritance_column is in result_set, fall back to Ruby STI instantiate
                            let has_sti = !nil_p(inh_col)
                                && rb_hash_lookup2(col_idx, inh_col, QUNDEF) != QUNDEF;
                            if !has_sti {
                                {
                                    // Compute additional_types: EMPTY_FROZEN_HASH when all result cols are in attr_types!
                                    let attr_types_init = rarray_aref(AR_MODEL_ROOTS, meta_base + 1);
                                    let mut add_types = EMPTY_FROZEN_HASH;
                                    if !ar_schema_all_in_model_types(col_idx, attr_types_init) {
                                        let ncols = rarray_len(cols);
                                        let mut res_ct: VALUE = QUNDEF;
                                        let mut all_in = true;
                                        let cptr = rarray_const_ptr(cols);
                                        for ci in 0..ncols {
                                            let col = *cptr.offset(ci);
                                            if rb_hash_lookup2(attr_types_init, col, QUNDEF) == QUNDEF {
                                                all_in = false;
                                                if res_ct == QUNDEF {
                                                    res_ct = rb_attr_get(result_set, id_ar_types_hash);
                                                    if !exact_hash_p(res_ct) {
                                                        res_ct = rb_funcallv(result_set, id_m_column_types, 0, ptr::null());
                                                    }
                                                }
                                                if exact_hash_p(res_ct) {
                                                    let t = rb_hash_lookup2(res_ct, col, QUNDEF);
                                                    if t != QUNDEF {
                                                        if add_types == EMPTY_FROZEN_HASH {
                                                            add_types = rb_hash_new();
                                                        }
                                                        rb_hash_aset(add_types, col, t);
                                                    }
                                                }
                                            }
                                        }
                                        if all_in && is_canonical_cidx(col_idx) {
                                            let _ = lookup_or_register_ar_schema(col_idx, attr_types_init, true);
                                        }
                                    }

                                    let pk = rb_funcallv(self_val, id_m_primary_key, 0, ptr::null());
                                    let sl = rb_funcallv(self_val, id_m_strict_loading_by_default, 0, ptr::null());
                                    let slm = rb_funcallv(self_val, id_m_strict_loading_mode, 0, ptr::null());

                                    let out = rb_ary_new_capa(nrows as c_long);
                                    for i in 0..nrows {
                                        let row = rarray_aref(rows, i);
                                        let cur_attr_types = rarray_aref(AR_MODEL_ROOTS, meta_base + 1);
                                        let cur_default_attrs = rarray_aref(AR_MODEL_ROOTS, meta_base + 2);

                                        // 1. ActiveRecord::Result::IndexedRow (exact 2-ivar shape)
                                        let idx_row = rb_obj_alloc(c_ARResultIndexedRow);
                                        rb_ivar_set(idx_row, id_ar_column_indexes, col_idx);
                                        rb_ivar_set(idx_row, id_ar_row, row);

                                        // 2. ActiveModel::LazyAttributeSet (exact 7-ivar shape)
                                        let las = rb_obj_alloc(c_LazyAttrSet);
                                        rb_ivar_set(las, id_las_attributes, rb_hash_new());
                                        rb_ivar_set(las, id_las_values, idx_row);
                                        rb_ivar_set(las, id_las_types, cur_attr_types);
                                        rb_ivar_set(las, id_las_additional_types, add_types);
                                        rb_ivar_set(las, id_las_default_attributes, cur_default_attrs);
                                        rb_ivar_set(las, id_las_casted_values, rb_hash_new());
                                        rb_ivar_set(las, id_las_materialized, QFALSE);

                                        if i == 0 {
                                            if IR_FAST_S1.sid == 0 || IR_FAST_S2.sid == 0 {
                                                ensure_ir_fast_shape(idx_row);
                                            }
                                            if LAS_FAST_S1.sid == 0 || LAS_FAST_S2.sid == 0 {
                                                ensure_las_fast_shape(las);
                                            }
                                        }

                                        // 3. ActiveRecord::Base model (exact 24-ivar Ruby 4.0 shape!)
                                        let rec = rb_obj_alloc(self_val);
                                        rb_ivar_set(rec, id_arb_new_record, QFALSE);
                                        rb_ivar_set(rec, id_arb_attributes, las);
                                        rb_ivar_set(rec, id_arb_readonly, QFALSE);
                                        rb_ivar_set(rec, id_arb_prev_new_record, QFALSE);
                                        rb_ivar_set(rec, id_arb_destroyed, QFALSE);
                                        rb_ivar_set(rec, id_arb_marked_dest, QFALSE);
                                        rb_ivar_set(rec, id_arb_dest_by_assoc, QNIL);
                                        rb_ivar_set(rec, id_arb_start_tx_state, QNIL);
                                        rb_ivar_set(rec, id_arb_primary_key, pk);
                                        rb_ivar_set(rec, id_arb_strict_loading, sl);
                                        rb_ivar_set(rec, id_arb_strict_loading_mode, slm);
                                        rb_ivar_set(rec, id_arb_trig_upd_cb, QNIL);
                                        rb_ivar_set(rec, id_arb_trig_dest_cb, QNIL);
                                        rb_ivar_set(rec, id_arb_mut_before_save, QNIL);
                                        rb_ivar_set(rec, id_arb_mut_from_db, QNIL);
                                        rb_ivar_set(rec, id_arb_touch_attr_names, QNIL);
                                        rb_ivar_set(rec, id_arb_skip_dirty, QNIL);
                                        rb_ivar_set(rec, id_arb_touch_record, QNIL);
                                        rb_ivar_set(rec, id_arb_assoc_cache, rb_hash_new());
                                        rb_ivar_set(rec, id_arb_already_called, QNIL);
                                        rb_ivar_set(rec, id_arb_last_tx_status, QNIL);
                                        rb_ivar_set(rec, id_arb_committed_called, QNIL);
                                        rb_ivar_set(rec, id_arb_new_before_commit, QNIL);
                                        rb_ivar_set(rec, id_arb_defer_touch, QNIL);

                                        if has_blk {
                                            rb_yield(rec);
                                        }
                                        rb_ary_push(out, rec);
                                    }
                                    return out;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rb_funcall_passing_block(self_val, id_orig_load_from_sql, 1, &result_set)
}

/* ============================================================================
 * 3. ActiveModel::LazyAttributeSet#fetch_value — Fast C Attribute Reader
 * ============================================================================ */

static mut c_TypeSQLite3Int: VALUE = QNIL;
static mut c_TypeInt: VALUE = QNIL;
static mut c_TypeString: VALUE = QNIL;
static mut c_TypeText: VALUE = QNIL;
static mut c_TypeFloat: VALUE = QNIL;
static mut c_TypeBoolean: VALUE = QNIL;
static mut c_TypeDate: VALUE = QNIL;
static mut c_TypeJson: VALUE = QNIL;
static mut c_TypeTzConv: VALUE = QNIL;
static mut c_TypeARDateTime: VALUE = QNIL;
static mut c_TypeAMDateTime: VALUE = QNIL;
static mut c_ASTimeWithZone: VALUE = QNIL;
static mut c_ASTimeZone: VALUE = QNIL;
static mut m_ActiveRecordMod: VALUE = QNIL;
static mut c_TimeClass: VALUE = QNIL;
static mut id_m_deserialize: ID = 0;
static mut id_orig_las_fetch_value: ID = 0;
static mut id_ivar_delegate_dc_obj: ID = 0;
static mut id_ivar_type_precision: ID = 0;
static mut id_ivar_default_tz: ID = 0;
static mut id_ivar_zone_default: ID = 0;
static mut id_ivar_tz_name: ID = 0;
static mut id_ivar_twz_time_zone: ID = 0;
static mut id_ivar_twz_time: ID = 0;
static mut id_ivar_twz_utc: ID = 0;
static mut id_ivar_twz_period: ID = 0;
static mut id_ivar_twz_is_utc: ID = 0;
static mut id_m_period_for_utc: ID = 0;
static mut id_m_utc_offset: ID = 0;
static mut sym_utc_tz: VALUE = QNIL;
static mut sym_time_zone_key: VALUE = QNIL;

// Tiny 2-entry GC-rooted cache for ActiveSupport::TimeZone UTC/non-UTC classification
// Single-slot cache for current Time.zone (stored ONLY in GC-pinned Ruby Array TZ_FAST_ROOTS = [tz, period])
static mut TZ_FAST_ROOTS: VALUE = QNIL;
static mut TZ_FAST_IS_UTC: bool = false;
static mut TZ_FAST_OK: bool = false;

#[inline(always)]
fn parse_2digits(b: &[u8], off: usize) -> Option<u32> {
    let d0 = b[off].wrapping_sub(b'0');
    let d1 = b[off + 1].wrapping_sub(b'0');
    if d0 <= 9 && d1 <= 9 {
        Some((d0 as u32) * 10 + (d1 as u32))
    } else {
        None
    }
}

#[inline(always)]
fn parse_4digits(b: &[u8], off: usize) -> Option<i64> {
    let d0 = b[off].wrapping_sub(b'0');
    let d1 = b[off + 1].wrapping_sub(b'0');
    let d2 = b[off + 2].wrapping_sub(b'0');
    let d3 = b[off + 3].wrapping_sub(b'0');
    if d0 <= 9 && d1 <= 9 && d2 <= 9 && d3 <= 9 {
        Some((d0 as i64) * 1000 + (d1 as i64) * 100 + (d2 as i64) * 10 + (d3 as i64))
    } else {
        None
    }
}

#[inline(always)]
fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0) && ((y % 100 != 0) || (y % 400 == 0))
}

/// Howard Hinnant's branchless Gregorian civil-to-days-since-1970-01-01 algorithm.
#[inline(always)]
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

/// Fast parser for standard SQLite/Rails UTC ISO-8601 strings:
/// `"YYYY-MM-DD HH:MM:SS"` or `"YYYY-MM-DD HH:MM:SS.ffffff"` (or `'T'` sep, optional `'Z'`).
/// Returns `(unix_sec, nsec)` if valid and unambiguous, else `None` (fallback to Ruby).
#[inline]
fn parse_iso_utc_timestamp(b: &[u8]) -> Option<(i64, c_long)> {
    let len = b.len();
    if len < 19 || len > 30 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b' ' && b[10] != b'T') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = parse_4digits(b, 0)?;
    if !(1970..=2999).contains(&year) {
        return None;
    }
    let mon = parse_2digits(b, 5)?;
    let day = parse_2digits(b, 8)?;
    let hour = parse_2digits(b, 11)?;
    let min = parse_2digits(b, 14)?;
    let sec = parse_2digits(b, 17)?;
    if !(1..=12).contains(&mon) || day < 1 || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let max_day: u32 = match mon {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(year) { 29 } else { 28 },
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let mut nsec: i64 = 0;
    let mut pos = 19usize;
    if pos < len && b[pos] == b'.' {
        pos += 1;
        let start = pos;
        let mut mul: i64 = 100_000_000;
        while pos < len && b[pos].is_ascii_digit() {
            if mul > 0 {
                nsec += ((b[pos] - b'0') as i64) * mul;
                mul /= 10;
            }
            pos += 1;
        }
        if pos == start {
            return None;
        }
    }
    if pos < len && b[pos] == b'Z' {
        pos += 1;
    }
    if pos != len {
        return None;
    }
    let days = days_from_civil(year, mon, day);
    let unix_sec = days * 86400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64);
    Some((unix_sec, nsec as c_long))
}

#[inline]
unsafe fn fast_deserialize_iso_utc_time(raw: VALUE, prec: VALUE) -> VALUE {
    if !exact_str_p(raw) {
        return QUNDEF;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(raw), rstring_len(raw) as usize);
    let (sec, mut nsec) = match parse_iso_utc_timestamp(b) {
        Some(v) => v,
        None => return QUNDEF,
    };
    if !nil_p(prec) {
        if !fixnum_p(prec) {
            return QUNDEF;
        }
        let p = fix2long(prec);
        if !(0..=9).contains(&p) {
            return QUNDEF;
        }
        if p < 9 {
            let mut pow: i64 = 1;
            for _ in 0..(9 - p) {
                pow *= 10;
            }
            nsec = ((nsec as i64) - ((nsec as i64) % pow)) as c_long;
        }
    }
    let ts = libc::timespec {
        tv_sec: sec as libc::time_t,
        tv_nsec: nsec,
    };
    // Ruby C API: INT_MAX - 1 creates a UTC Time directly!
    rb_time_timespec_new(&ts, c_int::MAX - 1)
}

#[inline]
unsafe fn fast_deserialize_tz_with_prec(raw: VALUE, prec: VALUE) -> VALUE {
    if nil_p(m_ActiveRecordMod)
        || nil_p(c_ASTimeWithZone)
        || nil_p(c_ASTimeZone)
        || nil_p(c_TimeClass)
    {
        return QUNDEF;
    }
    if rb_attr_get(m_ActiveRecordMod, id_ivar_default_tz) != sym_utc_tz {
        return QUNDEF;
    }
    let utc_t = fast_deserialize_iso_utc_time(raw, prec);
    if utc_t == QUNDEF {
        return QUNDEF;
    }
    // Resolve Time.zone = ActiveSupport::IsolatedExecutionState[:time_zone] || Time.zone_default
    let mut tz = crate::rails_rt::rubun_ies_lookup_key(sym_time_zone_key);
    if tz == QUNDEF {
        return QUNDEF;
    }
    if nil_p(tz) {
        tz = rb_attr_get(c_TimeClass, id_ivar_zone_default);
    }
    if nil_p(tz) {
        // When Time.zone is nil, value.in_time_zone returns utc_t directly!
        return utc_t;
    }
    if special_const_p(tz) || rbasic_class(tz) != c_ASTimeZone {
        return QUNDEF;
    }
    if nil_p(TZ_FAST_ROOTS) {
        TZ_FAST_ROOTS = rb_ary_new_capa(2);
        rubun_gc_pin(TZ_FAST_ROOTS);
        rb_ary_store(TZ_FAST_ROOTS, 0, QNIL);
        rb_ary_store(TZ_FAST_ROOTS, 1, QNIL);
    }
    if tz != rarray_aref(TZ_FAST_ROOTS, 0) {
        let nm = rb_attr_get(tz, id_ivar_tz_name);
        if exact_str_p(nm) {
            let nb = std::slice::from_raw_parts(rstring_ptr(nm), rstring_len(nm) as usize);
            if nb == b"UTC" || nb == b"UCT" {
                let per = rb_funcallv(tz, id_m_period_for_utc, 1, &utc_t);
                TZ_FAST_IS_UTC = true;
                TZ_FAST_OK = true;
                rb_ary_store(TZ_FAST_ROOTS, 0, tz);
                rb_ary_store(TZ_FAST_ROOTS, 1, per);
            } else {
                let off = rb_funcallv(tz, id_m_utc_offset, 0, ptr::null());
                if fixnum_p(off) && fix2long(off) != 0 {
                    TZ_FAST_IS_UTC = false;
                    TZ_FAST_OK = true;
                    rb_ary_store(TZ_FAST_ROOTS, 0, tz);
                    rb_ary_store(TZ_FAST_ROOTS, 1, QNIL);
                } else {
                    TZ_FAST_OK = false;
                    rb_ary_store(TZ_FAST_ROOTS, 0, tz);
                    rb_ary_store(TZ_FAST_ROOTS, 1, QNIL);
                }
            }
        } else {
            return QUNDEF;
        }
    }
    if !TZ_FAST_OK {
        return QUNDEF;
    }
    let cur_period = rarray_aref(TZ_FAST_ROOTS, 1);
    // Exact 5-ivar Ruby 4.0 shape order for ActiveSupport::TimeWithZone!
    let twz = rb_obj_alloc(c_ASTimeWithZone);
    rb_ivar_set(twz, id_ivar_twz_time_zone, tz);
    rb_ivar_set(twz, id_ivar_twz_time, QNIL);
    rb_ivar_set(twz, id_ivar_twz_utc, utc_t);
    rb_ivar_set(twz, id_ivar_twz_period, cur_period);
    rb_ivar_set(twz, id_ivar_twz_is_utc, if TZ_FAST_IS_UTC { QTRUE } else { QFALSE });
    twz
}

#[inline]
unsafe fn fast_deserialize_tz_converter(typ: VALUE, raw: VALUE) -> VALUE {
    let sub = rb_attr_get(typ, id_ivar_delegate_dc_obj);
    if special_const_p(sub) {
        return QUNDEF;
    }
    let scls = rbasic_class(sub);
    if scls != c_TypeARDateTime && scls != c_TypeAMDateTime {
        return QUNDEF;
    }
    let prec = rb_attr_get(sub, id_ivar_type_precision);
    fast_deserialize_tz_with_prec(raw, prec)
}

/* ── 2-Shape LazyAttributeSet & IndexedRow Field Readers ── */
#[derive(Clone, Copy)]
struct LasShapeMap {
    sid: u32,
    attrs: isize,
    casted: isize,
    values: isize,
    types: isize,
    add_types: isize,
}

impl LasShapeMap {
    const fn empty() -> Self {
        Self {
            sid: 0,
            attrs: -1,
            casted: -1,
            values: -1,
            types: -1,
            add_types: -1,
        }
    }
}

static mut LAS_FAST_S1: LasShapeMap = LasShapeMap::empty();
static mut LAS_FAST_S2: LasShapeMap = LasShapeMap::empty();

#[derive(Clone, Copy)]
struct IrShapeMap {
    sid: u32,
    cidx: isize,
    row: isize,
}

impl IrShapeMap {
    const fn empty() -> Self {
        Self {
            sid: 0,
            cidx: -1,
            row: -1,
        }
    }
}

static mut IR_FAST_S1: IrShapeMap = IrShapeMap::empty();
static mut IR_FAST_S2: IrShapeMap = IrShapeMap::empty();

#[inline(never)]
unsafe fn ensure_las_fast_shape(las: VALUE) {
    if special_const_p(las) || !rb_type_p(las, RUBY_T_OBJECT) {
        return;
    }
    let sid = rubun_obj_shape_id(las);
    if sid == 0 || sid == LAS_FAST_S1.sid || sid == LAS_FAST_S2.sid || (sid & 0x0800_0000) != 0 || (sid & 0x001F_FFFF) == 0 {
        return;
    }
    if LAS_FAST_S1.sid != 0 && LAS_FAST_S2.sid != 0 {
        return;
    }
    let i_attrs = rubun_ivar_probe_shape_idx(las, id_las_attributes);
    let i_casted = rubun_ivar_probe_shape_idx(las, id_las_casted_values);
    let i_values = rubun_ivar_probe_shape_idx(las, id_las_values);
    let i_types = rubun_ivar_probe_shape_idx(las, id_las_types);
    let i_add = rubun_ivar_probe_shape_idx(las, id_las_additional_types);
    if i_attrs >= 0 && i_casted >= 0 && i_values >= 0 && i_types >= 0 && i_add >= 0 {
        let m = LasShapeMap {
            sid,
            attrs: i_attrs as isize,
            casted: i_casted as isize,
            values: i_values as isize,
            types: i_types as isize,
            add_types: i_add as isize,
        };
        if LAS_FAST_S1.sid == 0 {
            LAS_FAST_S1 = m;
        } else {
            LAS_FAST_S2 = m;
        }
    }
}

#[inline(never)]
unsafe fn ensure_ir_fast_shape(ir: VALUE) {
    if special_const_p(ir) || !rb_type_p(ir, RUBY_T_OBJECT) {
        return;
    }
    let sid = rubun_obj_shape_id(ir);
    if sid == 0 || sid == IR_FAST_S1.sid || sid == IR_FAST_S2.sid || (sid & 0x0800_0000) != 0 || (sid & 0x001F_FFFF) == 0 {
        return;
    }
    if IR_FAST_S1.sid != 0 && IR_FAST_S2.sid != 0 {
        return;
    }
    let i_cidx = rubun_ivar_probe_shape_idx(ir, id_ar_column_indexes);
    let i_row = rubun_ivar_probe_shape_idx(ir, id_ar_row);
    if i_cidx >= 0 && i_row >= 0 {
        let m = IrShapeMap {
            sid,
            cidx: i_cidx as isize,
            row: i_row as isize,
        };
        if IR_FAST_S1.sid == 0 {
            IR_FAST_S1 = m;
        } else {
            IR_FAST_S2 = m;
        }
    }
}

#[inline(always)]
unsafe fn read_las_fields(las: VALUE) -> (VALUE, VALUE, VALUE, VALUE, VALUE) {
    if rb_type_p(las, RUBY_T_OBJECT) {
        let sid = rubun_obj_shape_id(las);
        if sid != 0 {
            if sid == LAS_FAST_S1.sid {
                let f = robject_fields(las);
                return (
                    *f.offset(LAS_FAST_S1.attrs),
                    *f.offset(LAS_FAST_S1.casted),
                    *f.offset(LAS_FAST_S1.values),
                    *f.offset(LAS_FAST_S1.types),
                    *f.offset(LAS_FAST_S1.add_types),
                );
            }
            if sid == LAS_FAST_S2.sid {
                let f = robject_fields(las);
                return (
                    *f.offset(LAS_FAST_S2.attrs),
                    *f.offset(LAS_FAST_S2.casted),
                    *f.offset(LAS_FAST_S2.values),
                    *f.offset(LAS_FAST_S2.types),
                    *f.offset(LAS_FAST_S2.add_types),
                );
            }
        }
    }
    static mut ivc_attrs: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_casted: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_values: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_types: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_add_types: RubunIvarCache = RubunIvarCache::new();
    let attrs = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_attrs), las, id_las_attributes);
    let casted = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_casted), las, id_las_casted_values);
    let values = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_values), las, id_las_values);
    let types = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_types), las, id_las_types);
    let add_types = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_add_types), las, id_las_additional_types);
    if (LAS_FAST_S1.sid == 0 || LAS_FAST_S2.sid == 0)
        && !special_const_p(values)
        && rbasic_class(values) == c_ARResultIndexedRow
    {
        ensure_las_fast_shape(las);
    }
    (attrs, casted, values, types, add_types)
}

#[inline(always)]
unsafe fn read_ir_fields(values: VALUE) -> (VALUE, VALUE) {
    if rb_type_p(values, RUBY_T_OBJECT) {
        let sid = rubun_obj_shape_id(values);
        if sid != 0 {
            if sid == IR_FAST_S1.sid {
                let f = robject_fields(values);
                return (*f.offset(IR_FAST_S1.cidx), *f.offset(IR_FAST_S1.row));
            }
            if sid == IR_FAST_S2.sid {
                let f = robject_fields(values);
                return (*f.offset(IR_FAST_S2.cidx), *f.offset(IR_FAST_S2.row));
            }
        }
    }
    static mut ivc_ir_cidx: RubunIvarCache = RubunIvarCache::new();
    static mut ivc_ir_row: RubunIvarCache = RubunIvarCache::new();
    let cidx = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ir_cidx), values, id_ar_column_indexes);
    let row = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_ir_row), values, id_ar_row);
    if IR_FAST_S1.sid == 0 || IR_FAST_S2.sid == 0 {
        ensure_ir_fast_shape(values);
    }
    (cidx, row)
}

/* ── Permanent Canonical `column_indexes` & `(cidx, types)` Schema Pools ──
 * Deduplicates `column_indexes` Hashes across prepared statements and unprepared
 * `IN (...)` / `Preloader` queries by exact column-name list, so all queries on a
 * table share ONE frozen, pinned `cidx` Hash with ZERO per-query GC root churn.
 */
const CANONICAL_CIDX_CAP: usize = 512;
const CANONICAL_CIDX_BUCKETS: usize = 1024;
static mut CANONICAL_CIDX_ROOTS: VALUE = QNIL; // 2 VALUEs/slot: [cols_frozen, cidx_frozen]
static mut CANONICAL_CIDX_HASHES: [u64; CANONICAL_CIDX_CAP] = [0; CANONICAL_CIDX_CAP];
static mut CANONICAL_CIDX_NCOLS: [u16; CANONICAL_CIDX_CAP] = [0; CANONICAL_CIDX_CAP];
static mut CANONICAL_CIDX_VALS: [VALUE; CANONICAL_CIDX_CAP] = [QNIL; CANONICAL_CIDX_CAP];
static mut CANONICAL_CIDX_BUCKET: [i16; CANONICAL_CIDX_BUCKETS] = [-1; CANONICAL_CIDX_BUCKETS];
static mut CANONICAL_CIDX_PTR_BUCKET: [i16; CANONICAL_CIDX_BUCKETS] = [-1; CANONICAL_CIDX_BUCKETS];
static mut CANONICAL_CIDX_COUNT: usize = 0;

#[inline(always)]
fn ptr_mix64(x: u64) -> u64 {
    let mut v = x.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    v ^= v >> 30;
    v = v.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    v ^ (v >> 31)
}

#[inline(always)]
unsafe fn is_canonical_cidx(cidx: VALUE) -> bool {
    if CANONICAL_CIDX_COUNT == 0 || !exact_hash_p(cidx) {
        return false;
    }
    let mut b = (ptr_mix64(cidx as u64) as usize) & (CANONICAL_CIDX_BUCKETS - 1);
    loop {
        let idx = CANONICAL_CIDX_PTR_BUCKET[b];
        if idx < 0 {
            return false;
        }
        if CANONICAL_CIDX_VALS[idx as usize] == cidx {
            return true;
        }
        b = (b + 1) & (CANONICAL_CIDX_BUCKETS - 1);
    }
}

unsafe fn canonicalize_col_idx(cols: VALUE, existing_cidx: VALUE) -> VALUE {
    if !exact_ary_p(cols) {
        return existing_cidx;
    }
    let ncols = rarray_len(cols);
    if ncols <= 0 || ncols > 512 {
        return existing_cidx;
    }
    let cptr = rarray_const_ptr(cols);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (ncols as u64);
    for i in 0..ncols {
        let s = *cptr.offset(i);
        if !exact_str_p(s) {
            return existing_cidx;
        }
        let sb = std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize);
        for &byte in sb {
            h ^= byte as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if nil_p(CANONICAL_CIDX_ROOTS) {
        CANONICAL_CIDX_ROOTS = crate::fast_wave14::new_pinned_nil_ary(CANONICAL_CIDX_CAP * 2);
    }
    let mut b = (h as usize) & (CANONICAL_CIDX_BUCKETS - 1);
    loop {
        let idx = CANONICAL_CIDX_BUCKET[b];
        if idx < 0 {
            break;
        }
        let u = idx as usize;
        if CANONICAL_CIDX_HASHES[u] == h && (CANONICAL_CIDX_NCOLS[u] as isize) == ncols {
            let stored_cols = rarray_aref(CANONICAL_CIDX_ROOTS, (u * 2) as isize);
            let sptr = rarray_const_ptr(stored_cols);
            let mut eq = true;
            for i in 0..ncols {
                let a = *cptr.offset(i);
                let b_str = *sptr.offset(i);
                if a != b_str {
                    let al = rstring_len(a);
                    if al != rstring_len(b_str)
                        || libc::memcmp(
                            rstring_ptr(a).cast(),
                            rstring_ptr(b_str).cast(),
                            al as usize,
                        ) != 0
                    {
                        eq = false;
                        break;
                    }
                }
            }
            if eq {
                return CANONICAL_CIDX_VALS[u];
            }
        }
        b = (b + 1) & (CANONICAL_CIDX_BUCKETS - 1);
    }
    if CANONICAL_CIDX_COUNT >= CANONICAL_CIDX_CAP {
        return existing_cidx;
    }

    // Build frozen cols snapshot + frozen canonical cidx Hash (rejecting duplicate column names).
    let frozen_cols = rb_ary_new_capa(ncols as c_long);
    let cidx = if exact_hash_p(existing_cidx) && obj_frozen(existing_cidx) {
        if rhash_size(existing_cidx) != ncols as usize {
            return existing_cidx;
        }
        for i in 0..ncols {
            let c = *cptr.offset(i);
            let fc = if obj_frozen(c) { c } else { rb_str_new_frozen(c) };
            rb_ary_push(frozen_cols, fc);
        }
        existing_cidx
    } else {
        let nh = rb_hash_new();
        for i in 0..ncols {
            let c = *cptr.offset(i);
            let fc = if obj_frozen(c) { c } else { rb_str_new_frozen(c) };
            rb_ary_push(frozen_cols, fc);
            rb_hash_aset(nh, fc, int2fix(i as i64));
        }
        if rhash_size(nh) != ncols as usize {
            return existing_cidx;
        }
        rb_obj_freeze(nh);
        nh
    };
    rb_obj_freeze(frozen_cols);
    rubun_gc_pin(cidx);

    let slot = CANONICAL_CIDX_COUNT;
    CANONICAL_CIDX_COUNT += 1;
    rb_ary_store(CANONICAL_CIDX_ROOTS, (slot * 2) as c_long, frozen_cols);
    rb_ary_store(CANONICAL_CIDX_ROOTS, (slot * 2 + 1) as c_long, cidx);
    CANONICAL_CIDX_HASHES[slot] = h;
    CANONICAL_CIDX_NCOLS[slot] = ncols as u16;
    CANONICAL_CIDX_VALS[slot] = cidx;
    CANONICAL_CIDX_BUCKET[b] = slot as i16;

    let mut pb = (ptr_mix64(cidx as u64) as usize) & (CANONICAL_CIDX_BUCKETS - 1);
    while CANONICAL_CIDX_PTR_BUCKET[pb] >= 0 {
        pb = (pb + 1) & (CANONICAL_CIDX_BUCKETS - 1);
    }
    CANONICAL_CIDX_PTR_BUCKET[pb] = slot as i16;
    cidx
}

const CANONICAL_SCHEMA_CAP: usize = 1024;
const CANONICAL_SCHEMA_BUCKETS: usize = 2048;
static mut CANONICAL_SCHEMA_ROOTS: VALUE = QNIL; // 2 VALUEs/slot: [cidx, types]
static mut CANONICAL_SCHEMA_CIDX: [VALUE; CANONICAL_SCHEMA_CAP] = [QNIL; CANONICAL_SCHEMA_CAP];
static mut CANONICAL_SCHEMA_TYPES: [VALUE; CANONICAL_SCHEMA_CAP] = [QNIL; CANONICAL_SCHEMA_CAP];
static mut CANONICAL_SCHEMA_TYPES_SZ: [u32; CANONICAL_SCHEMA_CAP] = [0; CANONICAL_SCHEMA_CAP];
static mut CANONICAL_SCHEMA_ALL_IN: [u8; CANONICAL_SCHEMA_CAP] = [0; CANONICAL_SCHEMA_CAP];
static mut CANONICAL_SCHEMA_BUCKET: [i16; CANONICAL_SCHEMA_BUCKETS] = [-1; CANONICAL_SCHEMA_BUCKETS];
static mut CANONICAL_SCHEMA_COUNT: usize = 0;

#[inline(always)]
fn schema_pair_bucket(cidx: VALUE, types: VALUE) -> usize {
    (ptr_mix64((cidx as u64) ^ (types as u64).rotate_left(21)) as usize)
        & (CANONICAL_SCHEMA_BUCKETS - 1)
}

#[inline(always)]
unsafe fn ar_schema_all_in_model_types(cidx: VALUE, types: VALUE) -> bool {
    if CANONICAL_SCHEMA_COUNT == 0 || !exact_hash_p(cidx) || !exact_hash_p(types) {
        return false;
    }
    let mut b = schema_pair_bucket(cidx, types);
    loop {
        let idx = CANONICAL_SCHEMA_BUCKET[b];
        if idx < 0 {
            return false;
        }
        let u = idx as usize;
        if CANONICAL_SCHEMA_CIDX[u] == cidx && CANONICAL_SCHEMA_TYPES[u] == types {
            return CANONICAL_SCHEMA_ALL_IN[u] != 0
                && CANONICAL_SCHEMA_TYPES_SZ[u] == (rhash_size(types) as u32);
        }
        b = (b + 1) & (CANONICAL_SCHEMA_BUCKETS - 1);
    }
}

unsafe fn lookup_or_register_ar_schema(cidx: VALUE, types: VALUE, mark_all_in: bool) -> u16 {
    if !is_canonical_cidx(cidx) || !exact_hash_p(types) {
        return 0;
    }
    if nil_p(CANONICAL_SCHEMA_ROOTS) {
        CANONICAL_SCHEMA_ROOTS = crate::fast_wave14::new_pinned_nil_ary(CANONICAL_SCHEMA_CAP * 2);
    }
    let mut b = schema_pair_bucket(cidx, types);
    loop {
        let idx = CANONICAL_SCHEMA_BUCKET[b];
        if idx < 0 {
            break;
        }
        let u = idx as usize;
        if CANONICAL_SCHEMA_CIDX[u] == cidx && CANONICAL_SCHEMA_TYPES[u] == types {
            if mark_all_in {
                CANONICAL_SCHEMA_ALL_IN[u] = 1;
                CANONICAL_SCHEMA_TYPES_SZ[u] = rhash_size(types) as u32;
            }
            return (u + 1) as u16;
        }
        b = (b + 1) & (CANONICAL_SCHEMA_BUCKETS - 1);
    }
    if CANONICAL_SCHEMA_COUNT >= CANONICAL_SCHEMA_CAP {
        return 0;
    }
    rubun_gc_pin(types);
    let slot = CANONICAL_SCHEMA_COUNT;
    CANONICAL_SCHEMA_COUNT += 1;
    rb_ary_store(CANONICAL_SCHEMA_ROOTS, (slot * 2) as c_long, cidx);
    rb_ary_store(CANONICAL_SCHEMA_ROOTS, (slot * 2 + 1) as c_long, types);
    CANONICAL_SCHEMA_CIDX[slot] = cidx;
    CANONICAL_SCHEMA_TYPES[slot] = types;
    CANONICAL_SCHEMA_TYPES_SZ[slot] = rhash_size(types) as u32;
    CANONICAL_SCHEMA_ALL_IN[slot] = if mark_all_in { 1 } else { 0 };
    CANONICAL_SCHEMA_BUCKET[b] = slot as i16;
    (slot + 1) as u16
}

#[inline]
unsafe fn fast_deserialize_iso_date(raw: VALUE) -> VALUE {
    if !DATE_CIVIL_C_OK || nil_p(c_DateClass) || !exact_str_p(raw) || rstring_len(raw) != 10 {
        return QUNDEF;
    }
    let b = std::slice::from_raw_parts(rstring_ptr(raw), 10);
    if b[4] != b'-' || b[7] != b'-' {
        return QUNDEF;
    }
    let year = match parse_4digits(b, 0) {
        Some(v) if v >= 1 => v,
        _ => return QUNDEF,
    };
    let mon = match parse_2digits(b, 5) {
        Some(v) if (1..=12).contains(&v) => v,
        _ => return QUNDEF,
    };
    let day = match parse_2digits(b, 8) {
        Some(v) if v >= 1 => v,
        _ => return QUNDEF,
    };
    let max_day: u32 = match mon {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(year) { 29 } else { 28 },
        _ => return QUNDEF,
    };
    if day > max_day {
        return QUNDEF;
    }
    let args = [int2fix(year), int2fix(mon as i64), int2fix(day as i64)];
    rb_funcallv(c_DateClass, id_m_civil, 3, args.as_ptr())
}

#[inline]
unsafe fn fast_deserialize_simple_json(raw: VALUE) -> VALUE {
    if !exact_str_p(raw) {
        return QUNDEF;
    }
    let len = rstring_len(raw) as usize;
    if len < 2 || len > 4096 {
        return QUNDEF;
    }
    let ptr = rstring_ptr(raw);
    let b = std::slice::from_raw_parts(ptr, len);
    if len == 2 {
        if b == b"[]" {
            return rb_ary_new();
        }
        if b == b"{}" {
            return rb_hash_new();
        }
        return QUNDEF;
    }
    if b[0] != b'[' || b[len - 1] != b']' {
        return QUNDEF;
    }
    if !nil_p(m_ActiveSupportMod)
        && rtest(rb_cvar_defined(m_ActiveSupportMod, id_cvar_parse_json_times))
        && rtest(rb_cvar_get(m_ActiveSupportMod, id_cvar_parse_json_times))
    {
        return QUNDEF;
    }
    let enc = rb_enc_get_index(raw);
    if enc != UTF8_ENC_IDX && enc != USASCII_ENC_IDX {
        return QUNDEF;
    }
    // Single-pass pure-Rust parse for plain UTF-8 JSON string arrays: ["a", "b", ...]
    let mut slices: [(usize, usize); 64] = [(0, 0); 64];
    let mut count = 0usize;
    let mut i = 1usize;
    let end = len - 1;
    while i < end && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i == end {
        return rb_ary_new();
    }
    loop {
        if i >= end || b[i] != b'"' || count >= slices.len() {
            return QUNDEF;
        }
        i += 1;
        let s_start = i;
        while i < end {
            let c = b[i];
            if c == b'"' {
                break;
            }
            if c == b'\\' || c < 0x20 {
                return QUNDEF;
            }
            i += 1;
        }
        if i >= end || b[i] != b'"' {
            return QUNDEF;
        }
        let s_end = i;
        if std::str::from_utf8(&b[s_start..s_end]).is_err() {
            return QUNDEF;
        }
        slices[count] = (s_start, s_end);
        count += 1;
        i += 1;
        while i < end && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i == end {
            break;
        }
        if b[i] != b',' {
            return QUNDEF;
        }
        i += 1;
        while i < end && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
    }
    let ary = rb_ary_new_capa(count as c_long);
    for &(s, e) in &slices[..count] {
        rb_ary_push(ary, rb_utf8_str_new(ptr.add(s) as *const c_char, (e - s) as c_long));
    }
    ary
}

#[inline(always)]
unsafe fn decode_ar_typed_value(typ: VALUE, raw: VALUE) -> VALUE {
    let tcls = rbasic_class(typ);
    let mut val: VALUE = QUNDEF;
    if tcls == c_TypeSQLite3Int || tcls == c_TypeInt {
        if nil_p(raw) {
            val = QNIL;
        } else if fixnum_p(raw) {
            val = raw;
        }
    } else if tcls == c_TypeString || tcls == c_TypeText {
        if nil_p(raw) {
            val = QNIL;
        } else if exact_str_p(raw) {
            // ActiveModel::Type::String#deserialize always returns a mutable copy
            val = rb_str_dup(raw);
        }
    } else if tcls == c_TypeFloat {
        if nil_p(raw) {
            val = QNIL;
        } else if flonum_p(raw) || (!special_const_p(raw) && rb_type_p(raw, RUBY_T_FLOAT)) {
            val = raw;
        }
    } else if tcls == c_TypeBoolean {
        if nil_p(raw) {
            val = QNIL;
        } else if raw == int2fix(1) || raw == QTRUE {
            val = QTRUE;
        } else if raw == int2fix(0) || raw == QFALSE {
            val = QFALSE;
        }
    } else if tcls == c_TypeTzConv {
        if nil_p(raw) {
            val = QNIL;
        } else {
            val = fast_deserialize_tz_converter(typ, raw);
        }
    } else if tcls == c_TypeARDateTime || tcls == c_TypeAMDateTime {
        if nil_p(raw) {
            val = QNIL;
        } else if !nil_p(m_ActiveRecordMod)
            && rb_attr_get(m_ActiveRecordMod, id_ivar_default_tz) == sym_utc_tz
        {
            val = fast_deserialize_iso_utc_time(raw, rb_attr_get(typ, id_ivar_type_precision));
        }
    } else if tcls == c_TypeDate {
        if nil_p(raw) {
            val = QNIL;
        } else {
            val = fast_deserialize_iso_date(raw);
        }
    } else if tcls == c_TypeJson {
        if nil_p(raw) {
            val = QNIL;
        } else {
            val = fast_deserialize_simple_json(raw);
        }
    }
    if val == QUNDEF {
        val = rb_funcallv(typ, id_m_deserialize, 1, &raw);
    }
    val
}

#[inline(always)]
pub(crate) unsafe fn rubun_lazy_attr_fetch_value_fast(self_val: VALUE, name: VALUE) -> VALUE {
    if !special_const_p(self_val) && rbasic_class(self_val) == c_LazyAttrSet && exact_str_p(name) {
        let (attrs, casted, values, types, add_types) = read_las_fields(self_val);
        if exact_hash_p(attrs) && (rhash_size(attrs) == 0 || rb_hash_lookup2(attrs, name, QUNDEF) == QUNDEF) {
            if exact_hash_p(casted) {
                if rhash_size(casted) > 0 {
                    let hit = rb_hash_lookup2(casted, name, QUNDEF);
                    if hit != QUNDEF {
                        return hit;
                    }
                }
                let mut raw: VALUE = QUNDEF;
                let mut present = false;
                if !special_const_p(values) {
                    let vcls = rbasic_class(values);
                    if vcls == c_ARResultIndexedRow {
                        let (cidx, row) = read_ir_fields(values);
                        if exact_hash_p(cidx) {
                            let idx = rb_hash_lookup2(cidx, name, QUNDEF);
                            if fixnum_p(idx) && exact_ary_p(row) {
                                let i = fix2long(idx) as isize;
                                if i >= 0 && i < rarray_len(row) {
                                    raw = rarray_aref(row, i);
                                    present = true;
                                }
                            }
                        }
                    } else if vcls == rb_cHash {
                        raw = rb_hash_lookup2(values, name, QUNDEF);
                        if raw != QUNDEF {
                            present = true;
                        }
                    }
                }
                if present {
                    let mut typ: VALUE = QUNDEF;
                    if exact_hash_p(add_types) && rhash_size(add_types) > 0 {
                        typ = rb_hash_lookup2(add_types, name, QUNDEF);
                    }
                    if typ == QUNDEF && exact_hash_p(types) {
                        typ = rb_hash_lookup2(types, name, QUNDEF);
                    }
                    if typ != QUNDEF && !special_const_p(typ) {
                        let val = decode_ar_typed_value(typ, raw);
                        rb_hash_aset(casted, name, val);
                        return val;
                    }
                }
            }
        }
    }
    QUNDEF
}

/* ── Dedicated O(1) Indexed-Row ActiveRecord Column Reader for 2-Slot RubunArIC ──
 * Single-shape `LazyAttributeSet`/`IndexedRow` + permanent canonical `(cidx, types)` schema ID
 * + zero-double-work single-pass miss handler + zero-Hash `AR_TK_TZ_CONV_FAST` datetime reads.
 */
#[inline(never)]
unsafe fn rubun_ar_ic_read_las_miss(
    slot: *mut crate::fast_wave14::RubunArSlot,
    casted: VALUE,
    values: VALUE,
    types: VALUE,
    add_types: VALUE,
) -> VALUE {
    use crate::fast_wave14::{
        AR_TK_BOOL, AR_TK_DATE, AR_TK_FLOAT, AR_TK_INT, AR_TK_JSON, AR_TK_STR, AR_TK_TZ_CONV,
        AR_TK_TZ_CONV_FAST, AR_TK_UNCLASSED, AR_TK_UTC_DT,
    };

    let col_str = (*slot).payload as VALUE;
    let mut raw: VALUE = QUNDEF;
    let mut present = false;
    let mut ci_found: i16 = -1;
    let mut cidx_found: VALUE = QNIL;

    if !special_const_p(values) {
        let vcls = rbasic_class(values);
        if vcls == c_ARResultIndexedRow {
            let (cidx, row) = read_ir_fields(values);
            if exact_hash_p(cidx) {
                let idx = rb_hash_lookup2(cidx, col_str, QUNDEF);
                if fixnum_p(idx) && exact_ary_p(row) {
                    let i = fix2long(idx);
                    if i >= 0 && (i as isize) < rarray_len(row) {
                        raw = rarray_aref(row, i as isize);
                        present = true;
                        if i <= i16::MAX as i64 {
                            ci_found = i as i16;
                            cidx_found = cidx;
                        }
                    }
                }
            }
        } else if vcls == rb_cHash {
            raw = rb_hash_lookup2(values, col_str, QUNDEF);
            if raw != QUNDEF {
                present = true;
            }
        }
    }
    if !present {
        return QUNDEF;
    }

    let mut typ: VALUE = QUNDEF;
    let add_empty = exact_hash_p(add_types) && rhash_size(add_types) == 0;
    if !add_empty && exact_hash_p(add_types) {
        typ = rb_hash_lookup2(add_types, col_str, QUNDEF);
    }
    if typ == QUNDEF && exact_hash_p(types) {
        typ = rb_hash_lookup2(types, col_str, QUNDEF);
    }
    if typ == QUNDEF || special_const_p(typ) {
        return QUNDEF;
    }

    // If this row uses a canonical `cidx` + clean `add_types`, latch `(schema_id, col_idx, kind, prec)`
    // onto the RubunArSlot once so all subsequent rows & queries hit the 0-Hash fastpath!
    if ci_found >= 0 && add_empty && exact_hash_p(types) {
        let schema_id = lookup_or_register_ar_schema(cidx_found, types, false);
        if schema_id != 0 {
            let tcls = rbasic_class(typ);
            let mut prec: i8 = -1;
            let tk = if tcls == c_TypeSQLite3Int || tcls == c_TypeInt {
                AR_TK_INT
            } else if tcls == c_TypeString || tcls == c_TypeText {
                AR_TK_STR
            } else if tcls == c_TypeFloat {
                AR_TK_FLOAT
            } else if tcls == c_TypeBoolean {
                AR_TK_BOOL
            } else if tcls == c_TypeARDateTime || tcls == c_TypeAMDateTime {
                let pv = rb_attr_get(typ, id_ivar_type_precision);
                if fixnum_p(pv) {
                    let p = fix2long(pv);
                    if (0..=9).contains(&p) {
                        prec = p as i8;
                    }
                }
                AR_TK_UTC_DT
            } else if tcls == c_TypeTzConv {
                let sub = rb_attr_get(typ, id_ivar_delegate_dc_obj);
                if !special_const_p(sub) {
                    let scls = rbasic_class(sub);
                    if scls == c_TypeARDateTime || scls == c_TypeAMDateTime {
                        let pv = rb_attr_get(sub, id_ivar_type_precision);
                        if fixnum_p(pv) {
                            let p = fix2long(pv);
                            if (0..=9).contains(&p) {
                                prec = p as i8;
                            }
                        }
                        AR_TK_TZ_CONV_FAST
                    } else {
                        AR_TK_TZ_CONV
                    }
                } else {
                    AR_TK_TZ_CONV
                }
            } else if tcls == c_TypeDate {
                AR_TK_DATE
            } else if tcls == c_TypeJson {
                AR_TK_JSON
            } else {
                AR_TK_UNCLASSED
            };
            (*slot).meta = schema_id as u32;
            (*slot).col_idx = ci_found;
            (*slot).kind = tk;
            (*slot).prec = prec;
        }
    }

    let val = decode_ar_typed_value(typ, raw);
    rb_hash_aset(casted, col_str, val);
    val
}

#[inline(always)]
pub(crate) unsafe fn rubun_ar_ic_read_las(
    slot: *mut crate::fast_wave14::RubunArSlot,
    las: VALUE,
) -> VALUE {
    use crate::fast_wave14::{
        AR_TK_BOOL, AR_TK_DATE, AR_TK_FLOAT, AR_TK_INT, AR_TK_JSON, AR_TK_STR, AR_TK_TZ_CONV_FAST,
        AR_TK_UTC_DT,
    };

    if special_const_p(las) || rbasic_class(las) != c_LazyAttrSet {
        return QUNDEF;
    }

    let col_str = (*slot).payload as VALUE;
    let mut attrs: VALUE = QUNDEF;
    let mut casted: VALUE = QUNDEF;
    let mut values: VALUE = QUNDEF;
    let mut types: VALUE = QUNDEF;
    let mut add_types: VALUE = QUNDEF;
    let mut fast_fields: *const VALUE = ptr::null();
    let mut fast_casted_idx: isize = -1;

    if rb_type_p(las, RUBY_T_OBJECT) {
        let lsid = rubun_obj_shape_id(las);
        if lsid != 0 {
            if lsid == LAS_FAST_S1.sid {
                let f = robject_fields(las);
                attrs = *f.offset(LAS_FAST_S1.attrs);
                values = *f.offset(LAS_FAST_S1.values);
                types = *f.offset(LAS_FAST_S1.types);
                add_types = *f.offset(LAS_FAST_S1.add_types);
                fast_fields = f;
                fast_casted_idx = LAS_FAST_S1.casted;
            } else if lsid == LAS_FAST_S2.sid {
                let f = robject_fields(las);
                attrs = *f.offset(LAS_FAST_S2.attrs);
                values = *f.offset(LAS_FAST_S2.values);
                types = *f.offset(LAS_FAST_S2.types);
                add_types = *f.offset(LAS_FAST_S2.add_types);
                fast_fields = f;
                fast_casted_idx = LAS_FAST_S2.casted;
            }
        }
    }
    if fast_fields.is_null() {
        let (a, c, v, t, at) = read_las_fields(las);
        attrs = a;
        casted = c;
        values = v;
        types = t;
        add_types = at;
    }

    if !exact_hash_p(attrs)
        || (rhash_size(attrs) != 0 && rb_hash_lookup2(attrs, col_str, QUNDEF) != QUNDEF)
    {
        return QUNDEF;
    }

    let tk = (*slot).kind;
    let sid = (*slot).meta as usize;

    // Ultra-fast 0-Hash path for immutable/immediate columns (Int/Bool/Float):
    // 2 shape checks total (`las` + `IndexedRow`), 0 Ruby Hash lookups AND lazy `@casted_values` load!
    if (tk == AR_TK_INT || tk == AR_TK_BOOL || tk == AR_TK_FLOAT) && sid != 0 {
        let sidx = sid - 1;
        if CANONICAL_SCHEMA_TYPES[sidx] == types
            && !special_const_p(values)
            && rbasic_class(values) == c_ARResultIndexedRow
            && exact_hash_p(add_types)
            && rhash_size(add_types) == 0
        {
            let (cidx, row) = read_ir_fields(values);
            if CANONICAL_SCHEMA_CIDX[sidx] == cidx {
                let ci = (*slot).col_idx as isize;
                if exact_ary_p(row) && ci >= 0 && ci < rarray_len(row) {
                    let raw = rarray_aref(row, ci);
                    if nil_p(raw) {
                        return QNIL;
                    }
                    if tk == AR_TK_INT {
                        if fixnum_p(raw) {
                            return raw;
                        }
                    } else if tk == AR_TK_BOOL {
                        if raw == int2fix(1) || raw == QTRUE {
                            return QTRUE;
                        }
                        if raw == int2fix(0) || raw == QFALSE {
                            return QFALSE;
                        }
                    } else if flonum_p(raw) || (!special_const_p(raw) && rb_type_p(raw, RUBY_T_FLOAT)) {
                        return raw;
                    }
                }
            }
        }
    }

    if !fast_fields.is_null() {
        casted = *fast_fields.offset(fast_casted_idx);
    }
    if !exact_hash_p(casted) {
        return QUNDEF;
    }
    if rhash_size(casted) > 0 {
        let hit = rb_hash_lookup2(casted, col_str, QUNDEF);
        if hit != QUNDEF {
            return hit;
        }
    }

    if sid != 0
        && tk != AR_TK_INT
        && tk != AR_TK_BOOL
        && tk != AR_TK_FLOAT
        && CANONICAL_SCHEMA_TYPES[sid - 1] == types
        && !special_const_p(values)
        && rbasic_class(values) == c_ARResultIndexedRow
        && exact_hash_p(add_types)
        && rhash_size(add_types) == 0
    {
        let (cidx, row) = read_ir_fields(values);
        if CANONICAL_SCHEMA_CIDX[sid - 1] == cidx {
            let ci = (*slot).col_idx as isize;
            if exact_ary_p(row) && ci >= 0 && ci < rarray_len(row) {
                let raw = rarray_aref(row, ci);
                match tk {
                    AR_TK_STR => {
                        if nil_p(raw) {
                            return QNIL;
                        }
                        if exact_str_p(raw) {
                            let s = rb_str_dup(raw);
                            rb_hash_aset(casted, col_str, s);
                            return s;
                        }
                    }
                    AR_TK_TZ_CONV_FAST => {
                        if nil_p(raw) {
                            return QNIL;
                        }
                        let prec = if (*slot).prec >= 0 {
                            int2fix((*slot).prec as c_long)
                        } else {
                            QNIL
                        };
                        let v = fast_deserialize_tz_with_prec(raw, prec);
                        if v != QUNDEF {
                            rb_hash_aset(casted, col_str, v);
                            return v;
                        }
                    }
                    AR_TK_UTC_DT => {
                        if nil_p(raw) {
                            return QNIL;
                        }
                        if !nil_p(m_ActiveRecordMod)
                            && rb_attr_get(m_ActiveRecordMod, id_ivar_default_tz) == sym_utc_tz
                        {
                            let prec = if (*slot).prec >= 0 {
                                int2fix((*slot).prec as c_long)
                            } else {
                                QNIL
                            };
                            let v = fast_deserialize_iso_utc_time(raw, prec);
                            if v != QUNDEF {
                                rb_hash_aset(casted, col_str, v);
                                return v;
                            }
                        }
                    }
                    AR_TK_DATE => {
                        if nil_p(raw) {
                            return QNIL;
                        }
                        let v = fast_deserialize_iso_date(raw);
                        if v != QUNDEF {
                            rb_hash_aset(casted, col_str, v);
                            return v;
                        }
                    }
                    AR_TK_JSON => {
                        if nil_p(raw) {
                            return QNIL;
                        }
                        let v = fast_deserialize_simple_json(raw);
                        if v != QUNDEF {
                            rb_hash_aset(casted, col_str, v);
                            return v;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    rubun_ar_ic_read_las_miss(slot, casted, values, types, add_types)
}

unsafe extern "C" fn rubun_lazy_attr_fetch_value(self_val: VALUE, name: VALUE) -> VALUE {
    let v = rubun_lazy_attr_fetch_value_fast(self_val, name);
    if v != QUNDEF {
        return v;
    }
    rb_funcall_passing_block(self_val, id_orig_las_fetch_value, 1, &name)
}

/* ============================================================================
 * 4. ActiveRecord::Encryption::Encryptor#decrypt — 256-Slot Bounded C Cache
 * ============================================================================ */

const ENC_CACHE_SIZE: usize = 256;
const ENC_MAX_CT_LEN: usize = 4096;
const ENC_MAX_PT_LEN: usize = 8192;

struct EncCacheEntry {
    hash: u64,
    epoch: u64,
    key_provider: VALUE,
    compress: bool,
    ct: Vec<u8>,
    pt: Vec<u8>,
    pt_enc_idx: c_int,
    valid: bool,
}

static mut ENC_CACHE: Option<Vec<EncCacheEntry>> = None;
static mut c_AREncryptor: VALUE = QNIL;
static mut m_AREncryption: VALUE = QNIL;
static mut id_ivar_enc_compress: ID = 0;
static mut id_m_default_key_provider: ID = 0;
static mut sym_key_provider: VALUE = QNIL;
static mut sym_cipher_options: VALUE = QNIL;
static mut id_orig_enc_decrypt: ID = 0;

struct EncOrigArg {
    self_val: VALUE,
    argc: c_int,
    argv: *mut VALUE,
    kw_splat: c_int,
}

unsafe extern "C" fn enc_orig_cb(arg: VALUE) -> VALUE {
    let a = &*(arg as *const EncOrigArg);
    rb_funcall_passing_block_kw(a.self_val, id_orig_enc_decrypt, a.argc, a.argv, a.kw_splat)
}

unsafe extern "C" fn rubun_ar_enc_decrypt(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || argc == 2) && rbasic_class(self_val) == c_AREncryptor {
        let ct = *argv;
        if exact_str_p(ct) {
            let ct_len = rstring_len(ct) as usize;
            if ct_len > 0 && ct_len <= ENC_MAX_CT_LEN {
                let mut kp: VALUE = QUNDEF;
                let mut opts_ok = true;
                if argc == 2 {
                    if rb_keyword_given_p() != 0 && exact_hash_p(*argv.add(1)) {
                        let kw = *argv.add(1);
                        let sz = rhash_size(kw);
                        if sz == 0 {
                            // empty kwargs
                        } else if sz <= 2 {
                            let mut seen = 0usize;
                            let kp_v = rb_hash_lookup2(kw, sym_key_provider, QUNDEF);
                            if kp_v != QUNDEF {
                                kp = kp_v;
                                seen += 1;
                            }
                            let co_v = rb_hash_lookup2(kw, sym_cipher_options, QUNDEF);
                            if co_v != QUNDEF {
                                if exact_hash_p(co_v) && rhash_size(co_v) == 0 {
                                    seen += 1;
                                } else {
                                    opts_ok = false;
                                }
                            }
                            if seen != sz {
                                opts_ok = false;
                            }
                        } else {
                            opts_ok = false;
                        }
                    } else {
                        opts_ok = false;
                    }
                }
                if opts_ok {
                    if kp == QUNDEF || nil_p(kp) {
                        kp = rb_funcallv(m_AREncryption, id_m_default_key_provider, 0, ptr::null());
                    }
                    let compress = rtest(rb_attr_get(self_val, id_ivar_enc_compress));
                    let ct_bytes = std::slice::from_raw_parts(rstring_ptr(ct), ct_len);
                    let mut h = fnv1a_bytes(0xcbf29ce484222325, ct_bytes);
                    h = fnv1a_u64(h, kp as u64);
                    h = fnv1a_u64(h, compress as u64);
                    let ep = rubun_const_epoch;
                    let slot = (h as usize) & (ENC_CACHE_SIZE - 1);

                    if let Some(ref mut cache) = ENC_CACHE {
                        let e = &cache[slot];
                        if e.valid
                            && e.hash == h
                            && e.epoch == ep
                            && e.key_provider == kp
                            && e.compress == compress
                            && e.ct.len() == ct_len
                            && e.ct.as_slice() == ct_bytes
                        {
                            let enc = rb_enc_from_index(e.pt_enc_idx);
                            return rb_enc_str_new(
                                e.pt.as_ptr() as *const c_char,
                                e.pt.len() as c_long,
                                enc,
                            );
                        }
                    }

                    let arg = EncOrigArg {
                        self_val,
                        argc,
                        argv,
                        kw_splat: rb_pass_called_keywords(),
                    };
                    let mut state: c_int = 0;
                    let res = rb_protect(enc_orig_cb, &arg as *const EncOrigArg as VALUE, &mut state);
                    if state != 0 {
                        rb_jump_tag(state);
                    }
                    if exact_str_p(res) {
                        let pt_len = rstring_len(res) as usize;
                        if pt_len <= ENC_MAX_PT_LEN {
                            if let Some(ref mut cache) = ENC_CACHE {
                                let e = &mut cache[slot];
                                e.hash = h;
                                e.epoch = ep;
                                e.key_provider = kp;
                                e.compress = compress;
                                e.ct.clear();
                                e.ct.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(ct), ct_len));
                                e.pt.clear();
                                e.pt.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(res), pt_len));
                                e.pt_enc_idx = rb_enc_get_index(res);
                                e.valid = true;
                            }
                        }
                    }
                    return res;
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_enc_decrypt,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

/* ============================================================================
 * 5. Commonmarker.to_html — 256-Slot Bounded C LRU Cache
 * ============================================================================ */

const CM_CACHE_SIZE: usize = 256;
const CM_MAX_IN_LEN: usize = 16384;
const CM_MAX_OUT_LEN: usize = 65536;

struct CmCacheEntry {
    hash: u64,
    opts_hash: u64,
    epoch: u64,
    input: Vec<u8>,
    output: Vec<u8>,
    valid: bool,
}

static mut CM_CACHE: Option<Vec<CmCacheEntry>> = None;
static mut m_Commonmarker: VALUE = QNIL;
static mut id_orig_cm_to_html: ID = 0;

struct HashAcc {
    h: u64,
    ok: bool,
    depth: u8,
}

unsafe extern "C" fn cm_hash_kv_cb(k: VALUE, v: VALUE, arg: VALUE) -> c_int {
    let acc = &mut *(arg as *mut HashAcc);
    if !acc.ok {
        return ST_STOP;
    }
    if !cm_hash_val(k, acc) || !cm_hash_val(v, acc) {
        acc.ok = false;
        return ST_STOP;
    }
    ST_CONTINUE
}

unsafe fn cm_hash_val(v: VALUE, acc: &mut HashAcc) -> bool {
    if acc.depth > 4 {
        return false;
    }
    if nil_p(v) {
        acc.h = fnv1a_u64(acc.h, 0x101);
        return true;
    }
    if v == QTRUE {
        acc.h = fnv1a_u64(acc.h, 0x102);
        return true;
    }
    if v == QFALSE {
        acc.h = fnv1a_u64(acc.h, 0x103);
        return true;
    }
    if fixnum_p(v) {
        acc.h = fnv1a_u64(acc.h, 0x104);
        acc.h = fnv1a_u64(acc.h, fix2long(v) as u64);
        return true;
    }
    if symbol_p(v) {
        let s = rb_sym2str(v);
        acc.h = fnv1a_u64(acc.h, 0x105);
        acc.h = fnv1a_bytes(acc.h, std::slice::from_raw_parts(rstring_ptr(s), rstring_len(s) as usize));
        return true;
    }
    if exact_str_p(v) {
        acc.h = fnv1a_u64(acc.h, 0x106);
        acc.h = fnv1a_bytes(acc.h, std::slice::from_raw_parts(rstring_ptr(v), rstring_len(v) as usize));
        return true;
    }
    if exact_hash_p(v) {
        acc.h = fnv1a_u64(acc.h, 0x107 ^ (rhash_size(v) as u64));
        acc.depth += 1;
        rb_hash_foreach(v, cm_hash_kv_cb, acc as *mut HashAcc as VALUE);
        acc.depth -= 1;
        return acc.ok;
    }
    if exact_ary_p(v) {
        let n = rarray_len(v);
        acc.h = fnv1a_u64(acc.h, 0x108 ^ (n as u64));
        acc.depth += 1;
        for i in 0..n {
            if !cm_hash_val(rarray_aref(v, i), acc) {
                acc.depth -= 1;
                return false;
            }
        }
        acc.depth -= 1;
        return true;
    }
    false
}

unsafe extern "C" fn rubun_cm_to_html(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 1 || argc == 2) && self_val == m_Commonmarker {
        let text = *argv;
        if exact_str_p(text) {
            let in_len = rstring_len(text) as usize;
            if in_len <= CM_MAX_IN_LEN {
                let mut acc = HashAcc {
                    h: 0x9e3779b97f4a7c15,
                    ok: true,
                    depth: 0,
                };
                if argc == 2 {
                    if rb_keyword_given_p() != 0 && exact_hash_p(*argv.add(1)) {
                        cm_hash_val(*argv.add(1), &mut acc);
                    } else {
                        acc.ok = false;
                    }
                }
                if acc.ok {
                    let in_bytes = std::slice::from_raw_parts(rstring_ptr(text), in_len);
                    let mut h = fnv1a_bytes(0xcbf29ce484222325, in_bytes);
                    h = fnv1a_u64(h, acc.h);
                    let ep = rubun_const_epoch;
                    let slot = (h as usize) & (CM_CACHE_SIZE - 1);

                    if let Some(ref cache) = CM_CACHE {
                        let e = &cache[slot];
                        if e.valid
                            && e.hash == h
                            && e.opts_hash == acc.h
                            && e.epoch == ep
                            && e.input.len() == in_len
                            && e.input.as_slice() == in_bytes
                        {
                            return rb_utf8_str_new(
                                e.output.as_ptr() as *const c_char,
                                e.output.len() as c_long,
                            );
                        }
                    }

                    let res = rb_funcall_passing_block_kw(
                        self_val,
                        id_orig_cm_to_html,
                        argc,
                        argv,
                        rb_pass_called_keywords(),
                    );
                    if exact_str_p(res) {
                        let out_len = rstring_len(res) as usize;
                        if out_len <= CM_MAX_OUT_LEN {
                            if let Some(ref mut cache) = CM_CACHE {
                                let e = &mut cache[slot];
                                e.hash = h;
                                e.opts_hash = acc.h;
                                e.epoch = ep;
                                e.input.clear();
                                e.input.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(text), in_len));
                                e.output.clear();
                                e.output.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(res), out_len));
                                e.valid = true;
                            }
                        }
                    }
                    return res;
                }
            }
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_cm_to_html,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

/* ============================================================================
 * 6. ActionView::Helpers::RenderingHelper#render — Direct AOT Partial Fastpath
 * ============================================================================ */

const PARTIAL_CACHE_SIZE: usize = 512;

struct PartialCacheEntry {
    hash: u64,
    epoch: u64,
    prefix_key: Vec<u8>,
    partial_name: Vec<u8>,
    aot_idx: c_int,
    valid: bool,
}

static mut PARTIAL_CACHE: Option<Vec<PartialCacheEntry>> = None;
// GC-pinned Ruby Array storing 4 VALUEs per slot: [view_paths, details_key, tmpl, ident]
static mut PARTIAL_TMPL_ROOTS: VALUE = QNIL;

const PARTIAL_NOTIF_NONE: u8 = 0;
const PARTIAL_NOTIF_FAST_SUBS: u8 = 1;
const PARTIAL_NOTIF_OTHER: u8 = 2;

struct PartialNotifPlan {
    mode: u8,
    ev_cnt: usize,
    ev_delegates: [VALUE; 4],
    timed_cnt: usize,
    timed_delegates: [VALUE; 4],
    notif: VALUE,
}

static mut CACHED_PARTIAL_SUBS: VALUE = QNIL;
static mut CACHED_PARTIAL_HAS_AV_LS: bool = false;
static mut CACHED_PARTIAL_HAS_AV_SES: bool = false;
static mut CACHED_PARTIAL_EV_CNT: usize = 0;
static mut CACHED_PARTIAL_EV_IDX: [u8; 4] = [0; 4];
static mut CACHED_PARTIAL_TIMED_CNT: usize = 0;
static mut CACHED_PARTIAL_TIMED_IDX: [u8; 4] = [0; 4];

#[inline(never)]
unsafe fn partial_notif_classify(plan: &mut PartialNotifPlan) -> u8 {
    plan.mode = PARTIAL_NOTIF_OTHER;
    plan.ev_cnt = 0;
    plan.timed_cnt = 0;
    plan.notif = QNIL;

    if nil_p(m_ASNotifications) || nil_p(c_NotifFanout) {
        return PARTIAL_NOTIF_OTHER;
    }
    let notif = rb_attr_get(m_ASNotifications, id_ivar_notif_notifier);
    if special_const_p(notif) || rbasic_class(notif) != c_NotifFanout {
        return PARTIAL_NOTIF_OTHER;
    }
    plan.notif = notif;
    let subs = fanout_lookup_listeners(notif, fstr_render_partial_event);
    if subs == QUNDEF || nil_p(subs) {
        plan.mode = PARTIAL_NOTIF_NONE;
        return PARTIAL_NOTIF_NONE;
    }
    if !exact_ary_p(subs) {
        return PARTIAL_NOTIF_OTHER;
    }
    // O(1) fast hit when the immutable Fanout listener array is unchanged
    if subs == CACHED_PARTIAL_SUBS {
        if CACHED_PARTIAL_HAS_AV_LS && !erb_rails_logger_silent_debug() {
            return PARTIAL_NOTIF_OTHER;
        }
        if CACHED_PARTIAL_HAS_AV_SES && !as_event_reporter_empty() {
            return PARTIAL_NOTIF_OTHER;
        }
        plan.ev_cnt = CACHED_PARTIAL_EV_CNT;
        for j in 0..plan.ev_cnt {
            let s = rarray_aref(subs, CACHED_PARTIAL_EV_IDX[j] as isize);
            plan.ev_delegates[j] = rb_attr_get(s, id_ivar_sub_delegate);
        }
        plan.timed_cnt = CACHED_PARTIAL_TIMED_CNT;
        for j in 0..plan.timed_cnt {
            let s = rarray_aref(subs, CACHED_PARTIAL_TIMED_IDX[j] as isize);
            plan.timed_delegates[j] = rb_attr_get(s, id_ivar_sub_delegate);
        }
        plan.mode = if plan.ev_cnt > 0 || plan.timed_cnt > 0 {
            PARTIAL_NOTIF_FAST_SUBS
        } else {
            PARTIAL_NOTIF_NONE
        };
        return plan.mode;
    }
    let n = rarray_len(subs);
    if n == 0 {
        plan.mode = PARTIAL_NOTIF_NONE;
        return PARTIAL_NOTIF_NONE;
    }
    if n > 8 {
        return PARTIAL_NOTIF_OTHER;
    }
    let mut cacheable = true;
    let mut has_av_ls = false;
    let mut has_av_ses = false;
    let mut ev_idx = [0u8; 4];
    let mut timed_idx = [0u8; 4];
    for i in 0..n {
        let s = rarray_aref(subs, i);
        if special_const_p(s) {
            return PARTIAL_NOTIF_OTHER;
        }
        // Quiet ActionView::LogSubscriber (at INFO+) or empty StructuredEventSubscriber
        let qk = erb_render_listener_quiet_kind(s, 0);
        if qk == 1 {
            has_av_ls = true;
            continue;
        }
        if qk == 2 {
            has_av_ses = true;
            continue;
        }
        let scls = rbasic_class(s);
        if !nil_p(c_NotifSubTimed) && scls == c_NotifSubTimed {
            if rb_attr_get(s, id_ivar_sub_silenceable) == QTRUE {
                cacheable = false;
                if rtest(rb_funcallv(s, id_m_silenced_p, 1, &fstr_render_partial_event)) {
                    continue;
                }
            }
            let del = rb_attr_get(s, id_ivar_sub_delegate);
            if !special_const_p(del) && plan.timed_cnt < plan.timed_delegates.len() {
                timed_idx[plan.timed_cnt] = i as u8;
                plan.timed_delegates[plan.timed_cnt] = del;
                plan.timed_cnt += 1;
                continue;
            }
            return PARTIAL_NOTIF_OTHER;
        }
        if !nil_p(c_NotifSubEventObject) && scls == c_NotifSubEventObject {
            let silenceable = rb_attr_get(s, id_ivar_sub_silenceable) == QTRUE;
            if silenceable {
                cacheable = false;
                if rtest(rb_funcallv(s, id_m_silenced_p, 1, &fstr_render_partial_event)) {
                    continue;
                }
                return PARTIAL_NOTIF_OTHER;
            }
            let del = rb_attr_get(s, id_ivar_sub_delegate);
            if !nil_p(c_ASEvent)
                && !nil_p(m_GCModule)
                && !special_const_p(del)
                && rb_attr_get(s, id_ivar_sub_can_publish_event) == QFALSE
                && plan.ev_cnt < plan.ev_delegates.len()
            {
                ev_idx[plan.ev_cnt] = i as u8;
                plan.ev_delegates[plan.ev_cnt] = del;
                plan.ev_cnt += 1;
                continue;
            }
            return PARTIAL_NOTIF_OTHER;
        }
        return PARTIAL_NOTIF_OTHER;
    }
    if cacheable {
        CACHED_PARTIAL_SUBS = subs;
        CACHED_PARTIAL_HAS_AV_LS = has_av_ls;
        CACHED_PARTIAL_HAS_AV_SES = has_av_ses;
        CACHED_PARTIAL_EV_CNT = plan.ev_cnt;
        CACHED_PARTIAL_EV_IDX = ev_idx;
        CACHED_PARTIAL_TIMED_CNT = plan.timed_cnt;
        CACHED_PARTIAL_TIMED_IDX = timed_idx;
    }
    plan.mode = if plan.ev_cnt > 0 || plan.timed_cnt > 0 {
        PARTIAL_NOTIF_FAST_SUBS
    } else {
        PARTIAL_NOTIF_NONE
    };
    plan.mode
}

struct PartialRunCtx {
    aot_idx: c_int,
    view: VALUE,
    tmpl: VALUE,
    locals: VALUE,
    dst_ob: VALUE,
    dst_raw: VALUE,
    stack_locals: *const RubunErbStackLocals,
}

unsafe extern "C" fn partial_run_cb(arg: VALUE) -> VALUE {
    let ctx = &*(arg as *const PartialRunCtx);
    if !ctx.stack_locals.is_null() {
        rubun_erb_render_partial_into_stack(
            ctx.aot_idx,
            ctx.view,
            ctx.tmpl,
            ctx.stack_locals,
            ctx.dst_ob,
            ctx.dst_raw,
        )
    } else if !nil_p(ctx.dst_raw) {
        rubun_erb_render_partial_into(
            ctx.aot_idx,
            ctx.view,
            ctx.tmpl,
            ctx.locals,
            ctx.dst_ob,
            ctx.dst_raw,
        )
    } else {
        rubun_erb_render_partial_direct(ctx.aot_idx, ctx.view, ctx.tmpl, ctx.locals)
    }
}

#[inline(never)]
unsafe fn invoke_partial_with_notif(
    ctx: &PartialRunCtx,
    tmpl_ident: VALUE,
    plan: &PartialNotifPlan,
) -> VALUE {
    let t0_rt = if plan.timed_cnt > 0 {
        realtime_timespec()
    } else {
        libc::timespec { tv_sec: 0, tv_nsec: 0 }
    };
    let (t0_mono, cpu0, alloc0, gc0) = if plan.ev_cnt > 0 {
        (
            monotonic_secs(),
            thread_cpu_ms(),
            rb_gc_stat(sym_total_allocated_objects),
            rb_funcallv(m_GCModule, id_m_total_time, 0, ptr::null()),
        )
    } else {
        (0.0, 0.0, 0, int2fix(0))
    };

    let mut state: c_int = 0;
    let res = rb_protect(partial_run_cb, ctx as *const PartialRunCtx as VALUE, &mut state);

    if state == 0 && res == QUNDEF {
        return QUNDEF;
    }

    let t1_rt = if plan.timed_cnt > 0 {
        realtime_timespec()
    } else {
        libc::timespec { tv_sec: 0, tv_nsec: 0 }
    };
    let (t1_mono, cpu1, alloc1, gc1) = if plan.ev_cnt > 0 {
        (
            monotonic_secs(),
            thread_cpu_ms(),
            rb_gc_stat(sym_total_allocated_objects),
            rb_funcallv(m_GCModule, id_m_total_time, 0, ptr::null()),
        )
    } else {
        (0.0, 0.0, 0, int2fix(0))
    };

    let locals_val = if !ctx.stack_locals.is_null() {
        let sl = &*ctx.stack_locals;
        if sl.len == 0 {
            EMPTY_FROZEN_HASH
        } else {
            let h = rb_hash_new_capa(sl.len as c_long);
            for i in 0..sl.len {
                rb_hash_aset(h, id2sym(*sl.keys.add(i)), *sl.vals.add(i));
            }
            h
        }
    } else {
        ctx.locals
    };

    let payload = rb_hash_new_capa(if state != 0 { 6 } else { 4 });
    rb_hash_aset(payload, sym_identifier_k, tmpl_ident);
    rb_hash_aset(payload, sym_layout_k, QNIL);
    rb_hash_aset(payload, sym_locals, locals_val);
    if state != 0 {
        let exc = rb_errinfo();
        if !nil_p(exc) {
            let exc_pair = rb_ary_new_capa(2);
            rb_ary_push(exc_pair, rb_class_name(rb_obj_class(exc)));
            rb_ary_push(exc_pair, rb_funcallv(exc, id_m_message, 0, ptr::null()));
            rb_hash_aset(payload, sym_exception_k, exc_pair);
            rb_hash_aset(payload, sym_exception_object_k, exc);
        }
    } else {
        rb_hash_aset(payload, sym_cache_hit_k, QNIL);
    }

    let tid = resolve_instrumenter_tid(QNIL, plan.notif);
    if plan.ev_cnt > 0 {
        let ev = build_as_notif_event(
            fstr_render_partial_event,
            payload,
            tid,
            t0_mono * 1000.0,
            t1_mono * 1000.0,
            cpu0,
            cpu1,
            alloc0,
            alloc1,
            gc0,
            gc1,
        );
        for i in 0..plan.ev_cnt {
            rb_funcallv(plan.ev_delegates[i], id_m_call, 1, &ev);
        }
    }
    if plan.timed_cnt > 0 {
        let t0_v = rb_time_timespec_new(&t0_rt, c_int::MAX);
        let t1_v = rb_time_timespec_new(&t1_rt, c_int::MAX);
        let targs = [fstr_render_partial_event, t0_v, t1_v, tid, payload];
        for i in 0..plan.timed_cnt {
            rb_funcallv(plan.timed_delegates[i], id_m_call, 5, targs.as_ptr());
        }
    }

    if state != 0 {
        rb_jump_tag(state);
    }
    res
}

static mut m_AVRenderingHelper: VALUE = QNIL;
static mut c_AVLookupContext: VALUE = QNIL;
static mut id_ivar_lookup_context: ID = 0;
static mut id_ivar_lc_cache: ID = 0;
static mut id_ivar_lc_details_key: ID = 0;
static mut id_ivar_lc_prefixes: ID = 0;
static mut id_ivar_lc_view_paths: ID = 0;
static mut id_m_details_key: ID = 0;
static mut id_m_find_template: ID = 0;
static mut id_m_identifier: ID = 0;
static mut id_m_keys: ID = 0;
static mut sym_partial: VALUE = QNIL;
static mut sym_locals: VALUE = QNIL;
static mut fstr_render_partial_event: VALUE = QNIL;
static mut id_orig_av_render: ID = 0;

unsafe fn encode_prefixes(prefixes: VALUE, out: &mut [u8; 256]) -> Option<usize> {
    if !exact_ary_p(prefixes) {
        return None;
    }
    let n = rarray_len(prefixes);
    if n > 8 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        let p = rarray_aref(prefixes, i);
        if !exact_str_p(p) {
            return None;
        }
        if i > 0 {
            if len >= 256 {
                return None;
            }
            out[len] = 0;
            len += 1;
        }
        let s = std::slice::from_raw_parts(rstring_ptr(p), rstring_len(p) as usize);
        if len + s.len() > 256 {
            return None;
        }
        out[len..len + s.len()].copy_from_slice(s);
        len += s.len();
    }
    Some(len)
}

struct FindTmplArg {
    lc: VALUE,
    partial: VALUE,
    prefixes: VALUE,
    locals: VALUE,
    stack_keys: *const ID,
    stack_len: usize,
}

unsafe extern "C" fn find_tmpl_cb(arg: VALUE) -> VALUE {
    let a = &*(arg as *const FindTmplArg);
    let keys = if !a.stack_keys.is_null() {
        let ary = rb_ary_new_capa(a.stack_len as c_long);
        for i in 0..a.stack_len {
            rb_ary_push(ary, id2sym(*a.stack_keys.add(i)));
        }
        ary
    } else if a.locals == EMPTY_FROZEN_HASH || (exact_hash_p(a.locals) && rhash_size(a.locals) == 0) {
        rb_ary_new()
    } else {
        rb_funcallv(a.locals, id_m_keys, 0, ptr::null())
    };
    let args = [a.partial, a.prefixes, QTRUE, keys, EMPTY_FROZEN_HASH];
    rb_funcallv(a.lc, id_m_find_template, 5, args.as_ptr())
}

static mut id_m_render: ID = 0;
static mut ERB_STACK_LOCALS_ENABLED: bool = true;

const AV_RENDER_CLS_CAP: usize = 16;
static mut AV_RENDER_CLS_CACHE: [(VALUE, u64, bool); AV_RENDER_CLS_CAP] = [(QNIL, u64::MAX, false); AV_RENDER_CLS_CAP];
static mut AV_RENDER_CLS_LEN: usize = 0;

#[inline(always)]
unsafe fn av_render_unoverridden(view: VALUE) -> bool {
    if special_const_p(view) || nil_p(m_AVRenderingHelper) {
        return false;
    }
    let cls = rbasic_class(view);
    let ep = rubun_epoch_for_id(id_m_render).wrapping_add(rubun_mixin_epoch);
    let n = AV_RENDER_CLS_LEN;
    for i in 0..n {
        if AV_RENDER_CLS_CACHE[i].0 == cls && AV_RENDER_CLS_CACHE[i].1 == ep {
            return AV_RENDER_CLS_CACHE[i].2;
        }
    }
    let sym_r = id2sym(id_m_render);
    let ok = if rb_method_boundp(cls, id_m_render, 0) != 0 {
        let im = rb_funcallv(cls, id_m_instance_method, 1, &sym_r);
        rb_funcallv(im, id_m_owner, 0, ptr::null()) == m_AVRenderingHelper
    } else {
        false
    };
    for i in 0..n {
        if AV_RENDER_CLS_CACHE[i].0 == cls {
            AV_RENDER_CLS_CACHE[i] = (cls, ep, ok);
            return ok;
        }
    }
    if n < AV_RENDER_CLS_CAP {
        AV_RENDER_CLS_CACHE[n] = (cls, ep, ok);
        AV_RENDER_CLS_LEN = n + 1;
    } else {
        let slot = ((cls as usize) >> 4) & (AV_RENDER_CLS_CAP - 1);
        AV_RENDER_CLS_CACHE[slot] = (cls, ep, ok);
    }
    ok
}

/// Core AOT partial render helper.
/// When `dst_raw != QNIL`, streams directly into `(dst_ob, dst_raw)` with ZERO OutputBuffer/SafeBuffer
/// allocations and returns `QNIL` on success. Otherwise returns a `SafeBuffer` on success.
/// Returns `QUNDEF` on any fallback condition.
#[inline(always)]
unsafe fn rubun_av_render_try(
    argc: c_int,
    argv: *const VALUE,
    self_val: VALUE,
    dst_ob: VALUE,
    dst_raw: VALUE,
) -> VALUE {
    if argc == 1 || argc == 2 {
        let mut partial: VALUE = QUNDEF;
        let mut locals: VALUE = EMPTY_FROZEN_HASH;

        let arg0 = *argv;
        if exact_str_p(arg0) {
            if argc == 1 {
                partial = arg0;
            } else if exact_hash_p(*argv.add(1)) {
                partial = arg0;
                locals = *argv.add(1);
            }
        } else if argc == 1 && exact_hash_p(arg0) {
            let sz = rhash_size(arg0);
            if sz == 1 || sz == 2 {
                let p = rb_hash_lookup2(arg0, sym_partial, QUNDEF);
                if exact_str_p(p) {
                    if sz == 1 {
                        partial = p;
                    } else {
                        let l = rb_hash_lookup2(arg0, sym_locals, QUNDEF);
                        if l != QUNDEF && (nil_p(l) || exact_hash_p(l)) {
                            partial = p;
                            locals = if nil_p(l) { EMPTY_FROZEN_HASH } else { l };
                        }
                    }
                }
            }
        }

        let mut pplan = PartialNotifPlan {
            mode: PARTIAL_NOTIF_OTHER,
            ev_cnt: 0,
            ev_delegates: [QNIL; 4],
            timed_cnt: 0,
            timed_delegates: [QNIL; 4],
            notif: QNIL,
        };
        if partial != QUNDEF && partial_notif_classify(&mut pplan) != PARTIAL_NOTIF_OTHER {
            static mut ivc_lc: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_lc_cache: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_lc_dk: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_lc_vp: RubunIvarCache = RubunIvarCache::new();
            static mut ivc_lc_pfx: RubunIvarCache = RubunIvarCache::new();

            let lc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc), self_val, id_ivar_lookup_context);
            if !special_const_p(lc) && rbasic_class(lc) == c_AVLookupContext {
                if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_cache), lc, id_ivar_lc_cache) == QTRUE {
                    let mut dk = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_dk), lc, id_ivar_lc_details_key);
                    if nil_p(dk) {
                        dk = rb_funcallv(lc, id_m_details_key, 0, ptr::null());
                    }
                    let vp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_vp), lc, id_ivar_lc_view_paths);
                    if !nil_p(dk) && !nil_p(vp) {
                        let plen = rstring_len(partial) as usize;
                        if plen > 0 && plen <= 192 {
                            let pbytes = std::slice::from_raw_parts(rstring_ptr(partial), plen);
                            let has_slash = pbytes.contains(&b'/');
                            let mut pfx_buf = [0u8; 256];
                            let pfx_len_opt = if has_slash {
                                Some(0usize)
                            } else {
                                encode_prefixes(
                                    rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_pfx), lc, id_ivar_lc_prefixes),
                                    &mut pfx_buf,
                                )
                            };
                            if let Some(pfx_len) = pfx_len_opt {
                                let pfx_slice = &pfx_buf[..pfx_len];
                                let ep = rubun_const_epoch;
                                let mut h = fnv1a_bytes(0xcbf29ce484222325, pbytes);
                                h = fnv1a_bytes(h, pfx_slice);
                                h = fnv1a_u64(h, vp as u64);
                                h = fnv1a_u64(h, dk as u64);
                                let slot = (h as usize) & (PARTIAL_CACHE_SIZE - 1);

                                let mut tmpl = QUNDEF;
                                let mut tmpl_ident = QNIL;
                                let mut aot_idx: c_int = -2;
                                if let Some(ref cache) = PARTIAL_CACHE {
                                    let e = &cache[slot];
                                    let rbase = (slot * 4) as isize;
                                    if e.valid
                                        && e.hash == h
                                        && e.epoch == ep
                                        && exact_ary_p(PARTIAL_TMPL_ROOTS)
                                        && rarray_len(PARTIAL_TMPL_ROOTS) > rbase + 3
                                        && rarray_aref(PARTIAL_TMPL_ROOTS, rbase) == vp
                                        && rarray_aref(PARTIAL_TMPL_ROOTS, rbase + 1) == dk
                                        && e.partial_name.len() == plen
                                        && e.partial_name.as_slice() == pbytes
                                        && e.prefix_key.as_slice() == pfx_slice
                                    {
                                        tmpl = rarray_aref(PARTIAL_TMPL_ROOTS, rbase + 2);
                                        tmpl_ident = rarray_aref(PARTIAL_TMPL_ROOTS, rbase + 3);
                                        aot_idx = e.aot_idx;
                                    }
                                }

                                if aot_idx == -2 {
                                    let prefixes_val = if has_slash {
                                        rb_ary_new()
                                    } else {
                                        rb_attr_get(lc, id_ivar_lc_prefixes)
                                    };
                                    let fta = FindTmplArg {
                                        lc,
                                        partial,
                                        prefixes: prefixes_val,
                                        locals,
                                        stack_keys: ptr::null(),
                                        stack_len: 0,
                                    };
                                    let mut state: c_int = 0;
                                    let found = rb_protect(find_tmpl_cb, &fta as *const FindTmplArg as VALUE, &mut state);
                                    if state != 0 {
                                        rb_set_errinfo(QNIL);
                                        if let Some(ref mut cache) = PARTIAL_CACHE {
                                            let e = &mut cache[slot];
                                            e.hash = h;
                                            e.epoch = ep;
                                            e.prefix_key.clear();
                                            e.prefix_key.extend_from_slice(pfx_slice);
                                            e.partial_name.clear();
                                            e.partial_name.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(partial), plen));
                                            e.aot_idx = -1;
                                            e.valid = true;
                                            if exact_ary_p(PARTIAL_TMPL_ROOTS) {
                                                let rb = (slot * 4) as c_long;
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb, vp);
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 1, dk);
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 2, QNIL);
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 3, QNIL);
                                            }
                                        }
                                    } else if !special_const_p(found) {
                                        let ident = rb_funcallv(found, id_m_identifier, 0, ptr::null());
                                        let idx = rubun_erb_lookup_index_by_identifier(ident);
                                        let usable_idx = if idx >= 0 && !rubun_erb_uses_yield_idx(idx) {
                                            idx
                                        } else {
                                            -1
                                        };
                                        tmpl = found;
                                        tmpl_ident = ident;
                                        aot_idx = usable_idx;
                                        if let Some(ref mut cache) = PARTIAL_CACHE {
                                            let e = &mut cache[slot];
                                            e.hash = h;
                                            e.epoch = ep;
                                            e.prefix_key.clear();
                                            e.prefix_key.extend_from_slice(pfx_slice);
                                            e.partial_name.clear();
                                            e.partial_name.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(partial), plen));
                                            e.aot_idx = usable_idx;
                                            e.valid = true;
                                            if exact_ary_p(PARTIAL_TMPL_ROOTS) {
                                                let rb = (slot * 4) as c_long;
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb, vp);
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 1, dk);
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 2, found);
                                                rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 3, ident);
                                            }
                                        }
                                    }
                                }

                                if aot_idx >= 0 && tmpl != QUNDEF {
                                    let res = if pplan.mode == PARTIAL_NOTIF_NONE {
                                        if !nil_p(dst_raw) {
                                            rubun_erb_render_partial_into(aot_idx, self_val, tmpl, locals, dst_ob, dst_raw)
                                        } else {
                                            rubun_erb_render_partial_direct(aot_idx, self_val, tmpl, locals)
                                        }
                                    } else {
                                        let pctx = PartialRunCtx {
                                            aot_idx,
                                            view: self_val,
                                            tmpl,
                                            locals,
                                            dst_ob,
                                            dst_raw,
                                            stack_locals: ptr::null(),
                                        };
                                        invoke_partial_with_notif(&pctx, tmpl_ident, &pplan)
                                    };
                                    if res != QUNDEF {
                                        return res;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    QUNDEF
}

/// Exported fast entry called by AOT-compiled ERB `<%= render(...) %>` sites!
/// Streams directly into `(dst_ob, dst_raw)` with ZERO intermediate buffer allocations when
/// `RenderingHelper#render` is unoverridden and target is an AOT partial; otherwise dispatches
/// to Ruby `view.render(...)` normally.
pub unsafe fn rubun_erb_render_into_or_call(
    view: VALUE,
    dst_ob: VALUE,
    dst_raw: VALUE,
    argc: c_int,
    argv: *const VALUE,
    kw_flag: c_int,
) -> VALUE {
    if !nil_p(dst_raw) && av_render_unoverridden(view) {
        let res = rubun_av_render_try(argc, argv, view, dst_ob, dst_raw);
        if res != QUNDEF {
            return res;
        }
    }
    if id_m_render == 0 {
        id_m_render = rb_intern(c"render".as_ptr());
    }
    rb_funcallv_kw(view, id_m_render, argc, argv, kw_flag)
}

/// Zero-Hash AOT ERB partial render entry for `render "partial", k1: v1, ...` and
/// `render partial: "partial", locals: { k1: v1, ... }`.
/// Passes `(keys, vals)` directly on the stack into the AOT partial (zero Ruby Hash allocation
/// on the fast path!), materializing a Ruby Hash only on cold fallback.
pub unsafe fn rubun_erb_render_static_locals_or_call(
    view: VALUE,
    dst_ob: VALUE,
    dst_raw: VALUE,
    partial: VALUE,
    n_locals: c_int,
    keys: *const ID,
    vals: *const VALUE,
    explicit_partial_hash: c_int,
) -> VALUE {
    let mut pplan = PartialNotifPlan {
        mode: PARTIAL_NOTIF_OTHER,
        ev_cnt: 0,
        ev_delegates: [QNIL; 4],
        timed_cnt: 0,
        timed_delegates: [QNIL; 4],
        notif: QNIL,
    };
    if !nil_p(dst_raw)
        && exact_str_p(partial)
        && ERB_STACK_LOCALS_ENABLED
        && av_render_unoverridden(view)
        && partial_notif_classify(&mut pplan) != PARTIAL_NOTIF_OTHER
    {
        static mut ivc_lc_s: RubunIvarCache = RubunIvarCache::new();
        static mut ivc_lc_cache_s: RubunIvarCache = RubunIvarCache::new();
        static mut ivc_lc_dk_s: RubunIvarCache = RubunIvarCache::new();
        static mut ivc_lc_vp_s: RubunIvarCache = RubunIvarCache::new();
        static mut ivc_lc_pfx_s: RubunIvarCache = RubunIvarCache::new();

        let lc = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_s), view, id_ivar_lookup_context);
        if !special_const_p(lc) && rbasic_class(lc) == c_AVLookupContext {
            if rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_cache_s), lc, id_ivar_lc_cache) == QTRUE {
                let mut dk = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_dk_s), lc, id_ivar_lc_details_key);
                if nil_p(dk) {
                    dk = rb_funcallv(lc, id_m_details_key, 0, ptr::null());
                }
                let vp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_vp_s), lc, id_ivar_lc_view_paths);
                if !nil_p(dk) && !nil_p(vp) {
                    let plen = rstring_len(partial) as usize;
                    if plen > 0 && plen <= 192 {
                        let pbytes = std::slice::from_raw_parts(rstring_ptr(partial), plen);
                        let has_slash = pbytes.contains(&b'/');
                        let mut pfx_buf = [0u8; 256];
                        let pfx_len_opt = if has_slash {
                            Some(0usize)
                        } else {
                            encode_prefixes(
                                rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_lc_pfx_s), lc, id_ivar_lc_prefixes),
                                &mut pfx_buf,
                            )
                        };
                        if let Some(pfx_len) = pfx_len_opt {
                            let pfx_slice = &pfx_buf[..pfx_len];
                            let ep = rubun_const_epoch;
                            let mut h = fnv1a_bytes(0xcbf29ce484222325, pbytes);
                            h = fnv1a_bytes(h, pfx_slice);
                            h = fnv1a_u64(h, vp as u64);
                            h = fnv1a_u64(h, dk as u64);
                            let slot = (h as usize) & (PARTIAL_CACHE_SIZE - 1);

                            let mut tmpl = QUNDEF;
                            let mut tmpl_ident = QNIL;
                            let mut aot_idx: c_int = -2;
                            if let Some(ref cache) = PARTIAL_CACHE {
                                let e = &cache[slot];
                                let rbase = (slot * 4) as isize;
                                if e.valid
                                    && e.hash == h
                                    && e.epoch == ep
                                    && exact_ary_p(PARTIAL_TMPL_ROOTS)
                                    && rarray_len(PARTIAL_TMPL_ROOTS) > rbase + 3
                                    && rarray_aref(PARTIAL_TMPL_ROOTS, rbase) == vp
                                    && rarray_aref(PARTIAL_TMPL_ROOTS, rbase + 1) == dk
                                    && e.partial_name.len() == plen
                                    && e.partial_name.as_slice() == pbytes
                                    && e.prefix_key.as_slice() == pfx_slice
                                {
                                    tmpl = rarray_aref(PARTIAL_TMPL_ROOTS, rbase + 2);
                                    tmpl_ident = rarray_aref(PARTIAL_TMPL_ROOTS, rbase + 3);
                                    aot_idx = e.aot_idx;
                                }
                            }

                            if aot_idx == -2 {
                                let prefixes_val = if has_slash {
                                    rb_ary_new()
                                } else {
                                    rb_attr_get(lc, id_ivar_lc_prefixes)
                                };
                                let fta = FindTmplArg {
                                    lc,
                                    partial,
                                    prefixes: prefixes_val,
                                    locals: EMPTY_FROZEN_HASH,
                                    stack_keys: keys,
                                    stack_len: n_locals as usize,
                                };
                                let mut state: c_int = 0;
                                let found = rb_protect(find_tmpl_cb, &fta as *const FindTmplArg as VALUE, &mut state);
                                if state != 0 {
                                    rb_set_errinfo(QNIL);
                                    if let Some(ref mut cache) = PARTIAL_CACHE {
                                        let e = &mut cache[slot];
                                        e.hash = h;
                                        e.epoch = ep;
                                        e.prefix_key.clear();
                                        e.prefix_key.extend_from_slice(pfx_slice);
                                        e.partial_name.clear();
                                        e.partial_name.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(partial), plen));
                                        e.aot_idx = -1;
                                        e.valid = true;
                                        if exact_ary_p(PARTIAL_TMPL_ROOTS) {
                                            let rb = (slot * 4) as c_long;
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb, vp);
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 1, dk);
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 2, QNIL);
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 3, QNIL);
                                        }
                                    }
                                } else if !special_const_p(found) {
                                    let ident = rb_funcallv(found, id_m_identifier, 0, ptr::null());
                                    let idx = rubun_erb_lookup_index_by_identifier(ident);
                                    let usable_idx = if idx >= 0 && !rubun_erb_uses_yield_idx(idx) {
                                        idx
                                    } else {
                                        -1
                                    };
                                    tmpl = found;
                                    tmpl_ident = ident;
                                    aot_idx = usable_idx;
                                    if let Some(ref mut cache) = PARTIAL_CACHE {
                                        let e = &mut cache[slot];
                                        e.hash = h;
                                        e.epoch = ep;
                                        e.prefix_key.clear();
                                        e.prefix_key.extend_from_slice(pfx_slice);
                                        e.partial_name.clear();
                                        e.partial_name.extend_from_slice(std::slice::from_raw_parts(rstring_ptr(partial), plen));
                                        e.aot_idx = usable_idx;
                                        e.valid = true;
                                        if exact_ary_p(PARTIAL_TMPL_ROOTS) {
                                            let rb = (slot * 4) as c_long;
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb, vp);
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 1, dk);
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 2, found);
                                            rb_ary_store(PARTIAL_TMPL_ROOTS, rb + 3, ident);
                                        }
                                    }
                                }
                            }

                            if aot_idx >= 0 && tmpl != QUNDEF {
                                let sl = RubunErbStackLocals {
                                    keys,
                                    vals,
                                    len: n_locals as usize,
                                };
                                let res = if pplan.mode == PARTIAL_NOTIF_NONE {
                                    rubun_erb_render_partial_into_stack(
                                        aot_idx,
                                        view,
                                        tmpl,
                                        &sl as *const RubunErbStackLocals,
                                        dst_ob,
                                        dst_raw,
                                    )
                                } else {
                                    let pctx = PartialRunCtx {
                                        aot_idx,
                                        view,
                                        tmpl,
                                        locals: EMPTY_FROZEN_HASH,
                                        dst_ob,
                                        dst_raw,
                                        stack_locals: &sl as *const RubunErbStackLocals,
                                    };
                                    invoke_partial_with_notif(&pctx, tmpl_ident, &pplan)
                                };
                                if res != QUNDEF {
                                    return res;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Cold fallback (or when erb_stack_locals is disabled for A/B): materialize the Ruby Hash
    // and route through `rubun_erb_render_into_or_call` (or direct Ruby render if fallback from stack).
    if id_m_render == 0 {
        id_m_render = rb_intern(c"render".as_ptr());
    }
    let locals_h = rb_hash_new_capa(n_locals as c_long);
    for i in 0..(n_locals as usize) {
        rb_hash_aset(locals_h, id2sym(*keys.add(i)), *vals.add(i));
    }
    if !ERB_STACK_LOCALS_ENABLED {
        if explicit_partial_hash != 0 {
            let outer = rb_hash_new_capa(2);
            rb_hash_aset(outer, sym_partial, partial);
            rb_hash_aset(outer, sym_locals, locals_h);
            return rubun_erb_render_into_or_call(view, dst_ob, dst_raw, 1, &outer, RB_PASS_KEYWORDS);
        } else {
            let args = [partial, locals_h];
            return rubun_erb_render_into_or_call(view, dst_ob, dst_raw, 2, args.as_ptr(), RB_PASS_KEYWORDS);
        }
    }
    if explicit_partial_hash != 0 {
        let outer = rb_hash_new_capa(2);
        rb_hash_aset(outer, sym_partial, partial);
        rb_hash_aset(outer, sym_locals, locals_h);
        rb_funcallv_kw(view, id_m_render, 1, &outer, RB_PASS_KEYWORDS)
    } else {
        let args = [partial, locals_h];
        rb_funcallv_kw(view, id_m_render, 2, args.as_ptr(), RB_PASS_KEYWORDS)
    }
}

unsafe extern "C" fn rubun_av_render(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if rb_block_given_p() == 0 {
        let res = rubun_av_render_try(argc, argv as *const VALUE, self_val, QNIL, QNIL);
        if res != QUNDEF {
            return res;
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_av_render,
        argc,
        argv,
        rb_pass_called_keywords(),
    )
}

/* ============================================================================
 * Public Installer (idempotent, safe to call repeatedly on require)
 * ============================================================================ */

pub unsafe fn install() {
    static mut INIT_COMMON: bool = false;
    static mut DONE_SQLITE3: bool = false;
    static mut DONE_SQLITE3_FUSED: bool = false;
    static mut DONE_AR_QC: bool = false;
    static mut DONE_LOAD_SQL: bool = false;
    static mut DONE_LAZY_FETCH: bool = false;
    static mut DONE_AR_ENC: bool = false;
    static mut DONE_CM: bool = false;
    static mut DONE_AV_RENDER: bool = false;

    if fast_skipped("wave13") {
        return;
    }

    if !INIT_COMMON {
        INIT_COMMON = true;
        ERB_STACK_LOCALS_ENABLED = !fast_skipped("erb_stack_locals");
        EMPTY_FROZEN_HASH = rb_obj_freeze(rb_hash_new());
        rubun_gc_pin(EMPTY_FROZEN_HASH);
        EMPTY_FROZEN_ARY = rb_obj_freeze(rb_ary_new());
        rubun_gc_pin(EMPTY_FROZEN_ARY);
        EMPTY_TC_PROC = rb_proc_new(empty_tc_proc_cb, QNIL);
        rubun_gc_pin(EMPTY_TC_PROC);
        rb_gc_register_address(ptr::addr_of_mut!(LAST_ACT_VAL));
        rb_gc_register_address(ptr::addr_of_mut!(VERIFIED_LG_CLASS));
        rb_gc_register_address(ptr::addr_of_mut!(CACHED_AR_LOGGER));
        rb_gc_register_address(ptr::addr_of_mut!(CACHED_SQL_SUBS));
        rb_gc_register_address(ptr::addr_of_mut!(CACHED_PARTIAL_SUBS));
        ASCII8BIT_ENC_IDX = rb_ascii8bit_encindex();
        UTF8_ENC_IDX = rb_utf8_encindex();
        USASCII_ENC_IDX = rb_usascii_encindex();

        id_ivar_statements = rb_intern(c"@statements".as_ptr());
        id_ivar_pool_cache = rb_intern(c"@cache".as_ptr());
        id_ivar_pool_unprep = rb_intern(c"@_rubun_unprep".as_ptr());
        id_ivar_prepared_stmts = rb_intern(c"@prepared_statements".as_ptr());
        id_ivar_type_map = rb_intern(c"@type_map".as_ptr());
        id_ivar_last_activity = rb_intern(c"@last_activity".as_ptr());
        id_ivar_verified = rb_intern(c"@verified".as_ptr());

        id_ivar_rubun_tm = rb_intern(c"@_rubun_tm".as_ptr());
        id_ivar_rubun_cc = rb_intern(c"@_rubun_cc".as_ptr());
        id_ivar_rubun_cols = rb_intern(c"@_rubun_cols".as_ptr());
        id_ivar_rubun_tarr = rb_intern(c"@_rubun_tarr".as_ptr());
        id_ivar_rubun_thash = rb_intern(c"@_rubun_thash".as_ptr());
        id_ivar_rubun_cidx = rb_intern(c"@_rubun_cidx".as_ptr());

        id_ar_columns = rb_intern(c"@columns".as_ptr());
        id_ar_rows = rb_intern(c"@rows".as_ptr());
        id_ar_hash_rows = rb_intern(c"@hash_rows".as_ptr());
        id_ar_column_types = rb_intern(c"@column_types".as_ptr());
        id_ar_types_hash = rb_intern(c"@types_hash".as_ptr());
        id_ar_column_indexes = rb_intern(c"@column_indexes".as_ptr());
        id_ar_affected_rows = rb_intern(c"@affected_rows".as_ptr());
        id_ar_row = rb_intern(c"@row".as_ptr());

        id_m_reset_bang = rb_intern(c"reset!".as_ptr());
        id_m_bind_params = rb_intern(c"bind_params".as_ptr());
        id_m_bind_param = rb_intern(c"bind_param".as_ptr());
        id_m_step = rb_intern(c"step".as_ptr());
        id_m_column_count = rb_intern(c"column_count".as_ptr());
        id_m_columns = rb_intern(c"columns".as_ptr());
        id_m_types = rb_intern(c"types".as_ptr());
        id_m_lookup = rb_intern(c"lookup".as_ptr());
        id_m_to_a = rb_intern(c"to_a".as_ptr());
        id_m_total_changes = rb_intern(c"total_changes".as_ptr());
        id_m_changes = rb_intern(c"changes".as_ptr());
        id_m_column_indexes = rb_intern(c"column_indexes".as_ptr());
        id_m_column_types = rb_intern(c"column_types".as_ptr());
        id_m_type_map = rb_intern(c"type_map".as_ptr());
        id_m_prepare = rb_intern(c"prepare".as_ptr());
        id_m_close = rb_intern(c"close".as_ptr());
        id_m_closed_p = rb_intern(c"closed?".as_ptr());
        id_m_shift = rb_intern(c"shift".as_ptr());
        id_m_clear = rb_intern(c"clear".as_ptr());
        id_m_render = rb_intern(c"render".as_ptr());

        sym_prepare = id2sym(rb_intern(c"prepare".as_ptr()));
        sym_async = id2sym(rb_intern(c"async".as_ptr()));
        sym_allow_retry = id2sym(rb_intern(c"allow_retry".as_ptr()));
        sym_materialize_transactions = id2sym(rb_intern(c"materialize_transactions".as_ptr()));
        sym_notif_payload = id2sym(rb_intern(c"notification_payload".as_ptr()));
        sym_batch = id2sym(rb_intern(c"batch".as_ptr()));
        sym_affected_rows = id2sym(rb_intern(c"affected_rows".as_ptr()));
        sym_row_count = id2sym(rb_intern(c"row_count".as_ptr()));
        sym_ar_runtime = id2sym(rb_intern(c"active_record_runtime".as_ptr()));
        sym_ar_instrumenter = id2sym(rb_intern(c"active_record_instrumenter".as_ptr()));
        sym_sql_k = id2sym(rb_intern(c"sql".as_ptr()));
        sym_name_k = id2sym(rb_intern(c"name".as_ptr()));
        sym_binds_k = id2sym(rb_intern(c"binds".as_ptr()));
        sym_tc_binds_k = id2sym(rb_intern(c"type_casted_binds".as_ptr()));
        sym_connection_k = id2sym(rb_intern(c"connection".as_ptr()));
        sym_transaction_k = id2sym(rb_intern(c"transaction".as_ptr()));
        sym_cached_k = id2sym(rb_intern(c"cached".as_ptr()));
        sym_total_allocated_objects = id2sym(rb_intern(c"total_allocated_objects".as_ptr()));
        sym_as_notif_registry = id2sym(rb_intern(c"active_support_notifications_registry".as_ptr()));
        sym_identifier_k = id2sym(rb_intern(c"identifier".as_ptr()));
        sym_layout_k = id2sym(rb_intern(c"layout".as_ptr()));
        sym_cache_hit_k = id2sym(rb_intern(c"cache_hit".as_ptr()));
        sym_exception_k = id2sym(rb_intern(c"exception".as_ptr()));
        sym_exception_object_k = id2sym(rb_intern(c"exception_object".as_ptr()));
        fstr_sql_event = pin_fstr(c"sql.active_record");
        fstr_sql_default_name = pin_fstr(c"SQL");

        id_m_civil = rb_intern(c"civil".as_ptr());
        id_cvar_parse_json_times = rb_intern(c"@@parse_json_times".as_ptr());

        id_ivar_raw_connection = rb_intern(c"@raw_connection".as_ptr());
        id_ivar_lock = rb_intern(c"@lock".as_ptr());
        id_ivar_tx_manager = rb_intern(c"@transaction_manager".as_ptr());
        id_ivar_tx_stack = rb_intern(c"@stack".as_ptr());
        id_ivar_has_unmat_tx = rb_intern(c"@has_unmaterialized_transactions".as_ptr());
        id_ivar_query_transformers = rb_intern(c"@query_transformers".as_ptr());
        id_ivar_pinned = rb_intern(c"@pinned".as_ptr());
        id_ivar_query_cache = rb_intern(c"@query_cache".as_ptr());
        id_ivar_qc_version = rb_intern(c"@version".as_ptr());
        id_ivar_qc_current_version = rb_intern(c"@current_version".as_ptr());
        id_ivar_qc_map = rb_intern(c"@map".as_ptr());
        id_ivar_qc_max_size = rb_intern(c"@max_size".as_ptr());
        id_ivar_qc_enabled = rb_intern(c"@enabled".as_ptr());
        id_ivar_atomic_value = rb_intern(c"@value".as_ptr());
        id_ivar_qa_type = rb_intern(c"@type".as_ptr());
        id_ivar_qa_vbtc = rb_intern(c"@value_before_type_cast".as_ptr());
        id_ivar_qa_vfd = rb_intern(c"@value_for_database".as_ptr());
        id_ivar_type_limit = rb_intern(c"@limit".as_ptr());
        id_ivar_inst_notifier = rb_intern(c"@notifier".as_ptr());
        id_ivar_inst_id = rb_intern(c"@id".as_ptr());
        id_ivar_sub_delegate = rb_intern(c"@delegate".as_ptr());
        id_ivar_sub_silenceable = rb_intern(c"@silenceable".as_ptr());
        id_ivar_sub_can_publish_event = rb_intern(c"@can_publish_event".as_ptr());
        id_ivar_event_reporter = rb_intern(c"@event_reporter".as_ptr());
        id_ivar_er_subscribers = rb_intern(c"@subscribers".as_ptr());
        id_ivar_broadcasts = rb_intern(c"@broadcasts".as_ptr());
        id_ivar_level = rb_intern(c"@level".as_ptr());
        id_ivar_local_level_key = rb_intern(c"@local_level_key".as_ptr());
        id_ivar_rr_sql_runtime = rb_intern(c"@sql_runtime".as_ptr());
        id_ivar_rr_queries_count = rb_intern(c"@queries_count".as_ptr());
        id_ivar_rr_cached_queries_count = rb_intern(c"@cached_queries_count".as_ptr());

        id_ev_name = rb_intern(c"@name".as_ptr());
        id_ev_payload = rb_intern(c"@payload".as_ptr());
        id_ev_time = rb_intern(c"@time".as_ptr());
        id_ev_transaction_id = rb_intern(c"@transaction_id".as_ptr());
        id_ev_end = rb_intern(c"@end".as_ptr());
        id_ev_cpu_start = rb_intern(c"@cpu_time_start".as_ptr());
        id_ev_cpu_finish = rb_intern(c"@cpu_time_finish".as_ptr());
        id_ev_alloc_start = rb_intern(c"@allocation_count_start".as_ptr());
        id_ev_alloc_finish = rb_intern(c"@allocation_count_finish".as_ptr());
        id_ev_gc_start = rb_intern(c"@gc_time_start".as_ptr());
        id_ev_gc_finish = rb_intern(c"@gc_time_finish".as_ptr());

        id_m_mon_enter = rb_intern(c"mon_enter".as_ptr());
        id_m_mon_exit = rb_intern(c"mon_exit".as_ptr());
        id_m_silenced_p = rb_intern(c"silenced?".as_ptr());
        id_m_all_listeners_for = rb_intern(c"all_listeners_for".as_ptr());
        id_m_message = rb_intern(c"message".as_ptr());
        id_m_logger = rb_intern(c"logger".as_ptr());
        id_m_level = rb_intern(c"level".as_ptr());
        rubun_guard_id_add(id_m_logger);
        rubun_guard_id_add(id_m_level);
        id_m_stats = rb_intern(c"stats".as_ptr());
        id_m_dup = rb_intern(c"dup".as_ptr());
        id_m_call = rb_intern(c"call".as_ptr());
        id_m_total_time = rb_intern(c"total_time".as_ptr());
        id_m_instrumenter = rb_intern(c"instrumenter".as_ptr());
        id_m_instrument = rb_intern(c"instrument".as_ptr());
        id_m_cache_notif_info_result = rb_intern(c"cache_notification_info_result".as_ptr());
        id_m_source_location = rb_intern(c"source_location".as_ptr());
        id_m_perform_query = rb_intern(c"perform_query".as_ptr());
        id_m_raw_execute = rb_intern(c"raw_execute".as_ptr());
        id_m_preprocess_query = rb_intern(c"preprocess_query".as_ptr());
        id_m_handle_warnings = rb_intern(c"handle_warnings".as_ptr());
        id_m_log = rb_intern(c"log".as_ptr());
        id_m_with_raw_connection = rb_intern(c"with_raw_connection".as_ptr());
        id_m_cast_result = rb_intern(c"cast_result".as_ptr());
        id_m_write_query_p = rb_intern(c"write_query?".as_ptr());
        id_m_type_cast = rb_intern(c"type_cast".as_ptr());
        id_m_type_casted_binds = rb_intern(c"type_casted_binds".as_ptr());
        id_m_query_cache = rb_intern(c"query_cache".as_ptr());
        id_m_compute_if_absent = rb_intern(c"compute_if_absent".as_ptr());
        id_m_initialize_copy = rb_intern(c"initialize_copy".as_ptr());

        id_m_init_with_attributes = rb_intern(c"init_with_attributes".as_ptr());
        id_m_init_internals = rb_intern(c"init_internals".as_ptr());
        id_m_instantiate_instance_of = rb_intern(c"instantiate_instance_of".as_ptr());
        id_m_attributes_builder = rb_intern(c"attributes_builder".as_ptr());
        id_m_attr_methods_gen_p = rb_intern(c"attribute_methods_generated?".as_ptr());
        id_m_inheritance_column = rb_intern(c"inheritance_column".as_ptr());
        id_m_primary_key = rb_intern(c"primary_key".as_ptr());
        id_m_strict_loading_by_default = rb_intern(c"strict_loading_by_default".as_ptr());
        id_m_strict_loading_mode = rb_intern(c"strict_loading_mode".as_ptr());
        id_m_dunder_callbacks = rb_intern(c"__callbacks".as_ptr());
        id_m_instance_method = rb_intern(c"instance_method".as_ptr());
        id_m_owner = rb_intern(c"owner".as_ptr());
        id_m_method = rb_intern(c"method".as_ptr());
        id_m_deserialize = rb_intern(c"deserialize".as_ptr());
        id_ivar_delegate_dc_obj = rb_intern(c"@delegate_dc_obj".as_ptr());
        id_ivar_type_precision = rb_intern(c"@precision".as_ptr());
        id_ivar_default_tz = rb_intern(c"@default_timezone".as_ptr());
        id_ivar_zone_default = rb_intern(c"@zone_default".as_ptr());
        id_ivar_tz_name = rb_intern(c"@name".as_ptr());
        id_ivar_twz_time_zone = rb_intern(c"@time_zone".as_ptr());
        id_ivar_twz_time = rb_intern(c"@time".as_ptr());
        id_ivar_twz_utc = rb_intern(c"@utc".as_ptr());
        id_ivar_twz_period = rb_intern(c"@period".as_ptr());
        id_ivar_twz_is_utc = rb_intern(c"@is_utc".as_ptr());
        id_m_period_for_utc = rb_intern(c"period_for_utc".as_ptr());
        id_m_utc_offset = rb_intern(c"utc_offset".as_ptr());
        sym_utc_tz = id2sym(rb_intern(c"utc".as_ptr()));
        sym_time_zone_key = id2sym(rb_intern(c"time_zone".as_ptr()));

        sym_find = id2sym(rb_intern(c"find".as_ptr()));
        sym_initialize = id2sym(rb_intern(c"initialize".as_ptr()));
        fstr_instantiation_event = pin_fstr(c"instantiation.active_record");

        id_ivar_cb_chain = rb_intern(c"@chain".as_ptr());
        id_ivar_builder_types = rb_intern(c"@types".as_ptr());
        id_ivar_builder_defaults = rb_intern(c"@default_attributes".as_ptr());
        id_ivar_notif_notifier = rb_intern(c"@notifier".as_ptr());
        id_ivar_notif_all_listeners = rb_intern(c"@all_listeners_for".as_ptr());
        id_ivar_notif_str_subs = rb_intern(c"@string_subscribers".as_ptr());
        id_ivar_notif_other_subs = rb_intern(c"@other_subscribers".as_ptr());
        id_ivar_cm_backend = rb_intern(c"@backend".as_ptr());

        id_las_attributes = rb_intern(c"@attributes".as_ptr());
        id_las_values = rb_intern(c"@values".as_ptr());
        id_las_types = rb_intern(c"@types".as_ptr());
        id_las_additional_types = rb_intern(c"@additional_types".as_ptr());
        id_las_default_attributes = rb_intern(c"@default_attributes".as_ptr());
        id_las_casted_values = rb_intern(c"@casted_values".as_ptr());
        id_las_materialized = rb_intern(c"@materialized".as_ptr());

        id_arb_new_record = rb_intern(c"@new_record".as_ptr());
        id_arb_attributes = rb_intern(c"@attributes".as_ptr());
        id_arb_readonly = rb_intern(c"@readonly".as_ptr());
        id_arb_prev_new_record = rb_intern(c"@previously_new_record".as_ptr());
        id_arb_destroyed = rb_intern(c"@destroyed".as_ptr());
        id_arb_marked_dest = rb_intern(c"@marked_for_destruction".as_ptr());
        id_arb_dest_by_assoc = rb_intern(c"@destroyed_by_association".as_ptr());
        id_arb_start_tx_state = rb_intern(c"@_start_transaction_state".as_ptr());
        id_arb_primary_key = rb_intern(c"@primary_key".as_ptr());
        id_arb_strict_loading = rb_intern(c"@strict_loading".as_ptr());
        id_arb_strict_loading_mode = rb_intern(c"@strict_loading_mode".as_ptr());
        id_arb_trig_upd_cb = rb_intern(c"@_trigger_update_callback".as_ptr());
        id_arb_trig_dest_cb = rb_intern(c"@_trigger_destroy_callback".as_ptr());
        id_arb_mut_before_save = rb_intern(c"@mutations_before_last_save".as_ptr());
        id_arb_mut_from_db = rb_intern(c"@mutations_from_database".as_ptr());
        id_arb_touch_attr_names = rb_intern(c"@_touch_attr_names".as_ptr());
        id_arb_skip_dirty = rb_intern(c"@_skip_dirty_tracking".as_ptr());
        id_arb_touch_record = rb_intern(c"@_touch_record".as_ptr());
        id_arb_assoc_cache = rb_intern(c"@association_cache".as_ptr());
        id_arb_already_called = rb_intern(c"@_already_called".as_ptr());
        id_arb_last_tx_status = rb_intern(c"@_last_transaction_return_status".as_ptr());
        id_arb_committed_called = rb_intern(c"@_committed_already_called".as_ptr());
        id_arb_new_before_commit = rb_intern(c"@_new_record_before_last_commit".as_ptr());
        id_arb_defer_touch = rb_intern(c"@_defer_touch_attrs".as_ptr());

        id_ivar_enc_compress = rb_intern(c"@compress".as_ptr());
        id_m_default_key_provider = rb_intern(c"key_provider".as_ptr());
        sym_key_provider = id2sym(rb_intern(c"key_provider".as_ptr()));
        sym_cipher_options = id2sym(rb_intern(c"cipher_options".as_ptr()));

        id_ivar_lookup_context = rb_intern(c"@lookup_context".as_ptr());
        id_ivar_lc_cache = rb_intern(c"@cache".as_ptr());
        id_ivar_lc_details_key = rb_intern(c"@details_key".as_ptr());
        id_ivar_lc_prefixes = rb_intern(c"@prefixes".as_ptr());
        id_ivar_lc_view_paths = rb_intern(c"@view_paths".as_ptr());
        id_m_details_key = rb_intern(c"details_key".as_ptr());
        id_m_find_template = rb_intern(c"find_template".as_ptr());
        id_m_identifier = rb_intern(c"identifier".as_ptr());
        id_m_keys = rb_intern(c"keys".as_ptr());
        sym_partial = id2sym(rb_intern(c"partial".as_ptr()));
        sym_locals = id2sym(rb_intern(c"locals".as_ptr()));
        fstr_render_partial_event = pin_fstr(c"render_partial.action_view");
    }

    // Shared ActiveRecord::Result / IndexedRow / Type.default_value constants
    if nil_p(c_ARResult) {
        let r = rubun_lookup_const_path(c"ActiveRecord::Result".as_ptr());
        let ir = rubun_lookup_const_path(c"ActiveRecord::Result::IndexedRow".as_ptr());
        let m_art = rubun_lookup_const_path(c"ActiveRecord::Type".as_ptr());
        if rb_type_p(r, RUBY_T_CLASS) && rb_type_p(ir, RUBY_T_CLASS) && rb_type_p(m_art, RUBY_T_MODULE) {
            c_ARResult = r;
            c_ARResultIndexedRow = ir;
            v_ARTypeDefaultVal = rb_funcallv(m_art, rb_intern(c"default_value".as_ptr()), 0, ptr::null());
            rubun_gc_pin(r);
            rubun_gc_pin(ir);
            rubun_gc_pin(v_ARTypeDefaultVal);
        }
    }

    // Refresh lazy ActiveModel / ActiveRecord type classes as they load
    if nil_p(c_TypeSQLite3Int) {
        let v = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::SQLite3Adapter::SQLite3Integer".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeSQLite3Int = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeInt) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::Integer".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeInt = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeString) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::String".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeString = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeText) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Type::Text".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeText = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeFloat) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::Float".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeFloat = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeBoolean) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::Boolean".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeBoolean = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeDate) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Type::Date".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeDate = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeJson) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Type::Json".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeJson = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeTzConv) {
        let v = rubun_lookup_const_path(c"ActiveRecord::AttributeMethods::TimeZoneConversion::TimeZoneConverter".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeTzConv = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeARDateTime) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Type::DateTime".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeARDateTime = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TypeAMDateTime) {
        let v = rubun_lookup_const_path(c"ActiveModel::Type::DateTime".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TypeAMDateTime = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ASTimeWithZone) {
        let v = rubun_lookup_const_path(c"ActiveSupport::TimeWithZone".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ASTimeWithZone = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ASTimeZone) {
        let v = rubun_lookup_const_path(c"ActiveSupport::TimeZone".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ASTimeZone = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ActiveRecordMod) {
        let v = rubun_lookup_const_path(c"ActiveRecord".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ActiveRecordMod = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ActiveSupportMod) {
        let v = rubun_lookup_const_path(c"ActiveSupport".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ActiveSupportMod = v; rubun_gc_pin(v); }
    }
    if nil_p(c_TimeClass) {
        let v = rubun_lookup_const_path(c"Time".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_TimeClass = v; rubun_gc_pin(v); }
    }
    if nil_p(c_DateClass) {
        let v = rubun_lookup_const_path(c"Date".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) {
            c_DateClass = v;
            rubun_gc_pin(v);
            DATE_CIVIL_C_OK = c_method_owned_p(rb_singleton_class(v), id_m_civil);
        }
    }
    if nil_p(m_ASNotifications) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Notifications".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ASNotifications = v; rubun_gc_pin(v); }
    }
    if nil_p(c_NotifFanout) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_NotifFanout = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ASInstrumenter) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Notifications::Instrumenter".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ASInstrumenter = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ASEvent) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Notifications::Event".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS)
            && stock_method(v, rb_intern(c"initialize".as_ptr()), b"/notifications/instrumenter.rb")
        {
            c_ASEvent = v;
            rubun_gc_pin(v);
        }
    }
    if nil_p(m_GCModule) {
        let v = rubun_lookup_const_path(c"GC".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_GCModule = v; rubun_gc_pin(v); }
    }
    if nil_p(c_NotifSubMonotonicTimed) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout::Subscribers::MonotonicTimed".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_NotifSubMonotonicTimed = v; rubun_gc_pin(v); }
    }
    if nil_p(c_NotifSubTimed) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout::Subscribers::Timed".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_NotifSubTimed = v; rubun_gc_pin(v); }
    }
    if nil_p(c_NotifSubEventObject) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout::Subscribers::EventObject".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_NotifSubEventObject = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARLogSubscriber) {
        let v = rubun_lookup_const_path(c"ActiveRecord::LogSubscriber".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARLogSubscriber = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARStructuredEventSub) {
        let v = rubun_lookup_const_path(c"ActiveRecord::StructuredEventSubscriber".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARStructuredEventSub = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ASBroadcastLogger) {
        let v = rubun_lookup_const_path(c"ActiveSupport::BroadcastLogger".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ASBroadcastLogger = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ASLogger) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Logger".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ASLogger = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ASLoggerThreadSafeLevel) {
        let v = rubun_lookup_const_path(c"ActiveSupport::LoggerThreadSafeLevel".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ASLoggerThreadSafeLevel = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARBase) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Base".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARBase = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ARRuntimeRegistry) {
        let v = rubun_lookup_const_path(c"ActiveRecord::RuntimeRegistry".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ARRuntimeRegistry = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARRuntimeStats) {
        let v = rubun_lookup_const_path(c"ActiveRecord::RuntimeRegistry::Stats".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARRuntimeStats = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ARQueryAttribute) {
        let v = rubun_lookup_const_path(c"ActiveRecord::Relation::QueryAttribute".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ARQueryAttribute = v; rubun_gc_pin(v); }
    }
    if nil_p(m_ASNullLock) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Concurrency::NullLock".as_ptr());
        if rb_type_p(v, RUBY_T_MODULE) { m_ASNullLock = v; rubun_gc_pin(v); }
    }
    if nil_p(c_Monitor) {
        let v = rubun_lookup_const_path(c"Monitor".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_Monitor = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ASLoadInterlockMonitor) {
        let v = rubun_lookup_const_path(c"ActiveSupport::Concurrency::LoadInterlockAwareMonitor".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ASLoadInterlockMonitor = v; rubun_gc_pin(v); }
    }
    if nil_p(c_ConcurrentAtomicFixnum) {
        let v = rubun_lookup_const_path(c"Concurrent::AtomicFixnum".as_ptr());
        if rb_type_p(v, RUBY_T_CLASS) { c_ConcurrentAtomicFixnum = v; rubun_gc_pin(v); }
    }

    let prev = rubun_installing;
    rubun_installing = 1;

    // 1. SQLite3Adapter#perform_query
    if !DONE_SQLITE3 && !fast_skipped("sqlite3_perform_query") && !nil_p(c_ARResult) {
        let m_ar = rubun_lookup_const_path(c"ActiveRecord".as_ptr());
        let c_adp = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::SQLite3Adapter".as_ptr());
        let c_stmt = rubun_lookup_const_path(c"SQLite3::Statement".as_ptr());
        let c_pool = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::SQLite3Adapter::StatementPool".as_ptr());
        let m_ds = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::SQLite3::DatabaseStatements".as_ptr());
        let mid = rb_intern(c"perform_query".as_ptr());
        if rb_type_p(m_ar, RUBY_T_MODULE)
            && rails_version_814(m_ar)
            && rb_type_p(c_adp, RUBY_T_CLASS)
            && rb_type_p(c_stmt, RUBY_T_CLASS)
            && rb_type_p(c_pool, RUBY_T_CLASS)
            && rb_type_p(m_ds, RUBY_T_MODULE)
            && stock_method(m_ds, mid, b"/sqlite3/database_statements.rb")
        {
            DONE_SQLITE3 = true;
            c_SQLite3Adapter = c_adp;
            c_SQLite3Stmt = c_stmt;
            c_SQLite3StmtPool = c_pool;
            m_ARSQLite3DBStmts = m_ds;
            rubun_gc_pin(c_adp);
            rubun_gc_pin(c_stmt);
            rubun_gc_pin(c_pool);
            rubun_gc_pin(m_ds);
            SQLITE3_C_STEP_OK = c_method_owned_p(c_stmt, id_m_reset_bang)
                && c_method_owned_p(c_stmt, id_m_bind_param)
                && c_method_owned_p(c_stmt, id_m_step);
            id_orig_sqlite3_perform_query = rb_intern(c"__rubun_orig_sqlite3_perform_query".as_ptr());
            rubun_alias_once(m_ds, id_orig_sqlite3_perform_query, mid);
            rb_define_private_method(
                m_ds,
                c"perform_query".as_ptr(),
                rubun_sqlite3_perform_query as *const c_void,
                -1,
            );
            id_orig_sp_clear = rb_intern(c"__rubun_orig_sp_clear".as_ptr());
            rubun_alias_once(c_pool, id_orig_sp_clear, id_m_clear);
            rb_define_method(c_pool, c"clear".as_ptr(), rubun_sp_clear as *const c_void, 0);
            rb_define_method(c_pool, c"reset".as_ptr(), rubun_sp_clear as *const c_void, 0);
        }
    }

    // 1b. Wave 27: Fused SQLite3Adapter#select & #internal_exec_query
    if !DONE_SQLITE3_FUSED
        && DONE_SQLITE3
        && !fast_skipped("sqlite3_fused_select")
        && !nil_p(m_ActiveRecordMod)
    {
        let m_dbs = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::DatabaseStatements".as_ptr());
        let c_abs = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::AbstractAdapter".as_ptr());
        let m_s3q = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::SQLite3::Quoting".as_ptr());
        let m_q = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::Quoting".as_ptr());
        let mid_sel = rb_intern(c"select".as_ptr());
        let mid_ieq = rb_intern(c"internal_exec_query".as_ptr());
        if rb_type_p(m_dbs, RUBY_T_MODULE)
            && rb_type_p(c_abs, RUBY_T_CLASS)
            && rb_type_p(m_s3q, RUBY_T_MODULE)
            && rb_type_p(m_q, RUBY_T_MODULE)
            && rails_version_814(m_ActiveRecordMod)
            && stock_method(m_dbs, mid_sel, b"/abstract/database_statements.rb")
            && stock_method(m_dbs, mid_ieq, b"/abstract/database_statements.rb")
            && stock_method(m_dbs, id_m_raw_execute, b"/abstract/database_statements.rb")
            && stock_method(m_dbs, id_m_preprocess_query, b"/abstract/database_statements.rb")
            && stock_method(m_dbs, id_m_handle_warnings, b"/abstract/database_statements.rb")
            && stock_method(c_abs, id_m_log, b"/abstract_adapter.rb")
            && stock_method(c_abs, id_m_with_raw_connection, b"/abstract_adapter.rb")
            && stock_method(m_ARSQLite3DBStmts, id_m_cast_result, b"/sqlite3/database_statements.rb")
            && stock_method(m_ARSQLite3DBStmts, id_m_write_query_p, b"/sqlite3/database_statements.rb")
            && (stock_method(m_s3q, id_m_type_cast, b"/sqlite3/quoting.rb")
                || c_method_owned_p(m_s3q, id_m_type_cast))
            && stock_method(m_q, id_m_type_casted_binds, b"/abstract/quoting.rb")
        {
            DONE_SQLITE3_FUSED = true;
            m_ARDBStmts = m_dbs;
            c_ARAbstractAdapter = c_abs;
            m_ARSQLite3Quoting = m_s3q;
            m_ARQuoting = m_q;
            for &v in &[m_dbs, c_abs, m_s3q, m_q] {
                rubun_gc_pin(v);
            }
            for &mid in &[
                id_m_perform_query,
                id_m_raw_execute,
                id_m_preprocess_query,
                id_m_handle_warnings,
                id_m_log,
                id_m_with_raw_connection,
                id_m_cast_result,
                id_m_write_query_p,
                id_m_type_cast,
                id_m_type_casted_binds,
                id_m_reset_bang,
                id_m_bind_param,
                id_m_step,
            ] {
                rubun_guard_id_add(mid);
            }
            id_orig_ar_select = rb_intern(c"__rubun_orig_ar_select".as_ptr());
            rubun_alias_once(m_dbs, id_orig_ar_select, mid_sel);
            rb_define_private_method(
                m_dbs,
                c"select".as_ptr(),
                rubun_sqlite3_select as *const c_void,
                -1,
            );
            id_orig_ar_internal_exec_query = rb_intern(c"__rubun_orig_ar_internal_exec_query".as_ptr());
            rubun_alias_once(m_dbs, id_orig_ar_internal_exec_query, mid_ieq);
            rb_define_method(
                m_dbs,
                c"internal_exec_query".as_ptr(),
                rubun_sqlite3_internal_exec_query as *const c_void,
                -1,
            );
            if !CACHED_AR_LOGGER_HOOKED && !nil_p(c_ARBase) {
                let s_arb = rb_singleton_class(c_ARBase);
                let mid_lg_eq = rb_intern(c"logger=".as_ptr());
                let mid_cal = rb_intern(c"__class_attr_logger".as_ptr());
                let mid_cal_eq = rb_intern(c"__class_attr_logger=".as_ptr());
                if rb_method_boundp(s_arb, mid_cal_eq, 0) != 0
                    && stock_method(s_arb, id_m_logger, b"/active_record/core.rb")
                    && stock_method(s_arb, mid_lg_eq, b"/active_record/core.rb")
                {
                    rubun_guard_id_add(id_m_logger);
                    rubun_guard_id_add(mid_lg_eq);
                    rubun_guard_id_add(mid_cal);
                    rubun_guard_id_add(mid_cal_eq);
                    id_orig_ar_class_attr_logger_eq =
                        rb_intern(c"__rubun_orig_ar_class_attr_logger_eq".as_ptr());
                    rubun_alias_once(s_arb, id_orig_ar_class_attr_logger_eq, mid_cal_eq);
                    rb_define_private_method(
                        s_arb,
                        c"__class_attr_logger=".as_ptr(),
                        rubun_ar_class_attr_logger_eq as *const c_void,
                        1,
                    );
                    CACHED_AR_LOGGER_HOOKED = true;
                    CACHED_AR_LOGGER = QNIL;
                    CACHED_AR_LOGGER_EPOCH = u64::MAX;
                }
            }
            SQLITE3_FUSED_CHECKED_EPOCH = u64::MAX;
        }
    }

    // 1c. Wave 27: Fast ActiveRecord::ConnectionAdapters::QueryCache#cache_sql
    if !DONE_AR_QC
        && DONE_SQLITE3
        && !fast_skipped("sqlite3_query_cache")
        && !nil_p(m_ActiveRecordMod)
        && !nil_p(c_ConcurrentAtomicFixnum)
    {
        let m_qc = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::QueryCache".as_ptr());
        let c_qcs = rubun_lookup_const_path(c"ActiveRecord::ConnectionAdapters::QueryCache::Store".as_ptr());
        let mid_cs = rb_intern(c"cache_sql".as_ptr());
        if rb_type_p(m_qc, RUBY_T_MODULE)
            && rb_type_p(c_qcs, RUBY_T_CLASS)
            && rails_version_814(m_ActiveRecordMod)
            && stock_method(m_qc, mid_cs, b"/abstract/query_cache.rb")
            && stock_method(m_qc, id_m_query_cache, b"/abstract/query_cache.rb")
            && stock_method(c_qcs, id_m_compute_if_absent, b"/abstract/query_cache.rb")
            && stock_method(c_ARResult, id_m_initialize_copy, b"/active_record/result.rb")
        {
            DONE_AR_QC = true;
            m_ARQueryCacheMod = m_qc;
            c_ARQueryCacheStore = c_qcs;
            rubun_gc_pin(m_qc);
            rubun_gc_pin(c_qcs);
            rubun_guard_id_add(id_m_query_cache);
            rubun_guard_id_add(id_m_compute_if_absent);
            rubun_guard_id_add(id_m_initialize_copy);
            id_orig_ar_cache_sql = rb_intern(c"__rubun_orig_ar_cache_sql".as_ptr());
            rubun_alias_once(m_qc, id_orig_ar_cache_sql, mid_cs);
            let sym_orig_cs = id2sym(id_orig_ar_cache_sql);
            rb_funcallv(m_qc, rb_intern(c"public".as_ptr()), 1, &sym_orig_cs);
            rb_define_private_method(
                m_qc,
                c"cache_sql".as_ptr(),
                rubun_ar_cache_sql as *const c_void,
                3,
            );
            SQLITE3_QC_CHECKED_EPOCH = u64::MAX;
        }
    }

    // 2. ActiveRecord::Querying#_load_from_sql
    if !DONE_LOAD_SQL && !fast_skipped("ar_load_from_sql") && !nil_p(c_ARResult) {
        let m_ar = rubun_lookup_const_path(c"ActiveRecord".as_ptr());
        let m_q = rubun_lookup_const_path(c"ActiveRecord::Querying".as_ptr());
        let m_core = rubun_lookup_const_path(c"ActiveRecord::Core".as_ptr());
        let m_pers_cm = rubun_lookup_const_path(c"ActiveRecord::Persistence::ClassMethods".as_ptr());
        let m_tl = rubun_lookup_const_path(c"ActiveRecord::TouchLater".as_ptr());
        let c_b = rubun_lookup_const_path(c"ActiveModel::AttributeSet::Builder".as_ptr());
        let c_las = rubun_lookup_const_path(c"ActiveModel::LazyAttributeSet".as_ptr());
        let m_nf = rubun_lookup_const_path(c"ActiveSupport::Notifications".as_ptr());
        let c_fan = rubun_lookup_const_path(c"ActiveSupport::Notifications::Fanout".as_ptr());
        let mid = rb_intern(c"_load_from_sql".as_ptr());
        if rb_type_p(m_ar, RUBY_T_MODULE)
            && rails_version_814(m_ar)
            && rb_type_p(m_q, RUBY_T_MODULE)
            && rb_type_p(m_core, RUBY_T_MODULE)
            && rb_type_p(m_pers_cm, RUBY_T_MODULE)
            && rb_type_p(m_tl, RUBY_T_MODULE)
            && rb_type_p(c_b, RUBY_T_CLASS)
            && rb_type_p(c_las, RUBY_T_CLASS)
            && rb_type_p(m_nf, RUBY_T_MODULE)
            && rb_type_p(c_fan, RUBY_T_CLASS)
            && stock_method(m_q, mid, b"/active_record/querying.rb")
        {
            DONE_LOAD_SQL = true;
            m_ARQuerying = m_q;
            m_ARCore = m_core;
            m_ARPersistenceClassMethods = m_pers_cm;
            m_ARTouchLater = m_tl;
            c_AMAttrSetBuilder = c_b;
            c_LazyAttrSet = c_las;
            m_ASNotifications = m_nf;
            c_NotifFanout = c_fan;
            for &v in &[m_q, m_core, m_pers_cm, m_tl, c_b, c_las, m_nf, c_fan] {
                rubun_gc_pin(v);
            }
            rubun_aot_id_add(id_m_init_with_attributes);
            rubun_aot_id_add(id_m_init_internals);
            rubun_aot_id_add(id_m_instantiate_instance_of);
            rubun_aot_id_add(id_m_attributes_builder);
            id_orig_load_from_sql = rb_intern(c"__rubun_orig_load_from_sql".as_ptr());
            rubun_alias_once(m_q, id_orig_load_from_sql, mid);
            rb_define_method(
                m_q,
                c"_load_from_sql".as_ptr(),
                rubun_ar_load_from_sql as *const c_void,
                1,
            );
        }
    }

    // 3. ActiveModel::LazyAttributeSet#fetch_value
    if !DONE_LAZY_FETCH && !fast_skipped("lazy_attr_fetch") && !nil_p(c_ARResultIndexedRow) {
        let c_las = rubun_lookup_const_path(c"ActiveModel::LazyAttributeSet".as_ptr());
        let mid = rb_intern(c"fetch_value".as_ptr());
        if rb_type_p(c_las, RUBY_T_CLASS)
            && stock_method(c_las, mid, b"/active_model/attribute_set/builder.rb")
        {
            DONE_LAZY_FETCH = true;
            c_LazyAttrSet = c_las;
            rubun_gc_pin(c_las);
            id_orig_las_fetch_value = rb_intern(c"__rubun_orig_las_fetch_value".as_ptr());
            rubun_alias_once(c_las, id_orig_las_fetch_value, mid);
            rb_define_method(
                c_las,
                c"fetch_value".as_ptr(),
                rubun_lazy_attr_fetch_value as *const c_void,
                1,
            );
        }
    }

    // 4. ActiveRecord::Encryption::Encryptor#decrypt
    if !DONE_AR_ENC && !fast_skipped("ar_encryptor") {
        let m_enc = rubun_lookup_const_path(c"ActiveRecord::Encryption".as_ptr());
        let c_enc = rubun_lookup_const_path(c"ActiveRecord::Encryption::Encryptor".as_ptr());
        let mid = rb_intern(c"decrypt".as_ptr());
        if rb_type_p(m_enc, RUBY_T_MODULE)
            && rb_type_p(c_enc, RUBY_T_CLASS)
            && stock_method(c_enc, mid, b"/active_record/encryption/encryptor.rb")
        {
            DONE_AR_ENC = true;
            m_AREncryption = m_enc;
            c_AREncryptor = c_enc;
            rubun_gc_pin(m_enc);
            rubun_gc_pin(c_enc);
            let mut v = Vec::with_capacity(ENC_CACHE_SIZE);
            for _ in 0..ENC_CACHE_SIZE {
                v.push(EncCacheEntry {
                    hash: 0,
                    epoch: 0,
                    key_provider: QNIL,
                    compress: false,
                    ct: Vec::new(),
                    pt: Vec::new(),
                    pt_enc_idx: 0,
                    valid: false,
                });
            }
            ENC_CACHE = Some(v);
            id_orig_enc_decrypt = rb_intern(c"__rubun_orig_enc_decrypt".as_ptr());
            rubun_alias_once(c_enc, id_orig_enc_decrypt, mid);
            rb_define_method(
                c_enc,
                c"decrypt".as_ptr(),
                rubun_ar_enc_decrypt as *const c_void,
                -1,
            );
        }
    }

    // 5. Commonmarker.to_html
    if !DONE_CM && !fast_skipped("commonmarker") {
        let m_cm = rubun_lookup_const_path(c"Commonmarker".as_ptr());
        let mid = rb_intern(c"to_html".as_ptr());
        if rb_type_p(m_cm, RUBY_T_MODULE) {
            let s_cm = rb_singleton_class(m_cm);
            if stock_method(s_cm, mid, b"/commonmarker.rb") {
                DONE_CM = true;
                m_Commonmarker = m_cm;
                rubun_gc_pin(m_cm);
                let mut v = Vec::with_capacity(CM_CACHE_SIZE);
                for _ in 0..CM_CACHE_SIZE {
                    v.push(CmCacheEntry {
                        hash: 0,
                        opts_hash: 0,
                        epoch: 0,
                        input: Vec::new(),
                        output: Vec::new(),
                        valid: false,
                    });
                }
                CM_CACHE = Some(v);
                id_orig_cm_to_html = rb_intern(c"__rubun_orig_cm_to_html".as_ptr());
                rubun_alias_once(s_cm, id_orig_cm_to_html, mid);
                rb_define_singleton_method(
                    m_cm,
                    c"to_html".as_ptr(),
                    rubun_cm_to_html as *const c_void,
                    -1,
                );
            }
        }
    }

    // 6. ActionView::Helpers::RenderingHelper#render
    if !DONE_AV_RENDER && !fast_skipped("av_render_partial") {
        let m_rh = rubun_lookup_const_path(c"ActionView::Helpers::RenderingHelper".as_ptr());
        let c_lc = rubun_lookup_const_path(c"ActionView::LookupContext".as_ptr());
        let mid = rb_intern(c"render".as_ptr());
        if rb_type_p(m_rh, RUBY_T_MODULE)
            && rb_type_p(c_lc, RUBY_T_CLASS)
            && stock_method(m_rh, mid, b"/action_view/helpers/rendering_helper.rb")
        {
            DONE_AV_RENDER = true;
            m_AVRenderingHelper = m_rh;
            c_AVLookupContext = c_lc;
            rubun_gc_pin(m_rh);
            rubun_gc_pin(c_lc);
            let mut v = Vec::with_capacity(PARTIAL_CACHE_SIZE);
            for _ in 0..PARTIAL_CACHE_SIZE {
                v.push(PartialCacheEntry {
                    hash: 0,
                    epoch: 0,
                    prefix_key: Vec::new(),
                    partial_name: Vec::new(),
                    aot_idx: -1,
                    valid: false,
                });
            }
            PARTIAL_CACHE = Some(v);
            PARTIAL_TMPL_ROOTS = rb_ary_new_capa((PARTIAL_CACHE_SIZE * 4) as c_long);
            rubun_gc_pin(PARTIAL_TMPL_ROOTS);
            id_orig_av_render = rb_intern(c"__rubun_orig_av_render".as_ptr());
            rubun_aot_id_add(id_m_render);
            rubun_alias_once(m_rh, id_orig_av_render, mid);
            rb_define_method(
                m_rh,
                c"render".as_ptr(),
                rubun_av_render as *const c_void,
                -1,
            );
        }
    }

    rubun_installing = prev;
}
