//! Wave 11 high-impact Rails / PG / REXML / ActionView C fastpaths.
//!
//! 1. PG::Connection single-fiber `sync_exec` / `sync_exec_params` / `sync_exec_prepared` / `sync_prepare`
//!    fastpath (eliminates 7-9 GVL release/acquire cycles + ppoll/PQflush/PQisBusy ping-pong per SQL query).
//! 2. PostgreSQLAdapter#sql_key zero-allocation cached key builder &
//!    PostgreSQL::DatabaseStatements#cast_result (skips `result.fields` allocation on nfields==0,
//!    fetches `fields` once, and calls `rubun_pg_get_oid_type_direct` in C with zero Ruby dispatch).
//! 3. REXML::Text.check pure-C single-pass XML 1.0 ASCII/UTF-8 validator (zero Onigmo regexes).
//! 4. ActionView::Helpers::CacheHelper#cache direct-yield fastpath when `!controller.perform_caching`.

use crate::core_rt::*;
use crate::fast_rails::{const_ready, fast_skipped, rubun_pg_get_oid_type_direct};
use crate::ruby_ffi::*;
use libc::{c_int, c_long, c_void};
use std::ptr;

/* ============================================================================
 * 1. PG::Connection sync_exec* fastpath (when no Fiber scheduler & no block)
 * ============================================================================ */

static mut id_orig_pg_exec: ID = 0;
static mut id_orig_pg_async_exec: ID = 0;
static mut id_orig_pg_exec_params: ID = 0;
static mut id_orig_pg_exec_prepared: ID = 0;
static mut id_orig_pg_prepare: ID = 0;

static mut id_pg_sync_exec: ID = 0;
static mut id_pg_sync_exec_params: ID = 0;
static mut id_pg_sync_exec_prepared: ID = 0;
static mut id_pg_sync_prepare: ID = 0;

#[inline(always)]
unsafe fn pg_can_sync() -> bool {
    rb_block_given_p() == 0 && nil_p(rb_fiber_scheduler_current())
}

unsafe extern "C" fn rubun_pg_exec(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if pg_can_sync() {
        return rb_funcallv(self_val, id_pg_sync_exec, argc, argv as *const VALUE);
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_pg_exec,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_pg_async_exec(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if pg_can_sync() {
        return rb_funcallv(self_val, id_pg_sync_exec, argc, argv as *const VALUE);
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_pg_async_exec,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_pg_exec_params(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if pg_can_sync() {
        return rb_funcallv(self_val, id_pg_sync_exec_params, argc, argv as *const VALUE);
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_pg_exec_params,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_pg_exec_prepared(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if pg_can_sync() {
        return rb_funcallv(
            self_val,
            id_pg_sync_exec_prepared,
            argc,
            argv as *const VALUE,
        );
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_pg_exec_prepared,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe extern "C" fn rubun_pg_prepare(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if pg_can_sync() {
        return rb_funcallv(self_val, id_pg_sync_prepare, argc, argv as *const VALUE);
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_pg_prepare,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe fn install_fast_pg_sync() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("pg_sync") {
        return;
    }
    let id_pg = rb_intern(c"PG".as_ptr());
    if !const_ready(rb_cObject, id_pg) {
        return;
    }
    let m_pg = rb_const_get_at(rb_cObject, id_pg);
    let id_conn = rb_intern(c"Connection".as_ptr());
    if !rb_type_p(m_pg, RUBY_T_MODULE) || !const_ready(m_pg, id_conn) {
        return;
    }
    let c_conn = rb_const_get_at(m_pg, id_conn);
    if !rb_type_p(c_conn, RUBY_T_CLASS) {
        return;
    }

    id_pg_sync_exec = rb_intern(c"sync_exec".as_ptr());
    id_pg_sync_exec_params = rb_intern(c"sync_exec_params".as_ptr());
    id_pg_sync_exec_prepared = rb_intern(c"sync_exec_prepared".as_ptr());
    id_pg_sync_prepare = rb_intern(c"sync_prepare".as_ptr());

    if rb_method_boundp(c_conn, id_pg_sync_exec, 0) == 0
        || rb_method_boundp(c_conn, id_pg_sync_exec_params, 0) == 0
        || rb_method_boundp(c_conn, id_pg_sync_exec_prepared, 0) == 0
        || rb_method_boundp(c_conn, id_pg_sync_prepare, 0) == 0
    {
        return;
    }

    id_orig_pg_exec = rb_intern(c"_rubun_orig_pg_exec".as_ptr());
    id_orig_pg_async_exec = rb_intern(c"_rubun_orig_pg_async_exec".as_ptr());
    id_orig_pg_exec_params = rb_intern(c"_rubun_orig_pg_exec_params".as_ptr());
    id_orig_pg_exec_prepared = rb_intern(c"_rubun_orig_pg_exec_prepared".as_ptr());
    id_orig_pg_prepare = rb_intern(c"_rubun_orig_pg_prepare".as_ptr());

    let prev = rubun_installing;
    rubun_installing = 1;
    let id_exec = rb_intern(c"exec".as_ptr());
    if rb_method_boundp(c_conn, id_exec, 0) != 0 {
        rubun_alias_once(c_conn, id_orig_pg_exec, id_exec);
        rb_define_method(c_conn, c"exec".as_ptr(), rubun_pg_exec as *const c_void, -1);
    }
    let id_aexec = rb_intern(c"async_exec".as_ptr());
    if rb_method_boundp(c_conn, id_aexec, 0) != 0 {
        rubun_alias_once(c_conn, id_orig_pg_async_exec, id_aexec);
        rb_define_method(
            c_conn,
            c"async_exec".as_ptr(),
            rubun_pg_async_exec as *const c_void,
            -1,
        );
    }
    let id_ep = rb_intern(c"exec_params".as_ptr());
    if rb_method_boundp(c_conn, id_ep, 0) != 0 {
        rubun_alias_once(c_conn, id_orig_pg_exec_params, id_ep);
        rb_define_method(
            c_conn,
            c"exec_params".as_ptr(),
            rubun_pg_exec_params as *const c_void,
            -1,
        );
    }
    let id_eprep = rb_intern(c"exec_prepared".as_ptr());
    if rb_method_boundp(c_conn, id_eprep, 0) != 0 {
        rubun_alias_once(c_conn, id_orig_pg_exec_prepared, id_eprep);
        rb_define_method(
            c_conn,
            c"exec_prepared".as_ptr(),
            rubun_pg_exec_prepared as *const c_void,
            -1,
        );
    }
    let id_prep = rb_intern(c"prepare".as_ptr());
    if rb_method_boundp(c_conn, id_prep, 0) != 0 {
        rubun_alias_once(c_conn, id_orig_pg_prepare, id_prep);
        rb_define_method(
            c_conn,
            c"prepare".as_ptr(),
            rubun_pg_prepare as *const c_void,
            -1,
        );
    }
    rubun_installing = prev;
    DONE = true;
}

/* ============================================================================
 * 2. PostgreSQLAdapter#sql_key + PostgreSQL::DatabaseStatements#cast_result
 * ============================================================================ */

const SQL_KEY_CACHE_CAP: usize = 4096;
static mut SQL_KEY_CACHE_VALS: VALUE = QNIL;

static mut id_orig_pg_sql_key: ID = 0;
static mut id_orig_pg_cast_result: ID = 0;
static mut id_ivar_schema_search_path: ID = 0;
static mut id_nfields: ID = 0;
static mut id_fields: ID = 0;
static mut id_ftype: ID = 0;
static mut id_fmod: ID = 0;
static mut id_values: ID = 0;
static mut id_cmd_tuples: ID = 0;
static mut id_clear: ID = 0;
static mut id_empty: ID = 0;
static mut sym_affected_rows: VALUE = QNIL;
static mut c_PGResult: VALUE = QNIL;
static mut c_ARResult: VALUE = QNIL;

#[inline(always)]
unsafe fn hash_two_bytes(a: *const u8, alen: usize, b: *const u8, blen: usize) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325u64;
    let mut i = 0;
    while i < alen {
        h ^= *a.add(i) as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3u64);
        i += 1;
    }
    h ^= b'-' as u64;
    h = h.wrapping_mul(0x0000_0100_0000_01b3u64);
    let mut j = 0;
    while j < blen {
        h ^= *b.add(j) as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3u64);
        j += 1;
    }
    ((h ^ (h >> 32)) as usize) & (SQL_KEY_CACHE_CAP - 1)
}

unsafe extern "C" fn rubun_pg_sql_key(self_val: VALUE, sql: VALUE) -> VALUE {
    static mut ivc_sp: RubunIvarCache = RubunIvarCache::new();
    let sp = rubun_ivar_get_ic(ptr::addr_of_mut!(ivc_sp), self_val, id_ivar_schema_search_path);
    if !nil_p(sp) && exact_str_p(sp) && exact_str_p(sql) {
        let sp_len = rstring_len(sp) as usize;
        let sql_len = rstring_len(sql) as usize;
        let total = sp_len + 1 + sql_len;
        let sp_ptr = rstring_ptr(sp) as *const u8;
        let sql_ptr = rstring_ptr(sql) as *const u8;
        if total <= 4096 {
            let slot = hash_two_bytes(sp_ptr, sp_len, sql_ptr, sql_len);
            if !nil_p(SQL_KEY_CACHE_VALS) && (slot as isize) < rarray_len(SQL_KEY_CACHE_VALS) {
                let cached = *rarray_const_ptr(SQL_KEY_CACHE_VALS).add(slot);
                if exact_str_p(cached) && (rstring_len(cached) as usize) == total {
                    let cp = rstring_ptr(cached) as *const u8;
                    if *cp.add(sp_len) == b'-'
                        && libc::memcmp(cp as *const c_void, sp_ptr as *const c_void, sp_len) == 0
                        && libc::memcmp(
                            cp.add(sp_len + 1) as *const c_void,
                            sql_ptr as *const c_void,
                            sql_len,
                        ) == 0
                    {
                        return cached;
                    }
                }
            }
            let out = rb_utf8_str_new(ptr::null(), total as c_long);
            let dst = rstring_ptr(out) as *mut u8;
            libc::memcpy(dst as *mut c_void, sp_ptr as *const c_void, sp_len);
            *dst.add(sp_len) = b'-';
            libc::memcpy(
                dst.add(sp_len + 1) as *mut c_void,
                sql_ptr as *const c_void,
                sql_len,
            );
            rb_obj_freeze(out);
            if nil_p(SQL_KEY_CACHE_VALS) {
                SQL_KEY_CACHE_VALS = rb_ary_new_capa(SQL_KEY_CACHE_CAP as c_long);
            }
            rb_ary_store(SQL_KEY_CACHE_VALS, slot as c_long, out);
            return out;
        }
        let out = rb_utf8_str_new(ptr::null(), total as c_long);
        let dst = rstring_ptr(out) as *mut u8;
        libc::memcpy(dst as *mut c_void, sp_ptr as *const c_void, sp_len);
        *dst.add(sp_len) = b'-';
        libc::memcpy(
            dst.add(sp_len + 1) as *mut c_void,
            sql_ptr as *const c_void,
            sql_len,
        );
        return out;
    }
    rb_funcallv(self_val, id_orig_pg_sql_key, 1, &sql)
}

unsafe extern "C" fn rubun_pg_cast_result(self_val: VALUE, result: VALUE) -> VALUE {
    if !nil_p(c_PGResult)
        && !nil_p(c_ARResult)
        && !special_const_p(result)
        && rbasic_class(result) == c_PGResult
    {
        let nfields_v = rb_funcallv(result, id_nfields, 0, ptr::null());
        if fixnum_p(nfields_v) {
            let nfields = fix2long(nfields_v);
            if nfields == 0 {
                let aff = rb_funcallv(result, id_cmd_tuples, 0, ptr::null());
                let kw = rb_hash_new();
                rb_hash_aset(kw, sym_affected_rows, aff);
                let ar_res = rb_funcallv_kw(c_ARResult, id_empty, 1, &kw, RB_PASS_KEYWORDS);
                rb_funcallv(result, id_clear, 0, ptr::null());
                return ar_res;
            }
            if nfields > 0 {
                let fields = rb_funcallv(result, id_fields, 0, ptr::null());
                if exact_ary_p(fields) && rarray_len(fields) == nfields as isize {
                    let types = rb_ary_new_capa(nfields as c_long);
                    let fptr = rarray_const_ptr(fields);
                    for i in 0..nfields {
                        let idx_v = int2fix(i);
                        let ftype = rb_funcallv(result, id_ftype, 1, &idx_v);
                        let fmod = rb_funcallv(result, id_fmod, 1, &idx_v);
                        let fname = *fptr.add(i as usize);
                        let typ = rubun_pg_get_oid_type_direct(self_val, ftype, fmod, fname);
                        rb_ary_push(types, typ);
                    }
                    rb_obj_freeze(types);
                    let values = rb_funcallv(result, id_values, 0, ptr::null());
                    let aff = rb_funcallv(result, id_cmd_tuples, 0, ptr::null());
                    let kw = rb_hash_new();
                    rb_hash_aset(kw, sym_affected_rows, aff);
                    let args4 = [fields, values, types, kw];
                    let ar_res = rb_funcallv_kw(
                        c_ARResult,
                        rubun_id_new,
                        4,
                        args4.as_ptr(),
                        RB_PASS_KEYWORDS,
                    );
                    rb_funcallv(result, id_clear, 0, ptr::null());
                    return ar_res;
                }
            }
        }
    }
    rb_funcallv(self_val, id_orig_pg_cast_result, 1, &result)
}

unsafe fn install_fast_pg_adapter() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("pg_adapter") {
        return;
    }
    let id_ar = rb_intern(c"ActiveRecord".as_ptr());
    if !const_ready(rb_cObject, id_ar) {
        return;
    }
    let m_ar = rb_const_get_at(rb_cObject, id_ar);
    let id_ca = rb_intern(c"ConnectionAdapters".as_ptr());
    let id_res = rb_intern(c"Result".as_ptr());
    if !rb_type_p(m_ar, RUBY_T_MODULE)
        || !const_ready(m_ar, id_ca)
        || !const_ready(m_ar, id_res)
    {
        return;
    }
    let m_ca = rb_const_get_at(m_ar, id_ca);
    let id_pga = rb_intern(c"PostgreSQLAdapter".as_ptr());
    if !rb_type_p(m_ca, RUBY_T_MODULE) || !const_ready(m_ca, id_pga) {
        return;
    }
    let c_pga = rb_const_get_at(m_ca, id_pga);
    if !rb_type_p(c_pga, RUBY_T_CLASS) {
        return;
    }

    let id_pg = rb_intern(c"PG".as_ptr());
    if const_ready(rb_cObject, id_pg) {
        let m_pg = rb_const_get_at(rb_cObject, id_pg);
        let id_pgres = rb_intern(c"Result".as_ptr());
        if rb_type_p(m_pg, RUBY_T_MODULE) && const_ready(m_pg, id_pgres) {
            c_PGResult = rb_const_get_at(m_pg, id_pgres);
            rubun_pin_static(ptr::addr_of_mut!(c_PGResult));
        }
    }
    c_ARResult = rb_const_get_at(m_ar, id_res);
    rubun_pin_static(ptr::addr_of_mut!(c_ARResult));
    rubun_pin_static(ptr::addr_of_mut!(SQL_KEY_CACHE_VALS));

    id_orig_pg_sql_key = rb_intern(c"_rubun_orig_pg_sql_key".as_ptr());
    id_orig_pg_cast_result = rb_intern(c"_rubun_orig_pg_cast_result".as_ptr());
    id_ivar_schema_search_path = rb_intern(c"@schema_search_path".as_ptr());
    id_nfields = rb_intern(c"nfields".as_ptr());
    id_fields = rb_intern(c"fields".as_ptr());
    id_ftype = rb_intern(c"ftype".as_ptr());
    id_fmod = rb_intern(c"fmod".as_ptr());
    id_values = rb_intern(c"values".as_ptr());
    id_cmd_tuples = rb_intern(c"cmd_tuples".as_ptr());
    id_clear = rb_intern(c"clear".as_ptr());
    id_empty = rb_intern(c"empty".as_ptr());
    sym_affected_rows = id2sym(rb_intern(c"affected_rows".as_ptr()));

    let prev = rubun_installing;
    rubun_installing = 1;
    let id_sk = rb_intern(c"sql_key".as_ptr());
    if rb_method_boundp(c_pga, id_sk, 0) != 0 {
        rubun_alias_once(c_pga, id_orig_pg_sql_key, id_sk);
        rb_define_method(
            c_pga,
            c"sql_key".as_ptr(),
            rubun_pg_sql_key as *const c_void,
            1,
        );
    }
    let id_pg_mod = rb_intern(c"PostgreSQL".as_ptr());
    if const_ready(m_ca, id_pg_mod) {
        let m_pg_mod = rb_const_get_at(m_ca, id_pg_mod);
        let id_ds = rb_intern(c"DatabaseStatements".as_ptr());
        if rb_type_p(m_pg_mod, RUBY_T_MODULE) && const_ready(m_pg_mod, id_ds) {
            let m_ds = rb_const_get_at(m_pg_mod, id_ds);
            let id_cr = rb_intern(c"cast_result".as_ptr());
            if rb_type_p(m_ds, RUBY_T_MODULE) && rb_method_boundp(m_ds, id_cr, 0) != 0 {
                rubun_alias_once(m_ds, id_orig_pg_cast_result, id_cr);
                rb_define_private_method(
                    m_ds,
                    c"cast_result".as_ptr(),
                    rubun_pg_cast_result as *const c_void,
                    1,
                );
            }
        }
    }
    rubun_installing = prev;
    DONE = true;
}

/* ============================================================================
 * 3. REXML::Text.check pure-C single-pass XML 1.0 ASCII/UTF-8 validator
 * ============================================================================ */

static mut id_orig_rexml_text_check: ID = 0;

#[inline(always)]
unsafe fn is_clean_xml10_utf8(ptr: *const u8, len: usize, allow_utf8: bool) -> bool {
    let mut i = 0usize;
    while i < len {
        let b = *ptr.add(i);
        if b < 0x80 {
            if b >= 0x20 {
                if b == b'<' || b == b'&' || b == 0x7F {
                    return false;
                }
                i += 1;
            } else if b == b'\t' || b == b'\n' || b == b'\r' {
                i += 1;
            } else {
                return false;
            }
        } else if !allow_utf8 {
            return false;
        } else if b < 0xC2 {
            return false;
        } else if b < 0xE0 {
            if i + 1 >= len {
                return false;
            }
            let b1 = *ptr.add(i + 1);
            if (b1 & 0xC0) != 0x80 {
                return false;
            }
            i += 2;
        } else if b < 0xF0 {
            if i + 2 >= len {
                return false;
            }
            let b1 = *ptr.add(i + 1);
            let b2 = *ptr.add(i + 2);
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
                return false;
            }
            let cp = (((b & 0x0F) as u32) << 12)
                | (((b1 & 0x3F) as u32) << 6)
                | ((b2 & 0x3F) as u32);
            if cp < 0x800 || (0xD800..=0xDFFF).contains(&cp) || cp == 0xFFFE || cp == 0xFFFF {
                return false;
            }
            i += 3;
        } else if b <= 0xF4 {
            if i + 3 >= len {
                return false;
            }
            let b1 = *ptr.add(i + 1);
            let b2 = *ptr.add(i + 2);
            let b3 = *ptr.add(i + 3);
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
                return false;
            }
            let cp = (((b & 0x07) as u32) << 18)
                | (((b1 & 0x3F) as u32) << 12)
                | (((b2 & 0x3F) as u32) << 6)
                | ((b3 & 0x3F) as u32);
            if !(0x10000..=0x10FFFF).contains(&cp) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    true
}

unsafe extern "C" fn rubun_rexml_text_check(
    argc: c_int,
    argv: *mut VALUE,
    self_val: VALUE,
) -> VALUE {
    if (argc == 2 || argc == 3) && exact_str_p(*argv) {
        let s = *argv;
        let enc_idx = rb_enc_get_index(s);
        let utf8_idx = rb_utf8_encindex();
        let ascii_idx = rb_usascii_encindex();
        if enc_idx == utf8_idx || enc_idx == ascii_idx {
            let ptr = rstring_ptr(s) as *const u8;
            let len = rstring_len(s) as usize;
            if is_clean_xml10_utf8(ptr, len, enc_idx == utf8_idx) {
                return QNIL;
            }
        }
    }
    rb_funcallv(self_val, id_orig_rexml_text_check, argc, argv as *const VALUE)
}

unsafe fn install_fast_rexml() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("rexml") {
        return;
    }
    let id_rexml = rb_intern(c"REXML".as_ptr());
    if !const_ready(rb_cObject, id_rexml) {
        return;
    }
    let m_rexml = rb_const_get_at(rb_cObject, id_rexml);
    let id_text = rb_intern(c"Text".as_ptr());
    if !rb_type_p(m_rexml, RUBY_T_MODULE) || !const_ready(m_rexml, id_text) {
        return;
    }
    let c_text = rb_const_get_at(m_rexml, id_text);
    if !rb_type_p(c_text, RUBY_T_CLASS) {
        return;
    }
    let sc = rb_singleton_class(c_text);
    let id_check = rb_intern(c"check".as_ptr());
    if rb_method_boundp(sc, id_check, 0) == 0 {
        return;
    }
    id_orig_rexml_text_check = rb_intern(c"_rubun_orig_rexml_text_check".as_ptr());
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(sc, id_orig_rexml_text_check, id_check);
    rb_define_method(
        sc,
        c"check".as_ptr(),
        rubun_rexml_text_check as *const c_void,
        -1,
    );
    rubun_installing = prev;
    DONE = true;
}

/* ============================================================================
 * 4. ActionView::Helpers::CacheHelper#cache direct yield when !perform_caching
 * ============================================================================ */

static mut id_orig_av_cache: ID = 0;
static mut id_controller_m: ID = 0;
static mut id_perform_caching_m: ID = 0;

unsafe extern "C" fn rubun_av_cache(argc: c_int, argv: *mut VALUE, self_val: VALUE) -> VALUE {
    if rb_block_given_p() != 0 && argc <= 2 {
        let ctrl = rb_funcallv(self_val, id_controller_m, 0, ptr::null());
        if nil_p(ctrl)
            || rb_respond_to(ctrl, id_perform_caching_m) == 0
            || !rtest(rb_funcallv(ctrl, id_perform_caching_m, 0, ptr::null()))
        {
            rb_yield_values2(0, ptr::null());
            return QNIL;
        }
    }
    rb_funcall_passing_block_kw(
        self_val,
        id_orig_av_cache,
        argc,
        argv as *const VALUE,
        rb_pass_called_keywords(),
    )
}

unsafe fn install_fast_cache_helper() {
    static mut DONE: bool = false;
    if DONE || fast_skipped("cache_helper") || crate::rails_rt::rubun_is_yjit_enabled() {
        return;
    }
    let id_av = rb_intern(c"ActionView".as_ptr());
    if !const_ready(rb_cObject, id_av) {
        return;
    }
    let m_av = rb_const_get_at(rb_cObject, id_av);
    let id_h = rb_intern(c"Helpers".as_ptr());
    if !rb_type_p(m_av, RUBY_T_MODULE) || !const_ready(m_av, id_h) {
        return;
    }
    let m_h = rb_const_get_at(m_av, id_h);
    let id_ch = rb_intern(c"CacheHelper".as_ptr());
    if !rb_type_p(m_h, RUBY_T_MODULE) || !const_ready(m_h, id_ch) {
        return;
    }
    let m_ch = rb_const_get_at(m_h, id_ch);
    let id_cache = rb_intern(c"cache".as_ptr());
    if !rb_type_p(m_ch, RUBY_T_MODULE) || rb_method_boundp(m_ch, id_cache, 0) == 0 {
        return;
    }
    id_orig_av_cache = rb_intern(c"_rubun_orig_av_cache".as_ptr());
    id_controller_m = rb_intern(c"controller".as_ptr());
    id_perform_caching_m = rb_intern(c"perform_caching".as_ptr());
    let prev = rubun_installing;
    rubun_installing = 1;
    rubun_alias_once(m_ch, id_orig_av_cache, id_cache);
    rb_define_method(
        m_ch,
        c"cache".as_ptr(),
        rubun_av_cache as *const c_void,
        -1,
    );
    rubun_installing = prev;
    DONE = true;
}

pub unsafe fn install() {
    if crate::rails_rt::rubun_is_yjit_enabled() {
        return;
    }
    install_fast_pg_sync();
    install_fast_pg_adapter();
    install_fast_rexml();
    install_fast_cache_helper();
}
